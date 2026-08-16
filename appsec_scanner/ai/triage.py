"""AI triage: reduce false positives, refine severity, and write remediation.

Two layers:
  1. Heuristic scorer (always available, offline) — adjusts confidence/verdict
     from structural signals in each finding.
  2. LLM triage (optional) — Claude / Gemini / OpenAI / Ollama review each
     finding and return a strict JSON verdict. On any error we fall back to the
     heuristic verdict so a scan never fails because of the AI layer.
"""
from __future__ import annotations

import json
import re
from typing import Optional

from ..models import Finding, Severity
from .providers import BaseProvider, build_provider


SYSTEM_PROMPT = (
    "You are a senior application security engineer triaging findings from an "
    "automated SAST/DAST scanner. For each finding decide whether it is a real, "
    "exploitable issue (true_positive), a likely false alarm (false_positive), or "
    "uncertain. Be conservative: only mark false_positive when the evidence clearly "
    "indicates no real risk. Respond with STRICT JSON only, no prose, no markdown."
)

USER_TEMPLATE = """Assess this security finding and respond with JSON of shape:
{{"verdict": "true_positive|false_positive|uncertain", "severity": "critical|high|medium|low|info", "rationale": "<=2 sentences", "recommendation": "one concrete fix"}}

Finding:
- title: {title}
- category: {category}
- source: {source}
- reported_severity: {severity}
- location: {location}
- evidence: {evidence}
- description: {description}
"""


def get_provider(name: str, api_key: str = "", model: str = "",
                 base_url: str = "") -> Optional[BaseProvider]:
    if name in ("", "none", "heuristic"):
        return None
    return build_provider(name, api_key, model, base_url)


class AITriager:
    def __init__(self, provider: Optional[BaseProvider] = None,
                 max_findings: int = 60):
        self.provider = provider
        self.max_findings = max_findings
        self.calls = 0
        self.errors: list[str] = []

    @property
    def label(self) -> str:
        if self.provider is None:
            return "heuristic"
        return f"{self.provider.name}:{self.provider.model}"

    def triage(self, findings: list[Finding]) -> list[Finding]:
        # Highest-severity first so the LLM budget is spent on what matters.
        ordered = sorted(findings, key=lambda f: (f.severity.weight, f.confidence),
                         reverse=True)
        for i, f in enumerate(ordered):
            self._heuristic(f)
            if self.provider is not None and i < self.max_findings:
                self._llm(f)
        return findings

    # -- layer 1: heuristic ------------------------------------------------
    def _heuristic(self, f: Finding) -> None:
        verdict = "uncertain"
        if f.confidence >= 0.8:
            verdict = "true_positive"
        elif f.confidence <= 0.35:
            verdict = "false_positive"
        # Category-specific nudges.
        if f.category == "secret" and "generic" in f.metadata.get("rule_id", ""):
            if f.confidence < 0.5:
                verdict = "uncertain"
        if f.category == "headers" and f.severity in (Severity.INFO, Severity.LOW):
            verdict = "true_positive"  # header absence is deterministic
        if not f.ai_reviewed:
            f.ai_verdict = verdict
            f.ai_rationale = f"Heuristic scorer (confidence={f.confidence})."

    # -- layer 2: llm ------------------------------------------------------
    def _llm(self, f: Finding) -> None:
        user = USER_TEMPLATE.format(
            title=f.title, category=f.category, source=f.source,
            severity=f.severity.value, location=f.location,
            evidence=f.evidence[:500], description=f.description[:500],
        )
        try:
            raw = self.provider.complete(SYSTEM_PROMPT, user)
            self.calls += 1
            data = _extract_json(raw)
            if not data:
                return
            verdict = str(data.get("verdict", "")).lower()
            if verdict in ("true_positive", "false_positive", "uncertain"):
                f.ai_verdict = verdict
            if data.get("severity"):
                f.severity = Severity.coerce(data["severity"])
            if data.get("rationale"):
                f.ai_rationale = str(data["rationale"])[:400]
            if data.get("recommendation"):
                f.recommendation = str(data["recommendation"])[:400]
            f.ai_reviewed = True
        except Exception as exc:  # noqa: BLE001
            self.errors.append(f"AI triage error on {f.fingerprint}: {exc}")


def _extract_json(text: str) -> Optional[dict]:
    if not text:
        return None
    # Strip code fences if present.
    text = text.strip()
    text = re.sub(r"^```(json)?|```$", "", text, flags=re.MULTILINE).strip()
    try:
        return json.loads(text)
    except Exception:
        pass
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if m:
        try:
            return json.loads(m.group(0))
        except Exception:
            return None
    return None
