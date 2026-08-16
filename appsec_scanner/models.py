"""Core data models shared across the SAST, DAST, AI and reporting layers."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


class Severity(str, Enum):
    """Ordered severity levels. Ordering is used for sorting and gating."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        return {
            "critical": 5,
            "high": 4,
            "medium": 3,
            "low": 2,
            "info": 1,
        }[self.value]

    @classmethod
    def coerce(cls, value: Any) -> "Severity":
        if isinstance(value, cls):
            return value
        try:
            return cls(str(value).strip().lower())
        except ValueError:
            return cls.INFO


# Common CWE ids for the categories this scanner reports.
CWE = {
    "sqli": "CWE-89",
    "xss": "CWE-79",
    "headers": "CWE-693",
    "secret": "CWE-798",
    "command_injection": "CWE-78",
    "deserialization": "CWE-502",
    "weak_crypto": "CWE-327",
    "path_traversal": "CWE-22",
    "ssrf": "CWE-918",
    "open_redirect": "CWE-601",
    "eval": "CWE-95",
    "csrf": "CWE-352",
    "cookie": "CWE-1004",
    "auth": "CWE-287",
}


@dataclass
class Finding:
    """A single security finding produced by any engine."""

    title: str
    category: str                       # e.g. "sqli", "xss", "secret", "headers"
    severity: Severity
    source: str                         # "dast" | "sast"
    description: str = ""
    location: str = ""                  # URL+param for DAST, file:line for SAST
    evidence: str = ""                  # matched string / payload / response delta
    recommendation: str = ""
    cwe: str = ""
    confidence: float = 0.5             # 0..1
    # Fields the AI triage layer fills in:
    ai_verdict: Optional[str] = None    # "true_positive" | "false_positive" | "uncertain"
    ai_rationale: Optional[str] = None
    ai_reviewed: bool = False
    metadata: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.severity = Severity.coerce(self.severity)
        if not self.cwe:
            self.cwe = CWE.get(self.category, "")

    @property
    def fingerprint(self) -> str:
        """Stable id used to de-duplicate findings across runs."""
        raw = f"{self.source}|{self.category}|{self.location}|{self.title}"
        return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["fingerprint"] = self.fingerprint
        return d


@dataclass
class ScanResult:
    """Aggregate result of a scan run."""

    target: str
    started_at: str = ""
    finished_at: str = ""
    findings: list[Finding] = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    ai_provider: str = "none"
    errors: list[str] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def dedupe(self) -> None:
        seen: dict[str, Finding] = {}
        for f in self.findings:
            fp = f.fingerprint
            # Keep the higher-confidence copy on collision.
            if fp not in seen or f.confidence > seen[fp].confidence:
                seen[fp] = f
        self.findings = list(seen.values())

    def sort(self) -> None:
        self.findings.sort(
            key=lambda f: (f.severity.weight, f.confidence), reverse=True
        )

    def summary(self) -> dict:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return {
            "total": len(self.findings),
            "by_severity": counts,
            "true_positives": sum(
                1 for f in self.findings if f.ai_verdict == "true_positive"
            ),
            "false_positives": sum(
                1 for f in self.findings if f.ai_verdict == "false_positive"
            ),
        }

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "ai_provider": self.ai_provider,
            "summary": self.summary(),
            "stats": self.stats,
            "errors": self.errors,
            "findings": [f.to_dict() for f in self.findings],
        }


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
