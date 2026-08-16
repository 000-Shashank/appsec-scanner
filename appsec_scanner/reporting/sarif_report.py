"""SARIF 2.1.0 writer so findings drop into GitHub code scanning / CI."""
from __future__ import annotations

import json
from pathlib import Path

from ..models import ScanResult, Severity

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _location(loc: str) -> dict:
    # SAST locations look like "path:line"; DAST like "GET url [param=x]".
    uri, line = loc, 1
    if ":" in loc and not loc.startswith(("GET", "POST", "http")):
        parts = loc.rsplit(":", 1)
        if parts[-1].isdigit():
            uri, line = parts[0], int(parts[1])
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": uri},
            "region": {"startLine": max(line, 1)},
        }
    }


def build_sarif(result: ScanResult) -> dict:
    rules: dict[str, dict] = {}
    sarif_results = []
    for f in result.findings:
        rule_id = f.metadata.get("rule_id") or f"{f.source}.{f.category}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f.category,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description or f.title},
                "helpUri": "https://cwe.mitre.org/",
                "properties": {"tags": [f.source, f.category], "cwe": f.cwe},
                "defaultConfiguration": {"level": _LEVEL[f.severity]},
            }
        sarif_results.append({
            "ruleId": rule_id,
            "level": _LEVEL[f.severity],
            "message": {"text": f"{f.title} — {f.evidence}"[:1000]},
            "locations": [_location(f.location)],
            "properties": {
                "severity": f.severity.value,
                "confidence": f.confidence,
                "ai_verdict": f.ai_verdict,
                "cwe": f.cwe,
            },
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "appsec-scanner",
                "informationUri": "https://github.com/000-Shashank/appsec-scanner",
                "version": "0.1.0",
                "rules": list(rules.values()),
            }},
            "results": sarif_results,
        }],
    }


def write_sarif(result: ScanResult, path: str) -> str:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(build_sarif(result), indent=2), encoding="utf-8")
    return str(p)
