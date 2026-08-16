"""Tests for models, AI triage (offline), and report generation."""
from __future__ import annotations

import json

from appsec_scanner.ai.triage import AITriager, _extract_json
from appsec_scanner.models import Finding, ScanResult, Severity
from appsec_scanner.reporting import render_html
from appsec_scanner.reporting.sarif_report import build_sarif


def _finding(**kw):
    base = dict(title="t", category="sqli", severity=Severity.HIGH, source="dast",
                location="GET http://x/?a=1 [param=a]", confidence=0.85)
    base.update(kw)
    return Finding(**base)


def test_severity_coerce_and_weight():
    assert Severity.coerce("HIGH") is Severity.HIGH
    assert Severity.coerce("bogus") is Severity.INFO
    assert Severity.CRITICAL.weight > Severity.LOW.weight


def test_finding_fingerprint_stable():
    a, b = _finding(), _finding()
    assert a.fingerprint == b.fingerprint


def test_dedupe_keeps_highest_confidence():
    r = ScanResult(target="x")
    r.add(_finding(confidence=0.5))
    r.add(_finding(confidence=0.9))
    r.dedupe()
    assert len(r.findings) == 1
    assert r.findings[0].confidence == 0.9


def test_cwe_autofill():
    assert _finding(category="xss").cwe == "CWE-79"


def test_heuristic_triage_marks_verdicts():
    high = _finding(confidence=0.9)
    low = _finding(confidence=0.2, category="secret",
                   metadata={"rule_id": "secret.generic_assign"})
    AITriager(provider=None).triage([high, low])
    assert high.ai_verdict == "true_positive"
    assert low.ai_verdict in ("false_positive", "uncertain")


def test_extract_json_from_fenced_block():
    txt = "```json\n{\"verdict\": \"true_positive\", \"severity\": \"high\"}\n```"
    data = _extract_json(txt)
    assert data["verdict"] == "true_positive"


def test_html_report_renders():
    r = ScanResult(target="http://x", ai_provider="heuristic")
    r.add(_finding())
    html = render_html(r)
    assert "Application Security Scan Report" in html
    assert "http://x" in html


def test_sarif_wellformed():
    r = ScanResult(target="http://x")
    r.add(_finding(metadata={"rule_id": "py.eval_exec"}, source="sast",
                   location="app.py:10"))
    sarif = build_sarif(r)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "py.eval_exec"
    # round-trips as JSON
    json.dumps(sarif)
