"""SAST engine tests."""
from __future__ import annotations

import textwrap
from pathlib import Path

from appsec_scanner.config import ScanConfig
from appsec_scanner.engines.sast import SastEngine, shannon_entropy


def _scan(tmp_path: Path, filename: str, content: str):
    f = tmp_path / filename
    f.write_text(textwrap.dedent(content), encoding="utf-8")
    cfg = ScanConfig(target=str(tmp_path), mode="sast", sast_path=str(tmp_path))
    findings, stats, errors = SastEngine(cfg).run()
    return findings


def test_detects_hardcoded_aws_key(tmp_path):
    findings = _scan(tmp_path, "conf.py", """
        AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
    """)
    cats = {f.category for f in findings}
    assert "secret" in cats
    assert any(f.severity.value == "critical" for f in findings)


def test_detects_eval_and_sql_fstring(tmp_path):
    findings = _scan(tmp_path, "bad.py", """
        def run(cmd, uid, db):
            eval(cmd)
            db.execute(f"SELECT * FROM t WHERE id = {uid}")
    """)
    ids = {f.metadata.get("rule_id") for f in findings}
    assert "py.eval_exec" in ids
    assert "py.sql_fstring" in ids


def test_flags_flask_debug(tmp_path):
    findings = _scan(tmp_path, "server.py", """
        app.run(host="0.0.0.0", debug=True)
    """)
    assert any(f.metadata.get("rule_id") == "py.flask_debug" for f in findings)


def test_ignores_placeholder_password(tmp_path):
    findings = _scan(tmp_path, "settings.py", """
        password = os.environ.get("DB_PASSWORD")
        example_key = "your_api_key_here"
    """)
    generic = [f for f in findings if f.metadata.get("rule_id") == "secret.generic_assign"]
    assert generic == []


def test_js_innerhtml_detected(tmp_path):
    findings = _scan(tmp_path, "ui.js", """
        el.innerHTML = userInput;
    """)
    assert any(f.category == "xss" for f in findings)


def test_entropy_monotonic():
    assert shannon_entropy("aaaa") < shannon_entropy("a8Fk3Zx9Qw")


def test_redaction_masks_long_tokens(tmp_path):
    findings = _scan(tmp_path, "leak.py", """
        github_token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    """)
    hit = [f for f in findings if f.category == "secret"]
    assert hit
    # The full token should not appear verbatim in the evidence.
    assert "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" not in hit[0].evidence
