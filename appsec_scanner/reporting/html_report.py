"""Self-contained HTML report (no external assets, light+dark aware)."""
from __future__ import annotations

import html
from pathlib import Path

from ..models import ScanResult, Severity

_SEV_COLOR = {
    "critical": "#b3123b",
    "high": "#d1451b",
    "medium": "#b7791f",
    "low": "#2b6cb0",
    "info": "#4a5568",
}


def _chip(sev: str) -> str:
    c = _SEV_COLOR.get(sev, "#4a5568")
    return (f'<span class="chip" style="background:{c}">{sev.upper()}</span>')


def render_html(result: ScanResult) -> str:
    s = result.summary()
    bys = s["by_severity"]
    total = s["total"]

    cards = "".join(
        f'<div class="card"><div class="num" style="color:{_SEV_COLOR[k]}">{v}</div>'
        f'<div class="lbl">{k.title()}</div></div>'
        for k, v in bys.items()
    )

    rows = []
    for f in result.findings:
        verdict = f.ai_verdict or "—"
        vclass = {
            "true_positive": "tp", "false_positive": "fp", "uncertain": "unc",
        }.get(verdict, "")
        rows.append(f"""
        <tr class="sev-{f.severity.value}">
          <td>{_chip(f.severity.value)}</td>
          <td><strong>{html.escape(f.title)}</strong>
              <div class="muted">{html.escape(f.description)}</div></td>
          <td class="mono">{html.escape(f.location)}</td>
          <td><span class="src {f.source}">{f.source.upper()}</span><br>
              <span class="muted">{html.escape(f.cwe)}</span></td>
          <td><span class="verdict {vclass}">{verdict.replace('_',' ')}</span>
              <div class="conf">conf {f.confidence:.2f}</div></td>
        </tr>
        <tr class="detail"><td></td><td colspan="4">
            <div class="ev"><b>Evidence:</b> <span class="mono">{html.escape(f.evidence)}</span></div>
            <div class="rec"><b>Fix:</b> {html.escape(f.recommendation)}</div>
            {f'<div class="ai"><b>AI:</b> {html.escape(f.ai_rationale)}</div>' if f.ai_rationale else ''}
        </td></tr>""")

    rows_html = "".join(rows) or (
        '<tr><td colspan="5" class="muted" style="text-align:center;padding:30px">'
        'No findings.</td></tr>')

    errors = ""
    if result.errors:
        items = "".join(f"<li>{html.escape(e)}</li>" for e in result.errors[:20])
        errors = f'<details class="errors"><summary>{len(result.errors)} scan notes/errors</summary><ul>{items}</ul></details>'

    return _TEMPLATE.format(
        target=html.escape(result.target),
        started=result.started_at, finished=result.finished_at,
        provider=html.escape(result.ai_provider),
        total=total, tp=s["true_positives"], fp=s["false_positives"],
        cards=cards, rows=rows_html, errors=errors,
        stats=html.escape(", ".join(f"{k}={v}" for k, v in result.stats.items())),
    )


def write_html(result: ScanResult, path: str) -> str:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(render_html(result), encoding="utf-8")
    return str(p)


_TEMPLATE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AppSec Scan Report — {target}</title>
<style>
:root {{ color-scheme: light dark; --bg:#f6f7f9; --fg:#1a202c; --card:#fff; --line:#e2e8f0; --muted:#718096; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#12151c; --fg:#e6edf3; --card:#1b1f28; --line:#2d333b; --muted:#8b949e; }} }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif; background:var(--bg); color:var(--fg); }}
.wrap {{ max-width:1080px; margin:0 auto; padding:28px 20px 60px; }}
header h1 {{ margin:0 0 4px; font-size:22px; }}
header .sub {{ color:var(--muted); font-size:13px; }}
.meta {{ display:flex; flex-wrap:wrap; gap:14px; margin:10px 0 4px; font-size:13px; color:var(--muted); }}
.meta b {{ color:var(--fg); }}
.cards {{ display:grid; grid-template-columns:repeat(5,1fr); gap:10px; margin:20px 0; }}
.card {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:14px; text-align:center; }}
.card .num {{ font-size:26px; font-weight:700; }}
.card .lbl {{ font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:.5px; }}
table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
th, td {{ text-align:left; padding:10px 12px; border-bottom:1px solid var(--line); vertical-align:top; font-size:13.5px; }}
th {{ background:color-mix(in srgb, var(--card) 70%, var(--bg)); font-size:12px; text-transform:uppercase; letter-spacing:.4px; color:var(--muted); }}
tr.detail td {{ padding-top:0; border-bottom:2px solid var(--line); }}
tr.detail .ev, tr.detail .rec, tr.detail .ai {{ font-size:12.5px; margin:2px 0; color:var(--fg); }}
.chip {{ color:#fff; padding:2px 8px; border-radius:20px; font-size:11px; font-weight:700; }}
.mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; word-break:break-all; }}
.muted {{ color:var(--muted); font-size:12px; }}
.src {{ font-size:10px; font-weight:700; padding:1px 6px; border-radius:4px; }}
.src.sast {{ background:#3182ce22; color:#3182ce; }}
.src.dast {{ background:#805ad522; color:#9f7aea; }}
.verdict {{ font-size:12px; font-weight:600; }}
.verdict.tp {{ color:#c53030; }} .verdict.fp {{ color:#2f855a; }} .verdict.unc {{ color:#b7791f; }}
.conf {{ font-size:11px; color:var(--muted); }}
.errors {{ margin-top:18px; font-size:12px; color:var(--muted); }}
footer {{ margin-top:26px; font-size:12px; color:var(--muted); text-align:center; }}
</style></head><body><div class="wrap">
<header>
  <h1>Application Security Scan Report</h1>
  <div class="sub">Target: <b>{target}</b></div>
  <div class="meta">
    <span>Started: <b>{started}</b></span>
    <span>Finished: <b>{finished}</b></span>
    <span>AI triage: <b>{provider}</b></span>
    <span>Findings: <b>{total}</b></span>
    <span>AI true-positive: <b>{tp}</b></span>
    <span>AI false-positive: <b>{fp}</b></span>
  </div>
  <div class="meta"><span>Stats: {stats}</span></div>
</header>
<div class="cards">{cards}</div>
<table>
  <thead><tr><th>Severity</th><th>Finding</th><th>Location</th><th>Source / CWE</th><th>AI verdict</th></tr></thead>
  <tbody>{rows}</tbody>
</table>
{errors}
<footer>Generated by appsec-scanner · github.com/000-Shashank/appsec-scanner ·
Use only against systems you are authorised to test.</footer>
</div></body></html>"""
