"""FastAPI web interface for launching scans and browsing results.

Run:  uvicorn appsec_scanner.web.app:app --reload
or:   python -m appsec_scanner.web
"""
from __future__ import annotations

import threading
import uuid
from pathlib import Path
from typing import Optional

try:
    from fastapi import FastAPI, Request, Form
    from fastapi.responses import HTMLResponse, JSONResponse, Response
except Exception as exc:  # pragma: no cover
    raise SystemExit(
        "The web UI needs FastAPI + uvicorn. Install with:\n"
        "    pip install 'appsec-scanner[web]'  (or: pip install fastapi uvicorn)\n"
        f"import error: {exc}"
    )

from ..config import ScanConfig
from ..engines.auth import AuthConfig
from ..models import ScanResult
from ..reporting import render_html, write_pdf
from ..reporting.sarif_report import build_sarif
from ..scanner import Scanner

app = FastAPI(title="AppSec Scanner", version="0.1.0")

# In-memory job store (single-process; fine for a local tool / demo).
_JOBS: dict[str, dict] = {}
_LOCK = threading.Lock()


def _run_job(job_id: str, cfg: ScanConfig) -> None:
    logs: list[str] = []

    def progress(msg: str) -> None:
        logs.append(msg)
        with _LOCK:
            _JOBS[job_id]["logs"] = list(logs)

    try:
        result = Scanner(cfg, progress).run()
        with _LOCK:
            _JOBS[job_id].update(status="done", result=result)
    except Exception as exc:  # noqa: BLE001
        with _LOCK:
            _JOBS[job_id].update(status="error", error=str(exc))


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return INDEX_HTML


@app.post("/scan")
def start_scan(
    target: str = Form(...),
    mode: str = Form("both"),
    ai_provider: str = Form("none"),
    ai_model: str = Form(""),
    ai_key: str = Form(""),
    ai_base_url: str = Form(""),
    max_pages: int = Form(40),
    insecure: Optional[str] = Form(None),
    auth_cookie: str = Form(""),
    auth_bearer: str = Form(""),
    auth_header: str = Form(""),
    logged_in_marker: str = Form(""),
) -> JSONResponse:
    auth_cfg = AuthConfig.from_strings(
        cookie=auth_cookie.strip(), bearer=auth_bearer.strip(),
        headers=[h for h in auth_header.split("\n") if h.strip()],
        logged_in_marker=logged_in_marker.strip(),
    )
    cfg = ScanConfig(
        target=target.strip(), mode=mode,
        ai_provider=ai_provider, ai_model=ai_model.strip(),
        ai_api_key=ai_key.strip(), ai_base_url=ai_base_url.strip(),
        max_pages=max_pages, verify_tls=(insecure is None),
        auth=auth_cfg if auth_cfg.enabled else None,
    )
    job_id = uuid.uuid4().hex[:12]
    with _LOCK:
        _JOBS[job_id] = {"status": "running", "logs": [], "result": None}
    threading.Thread(target=_run_job, args=(job_id, cfg), daemon=True).start()
    return JSONResponse({"job_id": job_id})


@app.get("/status/{job_id}")
def status(job_id: str) -> JSONResponse:
    with _LOCK:
        job = _JOBS.get(job_id)
    if not job:
        return JSONResponse({"error": "unknown job"}, status_code=404)
    payload = {"status": job["status"], "logs": job.get("logs", [])}
    if job["status"] == "done" and job["result"] is not None:
        payload["summary"] = job["result"].summary()
    if job["status"] == "error":
        payload["error"] = job.get("error", "")
    return JSONResponse(payload)


@app.get("/result/{job_id}", response_class=HTMLResponse)
def result_html(job_id: str) -> str:
    with _LOCK:
        job = _JOBS.get(job_id)
    if not job or job.get("result") is None:
        return "<h1>Result not ready</h1>"
    return render_html(job["result"])


@app.get("/result/{job_id}.json")
def result_json(job_id: str) -> JSONResponse:
    with _LOCK:
        job = _JOBS.get(job_id)
    if not job or job.get("result") is None:
        return JSONResponse({"error": "not ready"}, status_code=404)
    return JSONResponse(job["result"].to_dict())


@app.get("/result/{job_id}.pdf")
def result_pdf(job_id: str) -> Response:
    with _LOCK:
        job = _JOBS.get(job_id)
    if not job or job.get("result") is None:
        return JSONResponse({"error": "not ready"}, status_code=404)
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as td:
        path = write_pdf(job["result"], str(Path(td) / "report.pdf"))
        data = Path(path).read_bytes()
    return Response(data, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="appsec-report-{job_id}.pdf"'})


@app.get("/result/{job_id}.sarif")
def result_sarif(job_id: str) -> Response:
    with _LOCK:
        job = _JOBS.get(job_id)
    if not job or job.get("result") is None:
        return JSONResponse({"error": "not ready"}, status_code=404)
    import json
    return Response(json.dumps(build_sarif(job["result"]), indent=2),
                    media_type="application/json")


INDEX_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AppSec Scanner</title>
<style>
:root{color-scheme:light dark;--bg:#0f1218;--fg:#e6edf3;--card:#171b24;--line:#2a2f3a;--accent:#5b8def;--muted:#8b949e}
@media(prefers-color-scheme:light){:root{--bg:#f4f6f9;--fg:#1a202c;--card:#fff;--line:#e2e8f0;--muted:#64748b}}
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;background:var(--bg);color:var(--fg)}
.wrap{max-width:820px;margin:0 auto;padding:32px 20px 60px}
h1{font-size:24px;margin:0 0 2px}.sub{color:var(--muted);margin:0 0 22px;font-size:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:22px;margin-bottom:18px}
label{display:block;font-size:12px;text-transform:uppercase;letter-spacing:.5px;color:var(--muted);margin:12px 0 5px}
input,select{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);font-size:14px}
.row{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.row3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:14px}
button{margin-top:18px;background:var(--accent);color:#fff;border:0;border-radius:8px;padding:12px 20px;font-size:15px;font-weight:600;cursor:pointer}
button:disabled{opacity:.5;cursor:default}
.check{display:flex;align-items:center;gap:8px;margin-top:14px;font-size:13px;color:var(--muted)}
.check input{width:auto}
#logs{font-family:ui-monospace,Menlo,monospace;font-size:12.5px;white-space:pre-wrap;color:var(--muted);margin-top:8px;max-height:220px;overflow:auto}
.hidden{display:none}
.bar{display:flex;gap:10px;flex-wrap:wrap;margin-top:14px}
.bar a{color:var(--accent);text-decoration:none;font-size:14px;border:1px solid var(--line);padding:8px 14px;border-radius:8px}
.note{font-size:12px;color:var(--muted);margin-top:14px;line-height:1.5}
.pill{display:inline-block;padding:2px 9px;border-radius:20px;font-size:11px;font-weight:700;color:#fff;margin-right:5px}
details.auth{margin-top:16px;border:1px solid var(--line);border-radius:8px;padding:10px 14px}
details.auth summary{cursor:pointer;font-size:13px;color:var(--muted);font-weight:600}
details.auth[open] summary{margin-bottom:4px}
</style></head><body><div class="wrap">
<h1>🛡️ AppSec Scanner</h1>
<p class="sub">Hybrid SAST + DAST with pluggable AI triage (Claude · Gemini · OpenAI · Ollama).</p>

<div class="card">
  <form id="f">
    <label>Target — URL for DAST, or a local source path for SAST</label>
    <input name="target" placeholder="https://example.com  or  /path/to/code" required>
    <div class="row3">
      <div><label>Mode</label>
        <select name="mode"><option value="both">SAST + DAST</option>
          <option value="dast">DAST only</option><option value="sast">SAST only</option></select></div>
      <div><label>AI provider</label>
        <select name="ai_provider" id="ai">
          <option value="none">None</option><option value="heuristic">Heuristic (offline)</option>
          <option value="claude">Claude</option><option value="gemini">Gemini</option>
          <option value="openai">OpenAI</option><option value="ollama">Ollama (local)</option></select></div>
      <div><label>Max pages</label><input name="max_pages" type="number" value="40"></div>
    </div>
    <div class="row" id="aibox" style="display:none">
      <div><label>AI model (optional)</label><input name="ai_model" placeholder="provider default"></div>
      <div><label>API key (optional — else server env)</label><input name="ai_key" type="password" placeholder="sk-… / leave blank"></div>
    </div>
    <div class="row" id="urlbox" style="display:none">
      <div><label>AI base URL (Ollama / self-hosted)</label><input name="ai_base_url" placeholder="http://localhost:11434"></div>
      <div></div>
    </div>

    <details class="auth"><summary>Authenticated scan (optional)</summary>
      <div class="row">
        <div><label>Cookie header</label><input name="auth_cookie" placeholder="session=abc; csrf=xyz"></div>
        <div><label>Bearer token</label><input name="auth_bearer" type="password" placeholder="eyJhbGciOi…"></div>
      </div>
      <div class="row">
        <div><label>Extra header</label><input name="auth_header" placeholder="X-API-Key: value"></div>
        <div><label>Logged-in marker</label><input name="logged_in_marker" placeholder="Sign out"></div>
      </div>
      <div class="note" style="margin-top:10px">The session is verified before crawling, and
      logout/delete links are never followed. Credentials are held in memory for this scan only.</div>
    </details>

    <label class="check"><input type="checkbox" name="insecure"> Skip TLS verification (lab targets)</label>
    <button type="submit" id="go">Start scan</button>
  </form>
  <div class="note">⚠️ Only scan systems you own or are explicitly authorised to test. Active SQLi/XSS
  probes mutate request parameters. API keys are used only for this scan and are not persisted.</div>
</div>

<div class="card hidden" id="status">
  <div id="phase"><span class="pill" style="background:#b7791f">RUNNING</span> Scanning…</div>
  <div id="logs"></div>
  <div class="bar hidden" id="links"></div>
</div>

<script>
const ai=document.getElementById('ai'), aibox=document.getElementById('aibox'), urlbox=document.getElementById('urlbox');
ai.addEventListener('change',()=>{const p=ai.value;const on=['claude','gemini','openai','ollama'].includes(p);
  aibox.style.display=on?'grid':'none'; urlbox.style.display=(p==='ollama'||on)?'grid':'none';});
const f=document.getElementById('f'), go=document.getElementById('go');
const sBox=document.getElementById('status'), phase=document.getElementById('phase'),
      logs=document.getElementById('logs'), links=document.getElementById('links');
f.addEventListener('submit', async e=>{
  e.preventDefault(); go.disabled=true; sBox.classList.remove('hidden'); links.classList.add('hidden');
  logs.textContent=''; phase.innerHTML='<span class="pill" style="background:#b7791f">RUNNING</span> Scanning…';
  const fd=new FormData(f);
  const r=await fetch('/scan',{method:'POST',body:fd}); const {job_id}=await r.json();
  const poll=setInterval(async()=>{
    const s=await(await fetch('/status/'+job_id)).json();
    logs.textContent=(s.logs||[]).map(l=>'• '+l).join('\\n');
    if(s.status==='done'){clearInterval(poll); go.disabled=false;
      const c=s.summary.by_severity;
      phase.innerHTML='<span class="pill" style="background:#2f855a">DONE</span> '+s.summary.total+
        ' findings — '+Object.entries(c).filter(([k,v])=>v).map(([k,v])=>k+':'+v).join(' · ');
      links.classList.remove('hidden');
      links.innerHTML='<a href="/result/'+job_id+'" target="_blank">📄 HTML report</a>'+
        '<a href="/result/'+job_id+'.pdf" target="_blank">⬇ PDF</a>'+
        '<a href="/result/'+job_id+'.json" target="_blank">{ } JSON</a>'+
        '<a href="/result/'+job_id+'.sarif" target="_blank">SARIF</a>';
    } else if(s.status==='error'){clearInterval(poll); go.disabled=false;
      phase.innerHTML='<span class="pill" style="background:#b3123b">ERROR</span> '+(s.error||'');}
  },900);
});
</script></div></body></html>"""
