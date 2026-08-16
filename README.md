# 🛡️ AppSec Scanner

**An AI-based application security scanner combining SAST and DAST, with a web UI and pluggable LLM triage (Claude · Gemini · OpenAI · Ollama).**

[![CI](https://github.com/000-Shashank/appsec-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/000-Shashank/appsec-scanner/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

AppSec Scanner discovers endpoints, runs active web vulnerability checks (SQLi,
XSS, security headers) **and** static source analysis (secrets + dangerous code
patterns), then uses an LLM to triage findings — cutting false positives,
re-rating severity, and writing concrete remediation guidance. It runs fully
offline with a built-in heuristic scorer when no API key is provided.

> ⚠️ **Authorized use only.** Active DAST checks send crafted payloads to the
> target. Only scan systems you own or have explicit written permission to test.

---

## Features

| Area | What it does |
|------|--------------|
| **DAST** | BFS crawler + form/endpoint discovery; **SQL injection** (error-, boolean-, and time-based blind); **reflected XSS**; **security-header** audit; stack-disclosure checks |
| **SAST** | Secret detection (AWS, GitHub, Google, Slack, private keys, JWTs, generic creds) with Shannon-entropy scoring; dangerous-pattern rules for Python & JS/TS (`eval`, shell injection, unsafe deserialization, string-built SQL, weak crypto, disabled TLS verification, Flask debug, `innerHTML`/`dangerouslySetInnerHTML`, …) |
| **Authenticated scans** | Cookie / Bearer / Basic / custom headers / form login. Verifies the session *before* spending the crawl budget, re-checks it mid-scan, audits `Set-Cookie` for **HttpOnly / Secure / SameSite**, and never follows logout or delete links |
| **AI triage** | Pluggable **Claude / Gemini / OpenAI / Ollama** review each finding → `true_positive` / `false_positive` / `uncertain`, adjusted severity, one-line fix. Offline **heuristic** fallback needs no key or network. |
| **Reports** | Self-contained **HTML** (light/dark), **PDF**, **JSON**, and **SARIF 2.1.0** for GitHub code scanning |
| **Interfaces** | **CLI** (`appsec-scanner …`) and a **FastAPI web UI** |
| **CI-ready** | `--fail-on <severity>` gate + GitHub Actions workflow that uploads SARIF |
| **Zero core deps** | The engine — including the PDF writer — is stdlib-only; `requests`/`fastapi` are optional extras |

---

## Install

```bash
git clone https://github.com/000-Shashank/appsec-scanner.git
cd appsec-scanner

# Core only (stdlib) — works immediately:
pip install -e .

# With web UI + faster HTTP + demo target + test tooling:
pip install -e ".[dev]"
```

Python 3.9+.

---

## Quick start

### 1. CLI

```bash
# Full scan (SAST on a path + DAST on a URL) with offline AI triage
appsec-scanner https://your-app.example.com \
    --sast-path ./src --ai heuristic -o reports

# DAST only, using Claude for triage (reads ANTHROPIC_API_KEY from env)
appsec-scanner https://your-app.example.com --mode dast --ai claude

# SAST only, fail the build on any HIGH+ finding (for CI)
appsec-scanner ./src --mode sast --ai heuristic --fail-on high

# Only emit a PDF
appsec-scanner https://your-app.example.com --format pdf
```

Reports are written to `reports/report.{html,pdf,json,sarif}`.

### 2. Web UI

```bash
python -m appsec_scanner.web        # → http://127.0.0.1:8000
# or: uvicorn appsec_scanner.web.app:app --reload
```

Enter a target, pick a mode and AI provider, paste an API key (optional — the
server env is used otherwise), and download the HTML/JSON/SARIF report when the
scan completes. Keys are used only for that scan and are never persisted.

### 3. Try it safely against the bundled demo

```bash
pip install flask
python demo_app/vulnerable_app.py        # starts a deliberately-vulnerable app on :5001
# in another shell:
appsec-scanner http://127.0.0.1:5001 --sast-path demo_app --ai heuristic
```

You should see error-based SQLi, reflected XSS on two parameters, missing
security headers, and a Flask-debug SAST finding.

---

## Authenticated scanning

Most real vulnerabilities live *behind* the login page. Supply a session in
whichever form you have:

```bash
# Raw cookie
appsec-scanner https://app.example.com --cookie "session=abc123; csrf=xyz"

# Bearer token / custom header
appsec-scanner https://api.example.com --bearer "$TOKEN" -H "X-Tenant: acme"

# HTTP Basic
appsec-scanner https://staging.example.com --basic "admin:hunter2"

# Form login — the scanner logs in and reuses the returned cookies
appsec-scanner https://app.example.com \
    --login-url https://app.example.com/login \
    --login-data "user=admin&password=s3cret" \
    --logged-in-marker "Sign out"
```

What it does beyond just attaching the credential:

- **Verifies the session first.** If the target returns 401/403 or a login page,
  you get one clear `auth` finding instead of a report full of meaningless
  results gathered from the logged-out view.
- **Detects mid-scan logout.** The session is re-checked every 10 endpoints; if
  it drops, the scan says so and records `session_lost_at_endpoint`.
- **Never follows destructive links.** `logout`, `signout`, `delete`, `destroy`,
  `revoke`, `reset-password` and friends are excluded from the crawl — an
  authenticated scanner that clicks "Log out" on page one is useless, and one
  that clicks "Delete account" is worse. Override with `--follow-unsafe-links`.
- **Audits cookie hygiene.** Every `Set-Cookie` is checked for `HttpOnly`,
  `Secure` and `SameSite`; session-like cookie names are rated higher severity
  (CWE-1004).

Use `--logged-in-marker` with a string unique to the authenticated UI whenever
you can — it is the most reliable session check.

## AI providers

| Provider | `--ai` | Model default | Auth |
|----------|--------|---------------|------|
| Anthropic Claude | `claude` | `claude-3-5-sonnet-latest` | `ANTHROPIC_API_KEY` or `--ai-key` |
| Google Gemini | `gemini` | `gemini-1.5-flash` | `GEMINI_API_KEY` / `GOOGLE_API_KEY` |
| OpenAI | `openai` | `gpt-4o-mini` | `OPENAI_API_KEY` |
| Ollama (local) | `ollama` | `llama3.1` | none — set `--ai-base-url http://localhost:11434` |
| Offline heuristic | `heuristic` | — | none |

Override the model with `--ai-model`. If an LLM call fails for any reason, the
scan continues and that finding keeps its heuristic verdict — the AI layer can
never break a scan.

---

## How the AI triage works

1. **Heuristic layer (always on):** each finding gets a verdict from structural
   signals — detector confidence, category, and entropy of matched secrets.
2. **LLM layer (optional):** findings are sent highest-severity-first (capped by
   `--ai-max-findings`) to the selected model with a strict-JSON prompt asking
   for `verdict / severity / rationale / recommendation`. Responses are parsed
   defensively (handles fenced JSON), and only valid verdicts are applied.

This is what makes the "AI-assisted" claim real: the LLM is doing security
reasoning over concrete evidence, not generating findings from thin air.

---

## Architecture

```
appsec_scanner/
├── models.py            # Finding / Severity / ScanResult (+ dedupe, fingerprint)
├── config.py            # ScanConfig
├── scanner.py           # orchestration: engines → AI triage → reports
├── cli.py               # argparse CLI (stdlib)
├── engines/
│   ├── http_client.py   # requests-or-urllib HTTP wrapper
│   ├── auth.py          # session handling, cookie audit, logout detection
│   ├── crawler.py       # BFS crawler + form/param discovery + unsafe-link guard
│   ├── dast.py          # SQLi / XSS / header checks
│   ├── rules.py         # SAST rule sets (secrets + code patterns)
│   └── sast.py          # source walker + entropy/context heuristics
├── ai/
│   ├── providers.py     # Claude / Gemini / OpenAI / Ollama adapters
│   └── triage.py        # heuristic + LLM triage
├── reporting/           # html / pdf / json / sarif writers
│   └── pdf_report.py    # stdlib PDF engine (base-14 metrics, real wrapping)
└── web/                 # FastAPI app (+ python -m appsec_scanner.web)
demo_app/                # safe, intentionally-vulnerable Flask target
tests/                   # pytest suite (SAST, DAST, models, AI, reporting)
```

---

## Detection coverage

**DAST**

- SQL injection — error-based (DB error signatures), boolean-based (response
  divergence), time-based blind (confirmed injected delay)
- Reflected XSS — unencoded reflection with context awareness
- Missing/weak security headers — CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- Insecure session cookies — missing `HttpOnly` / `Secure` / `SameSite` (CWE-1004)
- Broken authenticated session — credentials supplied but not honoured (CWE-287)
- Stack disclosure — `Server` / `X-Powered-By`

**SAST** (OWASP-aligned, CWE-tagged)

- Hardcoded secrets & private keys (CWE-798)
- `eval`/`exec`, shell injection (CWE-78/95), unsafe deserialization (CWE-502)
- SQL built by string formatting (CWE-89), DOM/React XSS sinks (CWE-79)
- Weak hashing / disabled TLS verification (CWE-327), Flask debug mode

---

## CI integration

The included workflow (`.github/workflows/ci.yml`) runs the test matrix, then
performs a SAST self-scan and uploads the SARIF to GitHub code scanning:

```yaml
- run: python -m appsec_scanner . --mode sast --ai heuristic -o reports
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: reports/report.sarif
```

Gate a pipeline with `--fail-on high` to exit non-zero on serious findings.

---

## Testing

```bash
pip install -e ".[dev]"
pytest -q
```

55 tests covering the SAST rules, DAST detection, auth/session handling, cookie
hygiene, AI triage, and PDF structure (including xref-offset validation). The
DAST and authenticated-scan tests spin up in-process HTTP servers, so the suite
needs no network and no external target.

---

## Roadmap

- Stored-XSS correlation across endpoints
- Additional language rule packs (Go, Java, PHP)
- Diff-against-previous-scan (regression gating)
- OpenAPI/Swagger import for API-first endpoint discovery

---

## Disclaimer

This tool is for educational use and authorized security testing only. The
authors accept no liability for misuse. Always obtain explicit permission before
scanning any system you do not own.

## License

MIT © Shashank N — see [LICENSE](LICENSE).
