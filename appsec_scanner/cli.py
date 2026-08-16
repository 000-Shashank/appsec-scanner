"""Command-line interface for appsec-scanner (stdlib argparse, no deps)."""
from __future__ import annotations

import argparse
import sys

from .config import ScanConfig
from .engines.auth import AuthConfig
from .models import Severity
from .scanner import Scanner


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="appsec-scanner",
        description="AI-based SAST + DAST application security scanner.",
        epilog="Only scan systems you own or are explicitly authorised to test.",
    )
    p.add_argument("target", nargs="?", help="URL (DAST) or source path (SAST).")
    p.add_argument("-m", "--mode", choices=["dast", "sast", "both"], default="both")
    p.add_argument("--sast-path", default="", help="Source path for SAST when target is a URL.")

    # DAST
    p.add_argument("--max-pages", type=int, default=40)
    p.add_argument("--max-depth", type=int, default=2)
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--delay", type=float, default=0.0, help="Seconds between requests.")
    p.add_argument("--no-sqli", action="store_true")
    p.add_argument("--no-xss", action="store_true")
    p.add_argument("--no-headers", action="store_true")
    p.add_argument("--insecure", action="store_true", help="Skip TLS verification.")
    p.add_argument("--allow-offsite", action="store_true", help="Crawl beyond the start host.")
    p.add_argument("--follow-unsafe-links", action="store_true",
                   help="Also crawl logout/delete links (off by default — these end "
                        "your session or mutate data).")

    # Authenticated scanning
    auth = p.add_argument_group("authenticated scanning")
    auth.add_argument("--cookie", default="",
                      help='Raw Cookie header, e.g. "session=abc; csrf=xyz".')
    auth.add_argument("--bearer", default="", help="Bearer token for Authorization.")
    auth.add_argument("--basic", default="", help='HTTP Basic credentials "user:pass".')
    auth.add_argument("-H", "--header", action="append", default=[],
                      metavar="'Name: value'", help="Extra header (repeatable).")
    auth.add_argument("--login-url", default="", help="URL to POST a login form to.")
    auth.add_argument("--login-data", default="",
                      help='Login form body, e.g. "user=admin&password=secret".')
    auth.add_argument("--logged-in-marker", default="",
                      help='String proving the session works, e.g. "Sign out".')

    # AI
    p.add_argument("--ai", dest="ai_provider", default="none",
                   choices=["none", "heuristic", "claude", "gemini", "openai", "ollama"])
    p.add_argument("--ai-model", default="")
    p.add_argument("--ai-key", default="", help="API key (else read from env).")
    p.add_argument("--ai-base-url", default="", help="Override endpoint (e.g. Ollama host).")

    # output
    p.add_argument("-o", "--out", dest="out_dir", default="reports")
    p.add_argument("-f", "--format", dest="formats", action="append",
                   choices=["html", "json", "sarif", "pdf"], default=None,
                   help="Report format (repeatable; default: all four).")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "info"],
                   default=None, help="Exit non-zero if a finding at/above this severity exists.")
    p.add_argument("-q", "--quiet", action="store_true")
    return p


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)
    if not args.target:
        _build_parser().print_help()
        return 2

    auth_cfg = AuthConfig.from_strings(
        cookie=args.cookie, bearer=args.bearer, basic=args.basic,
        headers=args.header, login_url=args.login_url, login_data=args.login_data,
        logged_in_marker=args.logged_in_marker,
    )

    cfg = ScanConfig(
        target=args.target, mode=args.mode, sast_path=args.sast_path,
        max_pages=args.max_pages, max_depth=args.max_depth, timeout=args.timeout,
        delay=args.delay, same_host_only=not args.allow_offsite,
        test_sqli=not args.no_sqli, test_xss=not args.no_xss,
        test_headers=not args.no_headers, verify_tls=not args.insecure,
        avoid_unsafe_links=not args.follow_unsafe_links,
        auth=auth_cfg if auth_cfg.enabled else None,
        ai_provider=args.ai_provider, ai_model=args.ai_model,
        ai_api_key=args.ai_key, ai_base_url=args.ai_base_url, out_dir=args.out_dir,
    )

    def progress(msg: str) -> None:
        if not args.quiet:
            print(f"[*] {msg}", file=sys.stderr)

    scanner = Scanner(cfg, progress)
    result = scanner.run()
    paths = scanner.write_reports(result, formats=args.formats)

    s = result.summary()
    print(f"\nTarget: {result.target}")
    print(f"AI triage: {result.ai_provider}")
    if auth_cfg.enabled:
        print(f"Authenticated: {result.stats.get('dast_authenticated', False)}")
    print(f"Findings: {s['total']}  "
          + "  ".join(f"{k}={v}" for k, v in s['by_severity'].items() if v))
    print("Reports: " + " | ".join(paths.values()))

    if not args.quiet:
        for f in result.findings[:15]:
            print(f"  [{f.severity.value.upper():8}] {f.title}  ->  {f.location}")

    if args.fail_on:
        threshold = Severity.coerce(args.fail_on).weight
        if any(f.severity.weight >= threshold for f in result.findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
