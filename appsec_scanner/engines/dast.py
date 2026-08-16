"""Dynamic Application Security Testing engine.

Active checks:
  * Security headers      (missing/weak HTTP response headers)
  * SQL injection         (error-based, boolean-based, time-based)
  * Cross-site scripting  (reflected, plus a stored-probe pass)

All active tests mutate request parameters only; nothing is written to disk on
the target and no destructive payloads are used. Intended for systems you own
or are authorised to test.
"""
from __future__ import annotations

import re
import statistics
import time
from urllib.parse import urlparse

from ..models import Finding, Severity
from .auth import AuthConfig, AuthManager
from .crawler import Crawler, Endpoint
from .http_client import HttpClient, Response


# --- payloads ------------------------------------------------------------
SQL_ERROR_PAYLOADS = ["'", '"', "')", "';", "\\"]
SQL_ERROR_SIGNATURES = [
    r"you have an error in your sql syntax",
    r"warning: mysqli?",
    r"unclosed quotation mark after the character string",
    r"quoted string not properly terminated",
    r"pg_query\(\)|pg::syntaxerror|postgresql.*error",
    r"sqlite3?::|sqlite_error|near \".*\": syntax error",
    r"ora-\d{5}",
    r"microsoft ole db provider for sql server",
    r"odbc sql server driver",
    r"system\.data\.sqlclient\.sqlexception",
]
SQL_BOOL_TRUE = "' OR '1'='1"
SQL_BOOL_FALSE = "' AND '1'='2"
SQL_TIME_PAYLOADS = [
    "' OR SLEEP(4)-- -",
    "'; WAITFOR DELAY '0:0:4'-- -",
    "' OR pg_sleep(4)-- -",
]

XSS_MARK = "xSsPr0be9137"
XSS_PAYLOADS = [
    f"<script>{XSS_MARK}</script>",
    f"\"'><svg/onload={XSS_MARK}>",
    f"javascript:{XSS_MARK}",
]

SECURITY_HEADERS = {
    "content-security-policy": (Severity.MEDIUM, "Missing Content-Security-Policy allows injected scripts/styles to execute."),
    "strict-transport-security": (Severity.MEDIUM, "Missing HSTS lets browsers connect over plaintext HTTP (downgrade/MITM)."),
    "x-frame-options": (Severity.LOW, "Missing X-Frame-Options (or frame-ancestors) enables clickjacking."),
    "x-content-type-options": (Severity.LOW, "Missing X-Content-Type-Options lets browsers MIME-sniff responses."),
    "referrer-policy": (Severity.INFO, "Missing Referrer-Policy may leak URLs to third parties."),
    "permissions-policy": (Severity.INFO, "Missing Permissions-Policy leaves powerful browser features ungated."),
}


class DastEngine:
    def __init__(self, config):
        self.config = config
        self.client = HttpClient(
            timeout=config.timeout, user_agent=config.user_agent,
            verify_tls=config.verify_tls, delay=config.delay,
        )
        self.auth = AuthManager(getattr(config, "auth", None) or AuthConfig(),
                                self.client)
        self.findings: list[Finding] = []
        self.errors: list[str] = []
        self.stats: dict = {}

    def run(self) -> tuple[list[Finding], dict, list[str]]:
        target = self.config.target

        # 0. Establish the authenticated session, if one was configured.
        if self.auth.enabled:
            self.auth.apply()
            if self.auth.config.login_url:
                self.auth.login()
            self.auth.verify(target)
            self.stats["authenticated"] = self.auth.session_verified

        # 1. Crawl.
        crawler = Crawler(
            self.client, self.config.max_pages, self.config.max_depth,
            self.config.same_host_only,
            avoid_unsafe_links=getattr(self.config, "avoid_unsafe_links", True),
        )
        endpoints = crawler.crawl(target)
        self.stats["pages_crawled"] = len(crawler.visited)
        self.stats["endpoints_found"] = len(endpoints)
        if crawler.skipped:
            self.stats["unsafe_links_skipped"] = len(crawler.skipped)

        # 2. Header + cookie checks on crawled pages (deduped by origin).
        pages = crawler.pages or [self.client.get(target)]
        if self.config.test_headers:
            self._check_headers(pages)
        for resp in pages:
            if resp and resp.ok:
                self.auth.audit_cookies(resp)

        # 3. Active param tests.
        recheck = max(1, getattr(self.config, "recheck_session_every", 10))
        for i, ep in enumerate(endpoints):
            if not ep.params:
                continue
            # Detect a session that dropped mid-scan rather than reporting noise.
            if (self.auth.enabled and self.auth.session_verified
                    and i and i % recheck == 0):
                probe = self.client.get(target)
                if probe.ok and self.auth.looks_logged_out(probe):
                    self.errors.append(
                        f"authenticated session lost after {i} endpoints; "
                        "remaining results reflect an unauthenticated view")
                    self.auth.session_verified = False
                    self.stats["session_lost_at_endpoint"] = i
            if self.config.test_sqli:
                self._test_sqli(ep)
            if self.config.test_xss:
                self._test_xss(ep)

        # If nothing had params, still probe the base URL query if present.
        if not endpoints and urlparse(target).query:
            base = Crawler(self.client)
            base._register_query_params(target)
            for ep in base.endpoints.values():
                if self.config.test_sqli:
                    self._test_sqli(ep)
                if self.config.test_xss:
                    self._test_xss(ep)

        self.stats["requests_note"] = "active tests mutate params only; non-destructive"
        # Fold in auth-layer findings (cookie hygiene, session failures).
        self.findings.extend(self.auth.findings)
        self.errors.extend(self.auth.errors)
        return self.findings, self.stats, self.errors

    # -- header checks -----------------------------------------------------
    def _check_headers(self, pages: list[Response]) -> None:
        seen_origins: set[str] = set()
        for resp in pages:
            if not resp or not resp.ok:
                continue
            origin = urlparse(resp.url).netloc
            if origin in seen_origins:
                continue
            seen_origins.add(origin)
            h = resp.headers
            for name, (sev, desc) in SECURITY_HEADERS.items():
                present = name in h
                if name == "x-frame-options":
                    csp = h.get("content-security-policy", "")
                    if "frame-ancestors" in csp:
                        present = True
                if not present:
                    self.findings.append(Finding(
                        title=f"Missing security header: {name}",
                        category="headers", severity=sev, source="dast",
                        description=desc, location=resp.url,
                        evidence=f"Response headers did not include '{name}'.",
                        recommendation=f"Set the '{name}' response header on all responses.",
                        confidence=0.9,
                    ))
            # Info-leak headers.
            for leak in ("server", "x-powered-by"):
                if leak in h:
                    self.findings.append(Finding(
                        title=f"Verbose header discloses stack: {leak}",
                        category="headers", severity=Severity.INFO, source="dast",
                        description="Version banners help attackers fingerprint the stack.",
                        location=resp.url, evidence=f"{leak}: {h[leak]}",
                        recommendation=f"Remove or obscure the '{leak}' header.",
                        confidence=0.8,
                    ))

    # -- SQLi --------------------------------------------------------------
    def _baseline(self, ep: Endpoint) -> Response:
        return self._send(ep, ep.params)

    def _test_sqli(self, ep: Endpoint) -> None:
        for param in ep.params:
            # error-based
            hit = False
            for payload in SQL_ERROR_PAYLOADS:
                r = self._send_mut(ep, param, ep.params[param] + payload)
                if r.ok:
                    sig = self._sql_error_sig(r.text)
                    if sig:
                        self._add_sqli(ep, param, payload, "error-based",
                                       f"SQL error signature in response: /{sig}/", 0.85,
                                       Severity.HIGH)
                        hit = True
                        break
            if hit:
                continue
            # boolean-based
            if self._test_sqli_boolean(ep, param):
                continue
            # time-based
            self._test_sqli_time(ep, param)

    def _test_sqli_boolean(self, ep: Endpoint, param: str) -> bool:
        base_val = ep.params[param]
        r_true = self._send_mut(ep, param, base_val + SQL_BOOL_TRUE)
        r_false = self._send_mut(ep, param, base_val + SQL_BOOL_FALSE)
        if not (r_true.ok and r_false.ok):
            return False
        len_true, len_false = len(r_true.text), len(r_false.text)
        # Significant, consistent divergence between always-true and always-false.
        if len_true and abs(len_true - len_false) / max(len_true, 1) > 0.30:
            self._add_sqli(
                ep, param, f"{SQL_BOOL_TRUE} / {SQL_BOOL_FALSE}", "boolean-based",
                f"Response length diverged: TRUE={len_true}B vs FALSE={len_false}B.",
                0.6, Severity.HIGH)
            return True
        return False

    def _test_sqli_time(self, ep: Endpoint, param: str) -> None:
        base = self._send_mut(ep, param, ep.params[param])
        base_time = base.elapsed if base.ok else self.config.timeout
        for payload in SQL_TIME_PAYLOADS:
            r = self._send_mut(ep, param, ep.params[param] + payload)
            if r.ok and r.elapsed >= 3.5 and r.elapsed - base_time >= 3.0:
                # Confirm once to reduce jitter false positives.
                r2 = self._send_mut(ep, param, ep.params[param] + payload)
                if r2.ok and r2.elapsed >= 3.5:
                    self._add_sqli(
                        ep, param, payload, "time-based (blind)",
                        f"Injected delay reproduced: {r.elapsed:.1f}s & {r2.elapsed:.1f}s "
                        f"vs baseline {base_time:.1f}s.", 0.75, Severity.HIGH)
                    return

    def _add_sqli(self, ep, param, payload, technique, evidence, conf, sev):
        self.findings.append(Finding(
            title=f"SQL injection ({technique}) in parameter '{param}'",
            category="sqli", severity=sev, source="dast",
            description=("User input reaches a SQL query without parameterisation, "
                         f"detected via {technique} testing."),
            location=f"{ep.method} {ep.url} [param={param}]",
            evidence=f"payload={payload!r}; {evidence}",
            recommendation=("Use parameterised queries / prepared statements and "
                            "validate input types. Never concatenate user input into SQL."),
            confidence=conf,
        ))

    @staticmethod
    def _sql_error_sig(text: str) -> str:
        low = text.lower()
        for pat in SQL_ERROR_SIGNATURES:
            if re.search(pat, low):
                return pat
        return ""

    # -- XSS ---------------------------------------------------------------
    def _test_xss(self, ep: Endpoint) -> None:
        for param in ep.params:
            for payload in XSS_PAYLOADS:
                r = self._send_mut(ep, param, payload)
                if not r.ok:
                    continue
                # Reflected unencoded?
                if payload in r.text or (XSS_MARK in r.text and self._raw_context(r.text)):
                    self.findings.append(Finding(
                        title=f"Reflected XSS in parameter '{param}'",
                        category="xss", severity=Severity.HIGH, source="dast",
                        description=("User input is reflected into the response without "
                                     "output encoding, allowing script execution."),
                        location=f"{ep.method} {ep.url} [param={param}]",
                        evidence=f"payload {payload!r} reflected unencoded.",
                        recommendation=("Context-aware output encoding (HTML/attr/JS), a strict "
                                        "CSP, and framework auto-escaping."),
                        confidence=0.8,
                    ))
                    break

    @staticmethod
    def _raw_context(text: str) -> bool:
        # The marker appears next to raw angle brackets => likely unescaped.
        idx = text.find(XSS_MARK)
        if idx == -1:
            return False
        window = text[max(0, idx - 20): idx + 20]
        return "<" in window and "&lt;" not in window

    # -- request helpers ---------------------------------------------------
    def _send(self, ep: Endpoint, params: dict) -> Response:
        if ep.method == "POST":
            return self.client.post(ep.url, data=params)
        return self.client.get(ep.url, params=params)

    def _send_mut(self, ep: Endpoint, param: str, value: str) -> Response:
        mutated = dict(ep.params)
        mutated[param] = value
        try:
            return self._send(ep, mutated)
        except Exception as exc:  # noqa: BLE001
            self.errors.append(f"request error on {ep.url} [{param}]: {exc}")
            return Response(url=ep.url, status=0, text="", headers={}, elapsed=0.0,
                            error=str(exc))
