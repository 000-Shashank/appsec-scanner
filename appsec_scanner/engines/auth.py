"""Authenticated-scan support.

Handles four ways of supplying a session, in increasing order of effort:

  1. ``--cookie "session=abc; csrf=xyz"``   raw Cookie header
  2. ``--bearer <token>``                    Authorization: Bearer
  3. ``--basic user:pass``                   HTTP Basic
  4. ``--login-url`` + ``--login-data``      form login, harvesting Set-Cookie

It also does the things that separate a real authenticated scan from a broken
one:

  * verifies the session actually works before spending a crawl budget,
  * re-checks periodically so a scan that silently logs out is reported rather
    than producing a page of meaningless "findings",
  * audits Set-Cookie attributes (HttpOnly / Secure / SameSite).
"""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from typing import Optional

from ..models import Finding, Severity
from .http_client import HttpClient, Response


# Responses that look like a login wall rather than authenticated content.
LOGOUT_SIGNALS = (
    "please log in", "please sign in", "login required", "session expired",
    "your session has expired", "authentication required", "unauthorized",
    'name="password"', "id=\"login-form\"",
)


@dataclass
class AuthConfig:
    cookie: str = ""
    bearer: str = ""
    basic: str = ""                      # "user:pass"
    headers: dict = field(default_factory=dict)
    login_url: str = ""
    login_data: dict = field(default_factory=dict)
    login_method: str = "POST"
    # A string that must appear in an authenticated response (e.g. "Sign out").
    logged_in_marker: str = ""

    @property
    def enabled(self) -> bool:
        return bool(self.cookie or self.bearer or self.basic
                    or self.headers or self.login_url)

    @classmethod
    def from_strings(cls, cookie: str = "", bearer: str = "", basic: str = "",
                     headers: Optional[list] = None, login_url: str = "",
                     login_data: str = "", logged_in_marker: str = "") -> "AuthConfig":
        """Build from CLI-style strings. `headers` is a list of 'Name: value'."""
        hdrs: dict = {}
        for raw in headers or []:
            if ":" in raw:
                k, v = raw.split(":", 1)
                hdrs[k.strip()] = v.strip()
        data: dict = {}
        for pair in (login_data or "").split("&"):
            if "=" in pair:
                k, v = pair.split("=", 1)
                data[k.strip()] = v.strip()
        return cls(cookie=cookie, bearer=bearer, basic=basic, headers=hdrs,
                   login_url=login_url, login_data=data,
                   logged_in_marker=logged_in_marker)


class AuthManager:
    """Owns the authenticated session and its health checks."""

    def __init__(self, config: AuthConfig, client: HttpClient):
        self.config = config
        self.client = client
        self.findings: list[Finding] = []
        self.errors: list[str] = []
        self.session_verified = False
        self._checked_cookie_origins: set[str] = set()

    @property
    def enabled(self) -> bool:
        return self.config.enabled

    # -- setup -------------------------------------------------------------
    def apply(self) -> None:
        """Push credentials onto the HTTP client for all subsequent requests."""
        cfg = self.config
        headers = dict(cfg.headers)
        if cfg.bearer:
            headers["Authorization"] = f"Bearer {cfg.bearer}"
        elif cfg.basic:
            token = base64.b64encode(cfg.basic.encode()).decode()
            headers["Authorization"] = f"Basic {token}"
        if cfg.cookie:
            headers["Cookie"] = cfg.cookie
        if headers:
            self.client.set_headers(headers)

    def login(self) -> bool:
        """Perform a form login and adopt any returned session cookies."""
        cfg = self.config
        if not cfg.login_url:
            return False
        resp = (self.client.post(cfg.login_url, data=cfg.login_data)
                if cfg.login_method.upper() == "POST"
                else self.client.get(cfg.login_url, params=cfg.login_data))
        if not resp.ok:
            self.errors.append(f"login request failed: {resp.error or resp.status}")
            return False
        # requests keeps cookies in its session automatically; for the urllib
        # fallback we harvest Set-Cookie manually.
        set_cookie = resp.headers.get("set-cookie", "")
        if set_cookie and not self.client.has_cookie_jar:
            jar = "; ".join(part.split(";", 1)[0] for part in set_cookie.split(", ")
                            if "=" in part)
            if jar:
                merged = f"{cfg.cookie}; {jar}".strip("; ") if cfg.cookie else jar
                self.client.set_headers({"Cookie": merged})
        self.audit_cookies(resp)
        return True

    # -- health ------------------------------------------------------------
    def verify(self, url: str) -> bool:
        """Confirm the session is live before committing to a full scan."""
        resp = self.client.get(url)
        if not resp.ok:
            self.errors.append(
                f"auth verification request failed: {resp.error or resp.status}")
            return False
        self.audit_cookies(resp)
        if resp.status in (401, 403):
            self._auth_failed(url, f"HTTP {resp.status} on the target with "
                                   "credentials supplied.")
            return False
        if self.config.logged_in_marker:
            ok = self.config.logged_in_marker in resp.text
            if not ok:
                self._auth_failed(
                    url, f"Marker {self.config.logged_in_marker!r} absent from the "
                         "authenticated response.")
            self.session_verified = ok
            return ok
        if self.looks_logged_out(resp):
            self._auth_failed(url, "Response resembles a login page.")
            return False
        self.session_verified = True
        return True

    @staticmethod
    def looks_logged_out(resp: Response) -> bool:
        if resp.status in (401, 403):
            return True
        low = resp.text[:4000].lower()
        return any(sig in low for sig in LOGOUT_SIGNALS)

    def _auth_failed(self, url: str, detail: str) -> None:
        self.errors.append(f"authenticated session not established at {url}: {detail}")
        self.findings.append(Finding(
            title="Authenticated session could not be established",
            category="auth", severity=Severity.INFO, source="dast",
            description=("Credentials were supplied but the target did not return "
                         "authenticated content, so results reflect an unauthenticated "
                         "view only."),
            location=url, evidence=detail,
            recommendation=("Re-check the cookie/token, or pass --logged-in-marker "
                            "with a string unique to the logged-in UI."),
            confidence=0.9,
        ))

    # -- cookie hygiene ----------------------------------------------------
    def audit_cookies(self, resp: Response) -> None:
        """Flag session cookies missing HttpOnly / Secure / SameSite."""
        raw = resp.headers.get("set-cookie", "")
        if not raw:
            return
        origin = resp.url.split("?", 1)[0]
        if origin in self._checked_cookie_origins:
            return
        self._checked_cookie_origins.add(origin)
        is_https = resp.url.startswith("https://")

        for cookie in _split_set_cookie(raw):
            name = cookie.split("=", 1)[0].strip()
            if not name:
                continue
            low = cookie.lower()
            session_like = bool(re.search(
                r"(session|sess|sid|auth|token|jwt|remember)", name, re.I))
            missing = []
            if "httponly" not in low:
                missing.append("HttpOnly")
            if is_https and "secure" not in low:
                missing.append("Secure")
            if "samesite" not in low:
                missing.append("SameSite")
            if not missing:
                continue
            sev = Severity.MEDIUM if session_like else Severity.LOW
            self.findings.append(Finding(
                title=f"Cookie '{name}' missing {', '.join(missing)}",
                category="cookie", severity=sev, source="dast",
                description=(
                    "Session cookies without HttpOnly are readable by JavaScript "
                    "(XSS session theft); without Secure they can traverse plaintext "
                    "HTTP; without SameSite they are sent on cross-site requests (CSRF)."),
                location=origin,
                evidence=f"Set-Cookie: {cookie.strip()[:180]}",
                recommendation=(
                    f"Set the {', '.join(missing)} attribute(s) on '{name}'. "
                    "For session cookies use HttpOnly; Secure; SameSite=Lax or Strict."),
                confidence=0.9 if session_like else 0.7,
            ))


def _split_set_cookie(raw: str) -> list[str]:
    """Split a folded Set-Cookie header without breaking on Expires commas."""
    parts, buf, depth = [], "", 0
    for chunk in raw.split(","):
        buf = f"{buf},{chunk}" if buf else chunk
        # A complete cookie has a name=value before the first ';'
        head = buf.split(";", 1)[0]
        if "=" in head and not re.search(r"expires\s*=\s*[a-z]{3}$", buf.strip(), re.I):
            parts.append(buf)
            buf = ""
    if buf:
        parts.append(buf)
    return [p for p in parts if "=" in p]
