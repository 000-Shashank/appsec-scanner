"""Authenticated-scan tests: credential handling, cookie hygiene, session health."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import pytest

from appsec_scanner.config import ScanConfig
from appsec_scanner.engines.auth import AuthConfig, AuthManager, _split_set_cookie
from appsec_scanner.engines.crawler import Crawler, UNSAFE_LINK_RE
from appsec_scanner.engines.dast import DastEngine
from appsec_scanner.engines.http_client import HttpClient, Response


# --- AuthConfig parsing ---------------------------------------------------
def test_from_strings_parses_headers_and_login_data():
    cfg = AuthConfig.from_strings(
        headers=["X-API-Key: abc123", "X-Tenant: acme"],
        login_data="user=admin&password=s3cret",
    )
    assert cfg.headers == {"X-API-Key": "abc123", "X-Tenant": "acme"}
    assert cfg.login_data == {"user": "admin", "password": "s3cret"}


def test_enabled_flag():
    assert not AuthConfig().enabled
    assert AuthConfig(cookie="a=b").enabled
    assert AuthConfig(bearer="t").enabled


def test_apply_sets_bearer_and_cookie():
    client = HttpClient()
    AuthManager(AuthConfig(bearer="tok123", cookie="sid=xyz"), client).apply()
    assert client.extra_headers["Authorization"] == "Bearer tok123"
    assert client.extra_headers["Cookie"] == "sid=xyz"


def test_apply_encodes_basic_auth():
    client = HttpClient()
    AuthManager(AuthConfig(basic="admin:hunter2"), client).apply()
    # base64("admin:hunter2")
    assert client.extra_headers["Authorization"] == "Basic YWRtaW46aHVudGVyMg=="


# --- cookie hygiene -------------------------------------------------------
def _resp(set_cookie: str, url: str = "https://x.test/") -> Response:
    return Response(url=url, status=200, text="", elapsed=0.1,
                    headers={"set-cookie": set_cookie})


def test_flags_session_cookie_missing_all_attributes():
    mgr = AuthManager(AuthConfig(), HttpClient())
    mgr.audit_cookies(_resp("session=abc123; Path=/"))
    assert len(mgr.findings) == 1
    f = mgr.findings[0]
    assert f.severity.value == "medium"        # session-like => medium
    assert "HttpOnly" in f.title and "Secure" in f.title and "SameSite" in f.title
    assert f.cwe == "CWE-1004"


def test_secure_flag_not_required_over_plain_http():
    mgr = AuthManager(AuthConfig(), HttpClient())
    mgr.audit_cookies(_resp("session=abc; HttpOnly; SameSite=Lax",
                            url="http://x.test/"))
    assert mgr.findings == []


def test_fully_hardened_cookie_produces_no_finding():
    mgr = AuthManager(AuthConfig(), HttpClient())
    mgr.audit_cookies(_resp("session=abc; HttpOnly; Secure; SameSite=Strict"))
    assert mgr.findings == []


def test_non_session_cookie_is_lower_severity():
    mgr = AuthManager(AuthConfig(), HttpClient())
    mgr.audit_cookies(_resp("theme=dark; Path=/"))
    assert mgr.findings[0].severity.value == "low"


def test_cookie_audit_deduped_per_origin():
    mgr = AuthManager(AuthConfig(), HttpClient())
    mgr.audit_cookies(_resp("session=a"))
    mgr.audit_cookies(_resp("session=a"))
    assert len(mgr.findings) == 1


def test_split_set_cookie_handles_multiple():
    parts = _split_set_cookie("a=1; Path=/, b=2; HttpOnly")
    assert len(parts) == 2


# --- logged-out detection -------------------------------------------------
def test_looks_logged_out_on_401():
    assert AuthManager.looks_logged_out(
        Response(url="u", status=401, text="", headers={}, elapsed=0))


def test_looks_logged_out_on_login_page():
    assert AuthManager.looks_logged_out(
        Response(url="u", status=200, text="<h1>Please log in</h1>",
                 headers={}, elapsed=0))


def test_authenticated_content_not_flagged_as_logged_out():
    assert not AuthManager.looks_logged_out(
        Response(url="u", status=200, text="<h1>Dashboard</h1> Sign out",
                 headers={}, elapsed=0))


# --- unsafe link avoidance ------------------------------------------------
@pytest.mark.parametrize("url", [
    "http://x/logout", "http://x/sign-out", "http://x/account/delete",
    "http://x/users/1/destroy", "http://x/reset_password",
])
def test_unsafe_links_matched(url):
    assert UNSAFE_LINK_RE.search(url)


@pytest.mark.parametrize("url", [
    "http://x/login", "http://x/products", "http://x/search?q=1",
])
def test_safe_links_not_matched(url):
    assert not UNSAFE_LINK_RE.search(url)


def test_crawler_can_be_told_to_follow_unsafe_links():
    c = Crawler(HttpClient(), avoid_unsafe_links=False)
    assert not c._is_unsafe("http://x/logout")


# --- end-to-end against a local auth-gated server -------------------------
class _AuthHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        path = urlparse(self.path).path
        authed = self.headers.get("Cookie", "").find("session=valid") != -1
        if path == "/":
            if not authed:
                self._send(401, b"<h1>Please log in</h1>")
                return
            body = (b'<html><body>Sign out'
                    b'<a href="/search?q=x">search</a>'
                    b'<a href="/logout">logout</a></body></html>')
            self._send(200, body, {"Set-Cookie": "session=valid; Path=/"})
        elif path == "/logout":
            self._send(200, b"<h1>Please log in</h1>")
        else:
            self._send(200, b"<p>ok</p>")

    def _send(self, code, body, headers=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def auth_server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _AuthHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def test_scan_without_credentials_reports_unauthenticated(auth_server):
    cfg = ScanConfig(target=auth_server, mode="dast", timeout=5,
                     auth=AuthConfig(cookie="session=wrong",
                                     logged_in_marker="Sign out"))
    findings, stats, errors = DastEngine(cfg).run()
    assert stats["authenticated"] is False
    assert any(f.category == "auth" for f in findings)


def test_scan_with_valid_cookie_authenticates_and_skips_logout(auth_server):
    cfg = ScanConfig(target=auth_server, mode="dast", timeout=5, max_pages=10,
                     auth=AuthConfig(cookie="session=valid",
                                     logged_in_marker="Sign out"))
    findings, stats, errors = DastEngine(cfg).run()
    assert stats["authenticated"] is True
    assert stats.get("unsafe_links_skipped", 0) >= 1
    # The insecure session cookie the server sets should be reported.
    assert any(f.category == "cookie" for f in findings)
    assert not any(f.category == "auth" for f in findings)
