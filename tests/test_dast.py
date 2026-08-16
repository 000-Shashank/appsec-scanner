"""DAST engine tests using an in-process HTTP server (no external network)."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import pytest

from appsec_scanner.config import ScanConfig
from appsec_scanner.engines.dast import DastEngine


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silence
        pass

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        if parsed.path == "/":
            body = b'<html><body><a href="/search?q=x">s</a></body></html>'
            self._send(body, headers={})  # intentionally missing security headers
        elif parsed.path == "/search":
            q = qs.get("q", [""])[0]
            if "'" in q:  # emulate SQL error
                body = f"<p>You have an error in your SQL syntax near '{q}'</p>".encode()
            else:
                body = f"<h2>Results for {q}</h2>".encode()  # reflects raw -> XSS
            self._send(body, headers={})
        else:
            self._send(b"ok", headers={})

    def _send(self, body: bytes, headers: dict):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}"
    httpd.shutdown()


def _run(url):
    cfg = ScanConfig(target=url, mode="dast", max_pages=10, timeout=5.0)
    findings, stats, errors = DastEngine(cfg).run()
    return findings


def test_finds_missing_headers(server):
    findings = _run(server)
    assert any(f.category == "headers" for f in findings)


def test_finds_sqli_error_based(server):
    findings = _run(server + "/search?q=alice")
    assert any(f.category == "sqli" for f in findings)


def test_finds_reflected_xss(server):
    findings = _run(server + "/search?q=alice")
    assert any(f.category == "xss" for f in findings)
