"""Thin HTTP wrapper around requests with graceful degradation.

Falls back to urllib if `requests` is unavailable so the core still runs in a
minimal environment.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

try:
    import requests  # type: ignore

    _HAVE_REQUESTS = True
except Exception:  # pragma: no cover
    _HAVE_REQUESTS = False
    import urllib.request
    import urllib.error


@dataclass
class Response:
    url: str
    status: int
    text: str
    headers: dict
    elapsed: float
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None and 200 <= self.status < 600


class HttpClient:
    def __init__(self, timeout: float = 10.0, user_agent: str = "appsec-scanner",
                 verify_tls: bool = True, delay: float = 0.0):
        self.timeout = timeout
        self.user_agent = user_agent
        self.verify_tls = verify_tls
        self.delay = delay
        self.extra_headers: dict = {}
        if _HAVE_REQUESTS:
            self._session = requests.Session()
            self._session.headers.update({"User-Agent": user_agent})

    @property
    def has_cookie_jar(self) -> bool:
        """True when the backend persists cookies across requests by itself."""
        return _HAVE_REQUESTS

    def set_headers(self, headers: dict) -> None:
        """Attach headers (auth/cookies) to every subsequent request."""
        self.extra_headers.update(headers)
        if _HAVE_REQUESTS:
            self._session.headers.update(headers)

    def request(self, method: str, url: str, params=None, data=None) -> Response:
        if self.delay:
            time.sleep(self.delay)
        start = time.perf_counter()
        if _HAVE_REQUESTS:
            return self._request_requests(method, url, params, data, start)
        return self._request_urllib(method, url, params, data, start)

    def get(self, url: str, params=None) -> Response:
        return self.request("GET", url, params=params)

    def post(self, url: str, data=None) -> Response:
        return self.request("POST", url, data=data)

    # -- backends ----------------------------------------------------------
    def _request_requests(self, method, url, params, data, start) -> Response:
        try:
            r = self._session.request(
                method, url, params=params, data=data,
                timeout=self.timeout, verify=self.verify_tls,
                allow_redirects=True,
            )
            return Response(
                url=r.url, status=r.status_code, text=r.text,
                headers={k.lower(): v for k, v in r.headers.items()},
                elapsed=time.perf_counter() - start,
            )
        except Exception as exc:  # noqa: BLE001
            return Response(url=url, status=0, text="", headers={},
                            elapsed=time.perf_counter() - start, error=str(exc))

    def _request_urllib(self, method, url, params, data, start) -> Response:  # pragma: no cover
        import urllib.parse
        if params:
            url = url + ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
        body = urllib.parse.urlencode(data).encode() if data else None
        headers = {"User-Agent": self.user_agent}
        headers.update(self.extra_headers)
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                text = resp.read().decode("utf-8", "replace")
                return Response(
                    url=resp.geturl(), status=resp.status, text=text,
                    headers={k.lower(): v for k, v in resp.headers.items()},
                    elapsed=time.perf_counter() - start,
                )
        except urllib.error.HTTPError as exc:
            text = exc.read().decode("utf-8", "replace") if hasattr(exc, "read") else ""
            return Response(url=url, status=exc.code, text=text,
                            headers=dict(getattr(exc, "headers", {}) or {}),
                            elapsed=time.perf_counter() - start)
        except Exception as exc:  # noqa: BLE001
            return Response(url=url, status=0, text="", headers={},
                            elapsed=time.perf_counter() - start, error=str(exc))
