"""Small breadth-first crawler that discovers pages, links, and injectable params."""
from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, parse_qs, urldefrag

from .http_client import HttpClient, Response


@dataclass
class Endpoint:
    url: str                       # base url without query
    method: str = "GET"
    params: dict = field(default_factory=dict)   # name -> sample value
    source_url: str = ""

    def key(self) -> str:
        return f"{self.method} {self.url}?{','.join(sorted(self.params))}"


class _LinkFormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.forms: list[dict] = []
        self._cur_form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag in ("script", "link", "img") and a.get("src"):
            self.links.append(a["src"])
        elif tag == "form":
            self._cur_form = {
                "action": a.get("action", ""),
                "method": (a.get("method", "get") or "get").upper(),
                "inputs": {},
            }
        elif tag in ("input", "textarea", "select") and self._cur_form is not None:
            name = a.get("name")
            if name:
                self._cur_form["inputs"][name] = a.get("value", "test")

    def handle_endtag(self, tag):
        if tag == "form" and self._cur_form is not None:
            self.forms.append(self._cur_form)
            self._cur_form = None


# Links that would end an authenticated session or mutate state. A crawler
# that follows these logs itself out one page into the scan, or worse, deletes
# data on the target — so they are never queued.
UNSAFE_LINK_RE = re.compile(
    r"(log[\-_]?out|sign[\-_]?out|log[\-_]?off|/logout|/signout|"
    r"delete|destroy|/remove|revoke|deactivate|unsubscribe|"
    r"reset[\-_]?password|purge|wipe)",
    re.IGNORECASE,
)


class Crawler:
    def __init__(self, client: HttpClient, max_pages: int = 40, max_depth: int = 2,
                 same_host_only: bool = True, avoid_unsafe_links: bool = True):
        self.client = client
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.same_host_only = same_host_only
        self.avoid_unsafe_links = avoid_unsafe_links
        self.visited: set[str] = set()
        self.skipped: list[str] = []
        self.endpoints: dict[str, Endpoint] = {}
        self.pages: list[Response] = []

    def _is_unsafe(self, url: str) -> bool:
        return bool(self.avoid_unsafe_links and UNSAFE_LINK_RE.search(url))

    def crawl(self, start_url: str) -> list[Endpoint]:
        host = urlparse(start_url).netloc
        queue: deque[tuple[str, int]] = deque([(start_url, 0)])
        while queue and len(self.visited) < self.max_pages:
            url, depth = queue.popleft()
            url, _ = urldefrag(url)
            if url in self.visited or depth > self.max_depth:
                continue
            self.visited.add(url)
            resp = self.client.get(url)
            if not resp.ok or not resp.text:
                continue
            self.pages.append(resp)
            self._register_query_params(url)
            if "html" not in resp.headers.get("content-type", "").lower():
                continue
            parser = _LinkFormParser()
            try:
                parser.feed(resp.text)
            except Exception:  # noqa: BLE001
                continue
            self._register_forms(url, parser.forms)
            for href in parser.links:
                nxt = urljoin(url, href)
                if not nxt.startswith(("http://", "https://")):
                    continue
                if self.same_host_only and urlparse(nxt).netloc != host:
                    continue
                if self._is_unsafe(nxt):
                    self.skipped.append(nxt)
                    continue
                if nxt not in self.visited:
                    queue.append((nxt, depth + 1))
        return list(self.endpoints.values())

    def _register_query_params(self, url: str) -> None:
        parsed = urlparse(url)
        if parsed.query:
            params = {k: (v[0] if v else "test") for k, v in parse_qs(parsed.query).items()}
            base = url.split("?", 1)[0]
            ep = Endpoint(url=base, method="GET", params=params, source_url=url)
            self.endpoints[ep.key()] = ep

    def _register_forms(self, page_url: str, forms: list[dict]) -> None:
        for form in forms:
            action = urljoin(page_url, form["action"]) if form["action"] else page_url
            if not action.startswith(("http://", "https://")):
                continue
            if self._is_unsafe(action):
                self.skipped.append(action)
                continue
            ep = Endpoint(
                url=action.split("?", 1)[0],
                method=form["method"],
                params=dict(form["inputs"]) or {},
                source_url=page_url,
            )
            if ep.params:
                self.endpoints[ep.key()] = ep
