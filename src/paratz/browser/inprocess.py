"""A deterministic, offline stand-in for a real browser, for the test suite.

It fetches the page through an :class:`HttpClient` and decides whether a browser
would execute the marker by parsing the returned HTML with the standard library.
This is NOT a JS engine; it is a faithful model of *the one thing the XSS oracle
asks*: did our injected payload land in a position a browser executes (inside a
``<script>`` element, an ``on*`` event-handler attribute, or a ``javascript:``
URI) as live markup rather than as escaped text?

The distinction that matters for proof holds exactly:
- a raw-reflected payload parses into a real script/handler carrying the marker
  -> executed;
- an HTML-escaped payload parses into text (``&lt;script&gt;...``) -> not
  executed.

So a vulnerable endpoint confirms and a properly-escaping one does not, with no
browser installed. Live scans use ``PlaywrightBrowserProbe`` for ground truth.
"""

from __future__ import annotations

from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin

from ..http import HttpClient, TransportError
from .base import BrowserProbe, BrowserResult, CapturedRequest, PageCapture
from .scriptmodel import model_script

# Methods a read-only crawl lets through; anything else is captured, not sent.
SAFE_METHODS = ("GET", "HEAD")
MAX_SCRIPTS = 20  # external scripts fetched per rendered page
MAX_CAPTURED = 100  # requests recorded per rendered page


class _ScriptCollector(HTMLParser):
    """Collects inline script text and external ``<script src>`` URLs."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.inline: list[str] = []
        self.srcs: list[str] = []
        self._in_script = False
        self._buf: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            src = (dict(attrs).get("src") or "").strip()
            if src:
                self.srcs.append(src)
            self._in_script = True
            self._buf = []

    def handle_endtag(self, tag):
        if tag == "script" and self._in_script:
            self._in_script = False
            text = "".join(self._buf)
            if text.strip():
                self.inline.append(text)

    def handle_data(self, data):
        if self._in_script:
            self._buf.append(data)


class _ExecutionDetector(HTMLParser):
    """True if the marker appears where a browser would run it."""

    def __init__(self, marker: str):
        super().__init__(convert_charrefs=True)
        self.marker = marker
        self.executed = False
        self._script_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "script":
            self._script_depth += 1
        for name, value in attrs:
            if value is None:
                continue
            # Event-handler attribute (onerror, onload, ...) running the marker.
            if name.lower().startswith("on") and self.marker in value:
                self.executed = True
            # javascript: URI in a URL attribute running the marker.
            if name.lower() in ("href", "src", "action", "formaction"):
                v = value.strip().lower()
                if v.startswith("javascript:") and self.marker in value:
                    self.executed = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._script_depth > 0:
            self._script_depth -= 1

    def handle_data(self, data: str) -> None:
        # Marker inside a real <script> element's text => it runs.
        if self._script_depth > 0 and self.marker in data:
            self.executed = True


class InProcessBrowserProbe(BrowserProbe):
    name = "inprocess"

    def __init__(self, http: HttpClient):
        self.http = http

    def execute(self, url, params, headers, marker) -> BrowserResult:
        return self._detect(self.http.get(url, params, headers or {}), marker)

    def submit(self, url, fields, headers, marker) -> BrowserResult:
        # A browser submitting a POST form sends its fields form-encoded and
        # renders the response page; model exactly that, then run the same
        # execution check as a navigation.
        return self._detect(self.http.post(url, dict(fields), headers=headers or {}), marker)

    def render(self, url, headers, authorize) -> PageCapture:
        """Model a browser rendering ``url``: what its scripts request and route to.

        Fetches the page and its in-scope external scripts (``GET`` only, as a
        browser loading the page would) and reads the literal calls and routes
        out of the script text (see :mod:`.scriptmodel`). Nothing a script
        would request is sent here; a non-``GET`` call is reported with
        ``sent=False``, as the real probe holds it back, and an out-of-scope
        call is listed as blocked.
        """
        capture = PageCapture()
        if not authorize(url):
            capture.blocked.append(url)
            capture.detail = "page out of scope"
            return capture
        resp = self.http.get(url, None, headers or {})
        collector = _ScriptCollector()
        collector.feed(resp.body)
        scripts = list(collector.inline)
        for src in collector.srcs[:MAX_SCRIPTS]:
            full = urldefrag(urljoin(url, src))[0]
            if not authorize(full):
                capture.blocked.append(full)
                continue
            try:
                scripts.append(self.http.get(full, None, headers or {}).body)
            except TransportError:
                continue
        capture.rendered = True
        for text in scripts:
            model = model_script(text)
            for route in model.routes:
                capture.links.append(urldefrag(urljoin(url, route))[0])
            for call in model.calls:
                if len(capture.requests) >= MAX_CAPTURED:
                    break
                full = urldefrag(urljoin(url, call.url))[0]
                if not authorize(full):
                    capture.blocked.append(full)
                    continue
                capture.requests.append(
                    CapturedRequest(
                        method=call.method,
                        url=full,
                        content_type=call.content_type,
                        body=call.body,
                        sent=call.method in SAFE_METHODS,
                    )
                )
        capture.detail = f"{len(scripts)} script(s) modelled"
        return capture

    def _detect(self, resp, marker: str) -> BrowserResult:
        detector = _ExecutionDetector(marker)
        detector.feed(resp.body)
        return BrowserResult(
            executed=detector.executed,
            marker=marker,
            detail=f"HTTP {resp.status}, {len(resp.body)} bytes",
            loaded=True,
        )
