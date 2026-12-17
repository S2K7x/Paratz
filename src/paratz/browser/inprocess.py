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

from ..http import HttpClient
from .base import BrowserProbe, BrowserResult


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

    def _detect(self, resp, marker: str) -> BrowserResult:
        detector = _ExecutionDetector(marker)
        detector.feed(resp.body)
        return BrowserResult(
            executed=detector.executed,
            marker=marker,
            detail=f"HTTP {resp.status}, {len(resp.body)} bytes",
        )
