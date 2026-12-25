"""A headless-Chromium probe backed by Playwright (optional dependency).

This is the ground truth for XSS: it loads the page in a real browser, with
``window.__paratz_mark`` pre-defined, and reports whether our injected payload
actually called it. Playwright is imported lazily so the core and the test suite
need nothing installed; install with ``pip install 'paratz[browser]'``.

The browser is launched once and reused across probes, then released by
``close()``. If Playwright (or its browser) is unavailable, ``execute`` degrades
to a non-execution result with a note instead of raising, so a scan still
completes — it simply cannot prove XSS without a browser.
"""

from __future__ import annotations

import contextlib
import os
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .base import BrowserProbe, BrowserResult, CapturedRequest, PageCapture

# Methods a read-only crawl lets the page send; anything else is captured, not sent.
SAFE_METHODS = ("GET", "HEAD")
MAX_CAPTURED = 100  # requests recorded per rendered page

# Reads every navigable link present in the DOM after scripts ran.
_LINKS_JS = "Array.from(document.querySelectorAll('a[href],area[href]')).map(a => a.href)"

# Defines the marker sink and auto-dismisses dialogs, before any page script runs.
_INIT_SCRIPT = """
window.__paratz_fired = [];
window.__paratz_mark = function (m) { window.__paratz_fired.push(String(m)); };
"""


def _with_params(url: str, params: dict[str, str]) -> str:
    """Merge ``params`` into the URL's existing query (keeps the other params)."""
    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query.update(params)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


class PlaywrightBrowserProbe(BrowserProbe):
    name = "playwright"

    def __init__(self, timeout_ms: int = 7000):
        self.timeout_ms = timeout_ms
        self._pw = None
        self._browser = None
        self._unavailable: str | None = None

    def _ensure_browser(self):
        if self._browser is not None or self._unavailable is not None:
            return
        try:
            from playwright.sync_api import sync_playwright
        except ModuleNotFoundError as exc:  # pragma: no cover - env-dependent
            self._unavailable = (
                "Playwright is not installed (pip install 'paratz[browser]'); "
                f"XSS cannot be proven without a browser ({exc})."
            )
            return
        # An explicit Chromium binary may be given via PARATZ_BROWSER_EXECUTABLE
        # (useful where a system/pre-installed Chromium exists outside the
        # Playwright cache); otherwise Playwright finds its own.
        launch: dict = {"args": ["--no-sandbox"]}
        exe = os.environ.get("PARATZ_BROWSER_EXECUTABLE")
        if exe:
            launch["executable_path"] = exe
        try:  # pragma: no cover - requires a real browser
            self._pw = sync_playwright().start()
            self._browser = self._pw.chromium.launch(**launch)
        except Exception as exc:  # noqa: BLE001
            self._unavailable = (
                f"could not launch headless Chromium: {exc}. If a browser is "
                "installed outside the Playwright cache, set "
                "PARATZ_BROWSER_EXECUTABLE to its path."
            )

    def execute(self, url, params, headers, marker) -> BrowserResult:
        self._ensure_browser()
        if self._unavailable is not None:
            return BrowserResult(executed=False, marker=marker, detail=self._unavailable)

        return self._load(_with_params(url, params), headers, marker)

    def submit(self, url, fields, headers, marker) -> BrowserResult:
        self._ensure_browser()
        if self._unavailable is not None:
            return BrowserResult(executed=False, marker=marker, detail=self._unavailable)
        return self._load(url, headers, marker, form=dict(fields))

    def render(self, url, headers, authorize) -> PageCapture:
        """Render ``url`` in headless Chromium; record its links and XHR/fetch calls.

        Every request the page makes is intercepted: one outside ``authorize``
        is aborted (and listed in ``blocked``); a non-``GET``/``HEAD`` one is
        recorded with its body and aborted (``sent=False``), so the crawl stays
        read-only even when a page script writes on load. The links are read
        from the DOM after the page settles, so JS-built links and client-side
        routes (``history.pushState``) are included.
        """
        self._ensure_browser()
        if self._unavailable is not None:
            return PageCapture(detail=self._unavailable)
        if not authorize(url):
            return PageCapture(blocked=[url], detail="page out of scope")
        capture = PageCapture()
        context = None
        try:  # pragma: no cover - requires a real browser
            context = self._browser.new_context()
            if headers:
                context.set_extra_http_headers(headers)
            page = context.new_page()
            page.add_init_script(_INIT_SCRIPT)
            page.on("dialog", lambda d: d.dismiss())

            # One-argument handler: Playwright passes the request as a second
            # argument when the handler accepts one.
            def guard(route):
                req = route.request
                if not authorize(req.url):
                    capture.blocked.append(req.url)
                    route.abort()
                    return
                is_api = req.resource_type in ("xhr", "fetch")
                safe = req.method.upper() in SAFE_METHODS
                if is_api and len(capture.requests) < MAX_CAPTURED:
                    capture.requests.append(
                        CapturedRequest(
                            method=req.method.upper(),
                            url=req.url,
                            content_type=req.headers.get("content-type", ""),
                            body=req.post_data or "",
                            sent=safe,
                        )
                    )
                if safe:
                    route.continue_()
                else:
                    route.abort()

            page.route("**/*", guard)
            page.goto(url, timeout=self.timeout_ms, wait_until="load")
            with contextlib.suppress(Exception):  # a busy page still yields what it showed
                page.wait_for_load_state("networkidle", timeout=2000)
            current = page.url
            capture.links = [str(h) for h in page.evaluate(_LINKS_JS) or []]
            if current and current != url:
                capture.links.append(current)  # a client-side route it moved to
            capture.rendered = True
            capture.detail = "rendered in headless Chromium"
        except Exception as exc:  # noqa: BLE001  # pragma: no cover
            capture.detail = f"browser error: {exc}"
        finally:  # pragma: no cover
            if context is not None:
                context.close()
        return capture

    def _load(self, full_url, headers, marker, form=None) -> BrowserResult:
        """Navigate to ``full_url`` (turned into a form POST when ``form`` is given)."""
        context = None
        try:  # pragma: no cover - requires a real browser
            context = self._browser.new_context()
            if headers:
                context.set_extra_http_headers(headers)
            page = context.new_page()
            page.add_init_script(_INIT_SCRIPT)
            page.on("dialog", lambda d: d.dismiss())
            if form is not None:
                # A navigation is a GET; rewrite this one top-level request into
                # the form-encoded POST a user's form submission would send, so
                # the browser renders the real response page for that body.
                # One-argument handler: Playwright passes the request as a
                # second argument when the handler accepts one.
                body = urlencode(form)

                def as_post(route):
                    hdrs = dict(route.request.headers)
                    hdrs["content-type"] = "application/x-www-form-urlencoded"
                    route.continue_(method="POST", post_data=body, headers=hdrs)

                page.route(full_url, as_post, times=1)
            page.goto(full_url, timeout=self.timeout_ms, wait_until="load")
            page.wait_for_timeout(200)  # let onerror/onload microtasks settle
            fired = page.evaluate("window.__paratz_fired || []")
            executed = marker in [str(m) for m in fired]
            return BrowserResult(
                executed=executed,
                marker=marker,
                detail="marker fired in headless Chromium" if executed else "marker did not fire",
                loaded=True,
            )
        except Exception as exc:  # noqa: BLE001  # pragma: no cover
            return BrowserResult(executed=False, marker=marker, detail=f"browser error: {exc}")
        finally:  # pragma: no cover
            if context is not None:
                context.close()

    def close(self) -> None:  # pragma: no cover - requires a real browser
        try:
            if self._browser is not None:
                self._browser.close()
            if self._pw is not None:
                self._pw.stop()
        finally:
            self._browser = None
            self._pw = None
