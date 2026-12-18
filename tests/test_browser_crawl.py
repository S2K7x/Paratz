"""v0.4 (c): the headless-browser crawl — JS-built routes and captured XHR/fetch.

The HTML crawler parses markup only, so a single-page app whose API appears
only in its script exposes nothing to test. These tests prove the next v0.4
slice: a page that carries a script is rendered by the browser probe, and the
links its script builds and the XHR/fetch calls it makes become inputs for the
same deterministic validators — while the crawl stays read-only (a POST a page
fires is recorded, never sent) and scope-checked (an out-of-scope call is
refused). All offline: the in-process probe models the script's literal calls;
an opt-in test checks the same against real headless Chromium.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from fixtures.spa_app import APP_JS, make_app

from paratz.audit import AuditLog
from paratz.browser import (
    CapturedRequest,
    InProcessBrowserProbe,
    NoopBrowserProbe,
    PageCapture,
)
from paratz.browser.scriptmodel import model_script
from paratz.coordinator import Coordinator
from paratz.discovery import Crawler, _form_from_request
from paratz.findings import Status
from paratz.http import InProcessHttpClient
from paratz.report import to_markdown
from paratz.roe import RulesOfEngagement

BASE = "http://localhost"


def _roe(impact_level: str = "moderate") -> RulesOfEngagement:
    return RulesOfEngagement.from_dict(
        {
            "authorized_by": "test-suite",
            "scope": {"allowed_hosts": ["localhost"]},
            "impact_level": impact_level,
        }
    )


def _in_scope(url: str) -> bool:
    return _roe().scope.is_authorized(url)


class TestScriptModel(unittest.TestCase):
    def test_literal_fetch_calls_and_routes(self):
        m = model_script(APP_JS)
        calls = [(c.method, c.url) for c in m.calls]
        self.assertIn(("GET", "/item?id=1"), calls)
        self.assertIn(("GET", "/safe?id=1"), calls)
        self.assertIn(("POST", "/api/search"), calls)
        # Method names are normalised; quoted keys are read too.
        self.assertIn(("POST", "/api/lookup"), calls)
        self.assertEqual(m.routes, ["/product/1"])
        search = next(c for c in m.calls if c.url == "/api/search")
        self.assertEqual(search.content_type, "application/json")
        self.assertEqual(json.loads(search.body), {"name": "widget"})

    def test_run_time_urls_are_not_invented(self):
        m = model_script(APP_JS)
        self.assertFalse(any("${" in c.url or "admin" in c.url for c in m.calls))
        self.assertEqual(model_script("const u = '/x'; fetch(u);").calls, [])

    def test_xhr_open_and_send(self):
        m = model_script(
            "var x = new XMLHttpRequest(); x.open('post', '/api/save');"
            "x.send(new URLSearchParams({ id: 7, note: 'hi' }));"
        )
        self.assertEqual(len(m.calls), 1)
        c = m.calls[0]
        self.assertEqual((c.method, c.url), ("POST", "/api/save"))
        self.assertEqual(c.content_type, "application/x-www-form-urlencoded")
        self.assertEqual(c.body, "id=7&note=hi")

    def test_href_assignment_is_a_route_but_comparison_is_not(self):
        m = model_script("a.href = '/orders?id=3'; if (b.href == '/nope') {}")
        self.assertEqual(m.routes, ["/orders?id=3"])

    def test_commented_out_calls_are_ignored(self):
        m = model_script("// fetch('/old')\n/* fetch('/older') */ fetch('/new');")
        self.assertEqual([c.url for c in m.calls], ["/new"])

    def test_non_literal_body_gives_a_bodyless_call(self):
        m = model_script("fetch('/api/x', {method: 'POST', body: JSON.stringify(state)});")
        self.assertEqual(len(m.calls), 1)
        self.assertEqual(m.calls[0].body, "")
        nested = model_script(
            "fetch('/api/y', {method: 'POST', body: JSON.stringify({a: {b: 1}})});"
        )
        self.assertEqual(nested.calls[0].body, "")


class TestFormFromRequest(unittest.TestCase):
    def test_flat_json_post_becomes_a_json_form(self):
        form = _form_from_request(
            CapturedRequest(
                "POST", f"{BASE}/api/a", "application/json; charset=utf-8", '{"n": 1, "ok": true}'
            )
        )
        self.assertIsNotNone(form)
        self.assertTrue(form.is_json)
        self.assertEqual(form.fields, {"n": "1", "ok": "true"})
        self.assertEqual(form.source, "browser")

    def test_form_encoded_post_becomes_a_form(self):
        form = _form_from_request(
            CapturedRequest("POST", f"{BASE}/c", "application/x-www-form-urlencoded", "a=1&b=")
        )
        self.assertFalse(form.is_json)
        self.assertEqual(form.fields, {"a": "1", "b": ""})

    def test_unusable_requests_yield_nothing(self):
        for req in (
            CapturedRequest("PUT", f"{BASE}/a", "application/json", '{"a": "1"}'),
            CapturedRequest("POST", f"{BASE}/a", "application/json", '{"a": {"b": 1}}'),
            CapturedRequest("POST", f"{BASE}/a", "application/json", "[1, 2]"),
            CapturedRequest("POST", f"{BASE}/a", "application/json", "not json"),
            CapturedRequest("POST", f"{BASE}/a", "text/plain", "a=1"),
            CapturedRequest("POST", f"{BASE}/a", "application/json", ""),
        ):
            self.assertIsNone(_form_from_request(req), req)


class TestProbeRender(unittest.TestCase):
    def test_inprocess_render_captures_calls_and_refuses_out_of_scope(self):
        seen: list[tuple[str, str]] = []
        probe = InProcessBrowserProbe(InProcessHttpClient(make_app(seen)))
        cap = probe.render(f"{BASE}/", None, _in_scope)
        self.assertTrue(cap.rendered)
        urls = {r.url: r for r in cap.requests}
        self.assertIn(f"{BASE}/item?id=1", urls)
        self.assertTrue(urls[f"{BASE}/item?id=1"].sent)
        # A POST is captured but never sent while crawling.
        self.assertFalse(urls[f"{BASE}/api/search"].sent)
        self.assertEqual(cap.links, [f"{BASE}/product/1"])
        self.assertEqual(cap.blocked, ["https://tracker.example.net/beacon"])
        self.assertNotIn("https://tracker.example.net/beacon", urls)
        # Rendering fetched only the page and its script, by GET.
        self.assertEqual(seen, [("GET", "/"), ("GET", "/static/app.js")])

    def test_out_of_scope_page_and_script_are_not_fetched(self):
        seen: list[tuple[str, str]] = []
        probe = InProcessBrowserProbe(InProcessHttpClient(make_app(seen)))
        cap = probe.render("http://elsewhere.example/", None, _in_scope)
        self.assertFalse(cap.rendered)
        self.assertEqual(seen, [])

        def page_only(url: str) -> bool:
            return not url.endswith(".js") and _in_scope(url)

        cap = probe.render(f"{BASE}/", None, page_only)
        self.assertIn(f"{BASE}/static/app.js", cap.blocked)
        self.assertEqual(cap.requests, [])
        self.assertNotIn(("GET", "/static/app.js"), seen)

    def test_probes_without_a_js_engine_render_nothing(self):
        cap = NoopBrowserProbe().render(f"{BASE}/", None, _in_scope)
        self.assertIsInstance(cap, PageCapture)
        self.assertFalse(cap.rendered)
        self.assertEqual((cap.links, cap.requests), ([], []))


class TestCrawlerWithBrowser(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.audit_path = os.path.join(self.tmp.name, "a.jsonl")

    def _crawl(self, browser: bool, seen=None):
        http = InProcessHttpClient(make_app(seen))
        return Crawler(
            http,
            _in_scope,
            AuditLog(self.audit_path),
            browser=InProcessBrowserProbe(http) if browser else None,
        ).crawl([f"{BASE}/"])

    def test_html_only_crawl_finds_nothing_on_the_spa(self):
        result = self._crawl(browser=False)
        self.assertEqual(result.input_points(), [])
        self.assertEqual(result.json_input_points(), [])
        self.assertEqual(result.path_input_points(), [])
        self.assertEqual(result.rendered_pages, [])

    def test_rendering_turns_script_calls_into_inputs(self):
        seen: list[tuple[str, str]] = []
        result = self._crawl(browser=True, seen=seen)
        self.assertEqual(result.rendered_pages, [f"{BASE}/"])
        self.assertEqual(result.captured_requests, 4)
        self.assertEqual(result.held_back_requests, 2)
        query = {(u, p) for u, p, _ in result.input_points()}
        self.assertIn((f"{BASE}/item", "id"), query)
        self.assertIn((f"{BASE}/safe", "id"), query)
        json_points = sorted((a, p, v) for a, p, v, _ in result.json_input_points())
        self.assertEqual(
            json_points,
            [(f"{BASE}/api/lookup", "name", "gadget"), (f"{BASE}/api/search", "name", "widget")],
        )
        self.assertIn(f"{BASE}/product/1", [u for u, *_ in result.path_input_points()])
        self.assertIn("https://tracker.example.net/beacon", result.skipped_out_of_scope)
        # Read-only: the crawl (rendering included) sent nothing but GET.
        self.assertTrue(seen)
        self.assertEqual({m for m, _ in seen}, {"GET"})
        self.assertNotIn("/beacon", {p for _, p in seen})

    def test_audit_records_counts_not_bodies(self):
        self._crawl(browser=True)
        with open(self.audit_path) as fh:
            text = fh.read()
        events = [json.loads(line) for line in text.splitlines()]
        render = [e for e in events if e.get("event") == "browser_render"]
        self.assertEqual(len(render), 1)
        self.assertEqual(render[0]["requests"], 4)
        self.assertEqual(render[0]["held_back"], 2)
        self.assertEqual(render[0]["blocked"], 1)
        done = [e for e in events if e.get("event") == "crawl_done"][-1]
        self.assertEqual(done["rendered"], 1)
        self.assertNotIn("widget", text)

    def test_pages_without_a_script_are_not_rendered(self):
        calls: list[str] = []

        class Counting(InProcessBrowserProbe):
            def render(self, url, headers, authorize):
                calls.append(url)
                return super().render(url, headers, authorize)

        def app(method, path, query, headers=None, body=None):
            return 200, '<html><body><a href="/b">b</a></body></html>'

        http = InProcessHttpClient(app)
        Crawler(http, _in_scope, AuditLog(self.audit_path), browser=Counting(http)).crawl(
            [f"{BASE}/"]
        )
        self.assertEqual(calls, [])


class TestCoordinatorBrowserCrawl(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.audit = os.path.join(self.tmp.name, "audit.jsonl")

    def _scan(self, impact_level="moderate", browser=True, approved=None):
        http = InProcessHttpClient(make_app())
        return Coordinator(
            roe=_roe(impact_level),
            audit_path=self.audit,
            http=http,
            browser=InProcessBrowserProbe(http) if browser else None,
            approved=approved,
        ).scan(f"{BASE}/")

    @staticmethod
    def _sqli(result):
        return sorted(
            f.signature
            for f in result.findings
            if f.is_reportable and f.cwe == "CWE-89" and f.status is Status.EXPLOITED
        )

    def test_scan_of_spa_proves_sqli_only_reachable_through_its_script(self):
        result = self._scan()
        self.assertEqual(result.rendered_pages, 1)
        self.assertEqual(result.captured_requests, 4)
        sqli = self._sqli(result)
        self.assertIn(f"sqli:{BASE}/item:id", sqli)
        self.assertIn(f"sqli:{BASE}/api/search:json:name", sqli)
        self.assertTrue(any(s.startswith(f"sqli:{BASE}/product/1:path") for s in sqli))
        # The parameterized endpoints the script also calls stay negative.
        self.assertFalse(any("/safe" in s or "/api/lookup" in s for s in sqli))
        self.assertEqual(len(sqli), 3)
        self.assertIn("Pages rendered in the browser: 1", to_markdown(result))
        with open(self.audit) as fh:
            events = [json.loads(line) for line in fh]
        end = [e for e in events if e.get("event") == "run_end"][-1]
        self.assertEqual(end["rendered_pages"], 1)
        self.assertEqual(end["captured_requests"], 4)

    def test_without_a_browser_the_spa_yields_no_findings(self):
        result = self._scan(browser=False)
        self.assertEqual(result.rendered_pages, 0)
        self.assertEqual(self._sqli(result), [])

    def test_impact_off_renders_nothing(self):
        result = self._scan("off")
        self.assertEqual(result.rendered_pages, 0)
        self.assertEqual([f for f in result.findings if f.is_reportable], [])

    def test_reviewed_plan_does_not_crawl_or_render(self):
        result = self._scan(approved=set())
        self.assertEqual(result.rendered_pages, 0)
        self.assertEqual(self._sqli(result), [])


def _real_browser_opt_in() -> bool:
    # Same explicit opt-in as tests/test_xss.py: Playwright installed AND a
    # browser binary named via PARATZ_BROWSER_EXECUTABLE.
    try:
        import playwright.sync_api  # noqa: F401
    except ImportError:
        return False
    return bool(os.environ.get("PARATZ_BROWSER_EXECUTABLE"))


@unittest.skipUnless(
    _real_browser_opt_in(),
    "real-browser test needs Playwright + PARATZ_BROWSER_EXECUTABLE set",
)
class TestRealBrowserRender(unittest.TestCase):
    """Ground truth: real Chromium runs the SPA's script; Paratz records its calls."""

    def test_real_chromium_captures_calls_and_holds_back_posts(self):
        import http.server
        import socketserver
        import threading

        from fixtures.spa_app import INDEX

        methods: list[tuple[str, str]] = []
        # Real JS: build a link at run time too, which a static parse cannot see.
        script = APP_JS + (
            "\nconst a = document.createElement('a'); a.href = '/item?id=' + (1 + 1);"
            "document.body.appendChild(a);"
        )

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, ctype, body):
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.end_headers()
                self.wfile.write(body.encode())

            def do_GET(self):
                methods.append(("GET", self.path))
                if self.path == "/static/app.js":
                    return self._send("application/javascript", script)
                if self.path == "/":
                    return self._send("text/html", INDEX)
                return self._send("text/html", "<html><body>ok</body></html>")

            def do_POST(self):
                methods.append(("POST", self.path))
                self._send("application/json", "{}")

        srv = socketserver.TCPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{port}"

        def authorize(url: str) -> bool:
            return url.startswith(base + "/") or url == base

        try:
            from paratz.browser import PlaywrightBrowserProbe

            probe = PlaywrightBrowserProbe()
            cap = probe.render(f"{base}/", None, authorize)
            probe.close()
            if not cap.rendered and ("launch" in cap.detail or "installed" in cap.detail):
                self.skipTest(f"no launchable browser: {cap.detail}")
            self.assertTrue(cap.rendered, cap.detail)
            urls = {r.url: r for r in cap.requests}
            self.assertIn(f"{base}/item?id=1", urls)
            self.assertTrue(urls[f"{base}/item?id=1"].sent)
            search = urls[f"{base}/api/search"]
            self.assertFalse(search.sent)
            self.assertEqual(json.loads(search.body), {"name": "widget"})
            self.assertIn("https://tracker.example.net/beacon", cap.blocked)
            # The run-time-built link and the pushState route are both seen.
            self.assertIn(f"{base}/item?id=2", cap.links)
            self.assertIn(f"{base}/product/1", cap.links)
            # Nothing but GET reached the server.
            self.assertNotIn("POST", {m for m, _ in methods})
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
