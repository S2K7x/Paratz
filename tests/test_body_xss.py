"""v0.4 request-body reflected XSS: a discovered POST-form field as an XSS input.

Until this slice the XSS oracle only reached a value a browser can *navigate*
to (a query parameter or a URL path segment); a POST body was rejected because
a navigation is a GET. This slice proves the next reach: the browser **submits
the form** — the tested field carrying a marker-only payload, the form's other
fields replayed unchanged — and the same execution oracle watches the page the
submission renders. All offline against the in-process XSS fixture and the
deterministic in-process browser probe. Proof stays execution, not reflection,
so the escaping endpoint is negative.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from fixtures.crawl_body_xss_app import make_app as make_crawl_body_xss_app
from fixtures.xss_app import make_app

from paratz.agents.base import AgentContext
from paratz.agents.xss import XssAgent, XssPoint
from paratz.audit import AuditLog
from paratz.browser import InProcessBrowserProbe, NoopBrowserProbe
from paratz.browser.base import BrowserProbe, BrowserResult
from paratz.coordinator import Coordinator
from paratz.findings import Status
from paratz.http import InProcessHttpClient, RequestSpec
from paratz.llm import StubProvider
from paratz.report import to_markdown
from paratz.roe import ImpactLevel, RulesOfEngagement
from paratz.sandbox.noop import NoopSandbox
from paratz.scope import Scope
from paratz.validators.xss import XssValidator

BASE = "http://localhost"
SIBLINGS = {"thread": "7"}


def _roe(impact: str = "moderate") -> RulesOfEngagement:
    return RulesOfEngagement(
        authorized_by="tester@local",
        scope=Scope(allowed_hosts=["localhost"]),
        impact_level=ImpactLevel(impact),
    )


class _LegacyProbe(BrowserProbe):
    """A probe written before ``submit`` existed: only ``execute``."""

    name = "legacy"

    def execute(self, url, params, headers, marker) -> BrowserResult:
        return BrowserResult(executed=True, marker=marker)


class TestRequestSpecBody(unittest.TestCase):
    def test_body_merges_siblings_and_tested_value(self):
        spec = RequestSpec.form(f"{BASE}/comment", "text", SIBLINGS)
        self.assertEqual(spec.body("<p>"), {"thread": "7", "text": "<p>"})
        # The spec's own siblings are not mutated.
        self.assertEqual(spec.siblings, SIBLINGS)


class TestBodyXssValidator(unittest.TestCase):
    def setUp(self):
        self.browser = InProcessBrowserProbe(InProcessHttpClient(make_app()))
        self.v = XssValidator()

    def _validate(self, path: str, siblings=SIBLINGS):
        spec = RequestSpec.form(f"{BASE}{path}", "text", siblings)
        return self.v.validate(self.browser, f"{BASE}{path}", "text", "hello", spec=spec)

    def test_proves_xss_in_a_post_body_field(self):
        r = self._validate("/comment")
        self.assertTrue(r.confirmed)
        self.assertEqual(len(r.evidence), 2)  # first hit + reproduction
        self.assertTrue(all("[body: text=" in e.request for e in r.evidence))

    def test_escaping_endpoint_is_negative(self):
        self.assertFalse(self._validate("/safecomment").confirmed)

    def test_siblings_are_part_of_the_real_submission(self):
        # Without the form's required sibling the endpoint rejects the post, so
        # nothing renders and nothing is proven: the baseline must be the real form.
        self.assertFalse(self._validate("/comment", siblings={}).confirmed)

    def test_a_navigation_cannot_reach_the_post_only_endpoint(self):
        spec = RequestSpec.query(f"{BASE}/comment", "text")
        r = self.v.validate(self.browser, f"{BASE}/comment", "text", "hello", spec=spec)
        self.assertFalse(r.confirmed)

    def test_json_body_is_not_an_xss_point(self):
        spec = RequestSpec.json(f"{BASE}/comment", "text", SIBLINGS)
        with self.assertRaises(ValueError):
            self.v.validate(self.browser, f"{BASE}/comment", "text", "hello", spec=spec)

    def test_probe_without_submit_proves_nothing(self):
        # A probe predating ``submit`` inherits a default that reports
        # non-execution, so it can never yield an unproven body finding.
        spec = RequestSpec.form(f"{BASE}/comment", "text", SIBLINGS)
        r = self.v.validate(_LegacyProbe(), f"{BASE}/comment", "text", "hello", spec=spec)
        self.assertFalse(r.confirmed)

    def test_noop_browser_submit_proves_nothing(self):
        spec = RequestSpec.form(f"{BASE}/comment", "text", SIBLINGS)
        r = self.v.validate(NoopBrowserProbe(), f"{BASE}/comment", "text", "hello", spec=spec)
        self.assertFalse(r.confirmed)


class TestBodyXssAgent(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)

    def _ctx(self, impact: str = "moderate") -> AgentContext:
        return AgentContext(
            roe=_roe(impact),
            provider=StubProvider(""),
            sandbox=NoopSandbox(),
            audit=AuditLog(os.path.join(self._tmp.name, "a.jsonl")),
            http=InProcessHttpClient(make_app()),
            browser=InProcessBrowserProbe(InProcessHttpClient(make_app())),
        )

    def _point(self, path: str = "/comment") -> XssPoint:
        return XssPoint(
            url=f"{BASE}{path}", param="text", value="hello", location="form", siblings=SIBLINGS
        )

    def test_worker_emits_a_body_field_finding(self):
        findings = XssAgent().run_point(self._ctx(), self._point())
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertIs(f.status, Status.EXPLOITED)
        self.assertEqual(f.cwe, "CWE-79")
        self.assertIn("POST body field 'text'", f.title)
        self.assertIn("Submit the POST form", f.reproduction)
        self.assertEqual(f.signature, f"xss:{BASE}/comment:body:text")

    def test_escaping_endpoint_yields_nothing(self):
        self.assertEqual(XssAgent().run_point(self._ctx(), self._point("/safecomment")), [])

    def test_impact_off_skips_body_point(self):
        self.assertEqual(XssAgent().run_point(self._ctx("off"), self._point()), [])


class TestBodyXssCrawlEndToEnd(unittest.TestCase):
    """The headline property: crawling reaches an XSS flaw behind a POST form."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.audit = os.path.join(self.tmp.name, "a.jsonl")

    def _coord(self, impact: str = "moderate"):
        return Coordinator(
            roe=_roe(impact),
            audit_path=self.audit,
            provider=StubProvider(""),
            http=InProcessHttpClient(make_crawl_body_xss_app()),
            browser=InProcessBrowserProbe(InProcessHttpClient(make_crawl_body_xss_app())),
        )

    def _xss(self, result):
        return [f for f in result.findings if f.is_reportable and f.cwe == "CWE-79"]

    def test_scan_proves_xss_behind_a_post_form(self):
        result = self._coord().scan(f"{BASE}/")
        self.assertTrue(result.authorized)
        # Two forms x two fields (the hidden sibling is tested too).
        self.assertEqual(result.xss_body_points_tested, 4)
        xss = self._xss(result)
        self.assertEqual(len(xss), 1)
        f = xss[0]
        self.assertIs(f.status, Status.EXPLOITED)
        self.assertTrue(f.target.endswith("/comment"))
        self.assertEqual(f.signature, f"xss:{BASE}/comment:body:text")

    def test_report_and_audit_break_out_body_points(self):
        result = self._coord().scan(f"{BASE}/")
        self.assertIn("in a POST request-body field", to_markdown(result))
        with open(self.audit, encoding="utf-8") as fh:
            records = [json.loads(line) for line in fh if line.strip()]
        stage = [r for r in records if r.get("event") == "stage" and r.get("name") == "xss"]
        self.assertEqual(stage[0]["body_points"], 4)
        run_end = [r for r in records if r.get("event") == "run_end"]
        self.assertEqual(run_end[0]["xss_body_points"], 4)

    def test_noop_browser_scan_proves_no_body_xss(self):
        coord = Coordinator(
            roe=_roe(),
            audit_path=self.audit,
            provider=StubProvider(""),
            http=InProcessHttpClient(make_crawl_body_xss_app()),
            browser=NoopBrowserProbe(),
        )
        self.assertEqual(self._xss(coord.scan(f"{BASE}/")), [])

    def test_impact_off_sends_no_body_xss(self):
        result = self._coord("off").scan(f"{BASE}/")
        self.assertTrue(result.authorized)
        self.assertEqual(result.xss_body_points_tested, 0)
        self.assertEqual(self._xss(result), [])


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
class TestRealBrowserFormSubmission(unittest.TestCase):
    """The ground-truth path: real Chromium submits the form and the marker fires."""

    def test_real_chromium_submits_post_form(self):
        import html as _html
        import http.server
        import socketserver
        import threading
        import urllib.parse as up

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body):
                self.send_response(code)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body.encode())

            def do_GET(self):
                self._send(405, "<html><body>POST only</body></html>")

            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                form = up.parse_qs(self.rfile.read(n).decode())
                if "thread" not in form:
                    return self._send(400, "<html><body>missing</body></html>")
                text = form.get("text", [""])[0]
                if self.path == "/safe":
                    text = _html.escape(text)
                self._send(200, f"<html><body><p>{text}</p></body></html>")

        srv = socketserver.TCPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            from paratz.browser import PlaywrightBrowserProbe

            probe = PlaywrightBrowserProbe()
            v = XssValidator()
            vuln_url = f"http://127.0.0.1:{port}/comment"
            safe_url = f"http://127.0.0.1:{port}/safe"
            vuln = v.validate(
                probe, vuln_url, "text", "x", spec=RequestSpec.form(vuln_url, "text", SIBLINGS)
            )
            if not vuln.confirmed and ("launch" in vuln.detail or "installed" in vuln.detail):
                probe.close()
                self.skipTest(f"no launchable browser: {vuln.detail}")
            safe = v.validate(
                probe, safe_url, "text", "x", spec=RequestSpec.form(safe_url, "text", SIBLINGS)
            )
            # A navigation (GET) cannot reach the POST-only endpoint.
            nav = v.validate(probe, vuln_url, "text", "x")
            probe.close()
            self.assertTrue(vuln.confirmed)
            self.assertFalse(safe.confirmed)
            self.assertFalse(nav.confirmed)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
