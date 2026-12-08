"""XSS tests. The core set is fully offline against an in-process fixture and a
deterministic in-process browser probe (no real browser, no network). One extra
integration test exercises a REAL headless Chromium, and self-skips when
Playwright or a browser binary is unavailable (so CI stays stdlib-only).
"""

from __future__ import annotations

import os
import tempfile
import unittest

from fixtures.xss_app import make_app

from paratz.agents.base import AgentContext
from paratz.agents.xss import XssAgent, XssPoint, _parse_context_names
from paratz.audit import AuditLog
from paratz.browser import InProcessBrowserProbe, NoopBrowserProbe
from paratz.coordinator import Coordinator
from paratz.findings import Status
from paratz.http import InProcessHttpClient
from paratz.llm import Role, RoutingProvider, StubProvider
from paratz.roe import ImpactLevel, RulesOfEngagement
from paratz.sandbox.noop import NoopSandbox
from paratz.scope import Scope
from paratz.validators.xss import CATALOG, MARK, XssValidator, context_by_name


def _roe(impact: str = "moderate") -> RulesOfEngagement:
    return RulesOfEngagement(
        authorized_by="tester@local",
        scope=Scope(allowed_hosts=["localhost"]),
        impact_level=ImpactLevel(impact),
    )


def _ctx(provider, browser, audit_dir) -> AgentContext:
    return AgentContext(
        roe=_roe(),
        provider=provider,
        sandbox=NoopSandbox(),
        audit=AuditLog(os.path.join(audit_dir, "audit.jsonl")),
        http=InProcessHttpClient(make_app()),
        browser=browser,
    )


class TestXssValidator(unittest.TestCase):
    def setUp(self):
        self.browser = InProcessBrowserProbe(InProcessHttpClient(make_app()))
        self.v = XssValidator()

    def test_confirms_html_body_context(self):
        r = self.v.validate(self.browser, "http://localhost/echo", "q", "x")
        self.assertTrue(r.confirmed)
        self.assertIn("html-text", r.technique)
        self.assertEqual(self.v.cwe, "CWE-79")

    def test_confirms_attribute_breakout(self):
        r = self.v.validate(
            self.browser,
            "http://localhost/attr",
            "q",
            "x",
            contexts=[context_by_name("attr-break-dq")],
        )
        self.assertTrue(r.confirmed)

    def test_rejects_escaped_endpoint(self):
        r = self.v.validate(self.browser, "http://localhost/safe", "q", "x")
        self.assertFalse(r.confirmed)

    def test_rejects_static_page(self):
        r = self.v.validate(self.browser, "http://localhost/static", "q", "x")
        self.assertFalse(r.confirmed)

    def test_proof_is_execution_not_reflection(self):
        # /safe reflects the value (escaped) but it never executes -> not flagged.
        r = self.v.validate(self.browser, "http://localhost/safe", "q", "x")
        self.assertFalse(r.confirmed)

    def test_payloads_only_call_the_marker(self):
        for name, template in CATALOG.items():
            payload = template.replace(MARK, "NONCE")
            self.assertIn("__paratz_mark", payload, name)
            for bad in ("fetch(", "document.cookie", "XMLHttpRequest", "localStorage"):
                self.assertNotIn(bad, payload, name)


class TestXssAgentModelGuided(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name
        self.browser = InProcessBrowserProbe(InProcessHttpClient(make_app()))

    def tearDown(self):
        self._tmp.cleanup()

    def test_offline_stub_still_proves_via_defaults(self):
        ctx = _ctx(StubProvider(""), self.browser, self.dir)
        findings = XssAgent().run_point(ctx, XssPoint("http://localhost/echo", "q", "x"))
        self.assertEqual(len(findings), 1)
        self.assertIs(findings[0].status, Status.EXPLOITED)

    def test_request_uses_xss_role(self):
        provider = StubProvider(canned="[]")
        ctx = _ctx(provider, self.browser, self.dir)
        XssAgent().run_point(ctx, XssPoint("http://localhost/echo", "q", "x"))
        self.assertEqual([r for r, _ in provider.calls], [Role.worker("xss")])

    def test_model_added_context_proves_attribute(self):
        # The attribute endpoint needs a breakout context the defaults include,
        # but drive it via a model-only selection to prove the wiring.
        reply = '["attr-break-dq"]'
        provider = RoutingProvider(
            default=StubProvider(""), roles={Role.worker("xss"): StubProvider(canned=reply)}
        )
        ctx = _ctx(provider, self.browser, self.dir)
        findings = XssAgent().run_point(ctx, XssPoint("http://localhost/attr", "q", "x"))
        self.assertEqual(len(findings), 1)

    def test_unknown_context_names_are_ignored(self):
        agent = XssAgent()
        ctx = _ctx(StubProvider('["not-a-context", "img-onerror", "DROP"]'), self.browser, self.dir)
        extra = agent._model_contexts(ctx, XssPoint("http://localhost/echo", "q", "x"))
        self.assertEqual([c.name for c in extra], ["img-onerror"])

    def test_noop_browser_never_proves(self):
        ctx = _ctx(StubProvider(""), NoopBrowserProbe(), self.dir)
        findings = XssAgent().run_point(ctx, XssPoint("http://localhost/echo", "q", "x"))
        self.assertEqual(findings, [])

    def test_impact_off_skips(self):
        ctx = AgentContext(
            roe=_roe("off"),
            provider=StubProvider(""),
            sandbox=NoopSandbox(),
            audit=AuditLog(os.path.join(self.dir, "a.jsonl")),
            http=InProcessHttpClient(make_app()),
            browser=self.browser,
        )
        findings = XssAgent().run_point(ctx, XssPoint("http://localhost/echo", "q", "x"))
        self.assertEqual(findings, [])


class TestParseContextNames(unittest.TestCase):
    def test_bare_and_fenced(self):
        self.assertEqual(_parse_context_names('["html-text"]'), ["html-text"])
        self.assertEqual(_parse_context_names('```json\n["img-onerror"]\n```'), ["img-onerror"])

    def test_garbage(self):
        self.assertEqual(_parse_context_names("nope"), [])
        self.assertEqual(_parse_context_names(""), [])


class TestCoordinatorXssEndToEnd(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.audit = os.path.join(self._tmp.name, "audit.jsonl")

    def tearDown(self):
        self._tmp.cleanup()

    def _coord(self, browser):
        return Coordinator(
            roe=_roe(),
            audit_path=self.audit,
            provider=StubProvider(""),
            http=InProcessHttpClient(make_app()),
            browser=browser,
        )

    def test_vulnerable_target_yields_proven_xss(self):
        result = self._coord(InProcessBrowserProbe(InProcessHttpClient(make_app()))).scan(
            "http://localhost/echo?q=hi"
        )
        self.assertEqual(result.xss_points_tested, 1)
        reportable = [f for f in result.findings if f.is_reportable]
        self.assertEqual(len(reportable), 1)
        self.assertEqual(reportable[0].cwe, "CWE-79")

    def test_safe_target_yields_no_findings(self):
        result = self._coord(InProcessBrowserProbe(InProcessHttpClient(make_app()))).scan(
            "http://localhost/safe?q=hi"
        )
        self.assertEqual([f for f in result.findings if f.is_reportable], [])

    def test_default_noop_browser_proves_nothing(self):
        result = self._coord(NoopBrowserProbe()).scan("http://localhost/echo?q=hi")
        self.assertEqual(result.xss_points_tested, 1)
        self.assertEqual([f for f in result.findings if f.is_reportable], [])


def _playwright_available() -> bool:
    # Explicit opt-in: requires Playwright installed AND a browser binary named
    # via PARATZ_BROWSER_EXECUTABLE. Keeps the default suite stdlib-only/offline.
    try:
        import playwright.sync_api  # noqa: F401
    except ImportError:
        return False
    return bool(os.environ.get("PARATZ_BROWSER_EXECUTABLE"))


@unittest.skipUnless(
    _playwright_available(),
    "real-browser test needs Playwright + PARATZ_BROWSER_EXECUTABLE set",
)
class TestRealBrowserExecution(unittest.TestCase):
    """Proves the ground-truth path in a real headless Chromium."""

    def test_real_chromium_fires_on_vulnerable_and_not_on_escaped(self):
        import http.server
        import socketserver
        import threading
        import urllib.parse as up

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                import html as _html

                qs = up.urlparse(self.path)
                q = up.parse_qs(qs.query).get("q", [""])[0]
                body = (
                    f"<html><body>{_html.escape(q)}</body></html>"
                    if qs.path == "/safe"
                    else f"<html><body><h1>{q}</h1></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body.encode())

        srv = socketserver.TCPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            from paratz.browser import PlaywrightBrowserProbe

            probe = PlaywrightBrowserProbe()
            # Availability check: if no browser can launch, skip rather than fail.
            warmup = probe.execute(
                f"http://127.0.0.1:{port}/echo",
                {"q": "<script>window.__paratz_mark('warm')</script>"},
                {},
                "warm",
            )
            if not warmup.executed and ("launch" in warmup.detail or "installed" in warmup.detail):
                probe.close()
                self.skipTest(f"no launchable browser: {warmup.detail}")

            v = XssValidator()
            vuln = v.validate(probe, f"http://127.0.0.1:{port}/echo", "q", "x")
            safe = v.validate(probe, f"http://127.0.0.1:{port}/safe", "q", "x")
            probe.close()
            self.assertTrue(vuln.confirmed)
            self.assertFalse(safe.confirmed)
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main()
