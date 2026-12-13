"""v0.4 path-segment reflected XSS: a discovered REST-style id as an XSS input.

Through v0.3 the XSS oracle only reached a value in a query parameter. This
slice proves the next reach: a value carried in a **URL path segment** (the
``1`` in ``/page/1``) — never a named parameter — is proven by the same
in-browser execution oracle, by substituting that one segment with a
marker-only payload. All offline against the in-process XSS fixture and the
deterministic in-process browser probe (no real browser, no network). Proof
stays execution, not reflection, so a path that escapes its segment is negative.
"""

from __future__ import annotations

import os
import tempfile
import unittest

from fixtures.crawl_xss_app import make_app as make_crawl_xss_app
from fixtures.xss_app import make_app

from paratz.agents.base import AgentContext
from paratz.agents.xss import XssAgent, XssPoint
from paratz.audit import AuditLog
from paratz.browser import InProcessBrowserProbe, NoopBrowserProbe
from paratz.coordinator import Coordinator
from paratz.findings import Status
from paratz.http import InProcessHttpClient, RequestSpec
from paratz.llm import StubProvider
from paratz.roe import ImpactLevel, RulesOfEngagement
from paratz.sandbox.noop import NoopSandbox
from paratz.scope import Scope
from paratz.validators.xss import XssValidator

BASE = "http://localhost"


def _roe(impact: str = "moderate") -> RulesOfEngagement:
    return RulesOfEngagement(
        authorized_by="tester@local",
        scope=Scope(allowed_hosts=["localhost"]),
        impact_level=ImpactLevel(impact),
    )


class TestBrowserTargetSpec(unittest.TestCase):
    """``RequestSpec.browser_target`` places the payload for a navigation."""

    def test_query_returns_param_to_merge(self):
        spec = RequestSpec.query(f"{BASE}/echo", "q")
        url, params = spec.browser_target("<p>")
        self.assertEqual(url, f"{BASE}/echo")
        self.assertEqual(params, {"q": "<p>"})

    def test_path_substitutes_the_one_segment(self):
        spec = RequestSpec.path(f"{BASE}/page/1?ref=home", segment_index=2, param="path[2]")
        url, params = spec.browser_target("<script>")
        # Exactly one segment replaced (URL-encoded), query preserved, no merge.
        self.assertEqual(url, f"{BASE}/page/%3Cscript%3E?ref=home")
        self.assertEqual(params, {})

    def test_form_is_not_browser_loadable(self):
        spec = RequestSpec.form(f"{BASE}/comment", "body", {"a": "b"})
        with self.assertRaises(ValueError):
            spec.browser_target("x")


class TestPathXssValidator(unittest.TestCase):
    def setUp(self):
        self.browser = InProcessBrowserProbe(InProcessHttpClient(make_app()))
        self.v = XssValidator()

    def test_proves_xss_in_a_path_segment(self):
        spec = RequestSpec.path(f"{BASE}/page/1", segment_index=2, param="path[2]")
        r = self.v.validate(self.browser, f"{BASE}/page/1", "path[2]", "1", spec=spec)
        self.assertTrue(r.confirmed)
        # Evidence names the path segment, not a query string.
        self.assertTrue(any("path segment" in e.request for e in r.evidence if e.request))

    def test_escaping_path_route_is_negative(self):
        spec = RequestSpec.path(f"{BASE}/safepage/1", segment_index=2, param="path[2]")
        r = self.v.validate(self.browser, f"{BASE}/safepage/1", "path[2]", "1", spec=spec)
        self.assertFalse(r.confirmed)


class TestPathXssAgent(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.browser = InProcessBrowserProbe(InProcessHttpClient(make_app()))

    def _ctx(self, impact: str = "moderate") -> AgentContext:
        return AgentContext(
            roe=_roe(impact),
            provider=StubProvider(""),
            sandbox=NoopSandbox(),
            audit=AuditLog(os.path.join(self._tmp.name, "a.jsonl")),
            http=InProcessHttpClient(make_app()),
            browser=self.browser,
        )

    def _point(self) -> XssPoint:
        return XssPoint(
            url=f"{BASE}/page/1", param="path[2]", value="1", location="path", segment_index=2
        )

    def test_worker_emits_a_path_segment_finding(self):
        findings = XssAgent().run_point(self._ctx(), self._point())
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertIs(f.status, Status.EXPLOITED)
        self.assertEqual(f.cwe, "CWE-79")
        self.assertIn("path segment 2", f.title)
        self.assertIn("path segment 2", f.reproduction)
        self.assertEqual(f.signature, f"xss:{BASE}/page/1:path2")

    def test_impact_off_skips_path_point(self):
        findings = XssAgent().run_point(self._ctx("off"), self._point())
        self.assertEqual(findings, [])

    def test_noop_browser_proves_nothing(self):
        ctx = AgentContext(
            roe=_roe(),
            provider=StubProvider(""),
            sandbox=NoopSandbox(),
            audit=AuditLog(os.path.join(self._tmp.name, "b.jsonl")),
            http=InProcessHttpClient(make_app()),
            browser=NoopBrowserProbe(),
        )
        findings = XssAgent().run_point(ctx, self._point())
        self.assertEqual(findings, [])


class TestPathXssCrawlEndToEnd(unittest.TestCase):
    """The headline property: crawling reaches a path-segment XSS flaw."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _coord(self):
        return Coordinator(
            roe=_roe(),
            audit_path=os.path.join(self.tmp.name, "a.jsonl"),
            provider=StubProvider(""),
            http=InProcessHttpClient(make_crawl_xss_app()),
            browser=InProcessBrowserProbe(InProcessHttpClient(make_crawl_xss_app())),
        )

    def test_scan_proves_xss_behind_a_rest_path_id(self):
        result = self._coord().scan(f"{BASE}/")
        self.assertTrue(result.authorized)
        reportable = [f for f in result.findings if f.is_reportable]
        path_finding = next(
            (f for f in reportable if f.target.endswith("/page/1") and "path segment" in f.title),
            None,
        )
        self.assertIsNotNone(path_finding)
        self.assertIs(path_finding.status, Status.EXPLOITED)
        self.assertEqual(path_finding.cwe, "CWE-79")

    def test_path_and_query_xss_keep_distinct_signatures(self):
        result = self._coord().scan(f"{BASE}/")
        sigs = {f.signature for f in result.findings if f.is_reportable}
        self.assertIn(f"xss:{BASE}/page/1:path2", sigs)
        self.assertIn(f"xss:{BASE}/echo:q", sigs)

    def test_safe_path_route_yields_no_path_finding(self):
        result = self._coord().scan(f"{BASE}/")
        safe = [f for f in result.findings if f.is_reportable and f.target.endswith("/safepage/1")]
        self.assertEqual(safe, [])


if __name__ == "__main__":
    unittest.main()
