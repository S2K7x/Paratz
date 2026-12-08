"""End-to-end SQL-injection tests, fully offline against an in-process fixture.

These prove the v0.2 promise: a deterministic validator that confirms a real
SQL injection, refuses a safe endpoint and a static page (no false positives),
and a coordinator that only ever emits a proven (EXPLOITED) finding.
"""

from __future__ import annotations

import os
import tempfile
import unittest

from fixtures.vulnerable_app import make_app

from paratz.agents.sqli import InjectionPoint, SqliAgent
from paratz.coordinator import Coordinator, injection_points
from paratz.findings import Status
from paratz.http import InProcessHttpClient
from paratz.roe import RulesOfEngagement
from paratz.validators.sqli import SqliValidator


def make_roe(impact_level: str = "moderate") -> RulesOfEngagement:
    return RulesOfEngagement.from_dict(
        {
            "authorized_by": "test-suite",
            "scope": {"allowed_hosts": ["localhost"]},
            "impact_level": impact_level,
        }
    )


class TestSqliValidator(unittest.TestCase):
    def setUp(self):
        self.http = InProcessHttpClient(make_app())
        self.v = SqliValidator()

    def test_confirms_numeric_context(self):
        r = self.v.validate(self.http, "http://localhost/item", "id", "1")
        self.assertTrue(r.confirmed)
        self.assertIn("numeric", r.technique)
        self.assertTrue(r.evidence)

    def test_confirms_string_context(self):
        r = self.v.validate(self.http, "http://localhost/search", "name", "widget")
        self.assertTrue(r.confirmed)
        self.assertIn("string", r.technique)

    def test_rejects_safe_parameterized_endpoint(self):
        r = self.v.validate(self.http, "http://localhost/safe", "id", "1")
        self.assertFalse(r.confirmed)

    def test_rejects_static_page(self):
        r = self.v.validate(self.http, "http://localhost/static", "q", "anything")
        self.assertFalse(r.confirmed)


class TestInjectionPoints(unittest.TestCase):
    def test_derives_points_from_query_string(self):
        pts = injection_points("http://localhost/item?id=1&sort=name")
        self.assertEqual(len(pts), 2)
        # Each point keeps the page's other parameters (only the tested one is
        # removed; the client merges the payload back in).
        self.assertEqual(pts[0], InjectionPoint("http://localhost/item?sort=name", "id", "1"))
        self.assertEqual(pts[1], InjectionPoint("http://localhost/item?id=1", "sort", "name"))

    def test_no_params_means_no_points(self):
        self.assertEqual(injection_points("http://localhost/item"), [])


class TestCoordinatorEndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.audit = os.path.join(self.tmp.name, "audit.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def _coord(self, impact_level: str = "moderate") -> Coordinator:
        return Coordinator(
            roe=make_roe(impact_level),
            audit_path=self.audit,
            http=InProcessHttpClient(make_app()),
        )

    def test_vulnerable_target_yields_one_proven_finding(self):
        result = self._coord().scan("http://localhost/item?id=1")
        self.assertTrue(result.authorized)
        self.assertEqual(result.injection_points_tested, 1)
        reportable = [f for f in result.findings if f.is_reportable]
        self.assertEqual(len(reportable), 1)
        f = reportable[0]
        self.assertIs(f.status, Status.EXPLOITED)
        self.assertEqual(f.cwe, "CWE-89")
        self.assertEqual(result.highest_severity, "high")

    def test_safe_target_yields_no_findings(self):
        result = self._coord().scan("http://localhost/safe?id=1")
        self.assertTrue(result.authorized)
        self.assertEqual(result.injection_points_tested, 1)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.highest_severity, "none")

    def test_impact_off_performs_no_exploitation(self):
        result = self._coord(impact_level="off").scan("http://localhost/item?id=1")
        self.assertTrue(result.authorized)
        self.assertEqual(result.findings, [])

    def test_out_of_scope_target_is_refused_and_untested(self):
        result = self._coord().scan("http://evil.example/item?id=1")
        self.assertFalse(result.authorized)
        self.assertEqual(result.injection_points_tested, 0)
        self.assertEqual(result.findings, [])

    def test_consensus_runs_keep_proven_finding_and_record_occurrences(self):
        # consensus_runs=3 against the deterministic fixture: unanimous agreement,
        # so the finding survives with occurrences==3 and full confidence. One
        # injection point -> one deduped finding (distinct signature).
        roe = RulesOfEngagement.from_dict(
            {
                "authorized_by": "test-suite",
                "scope": {"allowed_hosts": ["localhost"]},
                "consensus_runs": 3,
            }
        )
        coord = Coordinator(roe=roe, audit_path=self.audit, http=InProcessHttpClient(make_app()))
        result = coord.scan("http://localhost/item?id=1")
        reportable = [f for f in result.findings if f.is_reportable]
        self.assertEqual(len(reportable), 1)
        self.assertEqual(reportable[0].occurrences, 3)
        self.assertAlmostEqual(reportable[0].confidence, 1.0)


class TestSqliAgentGuards(unittest.TestCase):
    def test_run_point_requires_http_client(self):
        from paratz.agents.base import AgentContext
        from paratz.audit import AuditLog
        from paratz.llm.stub import StubProvider
        from paratz.sandbox.noop import NoopSandbox

        tmp = tempfile.TemporaryDirectory()
        try:
            ctx = AgentContext(
                roe=make_roe(),
                provider=StubProvider(),
                sandbox=NoopSandbox(),
                audit=AuditLog(os.path.join(tmp.name, "a.jsonl")),
                http=None,
            )
            with self.assertRaises(ValueError):
                SqliAgent().run_point(ctx, InjectionPoint("http://localhost/item", "id", "1"))
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
