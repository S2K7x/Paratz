"""v0.4 path-segment injection: a discovered REST-style id as a SQLi input.

Through v0.3 exploitation only reached parameters in the query string, and the
first v0.4 slices added the request body. These tests prove the next slice: an
identifier that lives in a **URL path segment** (the ``1`` in ``/product/1``) —
never a named parameter — is tested by substituting that one segment, with the
same deterministic boolean-differential oracle and the same no-false-positive
guarantee. All offline against the in-process fixture, whose ``/product/<id>``
endpoint is injectable only through its path segment.
"""

from __future__ import annotations

import os
import tempfile
import unittest

from fixtures.crawl_app import make_app as make_crawl_app
from fixtures.vulnerable_app import make_app

from paratz.agents.base import AgentContext
from paratz.agents.sqli import InjectionPoint, SqliAgent
from paratz.audit import AuditLog
from paratz.coordinator import Coordinator
from paratz.findings import Status
from paratz.http import InProcessHttpClient, RequestSpec
from paratz.llm.stub import StubProvider
from paratz.roe import RulesOfEngagement
from paratz.sandbox.noop import NoopSandbox
from paratz.validators.sqli import SqliValidator

BASE = "http://localhost"


def _roe(impact_level: str = "moderate") -> RulesOfEngagement:
    return RulesOfEngagement.from_dict(
        {
            "authorized_by": "test-suite",
            "scope": {"allowed_hosts": ["localhost"]},
            "impact_level": impact_level,
        }
    )


class TestPathRequestSpec(unittest.TestCase):
    """A path spec substitutes exactly one segment and nothing else."""

    def test_path_spec_replaces_the_target_segment_only(self):
        seen: dict[str, object] = {}

        def app(method, path, query, headers, body):
            seen["method"], seen["path"], seen["query"] = method, path, query
            return 200, "ok"

        http = InProcessHttpClient(app)
        spec = RequestSpec.path(f"{BASE}/product/1?ref=home", segment_index=2, param="path[2]")
        spec.send(http, "42")
        self.assertEqual(seen["method"], "GET")
        self.assertEqual(seen["path"], "/product/42")  # segment replaced
        self.assertEqual(seen["query"], {"ref": "home"})  # query preserved

    def test_probe_special_chars_stay_inside_one_segment(self):
        # A payload with a space and operators must not spill into the path
        # structure (no extra "/") or into the query string.
        seen: dict[str, object] = {}

        def app(method, path, query, headers, body):
            seen["path"], seen["query"] = path, query
            return 200, "ok"

        http = InProcessHttpClient(app)
        spec = RequestSpec.path(f"{BASE}/product/1", segment_index=2, param="path[2]")
        spec.send(http, "1 AND 1=1")
        self.assertEqual(seen["path"], "/product/1%20AND%201%3D1")
        self.assertEqual(seen["query"], {})

    def test_describe_names_the_path_segment(self):
        d = RequestSpec.path(f"{BASE}/product/1", segment_index=2, param="path[2]").describe("1")
        self.assertIn("path segment 2", d)


class TestPathValidator(unittest.TestCase):
    def setUp(self):
        self.http = InProcessHttpClient(make_app())
        self.v = SqliValidator()

    def test_proves_injection_in_a_path_segment(self):
        spec = RequestSpec.path(f"{BASE}/product/1", segment_index=2, param="path[2]")
        r = self.v.validate(self.http, f"{BASE}/product/1", "path[2]", "1", spec=spec)
        self.assertTrue(r.confirmed)
        self.assertIn("numeric", r.technique)
        # Evidence names the path segment, not a query string.
        self.assertTrue(any("path segment" in e.request for e in r.evidence if e.request))

    def test_safe_route_word_is_not_injectable(self):
        # Substituting the static "product" route word proves nothing: the
        # oracle stays negative (defence against a false positive on a word).
        spec = RequestSpec.path(f"{BASE}/product/1", segment_index=1, param="path[1]")
        r = self.v.validate(self.http, f"{BASE}/product/1", "path[1]", "product", spec=spec)
        self.assertFalse(r.confirmed)


class TestPathAgentEndToEnd(unittest.TestCase):
    def test_worker_emits_a_path_segment_finding(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ctx = AgentContext(
            roe=_roe(),
            provider=StubProvider(),
            sandbox=NoopSandbox(),
            audit=AuditLog(os.path.join(tmp.name, "a.jsonl")),
            http=InProcessHttpClient(make_app()),
        )
        point = InjectionPoint(
            url=f"{BASE}/product/1",
            param="path[2]",
            value="1",
            location="path",
            method="GET",
            segment_index=2,
        )
        findings = SqliAgent().run_point(ctx, point)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertIs(f.status, Status.EXPLOITED)
        self.assertIn("path segment 'path[2]'", f.title)
        self.assertIn("path segment 2", f.reproduction)
        self.assertEqual(f.signature, f"sqli:{BASE}/product/1:path2")


class TestPathCrawlEndToEnd(unittest.TestCase):
    """The headline property: crawling reaches a path-segment vuln."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_scan_proves_sqli_behind_a_rest_path_id(self):
        coord = Coordinator(
            roe=_roe(),
            audit_path=os.path.join(self.tmp.name, "a.jsonl"),
            http=InProcessHttpClient(make_crawl_app()),
        )
        result = coord.scan(f"{BASE}/")
        self.assertTrue(result.authorized)
        self.assertEqual(result.path_points_tested, 1)
        reportable = [f for f in result.findings if f.is_reportable]
        path_finding = next(
            (
                f
                for f in reportable
                if f.target.endswith("/product/1") and "path segment" in f.title
            ),
            None,
        )
        self.assertIsNotNone(path_finding)
        self.assertIs(path_finding.status, Status.EXPLOITED)
        self.assertEqual(path_finding.cwe, "CWE-89")

    def test_path_point_is_distinct_from_a_query_finding(self):
        # A path finding and a query finding on sibling endpoints keep distinct
        # signatures, so dedup never collapses two real flaws into one.
        coord = Coordinator(
            roe=_roe(),
            audit_path=os.path.join(self.tmp.name, "b.jsonl"),
            http=InProcessHttpClient(make_crawl_app()),
        )
        result = coord.scan(f"{BASE}/")
        sigs = {f.signature for f in result.findings if f.is_reportable}
        self.assertIn(f"sqli:{BASE}/product/1:path2", sigs)
        self.assertIn(f"sqli:{BASE}/item:id", sigs)


if __name__ == "__main__":
    unittest.main()
