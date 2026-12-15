"""v0.4 JSON request bodies: a discovered JSON-form field as a SQLi input.

The form-body slice reached a POST field sent ``application/x-www-form-urlencoded``.
An API behind a single-page app accepts only an ``application/json`` body, so a
form-encoded probe never reaches it. These tests prove the next v0.4 slice: a
field of a discovered POST form declaring ``enctype="application/json"`` is
tested inside a JSON object body, with the same deterministic boolean-
differential oracle and the same no-false-positive guarantee. All offline,
against in-process fixtures.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from fixtures.crawl_json_app import make_app as make_crawl_json_app
from fixtures.vulnerable_app import make_app

from paratz.agents.base import AgentContext
from paratz.agents.sqli import InjectionPoint, SqliAgent
from paratz.audit import AuditLog
from paratz.coordinator import Coordinator
from paratz.discovery import Crawler, CrawlResult, DiscoveredForm
from paratz.findings import Status
from paratz.http import InProcessHttpClient, RequestSpec, UrllibHttpClient
from paratz.llm.stub import StubProvider
from paratz.report import to_markdown
from paratz.roe import RulesOfEngagement
from paratz.sandbox.noop import NoopSandbox
from paratz.scope import Scope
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


class TestHttpJsonBody(unittest.TestCase):
    def test_in_process_client_passes_json_and_content_type(self):
        seen: dict[str, object] = {}

        def app(method, path, query, headers, body):
            seen.update(method=method, headers=headers, body=body, query=query)
            return 200, "ok"

        InProcessHttpClient(app).request(
            "POST", f"{BASE}/api/search", json_body={"name": "x", "page": "1"}
        )
        self.assertEqual(seen["method"], "POST")
        self.assertEqual(seen["body"], {"name": "x", "page": "1"})
        self.assertEqual(seen["headers"]["Content-Type"], "application/json")
        self.assertEqual(seen["query"], {})

    def test_urllib_client_encodes_json_and_sets_content_type(self):
        client = UrllibHttpClient(max_requests_per_second=0)
        captured: dict[str, object] = {}

        class _Stub:
            def open(self, req, timeout=None):
                captured["data"] = req.data
                captured["ctype"] = req.headers.get("Content-type")
                captured["tag"] = req.headers.get("X-paratz-scan")
                raise RuntimeError("stop before the network")

        client._opener = _Stub()
        with self.assertRaises(RuntimeError):
            client.request(
                "POST",
                f"{BASE}/api/search",
                headers={"Content-Type": "text/plain"},
                json_body={"name": "a'b"},
            )
        self.assertEqual(json.loads(captured["data"]), {"name": "a'b"})
        # A caller header cannot mislabel a JSON body, and the tag stays.
        self.assertEqual(captured["ctype"], "application/json")
        self.assertEqual(captured["tag"], "1")


class TestJsonRequestSpec(unittest.TestCase):
    def test_json_spec_places_value_and_siblings_in_json_body(self):
        seen: dict[str, object] = {}

        def app(method, path, query, headers, body):
            seen.update(method=method, body=body, headers=headers)
            return 200, "ok"

        spec = RequestSpec.json(f"{BASE}/api/search", "name", {"page": "1"})
        spec.send(InProcessHttpClient(app), "payload")
        self.assertEqual(seen["method"], "POST")
        self.assertEqual(seen["body"], {"page": "1", "name": "payload"})
        self.assertEqual(seen["headers"]["Content-Type"], "application/json")

    def test_describe_names_the_json_body(self):
        text = RequestSpec.json(f"{BASE}/api/search", "name").describe("p")
        self.assertIn('json body: {"name": "p"}', text)

    def test_json_body_is_not_loadable_in_a_browser(self):
        with self.assertRaises(ValueError):
            RequestSpec.json(f"{BASE}/api/search", "name").browser_target("x")


class TestJsonDiscovery(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.audit = AuditLog(os.path.join(self.tmp.name, "a.jsonl"))
        self.scope = Scope(allowed_hosts=["localhost"])

    def test_crawler_records_json_enctype_case_insensitively(self):
        r = Crawler(
            http=InProcessHttpClient(make_crawl_json_app()),
            authorize=self.scope.is_authorized,
            audit=self.audit,
        ).crawl([f"{BASE}/"])
        self.assertEqual(len(r.forms), 2)
        self.assertTrue(all(f.is_json for f in r.forms))
        actions = sorted(a for a, *_ in r.json_input_points())
        self.assertEqual(actions, [f"{BASE}/api/lookup", f"{BASE}/api/search"])
        # A JSON form is not also offered as a form-encoded body point.
        self.assertEqual(r.body_input_points(), [])

    def test_json_and_form_points_are_split_by_enctype(self):
        r = CrawlResult(
            forms=[
                DiscoveredForm(f"{BASE}/a", "POST", {"x": "1", "y": "2"}, "application/json"),
                DiscoveredForm(f"{BASE}/b", "POST", {"z": "3"}),
                # A GET form with a JSON enctype is still a query form.
                DiscoveredForm(f"{BASE}/c", "GET", {"q": "4"}, "application/json"),
            ]
        )
        self.assertEqual(
            r.json_input_points(),
            [(f"{BASE}/a", "x", "1", {"y": "2"}), (f"{BASE}/a", "y", "2", {"x": "1"})],
        )
        self.assertEqual(r.body_input_points(), [(f"{BASE}/b", "z", "3", {})])
        self.assertEqual([p for _, p, _ in r.input_points()], ["q"])


class TestJsonValidator(unittest.TestCase):
    def setUp(self):
        self.http = InProcessHttpClient(make_app())
        self.v = SqliValidator()

    def test_proves_injection_in_a_json_body_field(self):
        spec = RequestSpec.json(f"{BASE}/api/search", "name")
        r = self.v.validate(self.http, f"{BASE}/api/search", "name", "widget", spec=spec)
        self.assertTrue(r.confirmed)
        self.assertTrue(any("json body:" in e.request for e in r.evidence if e.request))

    def test_parameterized_json_endpoint_stays_negative(self):
        spec = RequestSpec.json(f"{BASE}/api/lookup", "name")
        r = self.v.validate(self.http, f"{BASE}/api/lookup", "name", "gadget", spec=spec)
        self.assertFalse(r.confirmed)

    def test_json_field_is_not_reachable_form_encoded_or_via_query(self):
        # The API answers 415 to anything but a JSON body: neither the v0.3
        # query shape nor a form-encoded body can prove it. This is exactly
        # why the JSON transport is needed.
        form = RequestSpec.form(f"{BASE}/api/search", "name")
        self.assertFalse(
            self.v.validate(self.http, f"{BASE}/api/search", "name", "widget", spec=form).confirmed
        )
        self.assertFalse(
            self.v.validate(self.http, f"{BASE}/api/search", "name", "widget").confirmed
        )


class TestJsonAgent(unittest.TestCase):
    def test_worker_emits_a_json_field_finding(self):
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
            url=f"{BASE}/api/search",
            param="name",
            value="widget",
            location="json",
            method="POST",
        )
        findings = SqliAgent().run_point(ctx, point)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertIs(f.status, Status.EXPLOITED)
        self.assertIn("JSON body field 'name'", f.title)
        self.assertIn("JSON request body", f.reproduction)
        # Distinct from a form-body or query finding on the same URL.
        self.assertEqual(f.signature, f"sqli:{BASE}/api/search:json:name")


class TestCoordinatorJsonEndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.audit = os.path.join(self.tmp.name, "audit.jsonl")

    def _coord(self, impact_level: str = "moderate") -> Coordinator:
        return Coordinator(
            roe=_roe(impact_level),
            audit_path=self.audit,
            http=InProcessHttpClient(make_crawl_json_app()),
        )

    def test_scan_from_index_crawls_to_json_api_and_proves_sqli(self):
        result = self._coord().scan(f"{BASE}/")
        self.assertTrue(result.authorized)
        self.assertEqual(result.json_points_tested, 2)
        reportable = [f for f in result.findings if f.is_reportable]
        # Only /api/search is vulnerable; the parameterized /api/lookup is not.
        self.assertEqual(len(reportable), 1)
        f = reportable[0]
        self.assertIs(f.status, Status.EXPLOITED)
        self.assertEqual(f.cwe, "CWE-89")
        self.assertEqual(f.target, f"{BASE}/api/search")
        self.assertIn("2 in a JSON request body", to_markdown(result))
        with open(self.audit) as fh:
            events = [json.loads(line) for line in fh]
        end = [e for e in events if e.get("event") == "run_end"][-1]
        self.assertEqual(end["json_points"], 2)

    def test_impact_off_sends_no_json_probes(self):
        result = self._coord("off").scan(f"{BASE}/")
        self.assertTrue(result.authorized)
        self.assertEqual(result.json_points_tested, 0)
        self.assertEqual([f for f in result.findings if f.is_reportable], [])


if __name__ == "__main__":
    unittest.main()
