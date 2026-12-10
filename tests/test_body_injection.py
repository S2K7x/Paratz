"""v0.4 request-body injection: a discovered POST-form field as a SQLi input.

Through v0.3 exploitation only reached parameters in the query string of a GET.
These tests prove the next v0.4 slice: a parameter discovered as a POST form
field is tested in a form-encoded **request body**, with the same deterministic
boolean-differential oracle and the same no-false-positive guarantee. All
offline against the in-process fixture, whose ``/comment`` endpoint is injectable
only through its POST body.
"""

from __future__ import annotations

import os
import tempfile
import unittest

from fixtures.vulnerable_app import make_app

from paratz.agents.base import AgentContext
from paratz.agents.sqli import InjectionPoint, SqliAgent
from paratz.audit import AuditLog
from paratz.findings import Status
from paratz.http import InProcessHttpClient, RequestSpec, UrllibHttpClient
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


class TestHttpBody(unittest.TestCase):
    """The HTTP client carries a form-encoded body to the target."""

    def test_in_process_client_passes_body_to_app(self):
        seen: dict[str, dict] = {}

        def app(method, path, query, headers, body):
            seen["method"] = method
            seen["body"] = body
            return 200, "ok"

        http = InProcessHttpClient(app)
        http.post(f"{BASE}/comment", data={"body": "hello", "token": "t"})
        self.assertEqual(seen["method"], "POST")
        self.assertEqual(seen["body"], {"body": "hello", "token": "t"})

    def test_urllib_client_encodes_body_and_sets_content_type(self):
        # Build a request without sending it: the real socket is never touched.
        client = UrllibHttpClient(max_requests_per_second=0)
        captured: dict[str, object] = {}

        class _Stub:
            def open(self, req, timeout=None):
                captured["data"] = req.data
                captured["ctype"] = req.headers.get("Content-type")
                captured["method"] = req.get_method()
                raise RuntimeError("stop before the network")

        client._opener = _Stub()
        with self.assertRaises(RuntimeError):
            client.request("POST", f"{BASE}/comment", data={"body": "x y", "n": "1"})
        self.assertEqual(captured["data"], b"body=x+y&n=1")
        self.assertEqual(captured["ctype"], "application/x-www-form-urlencoded")
        self.assertEqual(captured["method"], "POST")


class TestRequestSpec(unittest.TestCase):
    def test_form_spec_places_value_and_siblings_in_body(self):
        seen: dict[str, dict] = {}

        def app(method, path, query, headers, body):
            seen["method"], seen["query"], seen["body"] = method, query, body
            return 200, "ok"

        http = InProcessHttpClient(app)
        spec = RequestSpec.form(f"{BASE}/comment", "body", {"token": "t"})
        spec.send(http, "payload")
        self.assertEqual(seen["method"], "POST")
        self.assertEqual(seen["body"], {"token": "t", "body": "payload"})
        self.assertEqual(seen["query"], {})  # nothing leaks into the query string

    def test_query_spec_keeps_the_v03_shape(self):
        seen: dict[str, object] = {}

        def app(method, path, query, headers, body):
            seen["method"], seen["query"], seen["body"] = method, query, body
            return 200, "ok"

        http = InProcessHttpClient(app)
        RequestSpec.query(f"{BASE}/item", "id").send(http, "1")
        self.assertEqual(seen["method"], "GET")
        self.assertEqual(seen["query"], {"id": "1"})
        self.assertEqual(seen["body"], {})

    def test_describe_is_honest_about_location(self):
        self.assertIn("body: body=p", RequestSpec.form(f"{BASE}/comment", "body").describe("p"))
        self.assertIn("[id=1]", RequestSpec.query(f"{BASE}/item", "id").describe("1"))


class TestBodyValidator(unittest.TestCase):
    def setUp(self):
        self.http = InProcessHttpClient(make_app())
        self.v = SqliValidator()

    def test_proves_injection_in_a_post_body_field(self):
        spec = RequestSpec.form(f"{BASE}/comment", "body")
        r = self.v.validate(self.http, f"{BASE}/comment", "body", "widget", spec=spec)
        self.assertTrue(r.confirmed)
        self.assertIn("string", r.technique)
        # Evidence names the body, not a query string.
        self.assertTrue(any("body:" in e.request for e in r.evidence if e.request))

    def test_body_field_is_not_reachable_via_the_query_string(self):
        # Sending the same parameter in the query (the v0.3 shape) proves nothing
        # here: /comment reads it only from the POST body. This is exactly why
        # the body path is needed.
        r = self.v.validate(self.http, f"{BASE}/comment", "body", "widget")
        self.assertFalse(r.confirmed)


class TestBodyAgentEndToEnd(unittest.TestCase):
    def test_worker_emits_a_form_field_finding(self):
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
            url=f"{BASE}/comment",
            param="body",
            value="widget",
            location="form",
            method="POST",
        )
        findings = SqliAgent().run_point(ctx, point)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertIs(f.status, Status.EXPLOITED)
        self.assertIn("form field 'body'", f.title)
        self.assertIn("request body", f.reproduction)
        self.assertEqual(f.signature, f"sqli:{BASE}/comment:form:body")


if __name__ == "__main__":
    unittest.main()
