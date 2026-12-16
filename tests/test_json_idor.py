"""v0.4 JSON-body IDOR: a field of a discovered JSON form as an authorization test.

The v0.4 body slice let the IDOR oracle reach an object reference in a
form-encoded POST body. These tests prove the next slice: a reference that lives
in one field of an **application/json request body** (``{"record": "2"}``) —
an API that answers 415 to a query string or a form-encoded body — is tested by
substituting that one JSON field with each account's own object id, using the
same deterministic cross-account differential and the same no-false-positive
guarantees (an ownership-enforcing endpoint stays negative).

Everything runs offline against in-process fixtures. ``/api/profile-fetch`` is a
JSON IDOR; ``/api/account-fetch`` enforces ownership and must never be flagged. A
scan that starts at ``/`` reaches the flaw only by crawling to the JSON-encoded
form and then sending account-owned ids in that JSON field.
"""

from __future__ import annotations

import os
import tempfile
import unittest

from fixtures.crawl_json_idor_app import make_app as make_crawl_json_idor_app
from fixtures.idor_app import make_app

from paratz.agents.idor import IdorAgent, IdorProbe
from paratz.agents.sqli import InjectionPoint
from paratz.coordinator import Coordinator, json_idor_probes
from paratz.findings import Status
from paratz.http import InProcessHttpClient, RequestSpec
from paratz.roe import Account, RulesOfEngagement
from paratz.validators.idor import IdorValidator

ALICE = {"X-Session": "alice-sid"}  # owns record id=1
BOB = {"X-Session": "bob-sid"}  # owns record id=2
BASE = "http://localhost"


def make_roe(impact_level: str = "moderate", with_accounts: bool = True) -> RulesOfEngagement:
    data: dict = {
        "authorized_by": "test-suite",
        "scope": {"allowed_hosts": ["localhost"]},
        "impact_level": impact_level,
    }
    if with_accounts:
        data["accounts"] = [
            {"name": "alice", "headers": ALICE, "owned_object_ids": ["1"]},
            {"name": "bob", "headers": BOB, "owned_object_ids": ["2"]},
        ]
    return RulesOfEngagement.from_dict(data)


class TestJsonIdorValidator(unittest.TestCase):
    def setUp(self):
        self.http = InProcessHttpClient(make_app())
        self.v = IdorValidator()

    def _spec(self, url: str) -> RequestSpec:
        return RequestSpec.json(url, param="record", siblings={})

    def test_confirms_json_idor(self):
        r = self.v.validate(
            self.http,
            f"{BASE}/api/profile-fetch",
            "record",
            attacker_headers=ALICE,
            attacker_value="1",
            victim_headers=BOB,
            victim_value="2",
            spec=self._spec(f"{BASE}/api/profile-fetch"),
        )
        self.assertTrue(r.confirmed)
        self.assertIn("cross-account", r.technique)
        # The evidence must reproduce the request as a JSON body, not a query.
        self.assertTrue(any('[json body: {"record": "2"}]' in e.request for e in r.evidence))

    def test_query_and_form_requests_cannot_reach_the_json_endpoint(self):
        # The endpoint only accepts JSON, so the same id in a query or a
        # form-encoded body proves nothing: only the JSON transport reaches it.
        url = f"{BASE}/api/profile-fetch"
        for spec in (RequestSpec.query(url, "record"), RequestSpec.form(url, "record", {})):
            r = self.v.validate(
                self.http,
                url,
                "record",
                attacker_headers=ALICE,
                attacker_value="1",
                victim_headers=BOB,
                victim_value="2",
                spec=spec,
            )
            self.assertFalse(r.confirmed, spec.location)

    def test_rejects_ownership_enforcing_json_endpoint(self):
        r = self.v.validate(
            self.http,
            f"{BASE}/api/account-fetch",
            "record",
            attacker_headers=ALICE,
            attacker_value="1",
            victim_headers=BOB,
            victim_value="2",
            spec=self._spec(f"{BASE}/api/account-fetch"),
        )
        self.assertFalse(r.confirmed)


class TestJsonIdorProbes(unittest.TestCase):
    def test_builds_ordered_pairs_from_json_points(self):
        accounts = [Account("alice", ALICE, ["1"]), Account("bob", BOB, ["2"])]
        point = InjectionPoint(
            url=f"{BASE}/api/profile-fetch",
            param="record",
            value="1",
            location="json",
            method="POST",
            siblings={"token": "abc"},
        )
        probes = json_idor_probes([point], accounts)
        self.assertEqual(len(probes), 2)
        self.assertTrue(all(p.location == "json" for p in probes))
        self.assertTrue(all(p.siblings == {"token": "abc"} for p in probes))
        directions = {(p.attacker.name, p.victim.name, p.victim_value) for p in probes}
        self.assertEqual(directions, {("alice", "bob", "2"), ("bob", "alice", "1")})

    def test_needs_two_accounts(self):
        point = InjectionPoint(
            url=f"{BASE}/api/profile-fetch",
            param="record",
            value="1",
            location="json",
            method="POST",
        )
        self.assertEqual(json_idor_probes([point], []), [])
        # Form-encoded points are not JSON points.
        form_point = InjectionPoint(
            url=f"{BASE}/api/profile-fetch", param="record", value="1", location="form"
        )
        accounts = [Account("alice", ALICE, ["1"]), Account("bob", BOB, ["2"])]
        self.assertEqual(json_idor_probes([form_point], accounts), [])
        self.assertEqual(json_idor_probes([point], [Account("alice", ALICE, ["1"])]), [])


class TestJsonIdorAgent(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        from paratz.agents.base import AgentContext
        from paratz.audit import AuditLog
        from paratz.llm.stub import StubProvider
        from paratz.sandbox.noop import NoopSandbox

        self.ctx = AgentContext(
            roe=make_roe(),
            provider=StubProvider(),
            sandbox=NoopSandbox(),
            audit=AuditLog(os.path.join(self.tmp.name, "a.jsonl")),
            http=InProcessHttpClient(make_app()),
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_proven_finding_names_the_json_field(self):
        probe = IdorProbe(
            url=f"{BASE}/api/profile-fetch",
            param="record",
            attacker=Account("alice", ALICE, ["1"]),
            victim=Account("bob", BOB, ["2"]),
            victim_value="2",
            attacker_value="1",
            location="json",
            siblings={},
        )
        findings = IdorAgent().run_probe(self.ctx, probe)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertIs(f.status, Status.EXPLOITED)
        self.assertEqual(f.cwe, "CWE-639")
        self.assertIn("JSON body field 'record'", f.title)
        self.assertEqual(f.signature, f"idor:{BASE}/api/profile-fetch:json:record")
        self.assertIn('[json body: {"record": "2"}]', f.reproduction)

    def test_ownership_enforcing_json_endpoint_yields_nothing(self):
        probe = IdorProbe(
            url=f"{BASE}/api/account-fetch",
            param="record",
            attacker=Account("alice", ALICE, ["1"]),
            victim=Account("bob", BOB, ["2"]),
            victim_value="2",
            attacker_value="1",
            location="json",
            siblings={},
        )
        self.assertEqual(IdorAgent().run_probe(self.ctx, probe), [])


class TestCoordinatorJsonIdorEndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.audit = os.path.join(self.tmp.name, "audit.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def _coord(self, **kw) -> Coordinator:
        return Coordinator(
            roe=make_roe(**kw),
            audit_path=self.audit,
            http=InProcessHttpClient(make_crawl_json_idor_app()),
        )

    def test_scan_from_index_crawls_to_json_idor_and_proves_it(self):
        # Start at "/", whose only route to the records is a JSON-encoded form.
        result = self._coord().scan(f"{BASE}/")
        self.assertTrue(result.authorized)
        self.assertGreater(result.idor_json_probes_tested, 0)
        reportable = [f for f in result.findings if f.is_reportable]
        # Only /api/profile-fetch is vulnerable; /api/account-fetch enforces
        # ownership. Both directions of the one flaw dedup into a single finding.
        self.assertEqual(len(reportable), 1)
        f = reportable[0]
        self.assertIs(f.status, Status.EXPLOITED)
        self.assertEqual(f.cwe, "CWE-639")
        self.assertIn("/api/profile-fetch", f.target)
        self.assertIn("JSON body field 'record'", f.title)
        # Counted as JSON probes, not form-encoded body probes.
        self.assertEqual(result.idor_body_probes_tested, 0)

    def test_report_breaks_out_json_probes(self):
        from paratz.report import to_markdown

        result = self._coord().scan(f"{BASE}/")
        self.assertIn("against a JSON request-body field", to_markdown(result))

    def test_audit_records_json_probes(self):
        import json

        self._coord().scan(f"{BASE}/")
        with open(self.audit, encoding="utf-8") as fh:
            records = [json.loads(line) for line in fh if line.strip()]
        idor_stage = [r for r in records if r.get("event") == "stage" and r.get("name") == "idor"]
        self.assertTrue(idor_stage)
        self.assertGreater(idor_stage[0]["json_probes"], 0)

    def test_no_accounts_means_no_json_idor(self):
        result = self._coord(with_accounts=False).scan(f"{BASE}/")
        self.assertTrue(result.authorized)
        self.assertEqual(result.idor_json_probes_tested, 0)
        self.assertEqual([f for f in result.findings if f.is_reportable], [])

    def test_impact_off_sends_no_json_idor_probes(self):
        result = self._coord(impact_level="off").scan(f"{BASE}/")
        self.assertTrue(result.authorized)
        self.assertEqual(result.idor_json_probes_tested, 0)
        self.assertEqual([f for f in result.findings if f.is_reportable], [])


if __name__ == "__main__":
    unittest.main()
