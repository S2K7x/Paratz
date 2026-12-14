"""v0.4 body-field IDOR: a discovered POST field as an authorization test.

Through v0.3 the IDOR oracle only reached object references in the query string;
the v0.4 path slice added URL path segments. These tests prove the next slice: an
object reference that lives in a **POST request body** (the ``record`` field) —
never a named query parameter or a path segment — is tested by substituting that
one body field with each account's own object id, using the same deterministic
cross-account differential and the same no-false-positive guarantees (an
ownership-enforcing endpoint stays negative).

Everything runs offline against in-process fixtures. ``/api/profile-lookup`` is a
body-based IDOR; ``/api/account-lookup`` enforces ownership and must never be
flagged. A scan that starts at ``/`` reaches the flaw only by crawling to the
POST form and then submitting account-owned ids in that body field.
"""

from __future__ import annotations

import os
import tempfile
import unittest

from fixtures.crawl_body_idor_app import make_app as make_crawl_body_idor_app
from fixtures.idor_app import make_app

from paratz.agents.idor import IdorAgent, IdorProbe
from paratz.agents.sqli import InjectionPoint
from paratz.coordinator import Coordinator, body_idor_probes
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


class TestBodyIdorValidator(unittest.TestCase):
    def setUp(self):
        self.http = InProcessHttpClient(make_app())
        self.v = IdorValidator()

    def _spec(self, url: str) -> RequestSpec:
        return RequestSpec.form(url, param="record", siblings={})

    def test_confirms_body_idor(self):
        r = self.v.validate(
            self.http,
            f"{BASE}/api/profile-lookup",
            "record",
            attacker_headers=ALICE,
            attacker_value="1",
            victim_headers=BOB,
            victim_value="2",
            spec=self._spec(f"{BASE}/api/profile-lookup"),
        )
        self.assertTrue(r.confirmed)
        self.assertIn("cross-account", r.technique)
        # The evidence must reproduce the request as a body submission, not a query.
        self.assertTrue(any("body: record=2" in e.request for e in r.evidence))

    def test_rejects_ownership_enforcing_body_endpoint(self):
        r = self.v.validate(
            self.http,
            f"{BASE}/api/account-lookup",
            "record",
            attacker_headers=ALICE,
            attacker_value="1",
            victim_headers=BOB,
            victim_value="2",
            spec=self._spec(f"{BASE}/api/account-lookup"),
        )
        self.assertFalse(r.confirmed)


class TestBodyIdorProbes(unittest.TestCase):
    def test_builds_ordered_pairs_from_body_points(self):
        accounts = [Account("alice", ALICE, ["1"]), Account("bob", BOB, ["2"])]
        point = InjectionPoint(
            url=f"{BASE}/api/profile-lookup",
            param="record",
            value="1",
            location="form",
            method="POST",
            siblings={"token": "abc"},
        )
        probes = body_idor_probes([point], accounts)
        self.assertEqual(len(probes), 2)
        self.assertTrue(all(p.location == "form" for p in probes))
        self.assertTrue(all(p.siblings == {"token": "abc"} for p in probes))
        directions = {(p.attacker.name, p.victim.name, p.victim_value) for p in probes}
        self.assertEqual(directions, {("alice", "bob", "2"), ("bob", "alice", "1")})

    def test_needs_two_accounts(self):
        point = InjectionPoint(
            url=f"{BASE}/api/profile-lookup",
            param="record",
            value="1",
            location="form",
            method="POST",
        )
        self.assertEqual(body_idor_probes([point], []), [])
        self.assertEqual(body_idor_probes([point], [Account("alice", ALICE, ["1"])]), [])


class TestBodyIdorAgent(unittest.TestCase):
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

    def test_proven_finding_names_the_body_field(self):
        probe = IdorProbe(
            url=f"{BASE}/api/profile-lookup",
            param="record",
            attacker=Account("alice", ALICE, ["1"]),
            victim=Account("bob", BOB, ["2"]),
            victim_value="2",
            attacker_value="1",
            location="form",
            siblings={},
        )
        findings = IdorAgent().run_probe(self.ctx, probe)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertIs(f.status, Status.EXPLOITED)
        self.assertEqual(f.cwe, "CWE-639")
        self.assertIn("body field 'record'", f.title)
        self.assertEqual(f.signature, f"idor:{BASE}/api/profile-lookup:body:record")

    def test_ownership_enforcing_body_endpoint_yields_nothing(self):
        probe = IdorProbe(
            url=f"{BASE}/api/account-lookup",
            param="record",
            attacker=Account("alice", ALICE, ["1"]),
            victim=Account("bob", BOB, ["2"]),
            victim_value="2",
            attacker_value="1",
            location="form",
            siblings={},
        )
        self.assertEqual(IdorAgent().run_probe(self.ctx, probe), [])


class TestCoordinatorBodyIdorEndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.audit = os.path.join(self.tmp.name, "audit.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def _coord(self, **kw) -> Coordinator:
        return Coordinator(
            roe=make_roe(**kw),
            audit_path=self.audit,
            http=InProcessHttpClient(make_crawl_body_idor_app()),
        )

    def test_scan_from_index_crawls_to_body_idor_and_proves_it(self):
        # Start at "/", whose only route to the records is a POST form.
        result = self._coord().scan(f"{BASE}/")
        self.assertTrue(result.authorized)
        self.assertGreater(result.idor_body_probes_tested, 0)
        reportable = [f for f in result.findings if f.is_reportable]
        # Only /api/profile-lookup is vulnerable; /api/account-lookup enforces
        # ownership. Both directions of the one flaw dedup into a single finding.
        self.assertEqual(len(reportable), 1)
        f = reportable[0]
        self.assertIs(f.status, Status.EXPLOITED)
        self.assertEqual(f.cwe, "CWE-639")
        self.assertIn("/api/profile-lookup", f.target)
        self.assertIn("body field 'record'", f.title)

    def test_no_accounts_means_no_body_idor(self):
        result = self._coord(with_accounts=False).scan(f"{BASE}/")
        self.assertTrue(result.authorized)
        self.assertEqual(result.idor_body_probes_tested, 0)
        self.assertEqual([f for f in result.findings if f.is_reportable], [])

    def test_impact_off_sends_no_body_idor_probes(self):
        result = self._coord(impact_level="off").scan(f"{BASE}/")
        self.assertTrue(result.authorized)
        self.assertEqual(result.idor_body_probes_tested, 0)
        self.assertEqual([f for f in result.findings if f.is_reportable], [])


if __name__ == "__main__":
    unittest.main()
