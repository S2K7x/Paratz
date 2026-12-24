"""End-to-end IDOR tests, fully offline against an in-process fixture.

These prove the v0.3 IDOR slice: a deterministic cross-account validator that
confirms a real horizontal IDOR, refuses an ownership-enforcing endpoint and a
public page (no false positives), and a coordinator that spawns ephemeral IDOR
workers from the accounts in the rules of engagement and only ever emits a
proven (EXPLOITED) finding.
"""

from __future__ import annotations

import os
import tempfile
import unittest

from fixtures.idor_app import make_app

from paratz.agents.idor import IdorAgent, IdorProbe
from paratz.coordinator import Coordinator, idor_probes
from paratz.findings import Status
from paratz.http import InProcessHttpClient
from paratz.roe import Account, RulesOfEngagement

ALICE = {"X-Session": "alice-sid"}  # owns record id=1
BOB = {"X-Session": "bob-sid"}  # owns record id=2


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


class TestIdorValidator(unittest.TestCase):
    def setUp(self):
        from paratz.validators.idor import IdorValidator

        self.http = InProcessHttpClient(make_app())
        self.v = IdorValidator()

    def test_confirms_horizontal_idor(self):
        r = self.v.validate(
            self.http,
            "http://localhost/profile",
            "id",
            attacker_headers=ALICE,
            attacker_value="1",
            victim_headers=BOB,
            victim_value="2",
        )
        self.assertTrue(r.confirmed)
        self.assertIn("cross-account", r.technique)
        self.assertTrue(r.evidence)

    def test_rejects_ownership_enforcing_endpoint(self):
        r = self.v.validate(
            self.http,
            "http://localhost/account",
            "id",
            attacker_headers=ALICE,
            attacker_value="1",
            victim_headers=BOB,
            victim_value="2",
        )
        self.assertFalse(r.confirmed)

    def test_rejects_public_page(self):
        # A public page returns the same content for everyone, so the per-owner
        # guard must keep the oracle negative (no false positive).
        r = self.v.validate(
            self.http,
            "http://localhost/public",
            "id",
            attacker_headers=ALICE,
            attacker_value="1",
            victim_headers=BOB,
            victim_value="2",
        )
        self.assertFalse(r.confirmed)

    def test_rejects_a_public_catalogue(self):
        # Every id has different content, yet anyone may read it: the anonymous
        # control must keep this from being reported as an IDOR.
        def catalogue(method, path, query, headers=None, body=None):
            return 200, f"<html><body>Product {query.get('id')}</body></html>"

        r = self.v.validate(
            InProcessHttpClient(catalogue),
            "http://localhost/product",
            "id",
            attacker_headers=ALICE,
            attacker_value="1",
            victim_headers=BOB,
            victim_value="2",
        )
        self.assertFalse(r.confirmed)

    def test_same_object_is_not_a_probe(self):
        r = self.v.validate(
            self.http,
            "http://localhost/profile",
            "id",
            attacker_headers=ALICE,
            attacker_value="1",
            victim_headers=BOB,
            victim_value="1",
        )
        self.assertFalse(r.confirmed)


class TestIdorProbes(unittest.TestCase):
    def test_builds_ordered_pairs_from_accounts(self):
        accounts = [
            Account("alice", ALICE, ["1"]),
            Account("bob", BOB, ["2"]),
        ]
        probes = idor_probes("http://localhost/profile?id=1", accounts)
        # One param (id), two ordered attacker/victim pairs, one victim object each.
        self.assertEqual(len(probes), 2)
        names = {(p.attacker.name, p.victim.name, p.victim_value) for p in probes}
        self.assertEqual(names, {("alice", "bob", "2"), ("bob", "alice", "1")})

    def test_needs_two_accounts(self):
        self.assertEqual(idor_probes("http://localhost/profile?id=1", []), [])
        self.assertEqual(
            idor_probes("http://localhost/profile?id=1", [Account("alice", ALICE, ["1"])]),
            [],
        )

    def test_no_params_means_no_probes(self):
        accounts = [Account("alice", ALICE, ["1"]), Account("bob", BOB, ["2"])]
        self.assertEqual(idor_probes("http://localhost/profile", accounts), [])


class TestCoordinatorIdorEndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.audit = os.path.join(self.tmp.name, "audit.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def _coord(self, impact_level: str = "moderate", with_accounts: bool = True) -> Coordinator:
        return Coordinator(
            roe=make_roe(impact_level, with_accounts),
            audit_path=self.audit,
            http=InProcessHttpClient(make_app()),
        )

    def test_vulnerable_target_yields_proven_idor(self):
        result = self._coord().scan("http://localhost/profile?id=1")
        self.assertTrue(result.authorized)
        self.assertEqual(result.idor_probes_tested, 2)
        reportable = [f for f in result.findings if f.is_reportable]
        # alice->bob and bob->alice are both exploitable (symmetric fixture flaw)
        # but describe one endpoint flaw, so dedup collapses them into a single
        # finding that records both directions.
        self.assertEqual(len(reportable), 1)
        merged = reportable[0]
        self.assertIs(merged.status, Status.EXPLOITED)
        self.assertEqual(merged.cwe, "CWE-639")
        self.assertEqual(merged.occurrences, 2)
        self.assertGreaterEqual(len(merged.evidence), 2)
        self.assertEqual(result.highest_severity, "high")

    def test_safe_target_yields_no_findings(self):
        result = self._coord().scan("http://localhost/account?id=1")
        self.assertTrue(result.authorized)
        self.assertEqual(result.idor_probes_tested, 2)
        self.assertEqual([f for f in result.findings if f.is_reportable], [])

    def test_public_target_yields_no_findings(self):
        result = self._coord().scan("http://localhost/public?id=1")
        self.assertTrue(result.authorized)
        self.assertEqual([f for f in result.findings if f.is_reportable], [])

    def test_impact_off_performs_no_exploitation(self):
        result = self._coord(impact_level="off").scan("http://localhost/profile?id=1")
        self.assertTrue(result.authorized)
        self.assertEqual(result.findings, [])

    def test_no_accounts_means_no_idor_stage(self):
        result = self._coord(with_accounts=False).scan("http://localhost/profile?id=1")
        self.assertTrue(result.authorized)
        self.assertEqual(result.idor_probes_tested, 0)
        self.assertEqual([f for f in result.findings if f.is_reportable], [])

    def test_out_of_scope_target_is_refused_and_untested(self):
        result = self._coord().scan("http://evil.example/profile?id=1")
        self.assertFalse(result.authorized)
        self.assertEqual(result.idor_probes_tested, 0)
        self.assertEqual(result.findings, [])


class TestIdorAgentGuards(unittest.TestCase):
    def test_run_probe_requires_http_client(self):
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
            probe = IdorProbe(
                url="http://localhost/profile",
                param="id",
                attacker=Account("alice", ALICE, ["1"]),
                victim=Account("bob", BOB, ["2"]),
                victim_value="2",
                attacker_value="1",
            )
            with self.assertRaises(ValueError):
                IdorAgent().run_probe(ctx, probe)
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
