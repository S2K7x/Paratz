"""Tests for the model-guided IDOR reference-parameter step. Fully offline: a
StubProvider stands in for the model and returns JSON parameter names. They show
the model widens the set of probed parameters, that Paratz (not the model)
supplies real ids and proves via the oracle, and that junk/hostile names are
dropped.
"""

from __future__ import annotations

import os
import tempfile
import unittest

from fixtures.idor_app import make_app

from paratz.coordinator import Coordinator, _parse_param_names, idor_probes
from paratz.findings import Status
from paratz.http import InProcessHttpClient
from paratz.llm import Role, RoutingProvider, StubProvider
from paratz.roe import RulesOfEngagement

ALICE = {"X-Session": "alice-sid"}
BOB = {"X-Session": "bob-sid"}


def make_roe() -> RulesOfEngagement:
    return RulesOfEngagement.from_dict(
        {
            "authorized_by": "tester@local",
            "scope": {"allowed_hosts": ["localhost"]},
            "accounts": [
                {"name": "alice", "headers": ALICE, "owned_object_ids": ["1"]},
                {"name": "bob", "headers": BOB, "owned_object_ids": ["2"]},
            ],
        }
    )


def _model(reply: str) -> RoutingProvider:
    return RoutingProvider(
        default=StubProvider(""), roles={Role.worker("idor"): StubProvider(canned=reply)}
    )


class TestParamNameParsing(unittest.TestCase):
    def test_extracts_safe_names(self) -> None:
        self.assertEqual(_parse_param_names('["id", "user_id"]'), ["id", "user_id"])

    def test_in_prose_and_fences(self) -> None:
        self.assertEqual(_parse_param_names('```json\n["doc"]\n```'), ["doc"])

    def test_drops_unsafe_and_nonstring(self) -> None:
        reply = '["id", "a b", "1;DROP", 42, "", "x/y", "ok_name"]'
        self.assertEqual(_parse_param_names(reply), ["id", "ok_name"])

    def test_garbage_yields_nothing(self) -> None:
        self.assertEqual(_parse_param_names("no json"), [])
        self.assertEqual(_parse_param_names(""), [])


class TestIdorProbesExtraParams(unittest.TestCase):
    def test_extra_param_adds_probes_on_bare_path(self) -> None:
        from paratz.roe import Account

        accounts = [Account("alice", ALICE, ["1"]), Account("bob", BOB, ["2"])]
        # No query param on the URL -> normally no probes...
        self.assertEqual(idor_probes("http://localhost/profile", accounts), [])
        # ...but a model-recovered 'id' parameter yields the ordered pairs.
        probes = idor_probes("http://localhost/profile", accounts, extra_params=["id"])
        self.assertEqual(len(probes), 2)
        self.assertTrue(all(p.param == "id" for p in probes))

    def test_extra_param_does_not_duplicate_existing(self) -> None:
        from paratz.roe import Account

        accounts = [Account("alice", ALICE, ["1"]), Account("bob", BOB, ["2"])]
        base = idor_probes("http://localhost/profile?id=1", accounts)
        withdup = idor_probes("http://localhost/profile?id=1", accounts, extra_params=["id"])
        self.assertEqual(len(base), len(withdup))


class TestCoordinatorModelGuidedIdor(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.audit = os.path.join(self.tmp.name, "audit.jsonl")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _coord(self, provider) -> Coordinator:
        return Coordinator(
            roe=make_roe(),
            audit_path=self.audit,
            provider=provider,
            http=InProcessHttpClient(make_app()),
        )

    def test_model_recovers_param_and_idor_is_proven(self) -> None:
        # The URL carries no id; the model names 'id'; the oracle then proves the
        # cross-account read on /profile. This is the whole point: a reference
        # the URL did not expose is recovered and proven.
        result = self._coord(_model('["id"]')).scan("http://localhost/profile")
        self.assertEqual(result.idor_probes_tested, 2)
        reportable = [f for f in result.findings if f.is_reportable]
        # Both directions collapse into one deduped endpoint finding.
        self.assertEqual(len(reportable), 1)
        merged = reportable[0]
        self.assertIs(merged.status, Status.EXPLOITED)
        self.assertEqual(merged.cwe, "CWE-639")
        self.assertEqual(merged.occurrences, 2)

    def test_offline_stub_changes_nothing(self) -> None:
        # Empty reply -> no extra params -> bare path yields no probes (unchanged).
        result = self._coord(StubProvider("")).scan("http://localhost/profile")
        self.assertEqual(result.idor_probes_tested, 0)

    def test_request_uses_idor_role(self) -> None:
        provider = _model("[]")
        self._coord(provider).scan("http://localhost/profile")
        sub = provider.provider_for(Role.worker("idor"))
        self.assertEqual([r for r, _ in sub.calls], [Role.worker("idor")])

    def test_model_cannot_create_false_positive_on_safe_endpoint(self) -> None:
        # Even naming the right parameter cannot make the oracle confirm the
        # ownership-enforcing endpoint: proof comes from behaviour, not the model.
        result = self._coord(_model('["id"]')).scan("http://localhost/account")
        self.assertEqual([f for f in result.findings if f.is_reportable], [])

    def test_hostile_param_names_are_dropped(self) -> None:
        # Unsafe names are filtered; a valid 'id' among them still works.
        result = self._coord(_model('["id", "1; DROP TABLE x", "a b"]')).scan(
            "http://localhost/profile"
        )
        self.assertEqual(result.idor_probes_tested, 2)

    def test_no_model_call_without_two_accounts(self) -> None:
        provider = _model('["id"]')
        roe = RulesOfEngagement.from_dict(
            {
                "authorized_by": "t@local",
                "scope": {"allowed_hosts": ["localhost"]},
                "accounts": [{"name": "alice", "headers": ALICE, "owned_object_ids": ["1"]}],
            }
        )
        Coordinator(
            roe=roe,
            audit_path=self.audit,
            provider=provider,
            http=InProcessHttpClient(make_app()),
        ).scan("http://localhost/profile")
        # With fewer than two accounts, IDOR won't run, so the model isn't asked.
        sub = provider.provider_for(Role.worker("idor"))
        self.assertEqual(sub.calls, [])


if __name__ == "__main__":
    unittest.main()
