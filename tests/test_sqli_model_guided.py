"""Tests for the model-guided SQLi payload step. Fully offline: a StubProvider
stands in for the model, returning JSON context shapes. They assert that the
model widens the context set, that Paratz (not the model) builds safe probes,
that bad shapes are rejected, and that proof still comes only from the oracle.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fixtures.vulnerable_app import make_app

from paratz.agents.base import AgentContext
from paratz.agents.sqli import InjectionPoint, SqliAgent, _parse_shapes
from paratz.audit import AuditLog
from paratz.http import InProcessHttpClient
from paratz.llm import Role, StubProvider
from paratz.roe import ImpactLevel, RulesOfEngagement
from paratz.sandbox.noop import NoopSandbox
from paratz.scope import Scope
from paratz.validators.sqli import build_context


def _ctx(provider: StubProvider, audit_dir: Path) -> AgentContext:
    roe = RulesOfEngagement(
        authorized_by="tester@local",
        scope=Scope(allowed_hosts=["localhost"]),
        impact_level=ImpactLevel.MODERATE,
    )
    return AgentContext(
        roe=roe,
        provider=provider,
        sandbox=NoopSandbox(),
        audit=AuditLog(audit_dir / "audit.jsonl"),
        http=InProcessHttpClient(make_app()),
    )


class TestShapeParsing(unittest.TestCase):
    def test_bare_json_array(self) -> None:
        shapes = _parse_shapes('[{"boundary": "\'", "terminator": "-- -"}]')
        self.assertEqual(shapes[0]["boundary"], "'")

    def test_json_in_prose_and_fences(self) -> None:
        reply = "Sure! Here you go:\n```json\n[{\"boundary\": \"\\\"\"}]\n```\nDone."
        shapes = _parse_shapes(reply)
        self.assertEqual(shapes, [{"boundary": '"'}])

    def test_garbage_yields_nothing(self) -> None:
        self.assertEqual(_parse_shapes("no json here"), [])
        self.assertEqual(_parse_shapes("[not valid json}"), [])
        self.assertEqual(_parse_shapes(""), [])


class TestBuildContextSafety(unittest.TestCase):
    def test_only_whitelisted_shapes_build(self) -> None:
        self.assertIsNotNone(build_context("1", "'", "-- -"))
        self.assertIsNotNone(build_context("1", "", ""))
        # Not in the whitelist -> rejected.
        self.assertIsNone(build_context("1", "'; DROP TABLE users--", ""))
        self.assertIsNone(build_context("1", "'", "; DROP TABLE users"))

    def test_probes_are_always_the_boolean_differential(self) -> None:
        # Whatever shape is chosen, the injected condition is only 1=1 / 1=2.
        for boundary in ("", "'", '"', ")"):
            for terminator in ("", "-- -", "#"):
                c = build_context("1", boundary, terminator)
                if c is None:
                    continue
                # A true/false tautology pair, in any quoting (1=1, '1'='1, "1"="1).
                true_norm = c.true_payload.replace("'", "").replace('"', "")
                false_norm = c.false_payload.replace("'", "").replace('"', "")
                self.assertIn("1=1", true_norm)
                self.assertIn("1=2", false_norm)
                self.assertNotEqual(c.true_payload, c.false_payload)
                # Never anything destructive, whatever shape the model chose.
                for bad in ("DROP", "DELETE", "UPDATE", "INSERT", "UNION", "SLEEP", ";"):
                    self.assertNotIn(bad, c.true_payload)
                    self.assertNotIn(bad, c.false_payload)


class TestModelGuidedAgent(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_offline_stub_still_proves_via_defaults(self) -> None:
        # Empty model reply -> only the default contexts, which already prove the
        # numeric fixture. Behaviour is unchanged from before the model step.
        ctx = _ctx(StubProvider(canned=""), self.dir)
        findings = SqliAgent().run_point(
            ctx, InjectionPoint(url="http://localhost/item", param="id", value="1")
        )
        self.assertEqual(len(findings), 1)

    def test_request_uses_sqli_role(self) -> None:
        provider = StubProvider(canned="[]")
        ctx = _ctx(provider, self.dir)
        SqliAgent().run_point(
            ctx, InjectionPoint(url="http://localhost/item", param="id", value="1")
        )
        self.assertEqual([r for r, _ in provider.calls], [Role.worker("sqli")])

    def test_model_added_context_proves_comment_style(self) -> None:
        # The single-quote fixture is also provable via a comment-terminated
        # context the defaults don't include; the model supplies that shape.
        reply = '[{"name": "sq-comment", "boundary": "\'", "terminator": "-- -"}]'
        ctx = _ctx(StubProvider(canned=reply), self.dir)
        findings = SqliAgent().run_point(
            ctx, InjectionPoint(url="http://localhost/search", param="name", value="widget")
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].cwe, "CWE-89")

    def test_adversarial_model_cannot_inject_destructive_sql(self) -> None:
        # A hostile reply: non-whitelisted boundary with a destructive tail. It
        # must be dropped; the safe target yields no finding and nothing nasty
        # is ever built.
        reply = '[{"boundary": "\'; DROP TABLE items;--", "terminator": "--"}]'
        ctx = _ctx(StubProvider(canned=reply), self.dir)
        findings = SqliAgent().run_point(
            ctx, InjectionPoint(url="http://localhost/safe", param="id", value="1")
        )
        self.assertEqual(findings, [])

    def test_model_cannot_create_false_positive_on_safe_endpoint(self) -> None:
        # Even a flood of valid shapes cannot make the oracle confirm a safe,
        # parameterized endpoint: proof comes from behaviour, not the model.
        reply = (
            '[{"boundary": "\'", "terminator": "-- -"},'
            ' {"boundary": "\\"", "terminator": "#"},'
            ' {"boundary": ")", "terminator": "-- -"},'
            ' {"boundary": "", "terminator": ""}]'
        )
        ctx = _ctx(StubProvider(canned=reply), self.dir)
        findings = SqliAgent().run_point(
            ctx, InjectionPoint(url="http://localhost/safe", param="id", value="1")
        )
        self.assertEqual(findings, [])

    def test_model_contexts_are_capped(self) -> None:
        import json

        boundaries = ["", "'", '"', ")", "')", '")', "'))", "`"]
        terminators = ["", "-- -", "--", "#", "/*"]
        shapes = [{"boundary": b, "terminator": t} for b in boundaries for t in terminators]
        self.assertGreater(len(shapes), SqliAgent.MAX_MODEL_CONTEXTS)  # distinct, > cap
        ctx = _ctx(StubProvider(canned=json.dumps(shapes)), self.dir)
        agent = SqliAgent()
        extra = agent._model_contexts(
            ctx, InjectionPoint(url="http://localhost/item", param="id", value="1")
        )
        # Duplicates collapse and the count is capped.
        self.assertLessEqual(len(extra), agent.MAX_MODEL_CONTEXTS)


if __name__ == "__main__":
    unittest.main()
