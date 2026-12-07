"""Tests for the MapperAgent's end-to-end use of ctx.ask.

All offline: the "model" is a StubProvider with a canned reply, so we can assert
exactly how model output flows through parsing and the deny-by-default scope
check. The key safety property under test: the model only *suggests* — scope
enforced in code decides what is kept, so a bad reply cannot pull the mapper
off-target.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from paratz.agents.base import AgentContext
from paratz.agents.mapper import MapperAgent
from paratz.audit import AuditLog
from paratz.llm import Role, StubProvider
from paratz.roe import RulesOfEngagement
from paratz.sandbox.noop import NoopSandbox
from paratz.scope import Scope


def _ctx(provider: StubProvider, audit_dir: Path) -> AgentContext:
    roe = RulesOfEngagement(
        authorized_by="tester@local",
        scope=Scope(allowed_hosts=["target.test"], denied_paths=["/admin/*"]),
    )
    return AgentContext(
        roe=roe,
        provider=provider,
        sandbox=NoopSandbox(),
        audit=AuditLog(audit_dir / "audit.jsonl"),
    )


class TestMapperUsesModel(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _paths(self, endpoints: list[str]) -> set[str]:
        return {e.replace("http://target.test", "") or "/" for e in endpoints}

    def test_offline_stub_adds_nothing(self) -> None:
        # Empty reply (default offline behavior) => only the default paths.
        ctx = _ctx(StubProvider(canned=""), self.dir)
        result = MapperAgent().run(ctx, "http://target.test/item?id=1")
        self.assertEqual(result["model_suggested_paths"], [])
        self.assertIn("http://target.test/login", result["endpoints"])

    def test_model_suggestions_are_added_when_in_scope(self) -> None:
        reply = "/api/v2/users\n/.env\n/config.json"
        ctx = _ctx(StubProvider(canned=reply), self.dir)
        result = MapperAgent().run(ctx, "http://target.test/")
        paths = self._paths(result["endpoints"])
        self.assertIn("/api/v2/users", paths)
        self.assertIn("/.env", paths)
        self.assertIn("/config.json", paths)

    def test_requests_use_the_recon_role(self) -> None:
        provider = StubProvider(canned="/x")
        ctx = _ctx(provider, self.dir)
        MapperAgent().run(ctx, "http://target.test/")
        roles = [role for role, _ in provider.calls]
        self.assertEqual(roles, [Role.worker("recon")])

    def test_out_of_scope_suggestion_is_rejected_by_scope(self) -> None:
        # The model suggests a denied path and another host; code must drop both.
        reply = "/admin/secret\nhttp://evil.test/pwn\n/ok"
        ctx = _ctx(StubProvider(canned=reply), self.dir)
        result = MapperAgent().run(ctx, "http://target.test/")
        paths = self._paths(result["endpoints"])
        self.assertIn("/ok", paths)
        self.assertNotIn("/admin/secret", paths)  # denied path
        # A full URL to another host is reduced to its path (/pwn) and re-based
        # onto the target, so it can never reach evil.test.
        self.assertFalse(any("evil.test" in e for e in result["endpoints"]))

    def test_junk_and_prose_are_filtered(self) -> None:
        reply = (
            "Here are some paths:\n"
            "- /dashboard\n"
            "* /settings\n"
            "1. /billing\n"
            "```\n"
            "/has a space should drop\n"
            "/good_path"
        )
        ctx = _ctx(StubProvider(canned=reply), self.dir)
        result = MapperAgent().run(ctx, "http://target.test/")
        suggested = set(result["model_suggested_paths"])
        self.assertIn("/dashboard", suggested)
        self.assertIn("/settings", suggested)
        self.assertIn("/billing", suggested)
        self.assertIn("/good_path", suggested)
        self.assertNotIn("/has a space should drop", suggested)

    def test_suggestions_are_capped(self) -> None:
        reply = "\n".join(f"/p{i}" for i in range(100))
        ctx = _ctx(StubProvider(canned=reply), self.dir)
        result = MapperAgent().run(ctx, "http://target.test/")
        self.assertLessEqual(len(result["model_suggested_paths"]), MapperAgent.MAX_SUGGESTIONS)

    def test_provider_error_degrades_gracefully(self) -> None:
        class Boom(StubProvider):
            def complete(self, messages, *, role=Role.DEFAULT):
                raise RuntimeError("model is down")

        ctx = _ctx(Boom(), self.dir)
        result = MapperAgent().run(ctx, "http://target.test/")
        # Mapping still works on the default list; no suggestions.
        self.assertEqual(result["model_suggested_paths"], [])
        self.assertIn("http://target.test/login", result["endpoints"])


if __name__ == "__main__":
    unittest.main()
