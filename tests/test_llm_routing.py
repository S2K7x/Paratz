"""Tests for per-task model routing. All offline: no network, no API key, no
LiteLLM installed. They exercise selection, fallback, env/file config, and the
safe default.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from paratz.llm import Role, RoutingProvider, StubProvider, build_provider
from paratz.llm.base import Message
from paratz.llm.config import provider_from_spec
from paratz.llm.litellm_provider import LiteLLMProvider


def _tag(name: str) -> StubProvider:
    """A stub that echoes its own tag, so we can see which provider answered."""
    return StubProvider(canned=name)


class TestRoutingProvider(unittest.TestCase):
    def setUp(self) -> None:
        self.default = _tag("default-model")
        self.coord = _tag("coordinator-model")
        self.sqli = _tag("sqli-model")
        self.workers = _tag("worker-model")
        self.router = RoutingProvider(
            default=self.default,
            roles={
                Role.COORDINATOR: self.coord,
                Role.worker("sqli"): self.sqli,
                Role.WORKER: self.workers,
            },
        )

    def _ask(self, role: str) -> str:
        return self.router.complete([Message("user", "hi")], role=role)

    def test_exact_role_wins(self) -> None:
        self.assertEqual(self._ask(Role.COORDINATOR), "coordinator-model")
        self.assertEqual(self._ask(Role.worker("sqli")), "sqli-model")

    def test_family_fallback(self) -> None:
        # worker:idor has no exact entry -> falls back to the "worker" family.
        self.assertEqual(self._ask(Role.worker("idor")), "worker-model")

    def test_default_fallback(self) -> None:
        self.assertEqual(self._ask(Role.CODE), "default-model")
        self.assertEqual(self._ask("something-new"), "default-model")

    def test_describe_lists_routes(self) -> None:
        # describe() reports each provider's model name; stubs all report "stub".
        router = RoutingProvider(
            default=StubProvider(),
            roles={Role.COORDINATOR: LiteLLMProvider("anthropic/claude-3-5-sonnet")},
        )
        table = router.describe()
        self.assertEqual(table[Role.DEFAULT], "stub")
        self.assertEqual(table[Role.COORDINATOR], "litellm:anthropic/claude-3-5-sonnet")

    def test_default_is_required(self) -> None:
        with self.assertRaises(ValueError):
            RoutingProvider(default=None)


class TestProviderFromSpec(unittest.TestCase):
    def test_none_and_stub_are_offline(self) -> None:
        self.assertIsInstance(provider_from_spec(None), StubProvider)
        self.assertIsInstance(provider_from_spec({"provider": "stub"}), StubProvider)

    def test_string_spec_builds_litellm(self) -> None:
        p = provider_from_spec("ollama/qwen2.5-coder")
        self.assertIsInstance(p, LiteLLMProvider)
        self.assertEqual(p.api_base, "http://localhost:11434")  # local default
        self.assertIsNone(p.api_key_env)  # local needs no key

    def test_hosted_model_infers_key_env(self) -> None:
        p = provider_from_spec({"model": "anthropic/claude-opus-4-20250514"})
        self.assertIsInstance(p, LiteLLMProvider)
        self.assertEqual(p.api_key_env, "ANTHROPIC_API_KEY")

    def test_many_providers_infer_key_env(self) -> None:
        # Each big hosted provider the user can "power up" with maps to the env
        # var LiteLLM reads; local prefixes stay keyless.
        cases = {
            "deepseek/deepseek-chat": "DEEPSEEK_API_KEY",
            "groq/llama-3.3-70b-versatile": "GROQ_API_KEY",
            "openrouter/z-ai/glm-4.6": "OPENROUTER_API_KEY",
            "deepinfra/meta-llama/Llama-3.3-70B-Instruct": "DEEPINFRA_API_KEY",
            "together_ai/Qwen/Qwen2.5-Coder-32B-Instruct": "TOGETHERAI_API_KEY",
            "xai/grok-2": "XAI_API_KEY",
            "zai/glm-4.6": "ZAI_API_KEY",
        }
        for model, env in cases.items():
            with self.subTest(model=model):
                p = provider_from_spec({"model": model})
                self.assertIsInstance(p, LiteLLMProvider)
                self.assertEqual(p.api_key_env, env)
        # A local model still needs no key.
        self.assertIsNone(provider_from_spec("ollama/qwen2.5-coder").api_key_env)

    def test_openai_compatible_relay_takes_explicit_key_env(self) -> None:
        # Any OpenAI-compatible endpoint works without a built-in prefix by
        # naming its base URL and key env var explicitly.
        p = provider_from_spec(
            {"model": "openai/glm-4.6", "api_base": "https://api.z.ai/v1", "api_key_env": "ZAI_API_KEY"}
        )
        self.assertEqual(p.api_base, "https://api.z.ai/v1")
        self.assertEqual(p.api_key_env, "ZAI_API_KEY")

    def test_litellm_spec_requires_model(self) -> None:
        with self.assertRaises(ValueError):
            provider_from_spec({"provider": "litellm"})


class TestBuildProvider(unittest.TestCase):
    def test_no_config_is_offline_stub(self) -> None:
        provider = build_provider(models_path=None, env={})
        self.assertIsInstance(provider, StubProvider)

    def test_env_coordinator_builds_router(self) -> None:
        env = {"PARATZ_COORDINATOR_MODEL": "anthropic/claude-opus-4-20250514"}
        provider = build_provider(models_path=None, env=env)
        self.assertIsInstance(provider, RoutingProvider)
        coord = provider.provider_for(Role.COORDINATOR)
        self.assertIsInstance(coord, LiteLLMProvider)
        # Unset roles fall back to the offline stub default.
        self.assertIsInstance(provider.provider_for(Role.worker("sqli")), StubProvider)

    def test_env_single_default_model(self) -> None:
        provider = build_provider(models_path=None, env={"PARATZ_MODEL": "ollama/llama3"})
        # One model for everything: a plain LiteLLM provider, not a router.
        self.assertIsInstance(provider, LiteLLMProvider)

    def test_env_api_base_applies(self) -> None:
        env = {"PARATZ_WORKER_MODEL": "ollama/llama3", "PARATZ_API_BASE": "http://box:1234"}
        provider = build_provider(models_path=None, env=env)
        worker = provider.provider_for(Role.worker("xss"))
        self.assertEqual(worker.api_base, "http://box:1234")

    def test_file_config_is_authoritative(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "m.json"
            path.write_text(
                json.dumps(
                    {
                        "default": {"provider": "stub"},
                        "roles": {"coordinator": {"model": "anthropic/claude-3-5-sonnet"}},
                    }
                )
            )
            # An env var is ignored when a file is given explicitly.
            provider = build_provider(models_path=path, env={"PARATZ_MODEL": "ollama/ignored"})
            self.assertIsInstance(provider, RoutingProvider)
            self.assertIsInstance(provider.provider_for(Role.COORDINATOR), LiteLLMProvider)
            self.assertIsInstance(provider.provider_for(Role.CODE), StubProvider)

    def test_missing_file_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            build_provider(models_path="/no/such/models.json", env={})


class TestLiteLLMKeyHandling(unittest.TestCase):
    def test_missing_key_is_a_clear_error(self) -> None:
        p = LiteLLMProvider("anthropic/claude-3-5-sonnet", api_key_env="DEFINITELY_UNSET_KEY_XYZ")
        with self.assertRaises(RuntimeError) as cm:
            p._api_key()
        self.assertIn("DEFINITELY_UNSET_KEY_XYZ", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
