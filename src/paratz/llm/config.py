"""Build the LLM provider a run uses, from a config file or environment, with a
safe offline default.

Design goals:

- **Easy:** with nothing configured you get the offline ``StubProvider`` — the
  tool runs with no API key, exactly as before. A simple user who wants to "power
  it up" sets one environment variable and is done.
- **Powerful:** a small JSON file (or a handful of env vars) routes each task to
  a different model — a strong model such as Claude for the coordinator, cheap
  local models for the workers.
- **Safe:** API keys are never stored in the config. A spec names the env var its
  key lives in; the key is read from the environment at call time.

Resolution order for ``build_provider``:

1. an explicit models file (``--models``), if given — authoritative;
2. otherwise the ``PARATZ_*`` environment variables below;
3. otherwise the offline ``StubProvider``.

Environment shortcuts (no file needed):

- ``PARATZ_MODEL``             default model for every role
- ``PARATZ_COORDINATOR_MODEL`` the coordinator (the "head" — put Claude here)
- ``PARATZ_WORKER_MODEL``      every worker (the "departments")
- ``PARATZ_CODE_MODEL``        source understanding (white-box)
- ``PARATZ_API_BASE``          base URL for a local server (Ollama/vLLM)
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from .base import LLMProvider, Role
from .litellm_provider import LiteLLMProvider
from .routing import RoutingProvider
from .stub import StubProvider

# Sensible default API-key environment variables, inferred from the model prefix
# so a simple user does not have to spell them out. These are LiteLLM's own
# provider prefixes and the env vars LiteLLM reads; any of them can be overridden
# per spec with an explicit ``api_key_env``. An OpenAI-compatible relay not listed
# here is still reachable with ``{"model": "openai/<name>", "api_base": "...",
# "api_key_env": "..."}`` — see docs/design/04-agentic-extensions.md.
_KEY_ENV_BY_PREFIX = {
    # Frontier hosted providers.
    "anthropic/": "ANTHROPIC_API_KEY",
    "claude-": "ANTHROPIC_API_KEY",
    "openai/": "OPENAI_API_KEY",
    "gpt-": "OPENAI_API_KEY",
    "o1": "OPENAI_API_KEY",
    "o3": "OPENAI_API_KEY",
    "gemini/": "GEMINI_API_KEY",
    "xai/": "XAI_API_KEY",
    "mistral/": "MISTRAL_API_KEY",
    "cohere/": "COHERE_API_KEY",
    # Open-weight / aggregator relays (cheap workers, open models).
    "openrouter/": "OPENROUTER_API_KEY",
    "deepseek/": "DEEPSEEK_API_KEY",
    "groq/": "GROQ_API_KEY",
    "deepinfra/": "DEEPINFRA_API_KEY",
    "together_ai/": "TOGETHERAI_API_KEY",
    "fireworks_ai/": "FIREWORKS_AI_API_KEY",
    "cerebras/": "CEREBRAS_API_KEY",
    "perplexity/": "PERPLEXITYAI_API_KEY",
    # Z.ai (Zhipu) GLM — recommended by Strix as a strong, low-cost head model.
    "zai/": "ZAI_API_KEY",
    "bigmodel/": "BIGMODEL_API_KEY",
}

# Prefixes that address a local server and need no API key.
_LOCAL_PREFIXES = ("ollama/", "ollama_chat/", "hosted_vllm/", "openai/local")

_DEFAULT_OLLAMA_BASE = "http://localhost:11434"


def _default_key_env(model: str) -> str | None:
    if any(model.startswith(p) for p in _LOCAL_PREFIXES):
        return None
    for prefix, env in _KEY_ENV_BY_PREFIX.items():
        if model.startswith(prefix):
            return env
    return None


def _default_api_base(model: str) -> str | None:
    if model.startswith(("ollama/", "ollama_chat/")):
        return _DEFAULT_OLLAMA_BASE
    return None


def provider_from_spec(spec: dict | str | None) -> LLMProvider:
    """Build one provider from a spec.

    A spec is either a model string (``"ollama/qwen2.5-coder"``) or a dict:
    ``{"provider": "stub"|"litellm", "model", "api_base", "api_key_env",
    "temperature"}``. An empty/None spec, or ``{"provider": "stub"}``, yields the
    offline stub.
    """
    if spec is None:
        return StubProvider()
    if isinstance(spec, str):
        spec = {"model": spec}
    if not isinstance(spec, dict):
        raise ValueError(  # noqa: TRY004 (CLI catches ValueError as a config error)
            f"model spec must be a string or object, got {type(spec).__name__}"
        )

    kind = spec.get("provider")
    model = spec.get("model")
    if kind == "stub" or (kind is None and not model):
        return StubProvider(str(spec.get("canned", "")))

    if not model:
        raise ValueError("a 'litellm' model spec must set 'model'")
    return LiteLLMProvider(
        model=str(model),
        api_base=spec.get("api_base") or _default_api_base(str(model)),
        api_key_env=spec.get("api_key_env") or _default_key_env(str(model)),
        temperature=float(spec.get("temperature", 0.0)),
        extra=dict(spec.get("extra", {})),
    )


def _provider_from_config(config: dict) -> LLMProvider:
    default = provider_from_spec(config.get("default"))
    roles_cfg = config.get("roles", {}) or {}
    if not isinstance(roles_cfg, dict):
        raise ValueError(  # noqa: TRY004 (CLI catches ValueError as a config error)
            "'roles' must be an object mapping role -> model spec"
        )
    # Keys starting with "_" are treated as comments (e.g. the example line in
    # the template), so they can document a config without becoming live routes.
    roles = {
        str(role): provider_from_spec(spec)
        for role, spec in roles_cfg.items()
        if not str(role).startswith("_")
    }
    if not roles:
        return default  # a single model for everything
    return RoutingProvider(default=default, roles=roles)


def _config_from_env(env: dict[str, str]) -> dict | None:
    """Build a config dict from PARATZ_* variables, or None if none are set."""
    api_base = env.get("PARATZ_API_BASE") or None

    def spec(model: str | None) -> dict | None:
        if not model:
            return None
        s: dict = {"model": model}
        if api_base:
            s["api_base"] = api_base
        return s

    default = spec(env.get("PARATZ_MODEL"))
    roles: dict[str, dict] = {}
    if m := env.get("PARATZ_COORDINATOR_MODEL"):
        roles[Role.COORDINATOR] = spec(m)
    if m := env.get("PARATZ_WORKER_MODEL"):
        roles[Role.WORKER] = spec(m)
    if m := env.get("PARATZ_CODE_MODEL"):
        roles[Role.CODE] = spec(m)

    if default is None and not roles:
        return None
    return {"default": default, "roles": roles}


def build_provider(
    models_path: str | Path | None = None,
    env: dict[str, str] | None = None,
) -> LLMProvider:
    """Return the provider for a run. Offline stub unless configured."""
    env = os.environ if env is None else env

    if models_path is not None:
        path = Path(models_path)
        if not path.exists():
            raise FileNotFoundError(f"models config not found: {path}")
        config = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(config, dict):
            raise ValueError("models config must be a JSON object")
        return _provider_from_config(config)

    env_config = _config_from_env(env)
    if env_config is not None:
        return _provider_from_config(env_config)

    return StubProvider()


# A commented, copy-pasteable starting point for `paratz init-models`. The
# default is local-first (Ollama); uncomment the coordinator line to let a
# stronger hosted model such as Claude be the head.
TEMPLATE = {
    "_comment": (
        "Per-task model routing. API keys are read from the environment "
        "(e.g. ANTHROPIC_API_KEY), never stored here. 'default' is used for any "
        "role not listed under 'roles'. Delete this file to run fully offline."
    ),
    "default": {"model": "ollama/qwen2.5-coder:7b", "api_base": "http://localhost:11434"},
    "roles": {
        "coordinator": {"model": "ollama/qwen2.5-coder:7b", "api_base": "http://localhost:11434"},
        "_coordinator_powered_up_example": {"model": "anthropic/claude-opus-4-20250514"},
        "worker:sqli": {"model": "ollama/qwen2.5-coder:7b", "api_base": "http://localhost:11434"},
    },
}


def template_for(model: str | None = None, api_base: str | None = None) -> dict:
    """The models template, with every local route set to ``model``.

    ``paratz init-models`` and ``paratz setup`` pass the model sized for this
    host (``llm.sizing.recommend``), so a fresh config never asks for more than
    the machine can run.
    """
    config = json.loads(json.dumps(TEMPLATE))  # deep copy
    if model:
        local = {"model": model, "api_base": api_base or _DEFAULT_OLLAMA_BASE}
        config["default"] = dict(local)
        config["roles"]["coordinator"] = dict(local)
        config["roles"]["worker:sqli"] = dict(local)
    return config


def write_template(path: str | Path, model: str | None = None, api_base: str | None = None) -> None:
    config = template_for(model, api_base)
    Path(path).write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
