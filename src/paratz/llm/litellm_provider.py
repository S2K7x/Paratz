"""A provider backed by LiteLLM, which speaks to any model behind one API.

LiteLLM is an **optional** dependency (``pip install 'paratz[llm]'``). It is
imported lazily, inside ``complete``, so that importing Paratz — and running the
offline stub and the whole test suite — needs nothing installed. This keeps the
core dependency-free and offline-first; a real model is strictly an upgrade.

API keys are never read from the models config file. Each provider names the
environment variable its key lives in (``api_key_env``), and the key is read
from the environment at call time. For a pentest tool this matters: the config
you commit or share carries no secret.
"""

from __future__ import annotations

import os

from .base import LLMProvider, Message, Role


class LiteLLMProvider(LLMProvider):
    """Call one model (e.g. ``anthropic/claude-...`` or ``ollama/qwen2.5``).

    ``model`` is any LiteLLM model string. ``api_base`` points at a local server
    (Ollama/vLLM) when set. ``api_key_env`` names the environment variable that
    holds the API key for a hosted provider; local models need none.
    """

    def __init__(
        self,
        model: str,
        *,
        api_base: str | None = None,
        api_key_env: str | None = None,
        temperature: float = 0.0,
        extra: dict | None = None,
    ):
        if not model:
            raise ValueError("LiteLLMProvider needs a non-empty 'model'")
        self.model = model
        self.api_base = api_base
        self.api_key_env = api_key_env
        self.temperature = temperature
        self.extra = dict(extra or {})
        self.name = f"litellm:{model}"

    def _api_key(self) -> str | None:
        if not self.api_key_env:
            return None
        key = os.environ.get(self.api_key_env)
        if not key:
            raise RuntimeError(
                f"model '{self.model}' expects an API key in ${self.api_key_env}, "
                f"but that environment variable is empty"
            )
        return key

    def complete(self, messages: list[Message], *, role: str = Role.DEFAULT) -> str:
        try:
            import litellm
        except ModuleNotFoundError as exc:  # pragma: no cover - env-dependent
            raise RuntimeError(
                "this model needs LiteLLM, which is not installed. "
                "Install it with: pip install 'paratz[llm]'"
            ) from exc

        kwargs: dict = {
            "model": self.model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "temperature": self.temperature,
            **self.extra,
        }
        if self.api_base:
            kwargs["api_base"] = self.api_base
        key = self._api_key()
        if key:
            kwargs["api_key"] = key

        response = litellm.completion(**kwargs)
        return response["choices"][0]["message"]["content"] or ""
