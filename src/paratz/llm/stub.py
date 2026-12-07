from __future__ import annotations

from .base import LLMProvider, Message, Role


class StubProvider(LLMProvider):
    """A deterministic, offline provider used for development and tests.

    It performs no network calls and no reasoning. It echoes a canned answer so
    the coordinator and agents can be exercised end to end without an API key.
    This is the default provider, which keeps Paratz runnable offline. Configure
    a real (LiteLLM-backed) provider to do real work.
    """

    name = "stub"

    def __init__(self, canned: str = ""):
        self.canned = canned
        self.calls: list[tuple[str, list[Message]]] = []

    def complete(self, messages: list[Message], *, role: str = Role.DEFAULT) -> str:
        self.calls.append((role, messages))
        return self.canned
