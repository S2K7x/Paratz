from __future__ import annotations

from .base import LLMProvider, Message


class StubProvider(LLMProvider):
    """A deterministic, offline provider used for development and tests.

    It performs no network calls and no reasoning. It echoes a canned answer so
    the coordinator and agents can be exercised end to end without an API key.
    Replace with a LiteLLM-backed provider to do real work.
    """

    name = "stub"

    def __init__(self, canned: str = ""):
        self.canned = canned
        self.calls: list[list[Message]] = []

    def complete(self, messages: list[Message]) -> str:
        self.calls.append(messages)
        return self.canned
