from __future__ import annotations

import abc
from dataclasses import dataclass


@dataclass
class Message:
    role: str  # "system" | "user" | "assistant"
    content: str


class LLMProvider(abc.ABC):
    """Minimal chat interface. Real providers (LiteLLM-backed) implement this."""

    name: str = "abstract"

    @abc.abstractmethod
    def complete(self, messages: list[Message]) -> str:
        """Return the assistant's reply to a list of messages."""
        raise NotImplementedError
