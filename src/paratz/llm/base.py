from __future__ import annotations

import abc
from dataclasses import dataclass


@dataclass
class Message:
    role: str  # "system" | "user" | "assistant"
    content: str


class Role:
    """Task roles a request can be routed by.

    The coordinator does the hard thinking (planning, prioritizing, judging a
    worker's reasoning), so it is the natural place to put a stronger model such
    as Claude. Workers grind one objective each and can run on a cheaper local
    model, because a deterministic validator proves their output anyway.

    A worker role is ``"worker:<class>"`` (e.g. ``"worker:sqli"``). Routing
    falls back from the exact role, to its ``"worker"`` family, to ``DEFAULT``,
    so a config only needs to name the roles it wants to override.
    """

    DEFAULT = "default"
    COORDINATOR = "coordinator"
    WORKER = "worker"
    CODE = "code"  # source understanding (white-box mode)

    @staticmethod
    def worker(vuln_class: str) -> str:
        """Role for a worker that attacks ``vuln_class`` (e.g. ``"sqli"``)."""
        return f"{Role.WORKER}:{vuln_class}"

    @staticmethod
    def family(role: str) -> str:
        """The family of a role: ``"worker:sqli"`` -> ``"worker"``."""
        return role.split(":", 1)[0]


class LLMProvider(abc.ABC):
    """Minimal chat interface. Real providers (LiteLLM-backed) implement this.

    ``role`` lets a routing provider pick a model per task; a plain provider may
    ignore it. It is keyword-only and optional, so existing callers that do
    ``provider.complete(messages)`` keep working.
    """

    name: str = "abstract"

    @abc.abstractmethod
    def complete(self, messages: list[Message], *, role: str = Role.DEFAULT) -> str:
        """Return the assistant's reply to a list of messages."""
        raise NotImplementedError
