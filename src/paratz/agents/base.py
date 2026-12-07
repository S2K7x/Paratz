from __future__ import annotations

import abc
from dataclasses import dataclass

from ..audit import AuditLog
from ..browser.base import BrowserProbe
from ..http import HttpClient
from ..llm.base import LLMProvider, Message, Role
from ..roe import RulesOfEngagement
from ..sandbox.base import Sandbox


@dataclass
class AgentContext:
    """Everything an agent is allowed to use for its one mission."""

    roe: RulesOfEngagement
    provider: LLMProvider
    sandbox: Sandbox
    audit: AuditLog
    http: HttpClient | None = None
    browser: BrowserProbe | None = None

    def authorize(self, url: str) -> bool:
        """Scope check + audit. Agents MUST call this before touching a target."""
        decision = self.roe.scope.authorize(url)
        self.audit.record(
            "authorize", url=url, allowed=decision.allowed, reason=decision.reason
        )
        return decision.allowed

    def ask(self, messages: list[Message], *, role: str = Role.DEFAULT) -> str:
        """Query the LLM for this ``role``, so routing picks the right model.

        The reply is still only a hint: a finding is reported only once a
        deterministic validator proves it, whatever model produced the idea.
        """
        return self.provider.complete(messages, role=role)


class Agent(abc.ABC):
    """A short-lived worker with a single objective."""

    objective: str = "abstract"
    # The task role this agent's LLM calls are routed by (see llm.Role). Workers
    # override it so each department can run on its own model.
    role: str = Role.WORKER

    @abc.abstractmethod
    def run(self, ctx: AgentContext, target: str) -> dict:
        raise NotImplementedError
