from __future__ import annotations

import abc
from dataclasses import dataclass

from ..audit import AuditLog
from ..http import HttpClient
from ..llm.base import LLMProvider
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

    def authorize(self, url: str) -> bool:
        """Scope check + audit. Agents MUST call this before touching a target."""
        decision = self.roe.scope.authorize(url)
        self.audit.record(
            "authorize", url=url, allowed=decision.allowed, reason=decision.reason
        )
        return decision.allowed


class Agent(abc.ABC):
    """A short-lived worker with a single objective."""

    objective: str = "abstract"

    @abc.abstractmethod
    def run(self, ctx: AgentContext, target: str) -> dict:
        raise NotImplementedError
