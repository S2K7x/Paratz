"""Per-task model routing: the coordinator and each worker class can run on a
different model.

This is the "Claude as the head, local models as the workers" pattern, made
concrete. A ``RoutingProvider`` holds one sub-provider per role plus a default,
and dispatches each ``complete`` to the right one by role. Resolution falls back
from the exact role (``"worker:sqli"``), to its family (``"worker"``), to the
default — so a config only names what it wants to override, and everything else
lands on a sane default.

Nothing here requires a network or an API key: a routing table made entirely of
``StubProvider`` instances is valid and offline.
"""

from __future__ import annotations

from .base import LLMProvider, Message, Role


class RoutingProvider(LLMProvider):
    name = "routing"

    def __init__(
        self,
        default: LLMProvider,
        roles: dict[str, LLMProvider] | None = None,
    ):
        if default is None:
            raise ValueError("RoutingProvider needs a 'default' provider")
        self.default = default
        self.roles: dict[str, LLMProvider] = dict(roles or {})

    def provider_for(self, role: str) -> LLMProvider:
        """Resolve the provider for a role: exact, then family, then default."""
        if role in self.roles:
            return self.roles[role]
        family = Role.family(role)
        if family in self.roles:
            return self.roles[family]
        return self.default

    def complete(self, messages: list[Message], *, role: str = Role.DEFAULT) -> str:
        return self.provider_for(role).complete(messages, role=role)

    def describe(self) -> dict[str, str]:
        """A readable map of role -> model, for ``paratz models`` and audit."""
        table = {Role.DEFAULT: self.default.name}
        for role, provider in sorted(self.roles.items()):
            table[role] = provider.name
        return table
