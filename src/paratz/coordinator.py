"""The coordinator: a persistent orchestrator that directs worker agents.

v0.1 runs a single phase (mapping) under the rules of engagement, refusing any
target outside authorized scope before an agent is even dispatched. Later
versions add exploitation workers, deterministic validators, multi-agent
consensus, and the find -> prove -> fix -> retest loop.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .agents.base import AgentContext
from .agents.mapper import MapperAgent
from .audit import AuditLog
from .findings import Finding, max_severity
from .llm.base import LLMProvider
from .llm.stub import StubProvider
from .roe import RulesOfEngagement
from .sandbox.base import Sandbox
from .sandbox.noop import NoopSandbox


@dataclass
class RunResult:
    target: str
    authorized: bool
    reason: str
    endpoints: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def highest_severity(self) -> str:
        sev = max_severity(self.findings)
        return sev.value if sev else "none"


class Coordinator:
    def __init__(
        self,
        roe: RulesOfEngagement,
        audit_path: str | Path,
        provider: LLMProvider | None = None,
        sandbox: Sandbox | None = None,
    ):
        self.roe = roe
        self.audit = AuditLog(audit_path)
        self.provider = provider or StubProvider()
        self.sandbox = sandbox or NoopSandbox()

    def scan(self, target: str) -> RunResult:
        self.audit.record(
            "run_start",
            target=target,
            authorized_by=self.roe.authorized_by,
            impact_level=self.roe.impact_level.value,
        )
        decision = self.roe.scope.authorize(target)
        if not decision.allowed:
            self.audit.record("run_refused", target=target, reason=decision.reason)
            return RunResult(target, False, decision.reason)

        ctx = AgentContext(
            roe=self.roe, provider=self.provider, sandbox=self.sandbox, audit=self.audit
        )
        mapped = MapperAgent().run(ctx, target)

        # v0.1 performs no exploitation, so there are no proven findings yet.
        findings: list[Finding] = []

        self.audit.record(
            "run_end", target=target, endpoints=len(mapped["endpoints"]), findings=len(findings)
        )
        return RunResult(
            target=target,
            authorized=True,
            reason=decision.reason,
            endpoints=mapped["endpoints"],
            findings=findings,
        )
