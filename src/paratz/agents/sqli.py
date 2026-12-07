"""SQL-injection worker: a short-lived agent with a single injection point.

The coordinator spawns one of these per candidate (url, parameter) pair. The
worker holds no state across runs (that is what "ephemeral" means here: each
mission starts clean and cannot be polluted by a sibling's findings). It
re-checks scope, then hands the decision to the deterministic validator. It
emits a finding only when the validator *proves* the vulnerability, so the
finding is born EXPLOITED or not at all.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..findings import Finding, Severity, Status
from ..llm.base import Role
from ..validators.sqli import SqliValidator
from .base import Agent, AgentContext


@dataclass
class InjectionPoint:
    url: str
    param: str
    value: str  # the original (baseline) value of the parameter


class SqliAgent(Agent):
    objective = "prove or refute SQL injection at one injection point"
    role = Role.worker("sqli")

    def run(self, ctx: AgentContext, target: str) -> dict:
        raise NotImplementedError("SqliAgent.run_point is the entry point; see Coordinator")

    def run_point(self, ctx: AgentContext, point: InjectionPoint) -> list[Finding]:
        if ctx.http is None:
            raise ValueError("SqliAgent requires an HTTP client in its context")

        # Defence in depth: never touch a URL that is not authorized, even
        # though the coordinator already authorized the target.
        if not ctx.authorize(point.url):
            return []

        if not ctx.roe.impact_level.allows_exploitation:
            ctx.audit.record(
                "worker_skip",
                objective=self.objective,
                url=point.url,
                param=point.param,
                reason="impact_level=off",
            )
            return []

        validator = SqliValidator()
        result = validator.validate(ctx.http, point.url, point.param, point.value)
        ctx.audit.record(
            "validate",
            vuln_class=validator.vuln_class,
            url=point.url,
            param=point.param,
            confirmed=result.confirmed,
            technique=result.technique,
        )
        if not result.confirmed:
            return []

        finding = Finding(
            title=f"SQL injection in parameter '{point.param}'",
            severity=Severity.HIGH,
            target=point.url,
            cwe=validator.cwe,
            status=Status.EXPLOITED,
            confidence=0.99,
            description=result.detail,
            reproduction=(
                f"Against {point.url}, compare the responses to "
                f"{point.param}={point.value} (baseline), an always-true variant, "
                f"and an always-false variant. Technique: {result.technique}."
            ),
            remediation=(
                "Use parameterized queries / prepared statements; never build SQL by "
                "string concatenation. Apply least-privilege database accounts and "
                "input validation as defence in depth."
            ),
            evidence=result.evidence,
        )
        return [finding]
