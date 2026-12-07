"""IDOR worker: a short-lived agent probing one attacker/victim object pair.

The coordinator spawns one of these per (injection point, attacker, victim,
victim object) combination. Like every worker it holds no state across runs,
re-checks scope, respects the impact-level gate, and hands the decision to a
deterministic validator. A finding is emitted only when the validator *proves*
the unauthorized cross-account read, so it is born EXPLOITED or not at all.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..findings import Finding, Severity, Status
from ..llm.base import Role
from ..roe import Account
from ..validators.idor import IdorValidator
from .base import Agent, AgentContext


@dataclass
class IdorProbe:
    url: str
    param: str
    attacker: Account
    victim: Account
    victim_value: str  # an object the victim owns and the attacker must not read
    attacker_value: str  # an object the attacker owns (the control / baseline)


class IdorAgent(Agent):
    objective = "prove or refute an IDOR between two accounts at one object reference"
    role = Role.worker("idor")

    def run(self, ctx: AgentContext, target: str) -> dict:
        raise NotImplementedError("IdorAgent.run_probe is the entry point; see Coordinator")

    def run_probe(self, ctx: AgentContext, probe: IdorProbe) -> list[Finding]:
        if ctx.http is None:
            raise ValueError("IdorAgent requires an HTTP client in its context")

        # Defence in depth: never touch a URL that is not authorized, even
        # though the coordinator already authorized the target.
        if not ctx.authorize(probe.url):
            return []

        if not ctx.roe.impact_level.allows_exploitation:
            ctx.audit.record(
                "worker_skip",
                objective=self.objective,
                url=probe.url,
                param=probe.param,
                reason="impact_level=off",
            )
            return []

        validator = IdorValidator()
        result = validator.validate(
            ctx.http,
            probe.url,
            probe.param,
            attacker_headers=probe.attacker.headers,
            attacker_value=probe.attacker_value,
            victim_headers=probe.victim.headers,
            victim_value=probe.victim_value,
        )
        ctx.audit.record(
            "validate",
            vuln_class=validator.vuln_class,
            url=probe.url,
            param=probe.param,
            attacker=probe.attacker.name,
            victim=probe.victim.name,
            confirmed=result.confirmed,
            technique=result.technique,
        )
        if not result.confirmed:
            return []

        finding = Finding(
            title=(
                f"IDOR: account '{probe.attacker.name}' can read account "
                f"'{probe.victim.name}' object via parameter '{probe.param}'"
            ),
            severity=Severity.HIGH,
            target=probe.url,
            cwe=validator.cwe,
            status=Status.EXPLOITED,
            confidence=0.99,
            description=result.detail,
            reproduction=(
                f"Authenticate as '{probe.attacker.name}' and request {probe.url} with "
                f"{probe.param}={probe.victim_value} (an object owned by "
                f"'{probe.victim.name}'). The response matches what '{probe.victim.name}' "
                f"receives for their own object, while '{probe.attacker.name}' requesting "
                f"their own object ({probe.param}={probe.attacker_value}) returns different "
                "content. Technique: cross-account differential."
            ),
            remediation=(
                "Enforce object-level authorization on every request: check that the "
                "authenticated user owns (or is permitted to access) the referenced object "
                "before returning it. Prefer unguessable/indirect references and deny by "
                "default."
            ),
            evidence=result.evidence,
            # Direction-independent: both attacker/victim directions of one
            # endpoint share a signature, so dedup collapses them into one.
            signature=f"idor:{probe.url}:{probe.param}",
        )
        return [finding]
