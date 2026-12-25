"""Access worker: one cell of the authorization matrix (one role, one endpoint).

Like every worker it is short-lived, re-checks scope, respects the impact-level
gate and leaves the decision to a deterministic validator. It only sends GET.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from ..findings import Finding, Severity, Status
from ..roe import ANONYMOUS, Account
from ..validators.access import AccessValidator, AnonymousAccessValidator
from .base import Agent, AgentContext

MISSING_PAGE = "paratz-no-such-page"


@dataclass
class AccessProbe:
    url: str
    actor: Account  # the role under test, which the policy does not allow
    privileged: Account  # an account whose role is allowed
    restricted_text: str = ""  # only for the anonymous role, which needs it

    @property
    def is_anonymous(self) -> bool:
        return self.actor.role == ANONYMOUS

    @property
    def control_url(self) -> str:
        """A sibling of ``url`` that cannot exist: its last segment replaced."""
        parts = urlsplit(self.url)
        parent = parts.path.rstrip("/").rpartition("/")[0]
        return parts._replace(path=f"{parent}/{MISSING_PAGE}").geturl()


class AccessAgent(Agent):
    objective = "prove or refute a privilege escalation: one role, one restricted endpoint"

    def __init__(self) -> None:
        # What the experiment established, for the matrix in the report.
        self.confirmed = False
        self.inconclusive = ""

    def run(self, ctx: AgentContext, target: str) -> dict:
        raise NotImplementedError("AccessAgent.run_probe is the entry point; see Coordinator")

    def run_probe(self, ctx: AgentContext, probe: AccessProbe) -> list[Finding]:
        if ctx.http is None:
            raise ValueError("AccessAgent requires an HTTP client in its context")
        # The control request must be in scope as well: without it the
        # experiment cannot tell a real page from a catch-all reply.
        if not (ctx.authorize(probe.url) and ctx.authorize(probe.control_url)):
            self.inconclusive = "the page or its control request is outside the authorized scope"
            return []
        if not ctx.roe.impact_level.allows_exploitation:
            ctx.audit.record(
                "worker_skip", objective=self.objective, url=probe.url, reason="impact_level=off"
            )
            return []

        role, allowed = probe.actor.role, probe.privileged.role
        validator: AccessValidator | AnonymousAccessValidator
        if probe.is_anonymous:
            validator = AnonymousAccessValidator()
            result = validator.validate(
                ctx.http,
                probe.url,
                probe.control_url,
                restricted_text=probe.restricted_text,
                privileged_role=allowed,
                privileged_headers=probe.privileged.headers,
            )
        else:
            validator = AccessValidator()
            result = validator.validate(
                ctx.http,
                probe.url,
                probe.control_url,
                role=role,
                actor_headers=probe.actor.headers,
                privileged_role=allowed,
                privileged_headers=probe.privileged.headers,
            )
        self.confirmed, self.inconclusive = result.confirmed, result.inconclusive
        ctx.audit.record(
            "validate",
            vuln_class=validator.vuln_class,
            url=probe.url,
            attacker=probe.actor.name,
            victim=probe.privileged.name,
            role=role,
            privileged_role=allowed,
            confirmed=result.confirmed,
            inconclusive=result.inconclusive,
            technique=result.technique,
        )
        if not result.confirmed:
            return []
        if probe.is_anonymous:
            title = f"Missing login check: a page reserved for '{allowed}' is open to anyone"
            how = "Without any credentials, send"
            fix = (
                "Require a login and check the role on the server for every request to this "
                "endpoint, and deny by default. An unpublished URL is not a control."
            )
        else:
            title = f"Privilege escalation: role '{role}' can read a page reserved for others"
            how = f"Authenticate as '{probe.actor.name}' (role '{role}') and send"
            fix = (
                "Check the role on the server for every request to this endpoint, and "
                "deny by default. Hiding the link in the interface is not a control."
            )
        return [
            Finding(
                title=title,
                severity=Severity.HIGH,
                target=probe.url,
                cwe=validator.cwe,
                status=Status.EXPLOITED,
                confidence=0.99,
                description=result.detail,
                reproduction=(
                    f"{how} GET {probe.url}. The response is identical to the one "
                    f"'{probe.privileged.name}' (role '{allowed}') receives. "
                    f"Technique: {result.technique}."
                ),
                remediation=fix,
                evidence=result.evidence,
                signature=f"access:{probe.url}:{role}",
                replay=[{"kind": "access", "url": probe.url, "role": role}],
            )
        ]
