"""Mass-assignment worker: one protected field of one test account's own object.

The only worker that changes data. It re-checks every gate itself before the
first request: scope for both URLs, the impact level and ``allow_destructive``.
The original value goes to the audit log *before* the write, so it can be put
back by hand even if Paratz is killed in between.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from ..findings import Finding, Severity, Status
from ..roe import Account
from ..validators.massassign import MassAssignmentValidator
from .base import Agent, AgentContext


@dataclass
class MassAssignmentProbe:
    url: str  # receives the PATCH
    read_url: str  # shows the stored object
    account: Account
    field: str
    value: Any  # what the account must not be able to set
    object_path: str = ""


class MassAssignmentAgent(Agent):
    objective = "prove or refute a mass assignment: one protected field, one own object"

    def __init__(self) -> None:
        # What the experiment established, for the report.
        self.inconclusive = ""
        self.also_changed: tuple[str, ...] = ()
        self.write_status = 0  # the reply to the write
        # Set when the original value could not be put back: what to do by hand.
        self.restore_by_hand = ""

    def run(self, ctx: AgentContext, target: str) -> dict:
        raise NotImplementedError(
            "MassAssignmentAgent.run_probe is the entry point; see Coordinator"
        )

    def run_probe(self, ctx: AgentContext, probe: MassAssignmentProbe) -> list[Finding]:
        if ctx.http is None:
            raise ValueError("MassAssignmentAgent requires an HTTP client in its context")
        if not (ctx.authorize(probe.url) and ctx.authorize(probe.read_url)):
            self.inconclusive = "outside the authorized scope"
            return []
        for blocked, reason in (
            (not ctx.roe.impact_level.allows_exploitation, "impact_level=off"),
            (not ctx.roe.allow_destructive, "allow_destructive=false"),
        ):
            if blocked:
                self.inconclusive = f"writing is not allowed ({reason})"
                ctx.audit.record(
                    "worker_skip", objective=self.objective, url=probe.url, reason=reason
                )
                return []

        who = {"url": probe.url, "param": probe.field, "attacker": probe.account.name}
        originals: list[Any] = []

        def before_write(original: Any) -> None:
            originals.append(original)
            ctx.audit.record("data_write", original=original, value=probe.value, **who)

        validator = MassAssignmentValidator()
        try:
            result = validator.validate(
                ctx.http,
                probe.url,
                probe.read_url,
                probe.field,
                probe.value,
                probe.account.headers,
                object_path=probe.object_path,
                before_write=before_write,
            )
        finally:
            if validator.written:
                self.also_changed = validator.also_changed
                if validator.not_restored:
                    self.restore_by_hand = (
                        f"field '{probe.field}' of {probe.url} (account "
                        f"'{probe.account.name}') may still have the test value "
                        f"{json.dumps(probe.value)}; it was {json.dumps(originals[0])}"
                    )
                ctx.audit.record(
                    "data_restore",
                    restored=not validator.not_restored,
                    also_changed=list(validator.also_changed),
                    **who,
                )
        self.inconclusive = result.inconclusive
        self.write_status = validator.write_status
        ctx.audit.record(
            "validate",
            vuln_class=validator.vuln_class,
            confirmed=result.confirmed,
            inconclusive=result.inconclusive,
            technique=result.technique,
            **who,
        )
        if not result.confirmed:
            return []
        body = json.dumps({probe.field: probe.value})
        return [
            Finding(
                title=f"Mass assignment: an account can set its own '{probe.field}'",
                severity=Severity.HIGH,
                target=probe.url,
                cwe=validator.cwe,
                status=Status.EXPLOITED,
                confidence=0.99,
                description=result.detail,
                reproduction=(
                    f"Authenticate as '{probe.account.name}' and send PATCH {probe.url} with "
                    f"the JSON body {body}, then GET {probe.read_url}: '{probe.field}' has the "
                    f"new value. Put the original value back afterwards. "
                    f"Technique: {result.technique}."
                ),
                remediation=(
                    "Accept only an explicit list of fields the user may change, and ignore or "
                    "reject the rest on the server. Change privileged fields through a separate "
                    "endpoint that checks the role."
                ),
                evidence=result.evidence,
                signature=f"mass:{probe.url}:{probe.field}",
                replay=[
                    {
                        "kind": "mass",
                        "url": probe.url,
                        "field": probe.field,
                        "account": probe.account.name,
                    }
                ],
            )
        ]
