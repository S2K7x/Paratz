"""IDOR worker: a short-lived agent probing one attacker/victim object pair.

The coordinator spawns one of these per (injection point, attacker, victim,
victim object) combination. Like every worker it holds no state across runs,
re-checks scope, respects the impact-level gate, and hands the decision to a
deterministic validator. A finding is emitted only when the validator *proves*
the unauthorized cross-account read, so it is born EXPLOITED or not at all.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..findings import Finding, Severity, Status
from ..http import RequestSpec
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
    # Where the object reference lives in the request. v0.3 probes query
    # parameters on a GET; v0.4 adds path points (a REST-style identifier in one
    # URL path segment, e.g. the ``42`` in ``/api/profile/42``) and form points
    # (an object reference carried in a POST request body, e.g. ``record=42``),
    # both discovered by the crawler and neither appearing as a query parameter.
    # JSON points carry the reference in one field of an ``application/json``
    # object body (a discovered form declaring ``enctype="application/json"``),
    # the shape an API behind a single-page app accepts.
    location: str = "query"  # "query" | "path" | "form" | "json" | "graphql"
    # For a path point, which path segment of ``url`` the reference occupies.
    segment_index: int | None = None
    # For a form or JSON point, the form's other fields, replayed with every probe so the
    # baseline request stays the real submission (only ``param`` is substituted).
    siblings: dict[str, str] = field(default_factory=dict)
    # Set for a discovered query parameter, which may just as well be a page
    # number: the proof then also needs this text, private to the victim, in the
    # reply. Kept out of ``repr`` because it may be personal data.
    private_text: str | None = field(default=None, repr=False)

    def spec(self) -> RequestSpec:
        """How the validator must send a probe for this object reference."""
        if self.location == "path":
            return RequestSpec.path(self.url, self.segment_index, self.param)
        if self.location == "form":
            return RequestSpec.form(self.url, self.param, self.siblings)
        if self.location == "json":
            return RequestSpec.json(self.url, self.param, self.siblings)
        return RequestSpec.query(self.url, self.param)


def _signature(probe: IdorProbe) -> str:
    """Dedup signature; the location keeps same-URL path/body/json/query IDORs apart."""
    if probe.location == "path":
        return f"idor:{probe.url}:path{probe.segment_index}"
    if probe.location == "form":
        return f"idor:{probe.url}:body:{probe.param}"
    if probe.location == "json":
        return f"idor:{probe.url}:json:{probe.param}"
    if probe.location == "graphql":
        return f"idor:{probe.url}:graphql:{probe.param}"
    return f"idor:{probe.url}:{probe.param}"


def _replay(probe: IdorProbe) -> dict[str, Any]:
    """How to repeat this probe. Says only *that* a private text is needed."""
    who = {
        "url": probe.url,
        "param": probe.param,
        "attacker": probe.attacker.name,
        "victim": probe.victim.name,
        "victim_value": probe.victim_value,
        "attacker_value": probe.attacker_value,
    }
    if probe.location == "graphql":
        return {"kind": "graphql-object", **who}
    return {
        "kind": "idor",
        **who,
        "location": probe.location,
        "segment_index": probe.segment_index,
        "siblings": dict(probe.siblings),
        "private": probe.private_text is not None,
    }


class IdorAgent(Agent):
    objective = "prove or refute an IDOR between two accounts at one object reference"
    role = Role.worker("idor")
    vuln_class = IdorValidator.vuln_class  # the stage its audit records belong to

    def __init__(self) -> None:
        # Why the last experiment could not decide, if it could not.
        self.inconclusive = ""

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

        spec = probe.spec()
        validator = IdorValidator()
        result = validator.validate(
            ctx.http,
            probe.url,
            probe.param,
            attacker_headers=probe.attacker.headers,
            attacker_value=probe.attacker_value,
            victim_headers=probe.victim.headers,
            victim_value=probe.victim_value,
            spec=spec,
            private_text=probe.private_text,
        )
        ctx.audit.record(
            "validate",
            vuln_class=self.vuln_class,
            url=probe.url,
            param=probe.param,
            location=probe.location,
            attacker=probe.attacker.name,
            victim=probe.victim.name,
            confirmed=result.confirmed,
            technique=result.technique,
        )
        self.inconclusive = result.inconclusive
        if not result.confirmed:
            return []

        if probe.location == "path":
            where = f"path segment {probe.segment_index}"
        elif probe.location == "form":
            where = f"body field '{probe.param}'"
        elif probe.location == "json":
            where = f"JSON body field '{probe.param}'"
        elif probe.location == "graphql":
            where = f"GraphQL query '{probe.param}'"
        else:
            where = f"parameter '{probe.param}'"
        finding = Finding(
            title=(
                f"IDOR: account '{probe.attacker.name}' can read account "
                f"'{probe.victim.name}' object via {where}"
            ),
            severity=Severity.HIGH,
            target=probe.url,
            cwe=validator.cwe,
            status=Status.EXPLOITED,
            confidence=0.99,
            description=result.detail,
            reproduction=(
                f"Authenticate as '{probe.attacker.name}' and send "
                f"{spec.describe(probe.victim_value)} (an object owned by "
                f"'{probe.victim.name}'). The response matches what '{probe.victim.name}' "
                f"receives for their own object, while '{probe.attacker.name}' requesting "
                f"their own object ({spec.describe(probe.attacker_value)}) returns different "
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
            # endpoint share a signature, so dedup collapses them into one. The
            # location is folded in so a path-segment, body-field, JSON-field
            # and query-parameter IDOR on the same URL stay distinct findings.
            signature=_signature(probe),
            replay=[_replay(probe)],
        )
        return [finding]
