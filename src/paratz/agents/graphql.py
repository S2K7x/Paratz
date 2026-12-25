"""GraphQL workers: one object check, or one restricted field and role.

Like every worker they are short-lived, re-check scope, respect the impact-level
gate and leave the decision to a deterministic validator. They only send
``query`` operations.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from ..findings import Finding, Severity, Status
from ..graphql import GraphqlSpec, Route, Tree, path_tree, paths_with, without
from ..http import HttpClient
from ..roe import ANONYMOUS, Account
from ..validators.graphql import GraphqlFieldValidator
from .base import Agent, AgentContext
from .idor import IdorAgent, IdorProbe

MAX_PRIVATE_FIELDS = 3
MAX_RETRIES = 3


@dataclass
class GraphqlObjectProbe(IdorProbe):
    """An IDOR probe whose object reference is an argument of a query operation."""

    query: GraphqlSpec | None = None

    def spec(self) -> GraphqlSpec:
        assert self.query is not None
        return self.query


@dataclass
class GraphqlFieldProbe:
    url: str
    name: str  # "Type.field"
    actor: Account  # the role under test, which the rule leaves out
    privileged: Account
    routes: list[tuple[Route, str]] = field(default_factory=list)  # with the id to ask for

    @property
    def is_anonymous(self) -> bool:
        return self.actor.role == ANONYMOUS


def _may_run(agent: Agent, ctx: AgentContext, url: str, param: str) -> bool:
    if ctx.http is None:
        raise ValueError(f"{type(agent).__name__} requires an HTTP client in its context")
    if not ctx.authorize(url):
        return False
    if not ctx.roe.impact_level.allows_exploitation:
        ctx.audit.record(
            "worker_skip",
            objective=agent.objective,
            url=url,
            param=param,
            reason="impact_level=off",
        )
        return False
    return True


class GraphqlObjectAgent(IdorAgent):
    """Finds which field of the victim's object holds the private text, then runs
    the cross-account differential on that field alone.

    Asking for one field keeps timestamps, and fields the API does guard, from
    hiding a leak in another one.
    """

    objective = "prove or refute unauthorized GraphQL access to one object of another account"
    vuln_class = "graphql"

    def run_probe(self, ctx: AgentContext, probe: GraphqlObjectProbe) -> list[Finding]:
        if not _may_run(self, ctx, probe.url, probe.param):
            return []
        found_paths = self.private_paths(ctx.http, probe)
        if not found_paths:
            self.inconclusive = f"'{probe.victim.name}' did not get its 'private_text' back"
            return []
        for narrowed in found_paths:
            found = super().run_probe(ctx, narrowed)
            if found:
                return found
        return []

    @staticmethod
    def private_paths(http: HttpClient, probe: GraphqlObjectProbe) -> list[GraphqlObjectProbe]:
        """``probe``, once per field in which the victim sees its own private text."""
        spec, text = probe.spec(), probe.private_text or ""
        tree = spec.tree
        paths: list[tuple[str, ...]] = []
        for _ in range(MAX_RETRIES):
            own = replace(spec, tree=tree).read(http, probe.victim_value, probe.victim.headers)
            paths = paths_with(own.value, tree, text) if text else []
            # One refused non-null field empties the whole object: ask without it.
            smaller: Tree | None = tree
            for path in own.error_paths if tree else []:
                smaller = without(smaller or {}, path)
            if paths or not smaller or smaller == tree:
                break
            tree = smaller
        return [
            replace(probe, query=replace(spec, tree=path_tree(path)))
            for path in paths[:MAX_PRIVATE_FIELDS]
        ]


class GraphqlFieldAgent(Agent):
    objective = "prove or refute unauthorized GraphQL access to one restricted field"

    def __init__(self) -> None:
        self.confirmed = False
        self.inconclusive = ""

    def run(self, ctx: AgentContext, target: str) -> dict:
        raise NotImplementedError("GraphqlFieldAgent.run_probe is the entry point; see Coordinator")

    def run_probe(self, ctx: AgentContext, probe: GraphqlFieldProbe) -> list[Finding]:
        if not _may_run(self, ctx, probe.url, probe.name):
            return []
        validator = GraphqlFieldValidator()
        role, allowed = probe.actor.role, probe.privileged.role
        denied, open_reasons = 0, []
        for route, value in probe.routes:
            result = validator.validate(
                ctx.http,
                route,
                value,
                role=role,
                actor_headers=None if probe.is_anonymous else probe.actor.headers,
                privileged_role=allowed,
                privileged_headers=probe.privileged.headers,
            )
            ctx.audit.record(
                "validate",
                vuln_class=validator.vuln_class,
                url=probe.url,
                param=probe.name,
                operation=route.spec.param,
                attacker=probe.actor.name,
                victim=probe.privileged.name,
                role=role,
                privileged_role=allowed,
                confirmed=result.confirmed,
                inconclusive=result.inconclusive,
                technique=result.technique,
            )
            if result.confirmed:
                self.confirmed = True
                return [self._finding(probe, route, value, result)]
            if result.inconclusive:
                open_reasons.append(f"{route.spec.param}: {result.inconclusive}")
            else:
                denied += 1
        # A route the allowed account cannot use either (an id of another kind of
        # object) says nothing. One clear refusal is an answer.
        if not denied:
            self.inconclusive = "; ".join(open_reasons)
        return []

    @staticmethod
    def _finding(probe, route, value, result) -> Finding:
        role, allowed = probe.actor.role, probe.privileged.role
        if probe.is_anonymous:
            title = f"GraphQL: '{probe.name}', reserved for '{allowed}', is open to anyone"
            how = "Without any credentials, send"
        else:
            title = f"GraphQL: role '{role}' can read the restricted field '{probe.name}'"
            how = f"Authenticate as '{probe.actor.name}' (role '{role}') and send"
        return Finding(
            title=title,
            severity=Severity.HIGH,
            target=probe.url,
            cwe="CWE-306" if probe.is_anonymous else "CWE-862",
            status=Status.EXPLOITED,
            confidence=0.99,
            description=result.detail,
            reproduction=(
                f"{how} {route.spec.describe(value)}. The value of '{probe.name}' is the one "
                f"'{probe.privileged.name}' (role '{allowed}') receives for the same object. "
                f"Technique: {result.technique}."
            ),
            remediation=(
                "Check the role in the resolver of this field (or in the business layer it "
                "calls), so that every query path to it is covered, and deny by default. "
                "Turning introspection off is not a control."
            ),
            evidence=result.evidence,
            # One missing check, whichever role it lets through.
            signature=f"graphql:{probe.url}:{probe.name}",
            replay=[
                {
                    "kind": "graphql-field",
                    "url": probe.url,
                    "field": probe.name,
                    "role": role,
                    "operation": route.spec.param,
                    "path": list(route.parent),
                }
            ],
        )
