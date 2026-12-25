"""Which GraphQL authorization tests a scan runs.

Two kinds, both built from the operator's declarations plus the schema:

- **object**: a query operation with an object-id argument, asked by one account
  for another account's object. As with a discovered query parameter, nothing
  tells a private object from a shared one, so the victim needs a
  ``private_text``.
- **field**: a field listed in ``restricted_fields``, read by every declared role
  the rule leaves out, and without credentials.

The reviewed plan and the coordinator both use :func:`graphql_plan`, so they
cannot disagree.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .access import idor_notes, permitted_idor_probes
from .agents.graphql import GraphqlFieldProbe, GraphqlObjectProbe
from .discovery import STATE_CHANGING, CrawlResult
from .graphql import GraphqlSchema, GraphqlSpec, Route, routes, subtree
from .roe import ANONYMOUS, Account, RulesOfEngagement

PROVEN = "unauthorized read proven"
MAX_OBJECT_PROBES = 500


@dataclass
class GraphqlCell:
    """One tested operation or field, as the report shows it."""

    url: str
    what: str  # "user(id)" or "User.salary"
    who: str  # "alice -> bob" or a role
    outcome: str = "not tested"  # PROVEN | "denied" | "not proven" | "not concluded"
    detail: str = ""


@dataclass
class GraphqlPlan:
    objects: list[GraphqlObjectProbe] = field(default_factory=list)
    fields: list[GraphqlFieldProbe] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def ids(self) -> list[str]:
        every = [object_test_id(p) for p in self.objects] + [field_test_id(p) for p in self.fields]
        return list(dict.fromkeys(every))


def object_test_id(p: GraphqlObjectProbe) -> str:
    return f"graphql:object:{p.param}:{p.attacker.name}>{p.victim.name}@{p.url}"


def field_test_id(p: GraphqlFieldProbe) -> str:
    return f"graphql:field:{p.name}:{p.actor.role}@{p.url}"


def graphql_plan(
    roe: RulesOfEngagement, accounts: list[Account], crawl: CrawlResult | None
) -> GraphqlPlan:
    """Every GraphQL test for ``accounts`` (the usable ones)."""
    plan = GraphqlPlan()
    if not roe.graphql:
        return plan
    if crawl is None:
        plan.notes.append("the GraphQL schema is not known yet: run the discovery first")
        return plan
    plan.notes += crawl.graphql_notes
    for schema in crawl.graphql:
        _object_probes(plan, schema, roe, accounts)
        _field_probes(plan, schema, accounts)
        if schema.mutations:
            plan.notes.append(f"{schema.url}: {schema.mutations} mutation(s) are never sent")
    return plan


def _object_probes(
    plan: GraphqlPlan, schema: GraphqlSchema, roe: RulesOfEngagement, accounts: list[Account]
) -> None:
    specs: list[GraphqlSpec] = []
    for op in schema.queries.values():
        ids = [a for a in op.args if a.is_object_id]
        if not ids:
            continue
        where = f"{schema.url}: query '{op.name}'"
        if STATE_CHANGING.search(op.name):
            plan.notes.append(f"{where}: the name suggests that it changes data or logs out")
            continue
        usable, tree = subtree(schema, op.type)
        if not usable:
            plan.notes.append(f"{where}: no field of its result can be asked for directly")
            continue
        fit = [a for a in ids if all(n is a for n in op.needed_args)]
        if not fit:
            plan.notes.append(f"{where}: it needs other arguments than an object id")
        specs += [GraphqlSpec.build(schema.url, op.name, a, tree) for a in fit]
    if not specs:
        return

    owners = [a for a in accounts if a.owned_object_ids]
    if len(owners) < 2:
        plan.notes.append(
            f"{schema.url}: objects are not tested; two accounts with 'owned_object_ids' are needed"
        )
        return
    silent = [a.name for a in owners if not a.private_text]
    if silent:
        plan.notes.append(
            f"{schema.url}: objects of {', '.join(silent)} are not tested; give the account a "
            "'private_text' that only its own objects contain"
        )
    probes: list[GraphqlObjectProbe] = []
    mismatched: set[str] = set()
    for spec in specs:
        for attacker in owners:
            own = attacker.owned_object_ids[0]
            for victim in owners:
                if victim is attacker or not victim.private_text:
                    continue
                for wanted in dict.fromkeys(victim.owned_object_ids):
                    if wanted == own:
                        continue
                    if spec.arg.coerce(own) is None or spec.arg.coerce(wanted) is None:
                        mismatched.add(spec.param)
                        continue
                    probes.append(
                        GraphqlObjectProbe(
                            url=schema.url,
                            param=spec.param,
                            attacker=attacker,
                            victim=victim,
                            victim_value=wanted,
                            attacker_value=own,
                            location="graphql",
                            private_text=victim.private_text,
                            query=spec,
                        )
                    )
    plan.notes += [
        f"{schema.url}: {name} takes an integer, which not every owned id is"
        for name in sorted(mismatched)
    ]
    plan.notes += idor_notes(probes, roe.access_rules)
    allowed = permitted_idor_probes(probes, roe.access_rules)
    if len(allowed) > MAX_OBJECT_PROBES:
        plan.notes.append(
            f"{schema.url}: {len(allowed) - MAX_OBJECT_PROBES} object test(s) left out "
            f"(limit {MAX_OBJECT_PROBES})"
        )
    plan.objects += allowed[:MAX_OBJECT_PROBES]


def _field_probes(plan: GraphqlPlan, schema: GraphqlSchema, accounts: list[Account]) -> None:
    by_role: dict[str, Account] = {}
    for account in accounts:
        if account.role:
            by_role.setdefault(account.role, account)
    any_ids = [i for a in accounts for i in a.owned_object_ids]

    for name, roles in schema.restricted.items():
        where = f"{schema.url}: restricted field {name}"
        type_name, _, field_name = name.partition(".")
        if field_name not in schema.types.get(type_name, {}):
            plan.notes.append(f"{where}: not in the schema")
            continue
        privileged = next((by_role[r] for r in roles if r in by_role), None)
        if privileged is None:
            plan.notes.append(f"{where}: no usable account has the role {' or '.join(roles)}")
            continue
        found = routes(schema, name, STATE_CHANGING)
        if not found:
            plan.notes.append(f"{where}: no query operation reaches it in a way that can be judged")
            continue
        # Anonymous first: if anyone can read it, that is the headline.
        actors = [Account(ANONYMOUS, role=ANONYMOUS)]
        actors += [a for role, a in by_role.items() if role not in roles]
        for actor in actors:
            ids = [*actor.owned_object_ids, *any_ids]
            ready = [r for r in (_with_id(route, ids) for route in found) if r is not None]
            if ready:
                plan.fields.append(
                    GraphqlFieldProbe(schema.url, name, actor, privileged, routes=ready)
                )
            else:
                plan.notes.append(
                    f"{where}: not tested as '{actor.role}'; no account has an owned id that "
                    "the query accepts"
                )


def _with_id(route: Route, ids: list[str]) -> tuple[Route, str] | None:
    arg = route.spec.arg
    if arg is None:
        return route, ""
    value = next((i for i in ids if arg.coerce(i) is not None), None)
    return None if value is None else (route, value)
