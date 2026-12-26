"""The test plan: what a scan *would* test, before anything is sent.

The web UI's "Threat model" screen shows this plan so the user can review it,
untick tests, and approve. The approved test ids are then handed to the
``Coordinator``, which runs only those (``approved=``) and records the choice
in the audit log. Without a plan (``paratz scan``), every test runs as before.

The plan is computed from exactly what the coordinator uses — the query
parameters of the target URL and the accounts in the rules of engagement — so
it never promises a test the scan would not run, and never hides one it would.

v0.4 adds two kinds of rows. **Scripted logins** (an account with a ``login``
block) are listed as their own tests, since a login sends credentials: an
unticked login is not performed and that account is left out. **Discovered
inputs**: on request the user can first run a read-only discovery crawl
(:func:`discover_for_plan`, GET only, scope-checked, bounded); every link
parameter, form field, JSON field and REST-style path id it finds becomes one
row per test class, and the coordinator then reuses that same crawl (it does
not crawl again under a plan) and tests only the approved inputs.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import Any

from .access import (
    access_plan,
    access_test_id,
    idor_notes,
    permitted_idor_probes,
    unchecked_pages,
)
from .audit import AuditLog
from .browser.base import BrowserProbe
from .coordinator import (
    DiscoveredInputs,
    discovered_idor_notes,
    discovered_idor_probes,
    discovered_inputs,
    idor_probes,
    injection_points,
    login_test_id,
    point_id,
    probe_id,
    test_id,
)
from .discovery import Crawler, CrawlResult
from .graphql import GraphqlError, import_graphql, load_schema_file
from .graphql_plan import field_test_id, graphql_plan, object_test_id
from .http import HttpClient
from .massassign import mass_plan, mass_test_id
from .openapi import SpecError, import_spec
from .roe import RulesOfEngagement
from .source import SourceError, load_source
from .whitebox import import_source

__all__ = [
    "CLASSES",
    "DiscoveryRefused",
    "PlannedTest",
    "build_plan",
    "discover_for_plan",
    "selectable_ids",
    "test_id",
]

MAX_SUGGESTED = 10  # unprotected pages named in one plan row

_WHERE = {
    "query": "a query parameter of a discovered link, GET form or API operation",
    "form": "a field of a discovered POST form or API operation (request body)",
    "json": "a field of a discovered JSON request body",
    "path": "an identifier-shaped segment of a discovered URL path",
}

CLASSES = {
    "sqli": {
        "label": "SQL injection",
        "validator": "boolean differential: an always-true and an always-false "
        "condition must change the response, reproducibly",
        "impact": "read-only requests",
    },
    "idor": {
        "label": "Access control / IDOR",
        "validator": "the attacker account reads an object the victim owns, "
        "compared with the attacker's own object",
        "impact": "read-only requests",
    },
    "access": {
        "label": "Privilege escalation",
        "validator": "a role your access rules leave out gets the same page as an "
        "allowed role; a missing page must differ, and so must an anonymous request "
        "unless your rule names a text only the restricted page has",
        "impact": "read-only requests",
    },
    "graphql": {
        "label": "GraphQL authorization",
        "validator": "another account gets the owner's private text, or a role your rules "
        "leave out gets the same field value as an allowed role",
        "impact": "query operations only, never a mutation",
    },
    "xss": {
        "label": "Reflected XSS",
        "validator": "the payload must execute in a headless browser",
        "impact": "non-destructive",
    },
    "mass": {
        "label": "Mass assignment",
        "validator": "a separate read must show the value that was sent, where the original "
        "value was",
        "impact": "CHANGES DATA: one field of the account's own object, restored afterwards",
    },
    "login": {
        "label": "Scripted login",
        "validator": "none — it sets up the account's session; it proves nothing",
        "impact": "sends this account's credentials to the login URL",
    },
}


class DiscoveryRefused(Exception):
    """A discovery crawl that must not run (scope, impact level)."""


def discover_for_plan(
    target: str,
    roe: RulesOfEngagement,
    http: HttpClient,
    audit: AuditLog,
    browser: BrowserProbe | None = None,
) -> CrawlResult:
    """Run the read-only discovery crawl whose inputs the plan will list.

    The same ``Crawler`` a ``paratz scan`` runs — GET only, every URL checked
    against the RoE scope before it is fetched, bounded — seeded with the
    target. The one POST is the introspection query to a GraphQL endpoint the RoE
    names without a ``schema`` file. It attacks nothing; it only finds inputs for the user to review.
    Refused when the target is out of scope or the impact level is ``off``
    (which promises no traffic at all).
    """
    decision = roe.scope.authorize(target)
    if not decision.allowed:
        raise DiscoveryRefused(f"refused: {decision.reason}")
    if not roe.impact_level.allows_exploitation:
        raise DiscoveryRefused("impact level off: discovery sends no traffic")
    audit.record(
        "plan_discovery_start",
        target=target,
        authorized_by=roe.authorized_by,
        impact_level=roe.impact_level.value,
    )
    # Inputs declared by the RoE's API specifications, first: importing sends
    # nothing, so an unusable file is reported before any traffic.
    declared = CrawlResult()
    for spec in roe.api_specs:
        try:
            import_spec(declared, spec, target, roe.scope.is_authorized, audit)
        except SpecError as exc:
            raise DiscoveryRefused(str(exc)) from exc
    try:
        trees = [load_source(folder) for folder in roe.source_dirs]
    except SourceError as exc:
        raise DiscoveryRefused(str(exc)) from exc
    for rule in roe.graphql:
        try:
            if rule.schema:
                load_schema_file(rule.schema)
        except GraphqlError as exc:
            raise DiscoveryRefused(str(exc)) from exc
    crawl = Crawler(
        http=http, authorize=roe.scope.is_authorized, audit=audit, browser=browser
    ).crawl([target])
    crawl.declared = declared.declared
    crawl.declared_gets = declared.declared_gets
    crawl.spec_operations = declared.spec_operations
    crawl.spec_skipped = declared.spec_skipped
    import_source(crawl, trees, target, roe.scope.is_authorized, audit)
    crawl.graphql_notes += import_graphql(crawl, roe, target, http, roe.scope.is_authorized, audit)
    audit.record(
        "plan_discovery_end",
        target=target,
        pages=len(crawl.pages),
        forms=len(crawl.forms),
        rendered_pages=len(crawl.rendered_pages),
    )
    return crawl


@dataclass
class PlannedTest:
    id: str | None  # None for an informative row that cannot be selected
    vuln_class: str
    label: str
    url: str
    param: str | None
    why: str
    validator: str
    impact: str
    available: bool = True
    note: str | None = None
    attacker: str | None = None
    victim: str | None = None
    # Where the input lives: "target" (a parameter of the target URL) or, for a
    # discovered one, "query" | "form" | "json" | "path" | "graphql"; "login" for a
    # login, "page" for a whole page (authorization matrix).
    location: str = "target"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_plan(
    target: str,
    roe: RulesOfEngagement,
    browser_available: bool,
    discovery: CrawlResult | None = None,
) -> list[PlannedTest]:
    """Every test the coordinator would run against ``target``, in run order.

    ``discovery`` is the reviewed crawl (:func:`discover_for_plan`); its inputs
    are listed only when the impact level allows exploitation, exactly as the
    coordinator only tests them then.
    """
    points = injection_points(target)
    exploit = roe.impact_level.allows_exploitation
    off_note = None if exploit else "impact level off: the point is listed, no attack is sent"
    plan: list[PlannedTest] = []
    found = (
        discovered_inputs(discovery, points)
        if discovery is not None and exploit
        else DiscoveredInputs()
    )

    def item(cls: str, **fields: Any) -> PlannedTest:
        info = CLASSES[cls]
        return PlannedTest(
            vuln_class=cls,
            label=info["label"],
            validator=info["validator"],
            impact=info["impact"],
            **fields,
        )

    for account in roe.accounts:
        if account.login is None:
            continue
        plan.append(
            item(
                "login",
                id=login_test_id(account.name),
                url=account.login.url,
                param=None,
                attacker=account.name,
                why=f"Account '{account.name}' logs itself in ({account.login.encoding} "
                "login) and its session is refreshed if it expires. Untick it to keep "
                "this account out of the scan.",
                available=exploit,
                note=None if exploit else "impact level off: nobody logs in",
                location="login",
            )
        )

    for p in points:
        plan.append(
            item(
                "sqli",
                id=test_id("sqli", p.param),
                url=p.url,
                param=p.param,
                why=f"Query parameter '{p.param}' of the target URL; if it reaches a SQL "
                "query, true and false conditions answer differently.",
                note=off_note,
            )
        )
    for p in found.query + found.form + found.json + found.path:
        plan.append(
            item(
                "sqli",
                id=point_id("sqli", p),
                url=p.url,
                param=p.param,
                why=f"Discovered: '{p.param}' is {_WHERE[p.location]}; if it reaches a "
                "SQL query, true and false conditions answer differently.",
                location=p.location,
            )
        )

    if len(roe.accounts) < 2:
        plan.append(
            item(
                "idor",
                id=None,
                url=target,
                param=None,
                why="Cross-account access needs two authorized accounts, each with "
                "the object ids it owns.",
                available=False,
                note="add two accounts to paratz.roe.json to enable it",
            )
        )
    else:
        own = idor_probes(target, roe.accounts)
        discovered = discovered_idor_probes(found, roe.accounts)
        for note in idor_notes(own + discovered, roe.access_rules):
            plan.append(
                item(
                    "idor",
                    id=None,
                    url=target,
                    param=None,
                    why=note,
                    available=False,
                    note="add an 'all_objects' access rule to decide it",
                )
            )
        for note in discovered_idor_notes(found, roe.accounts):
            plan.append(
                item(
                    "idor",
                    id=None,
                    url=target,
                    param=None,
                    why=note,
                    available=False,
                    note="not tested",
                )
            )
        seen: set[str] = set()
        for probe in permitted_idor_probes(own, roe.access_rules):
            tid = test_id("idor", probe.param, probe.attacker.name, probe.victim.name)
            if tid in seen:
                continue
            seen.add(tid)
            plan.append(
                item(
                    "idor",
                    id=tid,
                    url=probe.url,
                    param=probe.param,
                    attacker=probe.attacker.name,
                    victim=probe.victim.name,
                    why=f"'{probe.param}' may reference an object: account "
                    f"'{probe.attacker.name}' tries to read objects owned by "
                    f"'{probe.victim.name}' (ids from your rules of engagement).",
                    note=off_note,
                )
            )
        seen_discovered: set[str] = set()
        for probe in permitted_idor_probes(discovered, roe.access_rules):
            tid = probe_id(probe)
            if tid in seen_discovered:
                continue
            seen_discovered.add(tid)
            plan.append(
                item(
                    "idor",
                    id=tid,
                    url=probe.url,
                    param=probe.param,
                    attacker=probe.attacker.name,
                    victim=probe.victim.name,
                    why=f"Discovered: '{probe.param}' is {_WHERE[probe.location]} and may "
                    f"reference an object: account '{probe.attacker.name}' tries to read "
                    f"objects owned by '{probe.victim.name}'."
                    + (
                        " Proven only if the reply contains that account's private text."
                        if probe.private_text
                        else ""
                    ),
                    location=probe.location,
                )
            )

    matrix = access_plan(target, roe, roe.accounts, discovery)
    for cell in matrix.probes:
        plan.append(
            item(
                "access",
                id=access_test_id(cell),
                url=cell.url,
                param=None,
                attacker=cell.actor.name,
                victim=cell.privileged.name,
                why=f"Your access rules do not give the role '{cell.actor.role}' this page: "
                + (
                    "it is requested without credentials"
                    if cell.is_anonymous
                    else f"'{cell.actor.name}' requests it"
                )
                + f", compared with '{cell.privileged.name}' (role '{cell.privileged.role}')."
                + (
                    f" Source code: {matrix.source[cell.url].protection()}."
                    if cell.url in matrix.source
                    else ""
                ),
                available=exploit,
                note=off_note,
                location="page",
            )
        )
    for note in matrix.notes:
        plan.append(
            item(
                "access",
                id=None,
                url=target,
                param=None,
                why=note,
                available=False,
                note="cannot be tested as declared",
            )
        )
    if unchecked := unchecked_pages(roe, discovery):
        more = len(unchecked) - MAX_SUGGESTED
        plan.append(
            item(
                "access",
                id=None,
                url=target,
                param=None,
                why=f"The source code shows no login or role check on {len(unchecked)} page(s): "
                + "; ".join(unchecked[:MAX_SUGGESTED])
                + (f"; and {more} more" if more > 0 else "")
                + ". Only you know which of them are meant to be public.",
                available=False,
                note="add an 'access_rules' entry to test a page",
            )
        )

    gql = graphql_plan(roe, roe.accounts, discovery if exploit else None)
    seen_objects: set[str] = set()
    for check in gql.objects:
        tid = object_test_id(check)
        if tid in seen_objects:
            continue
        seen_objects.add(tid)
        plan.append(
            item(
                "graphql",
                id=tid,
                url=check.url,
                param=check.param,
                attacker=check.attacker.name,
                victim=check.victim.name,
                why=f"The query '{check.param}' takes an object id: account "
                f"'{check.attacker.name}' asks for objects owned by '{check.victim.name}'. "
                "Proven only if the reply contains that account's private text.",
                location="graphql",
            )
        )
    for read in gql.fields:
        plan.append(
            item(
                "graphql",
                id=field_test_id(read),
                url=read.url,
                param=read.name,
                attacker=read.actor.name,
                victim=read.privileged.name,
                why=f"Your rules do not give the role '{read.actor.role}' the field "
                f"'{read.name}': it is read "
                + ("without credentials" if read.is_anonymous else f"as '{read.actor.name}'")
                + f", compared with '{read.privileged.name}' (role '{read.privileged.role}').",
                location="graphql",
            )
        )
    for note in gql.notes if exploit else ["impact level off: the schema is not read"]:
        if roe.graphql:
            plan.append(
                item(
                    "graphql",
                    id=None,
                    url=target,
                    param=None,
                    why=note,
                    available=False,
                    note="not tested",
                )
            )

    xss_note = (
        None
        if browser_available
        else "needs a browser to be proven (pip install 'paratz[browser]')"
    )
    for p in points:
        plan.append(
            item(
                "xss",
                id=test_id("xss", p.param),
                url=p.url,
                param=p.param,
                why=f"Query parameter '{p.param}' may be echoed into the page.",
                available=browser_available,
                note=off_note if browser_available else xss_note,
            )
        )
    # A JSON reply is not rendered as a page, so JSON fields are no XSS points.
    for p in found.query + found.path + found.form:
        plan.append(
            item(
                "xss",
                id=point_id("xss", p),
                url=p.url,
                param=p.param,
                why=f"Discovered: '{p.param}' is {_WHERE[p.location]} and may be echoed "
                "into the page.",
                available=browser_available,
                note=xss_note,
                location=p.location,
            )
        )
    mass = mass_plan(target, roe, roe.accounts)
    for change in mass.probes:
        plan.append(
            item(
                "mass",
                id=mass_test_id(change),
                url=change.url,
                param=change.field,
                attacker=change.account.name,
                why=f"Your rules say '{change.account.name}' must not be able to set "
                f"'{change.field}': it tries the value {json.dumps(change.value)} on its own "
                "object, and Paratz then puts the original value back.",
                available=exploit,
                note=off_note,
                location="json",
            )
        )
    for note in mass.notes:
        plan.append(
            item(
                "mass",
                id=None,
                url=target,
                param=None,
                why=note,
                available=False,
                note="not tested",
            )
        )
    return plan


def selectable_ids(plan: list[PlannedTest]) -> list[str]:
    return [t.id for t in plan if t.available and t.id is not None]
