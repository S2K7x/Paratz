"""The authorization matrix: which role is tested against which endpoint.

Built from the operator's declarations only: the ``role`` of each account and
the ``access_rules`` of the rules of engagement. The reviewed plan and the
coordinator both use these functions, so they cannot disagree.

Endpoints come from four places the operator chose: pages a rule names
literally, the ``GET`` operations of an imported API specification, the ``GET``
routes of a source tree whose handler shows no sign of changing data, and the
target URL. Pages the crawler found are deliberately **not** used. The crawl is
anonymous, and a link such as ``/admin/users/delete?id=3`` must never be
followed with an administrator's session.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import quote, urldefrag, urlsplit

from .agents.access import AccessProbe
from .agents.idor import IdorProbe
from .discovery import CrawlResult, SourcePage
from .roe import ANONYMOUS, AccessRule, Account, RulesOfEngagement


@dataclass
class AccessCell:
    """One tested cell of the matrix, as the report shows it."""

    url: str
    role: str
    outcome: str  # "escalation proven" | "denied" | "not concluded" | "not tested"
    detail: str = ""


@dataclass
class AccessPlan:
    probes: list[AccessProbe] = field(default_factory=list)
    # Rules or endpoints that could not be turned into a test, and why.
    notes: list[str] = field(default_factory=list)
    # What the source code says about a tested page, by URL.
    source: dict[str, SourcePage] = field(default_factory=dict)


def access_test_id(probe: AccessProbe) -> str:
    """Plan id of one cell. Names the role: which account plays it can vary."""
    return f"access:{probe.actor.role}@{probe.url}"


def access_plan(
    target: str,
    roe: RulesOfEngagement,
    accounts: list[Account],
    crawl: CrawlResult | None = None,
) -> AccessPlan:
    """Every (endpoint, role) cell to test: roles a rule leaves out, one each.

    ``anonymous`` (no credentials) is one of those roles where the rule has a
    ``restricted_text``; otherwise a note says it was not tested.
    """
    plan = AccessPlan()
    rules = [r for r in roe.access_rules if r.roles is not None]
    if not rules:
        return plan
    parts = urlsplit(target)
    origin = f"{parts.scheme}://{parts.netloc}"
    urls = [origin + quote(r.path, safe="/%:@!$&'()+,;=~") for r in rules if r.is_literal]
    urls += [*(crawl.declared_gets if crawl is not None else []), urldefrag(target)[0]]

    pages = crawl.source_pages if crawl is not None else []
    plan.source = {p.url: p for p in pages}
    for page in pages:
        if page.url in urls or not any(r.covers(page.url) for r in rules):
            continue
        if page.held_back:
            plan.notes.append(f"GET {page.url} ({page.where}): not requested, {page.held_back}")
        else:
            urls.append(page.url)

    by_role: dict[str, Account] = {}
    for account in accounts:
        if account.role:
            by_role.setdefault(account.role, account)

    used: set[int] = set()
    no_text: set[int] = set()
    for url in dict.fromkeys(urls):
        index = next((i for i, r in enumerate(rules) if r.covers(url)), None)
        if index is None:
            continue
        used.add(index)
        allowed = rules[index].roles or []
        if not roe.scope.is_authorized(url):
            plan.notes.append(f"GET {url}: out of the authorized scope")
            continue
        privileged = next((by_role[r] for r in allowed if r in by_role), None)
        if privileged is None:
            plan.notes.append(f"GET {url}: no usable account has the role {' or '.join(allowed)}")
            continue
        actors = [a for role, a in by_role.items() if role not in allowed]
        if not actors:
            plan.notes.append(f"GET {url}: no usable account has a role the rule leaves out")
        plan.probes += [AccessProbe(url, actor, privileged) for actor in actors]
        text = rules[index].restricted_text
        if text:
            plan.probes.append(
                AccessProbe(url, Account(ANONYMOUS, role=ANONYMOUS), privileged, text)
            )
        elif ANONYMOUS not in allowed:
            no_text.add(index)
    for index, rule in enumerate(rules):
        if index in no_text:
            plan.notes.append(
                f"rule {rule.path}: not tested without logging in; give the rule a "
                "'restricted_text' that only the restricted page contains"
            )
        if index not in used:
            plan.notes.append(
                f"rule {rule.path}: no GET endpoint is known under it; name exact pages "
                "in 'access_rules' or import an API specification"
            )
    return plan


def unchecked_pages(roe: RulesOfEngagement, crawl: CrawlResult | None) -> list[str]:
    """``GET`` routes without a recognised check that no access rule decides on.

    Suggestions for the operator, who alone knows whether a page is public. A
    decorator that Flask does not apply is a stronger sign, so those come first.
    """
    rules = [r for r in roe.access_rules if r.roles is not None]
    pages = [
        p
        for p in (crawl.source_pages if crawl is not None else [])
        if not p.checks and not any(r.covers(p.url) for r in rules)
    ]
    pages.sort(key=lambda p: not p.unapplied)
    return [
        f"GET {urlsplit(p.url).path or '/'} ({p.where})"
        + (f": {p.protection()}" if p.unapplied else "")
        for p in pages
    ]


def _object_policy(probe: IdorProbe, rules: list[AccessRule]) -> bool | None:
    """Is the attacker's role meant to read others' objects here? ``None``: unknown."""
    url = probe.url
    if probe.location == "path":
        url = probe.spec()._path_url(probe.victim_value)
    rule = next((r for r in rules if r.all_objects is not None and r.covers(url)), None)
    if rule is not None:
        return probe.attacker.role in (rule.all_objects or [])
    # An administrator reading a user's record is normally legitimate. Two
    # different roles therefore need a rule before a read can count as a flaw.
    a, v = probe.attacker.role, probe.victim.role
    return None if a and v and a != v else False


def permitted_idor_probes(probes: list[IdorProbe], rules: list[AccessRule]) -> list[IdorProbe]:
    """The probes where a cross-account read would break the declared policy.

    Accounts without a role, and RoEs without rules, keep every probe.
    """
    return [p for p in probes if _object_policy(p, rules) is False]


def idor_notes(probes: list[IdorProbe], rules: list[AccessRule]) -> list[str]:
    """What :func:`permitted_idor_probes` left out for lack of a rule."""
    unclear: dict[tuple[str, str], int] = {}
    for p in probes:
        if _object_policy(p, rules) is None:
            pair = (p.attacker.role, p.victim.role)
            unclear[pair] = unclear.get(pair, 0) + 1
    return [
        f"{count} IDOR test(s) where the role {a} reads an object of the role {v}: no "
        "'all_objects' access rule says whether that is allowed"
        for (a, v), count in unclear.items()
    ]
