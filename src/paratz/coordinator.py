"""The coordinator: a persistent orchestrator that directs worker agents.

The coordinator is the one long-lived component. It authorizes the target,
maps the surface, then for each injection point it **spawns a fresh, ephemeral
worker** with a single objective (an XBOW idea: short-lived agents with one
mission and no shared state). A worker only ever returns a finding that a
deterministic validator has proven, so every finding in a ``RunResult`` is
EXPLOITED (Shannon's "no exploit, no report").

v0.2 covered SQL injection end to end. v0.3 adds IDOR: when the rules of
engagement provide two or more authorized accounts, the coordinator spawns
ephemeral IDOR workers that try to read one account's objects from another.
Later versions add XSS, multi-agent consensus, dedup, and the
prove -> fix -> retest loop.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

from .access import (
    AccessCell,
    access_plan,
    access_test_id,
    idor_notes,
    permitted_idor_probes,
    unchecked_pages,
)
from .agents.access import AccessAgent, AccessProbe
from .agents.base import AgentContext
from .agents.graphql import (
    GraphqlFieldAgent,
    GraphqlFieldProbe,
    GraphqlObjectAgent,
    GraphqlObjectProbe,
)
from .agents.idor import IdorAgent, IdorProbe
from .agents.mapper import MapperAgent
from .agents.massassign import MassAssignmentAgent, MassAssignmentProbe
from .agents.sqli import InjectionPoint, SqliAgent
from .agents.xss import XssAgent, XssPoint
from .audit import AuditLog
from .browser.base import BrowserProbe
from .browser.noop import NoopBrowserProbe
from .consensus import ConsensusPolicy, dedup, run_with_consensus, signature_of
from .discovery import Crawler, CrawlResult, may_change_state
from .findings import Finding, max_severity
from .graphql import import_graphql
from .graphql_plan import PROVEN as GRAPHQL_PROVEN
from .graphql_plan import GraphqlCell, field_test_id, graphql_plan, object_test_id
from .http import HttpClient, TransportError, UrllibHttpClient
from .knowledge import IDOR_METHODOLOGY
from .llm.base import LLMProvider, Message, Role
from .llm.stub import StubProvider
from .massassign import PROVEN, REFUSED, MassCell, mass_plan, mass_test_id
from .openapi import SpecError, import_spec
from .proofs import FIXED, Proof
from .retest import BACK, REPAIRED, STILL, UNDECIDED, Retest, Retester, changes_data, error_of
from .roe import AccessRule, Account, RulesOfEngagement
from .sandbox.base import Sandbox
from .sandbox.noop import NoopSandbox
from .sessions import SessionManager, open_sessions
from .source import SourceError, SourceTree, load_source
from .whitebox import import_source


@dataclass
class RunResult:
    target: str
    authorized: bool
    reason: str
    endpoints: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    injection_points_tested: int = 0
    # SQLi points tested in a request body (discovered POST-form fields, v0.4).
    # Counted within injection_points_tested too; broken out for the report.
    body_points_tested: int = 0
    # SQLi points tested in a JSON request body (discovered POST forms declaring
    # enctype="application/json", v0.4). Counted within injection_points_tested.
    json_points_tested: int = 0
    # SQLi points tested in a URL path segment (discovered REST-style ids, v0.4).
    # Counted within injection_points_tested too; broken out for the report.
    path_points_tested: int = 0
    idor_probes_tested: int = 0
    # IDOR probes whose object reference is a discovered query parameter (v0.5).
    # Counted within idor_probes_tested too; broken out for the report.
    idor_query_probes_tested: int = 0
    # IDOR probes whose object reference is a discovered URL path segment
    # (REST-style ids, v0.4). Counted within idor_probes_tested too; broken out
    # for the report.
    idor_path_probes_tested: int = 0
    # IDOR probes whose object reference is a discovered POST body field (v0.4).
    # Counted within idor_probes_tested too; broken out for the report.
    idor_body_probes_tested: int = 0
    # IDOR probes whose object reference is a field of a discovered JSON request
    # body (v0.4). Counted within idor_probes_tested too; broken out for the report.
    idor_json_probes_tested: int = 0
    # Authorization matrix (v0.5): one cell per restricted endpoint and role the
    # access rules leave out, and what could not be tested for lack of an
    # account, an endpoint or a rule.
    access_cells: list[AccessCell] = field(default_factory=list)
    access_notes: list[str] = field(default_factory=list)
    # GraphQL (v0.5): one cell per object check and per restricted field and role,
    # and what could not be tested.
    graphql_cells: list[GraphqlCell] = field(default_factory=list)
    graphql_notes: list[str] = field(default_factory=list)
    # Mass assignment (v0.5): one cell per protected field, what could not be
    # tested, and values that could not be put back and need a human.
    mass_cells: list[MassCell] = field(default_factory=list)
    mass_notes: list[str] = field(default_factory=list)
    restore_by_hand: list[str] = field(default_factory=list)
    # Re-test (v0.6): what became of the findings of earlier runs.
    retests: list[Retest] = field(default_factory=list)
    xss_points_tested: int = 0
    # Of which a field of a discovered POST form, submitted by the browser
    # (v0.4). Counted within xss_points_tested too; broken out for the report.
    xss_body_points_tested: int = 0
    # Discovery (v0.4): pages the crawler fetched and forms it found. A scan's
    # coverage is only as good as what discovery reached.
    crawled_pages: int = 0
    discovered_forms: int = 0
    # Headless-browser crawl (v0.4): pages rendered and XHR/fetch calls their
    # scripts made (non-GET calls are recorded, never sent while crawling).
    rendered_pages: int = 0
    captured_requests: int = 0
    # API specifications (v0.5): operations read, inputs they declared, and
    # what was left out ("DELETE /x: reason"), so partial coverage is visible.
    spec_operations: int = 0
    spec_points: int = 0
    spec_skipped: list[str] = field(default_factory=list)
    # Source code (v0.7): operations read, the inputs only it knew, the routes the
    # live side never showed, live paths no route explains, and what was left out.
    source_operations: int = 0
    source_points: int = 0
    source_only: list[str] = field(default_factory=list)
    source_skipped: list[str] = field(default_factory=list)
    live_only: list[str] = field(default_factory=list)
    # GET routes in which no login or role check was recognised and that no access
    # rule covers: suggestions for the operator, not findings.
    source_unchecked: list[str] = field(default_factory=list)
    # Sessions (v0.4): accounts Paratz logged in itself (scripted login) and
    # how many times an expired session was refreshed by logging in again.
    accounts_logged_in: int = 0
    session_refreshes: int = 0
    # Points that could not be tested (network failure, ...). A run with errors
    # is incomplete: "no findings" does not mean "not vulnerable".
    errors: list[str] = field(default_factory=list)
    # Stopped on request (UI "Stop" button): the points not reached are listed
    # in ``errors`` too, so a stopped run is never mistaken for a complete one.
    stopped: bool = False
    # False when the impact level is off: points were listed, nothing was
    # attacked, so 0 findings proves nothing.
    exploitation: bool = True
    # Test ids left out of the reviewed plan (they did not run).
    not_selected: list[str] = field(default_factory=list)

    @property
    def highest_severity(self) -> str:
        sev = max_severity(self.findings)
        return sev.value if sev else "none"


def _url_without(target: str, param: str) -> str:
    """``target`` with ``param`` removed from its query, other parameters kept.

    Each point is tested with the page's *other* parameters still present, so
    the baseline is the real request (an app that needs ``name`` to answer
    sensibly still gets it while ``id`` is being tested). The HTTP clients merge
    the tested parameter into this query.
    """
    parts = urlsplit(target)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    others = [(n, v) for n, v in pairs if n != param]
    return parts._replace(query=urlencode(others), fragment="").geturl()


def test_id(
    vuln_class: str, param: str, attacker: str | None = None, victim: str | None = None
) -> str:
    """Stable id of one test, as the reviewed plan (``plan.py``) names it."""
    if attacker is not None:
        return f"{vuln_class}:{param}:{attacker}>{victim}"
    return f"{vuln_class}:{param}"


def injection_points(target: str) -> list[InjectionPoint]:
    """Candidate injection points derived from the target URL's query string.

    These are the parameters present on the target URL itself. As of v0.4 the
    coordinator also crawls the target (``discovery.Crawler``) to discover more
    injection points from in-scope links and forms, and merges them into the
    SQLi and XSS stages; this function covers only the entry URL's own query.
    """
    parts = urlsplit(target)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    return [
        InjectionPoint(url=_url_without(target, name), param=name, value=value)
        for name, value in pairs
    ]


def idor_probes(
    target: str, accounts: list[Account], extra_params: list[str] | None = None
) -> list[IdorProbe]:
    """Attacker/victim object-reference probes derived from the target.

    For every query parameter on the target (a candidate object reference) and
    every ordered pair of accounts, build a probe where the attacker tries to
    reach each object the victim owns, using one of the attacker's own objects
    as the control. Needs at least two accounts, and each account must declare
    the object ids it owns. v0.3 probes the parameters already present on the
    target URL; ``extra_params`` adds candidate reference parameter names the
    model-guided step recovered (e.g. ``id`` on a URL that did not carry it),
    probed on the target's base path. Broader discovery lands with the crawler.
    """
    if len(accounts) < 2:
        return []
    points = injection_points(target)
    if extra_params:
        existing = {p.param for p in points}
        for name in extra_params:
            if name not in existing:
                points.append(InjectionPoint(url=_url_without(target, name), param=name, value=""))
                existing.add(name)
    probes: list[IdorProbe] = []
    for point in points:
        for attacker in accounts:
            if not attacker.owned_object_ids:
                continue
            attacker_value = attacker.owned_object_ids[0]
            for victim in accounts:
                if victim is attacker:
                    continue
                for victim_value in victim.owned_object_ids:
                    if victim_value == attacker_value:
                        continue
                    probes.append(
                        IdorProbe(
                            url=point.url,
                            param=point.param,
                            attacker=attacker,
                            victim=victim,
                            victim_value=victim_value,
                            attacker_value=attacker_value,
                        )
                    )
    return probes


# IDOR probes carry an account's session and another account's object id, so a
# discovered link like ``/item/1/delete`` or ``/logout?next=/``, or a form posting
# to ``/orders/cancel``, is reported as not tested instead of being requested.
def _may_change_state(point: InjectionPoint) -> bool:
    return may_change_state(point.url, point.param, point.value, point.siblings)


def query_idor_probes(
    query_points: list[InjectionPoint], accounts: list[Account]
) -> list[IdorProbe]:
    """Attacker/victim probes for *discovered* query parameters.

    Unlike a REST-style path id, a query parameter found on a link may be a page
    number or a filter, and ``/news?page=2`` also gives two accounts two different
    pages. Nothing in the replies tells the two apart, so a victim is probed only
    if its account declares a ``private_text``, which the validator then requires
    in the reply. :func:`query_idor_notes` reports what this leaves out.
    """
    return [
        IdorProbe(
            url=point.url,
            param=point.param,
            attacker=attacker,
            victim=victim,
            victim_value=victim_value,
            attacker_value=attacker.owned_object_ids[0],
            private_text=victim.private_text,
        )
        for point in query_points
        if not _may_change_state(point)
        for attacker in accounts
        if attacker.owned_object_ids
        for victim in accounts
        if victim is not attacker and victim.private_text
        for victim_value in dict.fromkeys(victim.owned_object_ids)
        if victim_value != attacker.owned_object_ids[0]
    ]


def query_idor_notes(query_points: list[InjectionPoint], accounts: list[Account]) -> list[str]:
    """What :func:`query_idor_probes` left out, and why."""
    owners = [a for a in accounts if a.owned_object_ids]
    if len(owners) < 2 or not query_points:
        return []
    notes = _state_change_notes(query_points)
    testable = len(query_points) - len(notes)
    missing = [a.name for a in owners if not a.private_text]
    if testable and missing:
        notes.append(
            f"{testable} discovered query parameter(s) not tested for IDOR against objects of "
            f"{', '.join(missing)}: a page number cannot be told from an object reference; "
            "give the account a 'private_text' that only its own objects contain"
        )
    return notes


def _state_change_notes(points: list[InjectionPoint]) -> list[str]:
    return [
        f"parameter '{p.param}' of {p.url}: not tested for IDOR, because the name suggests "
        "that the request changes data or logs out"
        for p in points
        if _may_change_state(p)
    ]


def discovered_idor_notes(inputs: DiscoveredInputs, accounts: list[Account]) -> list[str]:
    """What :func:`discovered_idor_probes` left out, and why."""
    if sum(1 for a in accounts if a.owned_object_ids) < 2:
        return []
    return query_idor_notes(inputs.query, accounts) + _state_change_notes(
        inputs.path + inputs.form + inputs.json
    )


def path_idor_probes(path_points: list[InjectionPoint], accounts: list[Account]) -> list[IdorProbe]:
    """Attacker/victim probes for object references that live in a URL path.

    The crawler surfaces REST-style identifiers (``/api/profile/42``) as path
    :class:`InjectionPoint`s; this turns each into IDOR probes exactly as
    :func:`idor_probes` does for query parameters, but substituting the tested
    account-owned id into the point's path segment. Needs at least two accounts,
    each declaring the object ids it owns. De-duplicated so the same endpoint
    shape and account pair is probed once.
    """
    if len(accounts) < 2:
        return []
    probes: list[IdorProbe] = []
    seen: set[tuple] = set()
    for point in path_points:
        if _may_change_state(point):
            continue
        for attacker in accounts:
            if not attacker.owned_object_ids:
                continue
            attacker_value = attacker.owned_object_ids[0]
            for victim in accounts:
                if victim is attacker:
                    continue
                for victim_value in victim.owned_object_ids:
                    if victim_value == attacker_value:
                        continue
                    key = (
                        point.url,
                        point.segment_index,
                        attacker.name,
                        victim.name,
                        victim_value,
                    )
                    if key in seen:
                        continue
                    seen.add(key)
                    probes.append(
                        IdorProbe(
                            url=point.url,
                            param=point.param,
                            attacker=attacker,
                            victim=victim,
                            victim_value=victim_value,
                            attacker_value=attacker_value,
                            location="path",
                            segment_index=point.segment_index,
                        )
                    )
    return probes


def body_idor_probes(body_points: list[InjectionPoint], accounts: list[Account]) -> list[IdorProbe]:
    """Attacker/victim probes for object references carried in a POST body.

    The crawler surfaces POST-form fields as form :class:`InjectionPoint`s; this
    turns each into IDOR probes exactly as :func:`path_idor_probes` does for path
    segments, but the account-owned id is substituted into the body field (the
    form's other fields replayed as ``siblings`` so the baseline request is the
    real submission). Needs at least two accounts, each declaring the object ids
    it owns. De-duplicated so the same endpoint shape and account pair is probed
    once.
    """
    if len(accounts) < 2:
        return []
    probes: list[IdorProbe] = []
    seen: set[tuple] = set()
    for point in body_points:
        if _may_change_state(point):
            continue
        for attacker in accounts:
            if not attacker.owned_object_ids:
                continue
            attacker_value = attacker.owned_object_ids[0]
            for victim in accounts:
                if victim is attacker:
                    continue
                for victim_value in victim.owned_object_ids:
                    if victim_value == attacker_value:
                        continue
                    key = (point.url, point.param, attacker.name, victim.name, victim_value)
                    if key in seen:
                        continue
                    seen.add(key)
                    probes.append(
                        IdorProbe(
                            url=point.url,
                            param=point.param,
                            attacker=attacker,
                            victim=victim,
                            victim_value=victim_value,
                            attacker_value=attacker_value,
                            location="json" if point.location == "json" else "form",
                            siblings=point.siblings,
                        )
                    )
    return probes


def json_idor_probes(json_points: list[InjectionPoint], accounts: list[Account]) -> list[IdorProbe]:
    """Attacker/victim probes for object references in a JSON request body.

    The crawler surfaces fields of POST forms declaring
    ``enctype="application/json"`` as ``json`` :class:`InjectionPoint`s; this
    turns each into IDOR probes exactly as :func:`body_idor_probes` does for
    form-encoded fields, the account-owned id substituted into the one JSON field
    (the form's other fields sent as sibling keys). Same two-account requirement
    and de-duplication.
    """
    return body_idor_probes([p for p in json_points if p.location == "json"], accounts)


def discovered_test_id(
    vuln_class: str,
    location: str,
    url: str,
    param: str,
    attacker: str | None = None,
    victim: str | None = None,
) -> str:
    """Stable id of one test on a *discovered* input (v0.4 plan surfacing).

    Unlike :func:`test_id` (a parameter of the target URL itself) a discovered
    input is named by its location and the exact URL it lives on, so two forms
    with a ``q`` field on different pages are two separate, separately
    approvable tests: ``sqli:form:q@http://host/search``.
    """
    pair = f":{attacker}>{victim}" if attacker is not None else ""
    return f"{vuln_class}:{location}:{param}{pair}@{url}"


def login_test_id(account: str) -> str:
    """Plan id of an account's scripted login (it sends the credentials)."""
    return f"login:{account}"


@dataclass
class DiscoveredInputs:
    """The injection points one crawl turned up, by where they live.

    Built once by :func:`discovered_inputs` from a :class:`CrawlResult`, so the
    reviewed plan (``plan.py``) and the coordinator list exactly the same
    points and never disagree on what a scan would test.
    """

    query: list[InjectionPoint] = field(default_factory=list)  # links / GET forms
    form: list[InjectionPoint] = field(default_factory=list)  # POST form bodies
    json: list[InjectionPoint] = field(default_factory=list)  # JSON bodies
    path: list[InjectionPoint] = field(default_factory=list)  # REST-style ids

    def count(self) -> int:
        return len(self.query) + len(self.form) + len(self.json) + len(self.path)


def discovered_inputs(crawl: CrawlResult, known: list[InjectionPoint]) -> DiscoveredInputs:
    """Turn a crawl into injection points, leaving out ``known`` query points."""
    out = DiscoveredInputs()
    existing = {(p.url, p.param) for p in known}
    for url, param, value in crawl.input_points():
        if (url, param) in existing:
            continue
        existing.add((url, param))
        out.query.append(InjectionPoint(url=url, param=param, value=value))
    seen: set[tuple[str, str]] = set()
    for action, param, value, siblings in crawl.body_input_points():
        if (action, param) in seen:
            continue
        seen.add((action, param))
        out.form.append(
            InjectionPoint(
                url=action,
                param=param,
                value=value,
                location="form",
                method="POST",
                siblings=siblings,
            )
        )
    for action, param, value, siblings in crawl.json_input_points():
        out.json.append(
            InjectionPoint(
                url=action,
                param=param,
                value=value,
                location="json",
                method="POST",
                siblings=siblings,
            )
        )
    for url, param, value, index in crawl.path_input_points():
        out.path.append(
            InjectionPoint(
                url=url,
                param=param,
                value=value,
                location="path",
                method="GET",
                segment_index=index,
            )
        )
    return out


def point_id(vuln_class: str, point: InjectionPoint) -> str:
    return discovered_test_id(vuln_class, point.location, point.url, point.param)


def probe_id(probe: IdorProbe) -> str:
    return discovered_test_id(
        "idor", probe.location, probe.url, probe.param, probe.attacker.name, probe.victim.name
    )


def discovered_idor_probes(inputs: DiscoveredInputs, accounts: list[Account]) -> list[IdorProbe]:
    """IDOR probes over discovered query, path, form-body and JSON-body references."""
    return (
        query_idor_probes(inputs.query, accounts)
        + path_idor_probes(inputs.path, accounts)
        + body_idor_probes(inputs.form, accounts)
        + json_idor_probes(inputs.json, accounts)
    )


def discovered_test_ids(
    inputs: DiscoveredInputs,
    accounts: list[Account],
    xss: bool,
    rules: list[AccessRule] | None = None,
) -> list[str]:
    """Every test id a scan would run on ``inputs``, in run order, de-duplicated.

    SQLi on every discovered point; IDOR on path/body/JSON references (two
    accounts needed) and on query parameters (a ``private_text`` needed too); reflected XSS on query, path and form-body points (a JSON
    reply is not rendered as a page) when a real browser is available.
    """
    ids: list[str] = []
    for p in inputs.query + inputs.form + inputs.json + inputs.path:
        ids.append(point_id("sqli", p))
    idor = permitted_idor_probes(discovered_idor_probes(inputs, accounts), rules or [])
    ids += [probe_id(p) for p in idor]
    if xss:
        ids += [point_id("xss", p) for p in inputs.query + inputs.path + inputs.form]
    return list(dict.fromkeys(ids))


def _parse_param_names(reply: str) -> list[str]:
    """Extract candidate parameter names from an untrusted model reply.

    Accepts a bare JSON array or one embedded in prose/code fences, keeps only
    string items that are safe query-parameter identifiers, and bounds their
    length. Never raises — a malformed reply yields no names.
    """
    if not reply:
        return []
    text = reply.strip()
    start, end = text.find("["), text.rfind("]")
    if start == -1 or end == -1 or end <= start:
        return []
    try:
        data = json.loads(text[start : end + 1])
    except (ValueError, json.JSONDecodeError):
        return []
    if not isinstance(data, list):
        return []
    names: list[str] = []
    for item in data:
        if not isinstance(item, str):
            continue
        name = item.strip()
        if _is_param_name(name) and name not in names:
            names.append(name)
    return names


def _is_param_name(name: str) -> bool:
    # A conservative query-parameter identifier: letters, digits and _-.[] only.
    if not name or len(name) > 40:
        return False
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.[]")
    return all(c in allowed for c in name)


class Coordinator:
    def __init__(
        self,
        roe: RulesOfEngagement,
        audit_path: str | Path,
        provider: LLMProvider | None = None,
        sandbox: Sandbox | None = None,
        http: HttpClient | None = None,
        browser: BrowserProbe | None = None,
        stop: threading.Event | None = None,
        approved: set[str] | None = None,
        discovery: CrawlResult | None = None,
        retest: list[Proof] | None = None,
    ):
        self.roe = roe
        # The crawl the user reviewed with the plan (``plan.discover_for_plan``).
        # Under a reviewed plan the coordinator never crawls itself: it tests
        # only the approved inputs of this crawl, so nothing runs that the user
        # did not see. Ignored without a plan (the CLI crawls as before).
        self.discovery = discovery
        # Proofs of earlier runs to replay after the scan's own tests. Ignored
        # under a reviewed plan, which does not list them.
        self.retest = list(retest or []) if approved is None else []
        # Set from another thread to stop the scan between two workers (the
        # request in flight finishes; nothing new is sent after it).
        self.stop = stop
        # The reviewed plan: when given, only these test ids run (see plan.py);
        # ``None`` runs every test (the CLI).
        self.approved = approved
        self.audit = AuditLog(audit_path)
        self.provider = provider or StubProvider()
        self.sandbox = sandbox or NoopSandbox()
        self.http = http or UrllibHttpClient(
            max_requests_per_second=roe.max_requests_per_second,
            # Redirects are only followed to locations the RoE authorizes.
            scope_check=roe.scope.is_authorized,
        )
        # Default is the offline no-op browser: the XSS stage runs but proves
        # nothing until a real browser is supplied (see browser.build_browser).
        self.browser = browser or NoopBrowserProbe()
        # Consensus: each detection runs this many times and a finding is kept
        # only on a quorum (strict majority). runs==1 (default) is a no-op fast
        # path, so behaviour is unchanged unless the RoE turns consensus on.
        self.consensus = ConsensusPolicy(runs=roe.consensus_runs)

    # Cap on candidate reference parameter names the model may add for IDOR.
    MAX_IDOR_PARAMS = 10

    def _model_routing(self) -> dict[str, str]:
        """A readable role -> model map for the audit log."""
        describe = getattr(self.provider, "describe", None)
        if callable(describe):
            return describe()
        return {"default": getattr(self.provider, "name", "unknown")}

    def _suggest_idor_params(self, target: str, known_params: list[str]) -> list[str]:
        """Ask the routed model which parameters look like object references.

        Grounded in the IDOR methodology brief. The model only names parameters;
        Paratz still probes them with the real object ids the authorized accounts
        own, and the deterministic oracle proves any finding. Any error or junk
        degrades to no extra parameters, so IDOR testing never depends on the
        model being reachable.
        """
        messages = [
            Message("system", IDOR_METHODOLOGY),
            Message(
                "user",
                f"Request: {target}\n"
                f"Parameters already seen: {known_params or 'none'}\n"
                "Name the parameters most likely to be direct object references.",
            ),
        ]
        try:
            reply = self.provider.complete(messages, role=Role.worker("idor"))
        except Exception as exc:  # noqa: BLE001 - a model fault must not stop proving
            self.audit.record("idor_suggest_error", error=type(exc).__name__)
            return []

        known = set(known_params)
        params: list[str] = []
        for name in _parse_param_names(reply):
            if name in known or name in params:
                continue
            params.append(name)
            if len(params) >= self.MAX_IDOR_PARAMS:
                break
        return params

    def scan(self, target: str) -> RunResult:
        self.audit.record(
            "run_start",
            target=target,
            authorized_by=self.roe.authorized_by,
            impact_level=self.roe.impact_level.value,
            consensus_runs=self.consensus.runs,
            models=self._model_routing(),
        )
        decision = self.roe.scope.authorize(target)
        if not decision.allowed:
            self.audit.record("run_refused", target=target, reason=decision.reason)
            return RunResult(target, False, decision.reason)

        ctx = AgentContext(
            roe=self.roe,
            provider=self.provider,
            sandbox=self.sandbox,
            audit=self.audit,
            http=self.http,
            browser=self.browser,
        )

        mapped = MapperAgent().run(ctx, target)

        def approved(tid: str) -> bool:
            return self.approved is None or tid in self.approved

        all_points = injection_points(target)
        exploitation = self.roe.impact_level.allows_exploitation
        not_selected: list[str] = []
        # Inputs of the reviewed crawl (only under a plan, and only when the
        # impact level allows exploitation: "impact off" stays traffic-free).
        reviewed: DiscoveredInputs | None = None
        if self.approved is not None and self.discovery is not None and exploitation:
            reviewed = discovered_inputs(self.discovery, all_points)
        if self.approved is not None:
            # Only tests the user could select count as left out: without a
            # real browser the plan offers no XSS test, so none was declined.
            real_browser = not isinstance(self.browser, NoopBrowserProbe)
            kinds = ("sqli", "xss") if real_browser else ("sqli",)
            every = [test_id(k, p.param) for k in kinds for p in all_points]
            every += [
                test_id("idor", p.param, p.attacker.name, p.victim.name)
                for p in permitted_idor_probes(
                    idor_probes(target, self.roe.accounts), self.roe.access_rules
                )
            ]
            if exploitation:
                every += [login_test_id(a.name) for a in self.roe.accounts if a.login is not None]
                every += [
                    access_test_id(p)
                    for p in access_plan(target, self.roe, self.roe.accounts, self.discovery).probes
                ]
                every += [
                    mass_test_id(p) for p in mass_plan(target, self.roe, self.roe.accounts).probes
                ]
                every += graphql_plan(self.roe, self.roe.accounts, self.discovery).ids()
            if reviewed is not None:
                every += discovered_test_ids(
                    reviewed, self.roe.accounts, real_browser, self.roe.access_rules
                )
            not_selected = sorted({t for t in every if t not in self.approved})
            self.audit.record(
                "plan_approved",
                approved=sorted(self.approved)[:200],
                not_selected=not_selected[:200],
            )

        findings: list[Finding] = []
        errors: list[str] = []
        not_tested = {"count": 0, "announced": 0}
        crawled_pages = 0
        discovered_forms = 0
        rendered_pages = 0
        captured_requests = 0

        def stopped() -> bool:
            if self.stop is None or not self.stop.is_set():
                return False
            if not not_tested["announced"]:
                not_tested["announced"] = 1
                self.audit.record("run_stopped", target=target, reason="stopped by the user")
            return True

        # v0.4 sessions — scripted login: accounts that carry a ``login`` are
        # logged in now (in-scope login URL only) and their sessions refreshed
        # when they expire mid-run, through a wrapper around the scan's client.
        # Only when exploitation is allowed (a login sends credentials, so
        # "impact off" stays traffic-free). An account whose login fails is left
        # out of authorization testing and reported as an error.
        accounts = list(self.roe.accounts)
        # Under a reviewed plan a scripted login is a test like any other: an
        # account whose login was left out is not logged in (no credentials are
        # sent) and takes no part in authorization testing.
        if self.approved is not None:
            accounts = [a for a in accounts if a.login is None or approved(login_test_id(a.name))]
        sessions: SessionManager | None = None
        if exploitation and not stopped():
            accounts, ctx.http, sessions, login_errors = open_sessions(
                accounts, self.http, self.roe.scope.is_authorized, self.audit
            )
            errors.extend(login_errors)

        def guarded(
            detect, stage: str, url: str, param: str, policy: ConsensusPolicy | None = None
        ) -> list[Finding]:
            if stopped():
                not_tested["count"] += 1
                return []
            # One unreachable point must not abort the run or lose the report:
            # record the network failure and move on to the next point.
            try:
                return run_with_consensus(detect, policy or self.consensus)
            except TransportError as exc:
                self.audit.record("worker_error", stage=stage, url=url, param=param, error=str(exc))
                errors.append(f"{stage} {url} [{param}]: {exc}")
                return []

        # v0.4 discovery & sessions — crawl: turn the application's own pages
        # into injection points. Read-only (GET), scope-checked and bounded (see
        # discovery.Crawler), and only when the impact level permits
        # exploitation, to keep "impact off" traffic-free. Without a plan (the
        # CLI) the coordinator crawls and tests everything it finds. Under a
        # reviewed plan it never crawls: the crawl the user reviewed (if any)
        # is reused and only the inputs they approved are tested.
        crawl: CrawlResult | None = None
        if self.approved is None and exploitation and not stopped():
            crawl = Crawler(
                http=self.http,
                authorize=ctx.authorize,
                audit=self.audit,
                should_stop=lambda: self.stop is not None and self.stop.is_set(),
                # With a real (or in-process) browser, pages carrying a script
                # are rendered too: JS-built links and captured XHR/fetch calls
                # become inputs. The no-op probe renders nothing, so skip it.
                browser=None if isinstance(self.browser, NoopBrowserProbe) else self.browser,
            ).crawl([target, *mapped["endpoints"]])
            # v0.5 API engine — inputs declared by the API's specification join
            # the crawled ones. Under a reviewed plan they are already part of
            # the reviewed crawl.
            for spec in self.roe.api_specs:
                try:
                    import_spec(crawl, spec, target, ctx.authorize, self.audit)
                except SpecError as exc:
                    self.audit.record("openapi_error", file=Path(spec).name, error=str(exc))
                    errors.append(str(exc))
            # v0.7 white-box: last, so that it only adds what is still unknown.
            trees: list[SourceTree] = []
            for folder in self.roe.source_dirs:
                try:
                    trees.append(load_source(folder))
                except SourceError as exc:
                    self.audit.record("source_error", folder=Path(folder).name, error=str(exc))
                    errors.append(str(exc))
            import_source(crawl, trees, target, ctx.authorize, self.audit)
            if not stopped():
                errors += import_graphql(
                    crawl, self.roe, target, self.http, ctx.authorize, self.audit
                )
            found = discovered_inputs(crawl, all_points)
        elif reviewed is not None:
            crawl = self.discovery
            found = reviewed
        else:
            found = DiscoveredInputs()
        crawl_query: list[InjectionPoint] = found.query
        body_points = found.form
        json_points = found.json
        path_points = found.path
        if crawl is not None:
            crawled_pages = len(crawl.pages)
            discovered_forms = len(crawl.forms)
            rendered_pages = len(crawl.rendered_pages)
            captured_requests = crawl.captured_requests
            self.audit.record(
                "discovery",
                pages=crawled_pages,
                forms=discovered_forms,
                rendered_pages=rendered_pages,
                captured_requests=captured_requests,
                known_points=len(all_points),
                new_points=len(crawl_query),
                body_points=len(body_points),
                json_points=len(json_points),
                path_points=len(path_points),
                spec_operations=crawl.spec_operations,
                spec_points=crawl.spec_points,
                source_operations=crawl.source_operations,
                source_points=crawl.source_points,
                reviewed=reviewed is not None,
            )

        def chosen(cls: str, pts: list[InjectionPoint]) -> list[InjectionPoint]:
            # Discovered points: all of them without a plan, else the approved.
            if self.approved is None:
                return list(pts)
            return [p for p in pts if point_id(cls, p) in self.approved]

        # The target's own query points are named by parameter; discovered
        # points by location and URL (both plan-selectable).
        sqli_body = chosen("sqli", body_points)
        sqli_json = chosen("sqli", json_points)
        sqli_path = chosen("sqli", path_points)
        points = [p for p in all_points if approved(test_id("sqli", p.param))]
        points += chosen("sqli", crawl_query) + sqli_body + sqli_json + sqli_path
        self.audit.record(
            "stage",
            name="sqli",
            planned=len(points),
            body_points=len(sqli_body),
            json_points=len(sqli_json),
            path_points=len(sqli_path),
        )
        for point in points:
            # Spawn a fresh worker per injection point (and per consensus run):
            # ephemeral, single objective, no state carried from the previous
            # one. With consensus_runs > 1 the detection runs several times and
            # a finding survives only on a quorum.
            def detect_sqli(point: InjectionPoint = point) -> list[Finding]:
                worker = SqliAgent()
                self.audit.record(
                    "worker_spawn",
                    objective=SqliAgent.objective,
                    role=worker.role,
                    url=point.url,
                    param=point.param,
                )
                found = worker.run_point(ctx, point)
                self.audit.record(
                    "worker_done",
                    url=point.url,
                    param=point.param,
                    findings=len(found),
                )
                return found

            findings.extend(guarded(detect_sqli, "sqli", point.url, point.param))

        # Authorization testing (IDOR) needs at least two authorized accounts
        # from the rules of engagement; with fewer, this stage is a no-op.
        # Model-guided object-reference discovery: only when IDOR will actually
        # run (two or more authorized accounts), so we don't call the model for
        # nothing. The model names candidate parameters; real ids and the oracle
        # still do the proving.
        extra_params: list[str] = []
        # With a reviewed plan, only the parameters the user saw are probed, so
        # the model is not asked for more.
        if len(accounts) >= 2 and self.approved is None and not stopped():
            known = [p.param for p in injection_points(target)]
            extra_params = self._suggest_idor_params(target, known)
            if extra_params:
                self.audit.record(
                    "idor_params",
                    url=target,
                    known=len(known),
                    model_added=len(extra_params),
                )
        rules = self.roe.access_rules
        own_idor = idor_probes(target, accounts, extra_params=extra_params)
        query_all = query_idor_probes(crawl_query, accounts)
        path_all = path_idor_probes(path_points, accounts)
        body_all = body_idor_probes(body_points, accounts)
        json_all = json_idor_probes(json_points, accounts)
        access_notes = idor_notes(own_idor + query_all + path_all + body_all + json_all, rules)
        access_notes += discovered_idor_notes(found, accounts)
        probes = [
            p
            for p in permitted_idor_probes(own_idor, rules)
            if approved(test_id("idor", p.param, p.attacker.name, p.victim.name))
        ]

        # IDOR over object references the crawler discovered: query
        # parameters (with a private text), REST-style path ids, POST form-body fields and JSON-body fields. Without a plan all of
        # them run; under a reviewed plan only the approved probes (by location,
        # URL and account pair). The real-id substitution and the differential
        # oracle do the proving, so no model is trusted to create a finding.
        def chosen_probes(found: list[IdorProbe]) -> list[IdorProbe]:
            found = permitted_idor_probes(found, rules)
            if self.approved is None:
                return found
            return [p for p in found if probe_id(p) in self.approved]

        query_idor = chosen_probes(query_all)
        probes += query_idor
        path_idor = chosen_probes(path_all)
        probes += path_idor
        body_idor = chosen_probes(body_all)
        probes += body_idor
        json_idor = chosen_probes(json_all)
        probes += json_idor
        self.audit.record(
            "stage",
            name="idor",
            planned=len(probes),
            query_probes=len(query_idor),
            path_probes=len(path_idor),
            body_probes=len(body_idor),
            json_probes=len(json_idor),
        )
        for probe in probes:

            def detect_idor(probe: IdorProbe = probe) -> list[Finding]:
                worker = IdorAgent()
                self.audit.record(
                    "worker_spawn",
                    objective=IdorAgent.objective,
                    role=worker.role,
                    url=probe.url,
                    param=probe.param,
                    attacker=probe.attacker.name,
                    victim=probe.victim.name,
                )
                found = worker.run_probe(ctx, probe)
                self.audit.record(
                    "worker_done",
                    url=probe.url,
                    param=probe.param,
                    attacker=probe.attacker.name,
                    victim=probe.victim.name,
                    findings=len(found),
                )
                return found

            findings.extend(guarded(detect_idor, "idor", probe.url, probe.param))

        # Authorization matrix: each role the access rules leave out, against each
        # restricted endpoint, proven by the role differential. Inert without
        # roles on the accounts and ``access_rules`` in the RoE.
        matrix = access_plan(target, self.roe, accounts, crawl)
        access_notes = matrix.notes + access_notes
        access_probes = [p for p in matrix.probes if approved(access_test_id(p))]
        cells: list[AccessCell] = []
        self.audit.record(
            "stage", name="access", planned=len(access_probes), not_testable=len(access_notes)
        )
        for access_probe in access_probes:
            cell = AccessCell(access_probe.url, access_probe.actor.role, "not tested")
            cells.append(cell)

            def detect_access(
                probe: AccessProbe = access_probe, cell: AccessCell = cell
            ) -> list[Finding]:
                worker = AccessAgent()
                who = {
                    "url": probe.url,
                    "attacker": probe.actor.name,
                    "victim": probe.privileged.name,
                }
                self.audit.record(
                    "worker_spawn", objective=AccessAgent.objective, role=worker.role, **who
                )
                found = worker.run_probe(ctx, probe)
                self.audit.record("worker_done", findings=len(found), **who)
                # With consensus, an undecided run is not overwritten by a later
                # "denied" one: the runs did not agree on a denial.
                if worker.confirmed or worker.inconclusive:
                    cell.outcome = "not concluded"
                    cell.detail = worker.inconclusive or "not reproduced by a majority of runs"
                elif cell.outcome == "not tested":
                    cell.outcome = "denied"
                return found

            proven = guarded(detect_access, "access", access_probe.url, access_probe.actor.role)
            if proven:
                cell.outcome, cell.detail = "escalation proven", ""
                if (page := matrix.source.get(access_probe.url)) is not None:
                    for finding in proven:
                        finding.description += (
                            f" In the source, the route is at {page.where} ({page.protection()})."
                        )
            findings.extend(proven)

        # GraphQL: one account's object asked for by another, and restricted
        # fields read by roles the rules leave out. Inert without ``graphql``.
        gql = graphql_plan(self.roe, accounts, crawl)
        gql_objects = [p for p in gql.objects if approved(object_test_id(p))]
        gql_fields = [p for p in gql.fields if approved(field_test_id(p))]
        graphql_cells: list[GraphqlCell] = []
        self.audit.record(
            "stage",
            name="graphql",
            planned=len(gql_objects) + len(gql_fields),
            not_testable=len(gql.notes),
        )
        for gql_probe in [*gql_objects, *gql_fields]:
            on_object = isinstance(gql_probe, GraphqlObjectProbe)
            gql_cell = (
                GraphqlCell(
                    gql_probe.url,
                    gql_probe.param,
                    f"{gql_probe.attacker.name} reads {gql_probe.victim.name}",
                )
                if on_object
                else GraphqlCell(gql_probe.url, gql_probe.name, gql_probe.actor.role)
            )
            graphql_cells.append(gql_cell)

            def detect_graphql(
                probe: GraphqlObjectProbe | GraphqlFieldProbe = gql_probe,
                cell: GraphqlCell = gql_cell,
                on_object: bool = on_object,
            ) -> list[Finding]:
                worker = GraphqlObjectAgent() if on_object else GraphqlFieldAgent()
                who = {
                    "url": probe.url,
                    "param": cell.what,
                    "attacker": (probe.attacker if on_object else probe.actor).name,
                    "victim": (probe.victim if on_object else probe.privileged).name,
                }
                self.audit.record(
                    "worker_spawn", objective=worker.objective, role=worker.role, **who
                )
                found = worker.run_probe(ctx, probe)
                self.audit.record("worker_done", findings=len(found), **who)
                # As in the matrix above: an undecided run is not overwritten.
                if found or worker.inconclusive:
                    cell.outcome = "not concluded"
                    cell.detail = worker.inconclusive or "not reproduced by a majority of runs"
                elif cell.outcome == "not tested":
                    cell.outcome = "not proven" if on_object else "denied"
                return found

            proven = guarded(detect_graphql, "graphql", gql_cell.url, gql_cell.what)
            if proven:
                gql_cell.outcome, gql_cell.detail = GRAPHQL_PROVEN, ""
            findings.extend(proven)

        # Reflected XSS: one ephemeral worker per injection point, proven by
        # in-browser execution. With the default no-op browser this stage runs
        # but proves nothing; a real browser (browser.build_browser) enables it.
        xss_points = [
            XssPoint(url=p.url, param=p.param, value=p.value)
            for p in all_points
            if approved(test_id("xss", p.param))
        ]
        xss_points += [
            XssPoint(url=p.url, param=p.param, value=p.value) for p in chosen("xss", crawl_query)
        ]
        # Discovered REST-style path identifiers also become XSS points: the
        # browser oracle loads the URL with a payload substituted into the one
        # path segment. Under a reviewed plan only the approved ones.
        xss_path_points = [
            XssPoint(
                url=p.url,
                param=p.param,
                value=p.value,
                location="path",
                segment_index=p.segment_index,
            )
            for p in chosen("xss", path_points)
        ]
        xss_points += xss_path_points
        # Discovered POST-form fields also become XSS points: the browser
        # submits the form with a payload in the one field (siblings replayed)
        # and the execution oracle watches the rendered response. Under a reviewed
        # plan only the approved ones.
        # JSON-body points are not XSS points: a browser does not render a JSON
        # reply as a page.
        xss_body_points = [
            XssPoint(
                url=p.url,
                param=p.param,
                value=p.value,
                location="form",
                siblings=dict(p.siblings),
            )
            for p in chosen("xss", body_points)
        ]
        xss_points += xss_body_points
        self.audit.record(
            "stage",
            name="xss",
            planned=len(xss_points),
            path_points=len(xss_path_points),
            body_points=len(xss_body_points),
        )
        for xp in xss_points:

            def detect_xss(xp: XssPoint = xp) -> list[Finding]:
                worker = XssAgent()
                self.audit.record(
                    "worker_spawn",
                    objective=XssAgent.objective,
                    role=worker.role,
                    url=xp.url,
                    param=xp.param,
                )
                found = worker.run_point(ctx, xp)
                self.audit.record("worker_done", url=xp.url, param=xp.param, findings=len(found))
                return found

            findings.extend(guarded(detect_xss, "xss", xp.url, xp.param))

        # Re-test: findings of earlier runs that this scan did not prove again are
        # replayed, so that "not found" is never taken for "fixed". Accounts left
        # with a changed value: with a role it should not have, an account may be
        # allowed to set other fields, which would prove nothing.
        altered: set[str] = set()
        retester = Retester(ctx, accounts, sessions, crawl, altered)
        retests: list[Retest] = []

        def replay(proofs: list[Proof]) -> None:
            for proof in proofs if exploitation else []:
                if proof.signature in {signature_of(f) for f in findings}:
                    result = retester.record(proof, BACK if proof.status == FIXED else STILL)
                elif stopped():
                    result = retester.record(proof, UNDECIDED, "the scan was stopped")
                else:
                    result, found = retester.run(proof)
                    findings.extend(found)
                retests.append(result)
                if result.verdict == UNDECIDED:
                    errors.append(error_of(result))

        replay([p for p in self.retest if not changes_data(p)])

        # Mass assignment: the only stage that changes data, so it needs both an
        # entry in the RoE and ``allow_destructive``. It runs last: a value that
        # could not be put back must not distort the other stages.
        mass = mass_plan(target, self.roe, accounts)
        mass_probes = [p for p in mass.probes if approved(mass_test_id(p))]
        mass_cells: list[MassCell] = []
        restore_by_hand: list[str] = []
        self.audit.record(
            "stage", name="mass", planned=len(mass_probes), not_testable=len(mass.notes)
        )
        for mass_probe in mass_probes:
            mass_cell = MassCell(mass_probe.url, mass_probe.field, mass_probe.account.name)
            mass_cells.append(mass_cell)
            if mass_probe.account.name in altered:
                mass_cell.detail = "an earlier value of this account could not be restored"
                errors.append(f"mass {mass_probe.url} [{mass_probe.field}]: {mass_cell.detail}")
                continue

            def detect_mass(
                probe: MassAssignmentProbe = mass_probe, cell: MassCell = mass_cell
            ) -> list[Finding]:
                worker = MassAssignmentAgent()
                who = {"url": probe.url, "param": probe.field, "attacker": probe.account.name}
                self.audit.record(
                    "worker_spawn", objective=MassAssignmentAgent.objective, role=worker.role, **who
                )
                # Stands if a request fails half-way; ``guarded`` records why.
                cell.outcome, cell.detail = "not concluded", "a request failed (see the errors)"
                try:
                    found = worker.run_probe(ctx, probe)
                finally:
                    if worker.restore_by_hand:
                        altered.add(probe.account.name)
                        restore_by_hand.append(worker.restore_by_hand)
                        errors.append(f"NOT RESTORED: {worker.restore_by_hand}")
                self.audit.record("worker_done", findings=len(found), **who)
                cell.outcome = (
                    PROVEN if found else "not concluded" if worker.inconclusive else REFUSED
                )
                cell.detail = worker.inconclusive
                if worker.also_changed:
                    also = f"also different afterwards: {', '.join(worker.also_changed)}"
                    cell.detail = "; ".join(filter(None, (cell.detail, also)))
                return found

            # One run whatever ``consensus_runs`` says: data is not changed again
            # for the sake of a vote.
            findings.extend(
                guarded(detect_mass, "mass", mass_probe.url, mass_probe.field, ConsensusPolicy())
            )

        replay([p for p in self.retest if changes_data(p)])
        restore_by_hand += retester.restore_by_hand
        errors += [f"NOT RESTORED: {left}" for left in retester.restore_by_hand]

        if hasattr(self.browser, "close"):
            self.browser.close()

        # A session that expired and could not be refreshed left later probes
        # logged out: the run is incomplete, so say so.
        if sessions is not None:
            errors.extend(sessions.errors)
        logged_in = sessions.logged_in if sessions is not None else 0
        refreshes = sessions.refreshes if sessions is not None else 0

        was_stopped = bool(not_tested["announced"])
        if was_stopped:
            errors.append(
                f"scan stopped by the user: {not_tested['count']} point(s) were not tested"
            )

        # De-duplicate: one underlying flaw, reported once. The clearest case is
        # a horizontal IDOR found once per attacker/victim direction; both share
        # a direction-independent signature and collapse into a single finding
        # carrying both directions' evidence.
        raw_count = len(findings)
        findings = dedup(findings)
        if len(findings) != raw_count:
            self.audit.record("dedup", raw=raw_count, deduped=len(findings))

        # With the impact level off, workers list each point and send nothing:
        # report 0 tested, never "N tested, 0 found".
        tested = (len(points), len(probes), len(xss_points)) if exploitation else (0, 0, 0)
        body_tested = len(sqli_body) if exploitation else 0
        json_tested = len(sqli_json) if exploitation else 0
        path_tested = len(sqli_path) if exploitation else 0
        idor_query_tested = len(query_idor) if exploitation else 0
        idor_path_tested = len(path_idor) if exploitation else 0
        idor_body_tested = len(body_idor) if exploitation else 0
        idor_json_tested = len(json_idor) if exploitation else 0
        xss_body_tested = len(xss_body_points) if exploitation else 0
        self.audit.record(
            "run_end",
            target=target,
            endpoints=len(mapped["endpoints"]),
            crawled_pages=crawled_pages,
            discovered_forms=discovered_forms,
            rendered_pages=rendered_pages,
            captured_requests=captured_requests,
            injection_points=tested[0],
            body_points=body_tested,
            json_points=json_tested,
            path_points=path_tested,
            idor_probes=tested[1],
            idor_query_probes=idor_query_tested,
            idor_path_probes=idor_path_tested,
            idor_body_probes=idor_body_tested,
            idor_json_probes=idor_json_tested,
            access_probes=len(cells) if exploitation else 0,
            graphql_probes=len(graphql_cells) if exploitation else 0,
            mass_probes=len(mass_cells) if exploitation else 0,
            not_restored=len(restore_by_hand),
            retested=len(retests),
            retest_fixed=sum(1 for r in retests if r.verdict == REPAIRED),
            xss_points=tested[2],
            xss_body_points=xss_body_tested,
            accounts_logged_in=logged_in,
            session_refreshes=refreshes,
            consensus_runs=self.consensus.runs,
            findings=len(findings),
            errors=len(errors),
            stopped=was_stopped,
            not_tested=not_tested["count"] if exploitation else 0,
            exploitation=exploitation,
            not_selected=len(not_selected),
        )
        return RunResult(
            target=target,
            authorized=True,
            reason=decision.reason,
            endpoints=mapped["endpoints"],
            findings=findings,
            injection_points_tested=tested[0],
            body_points_tested=body_tested,
            json_points_tested=json_tested,
            path_points_tested=path_tested,
            idor_probes_tested=tested[1],
            idor_query_probes_tested=idor_query_tested,
            idor_path_probes_tested=idor_path_tested,
            idor_body_probes_tested=idor_body_tested,
            idor_json_probes_tested=idor_json_tested,
            access_cells=cells if exploitation else [],
            access_notes=access_notes if exploitation else [],
            graphql_cells=graphql_cells if exploitation else [],
            graphql_notes=gql.notes if exploitation else [],
            mass_cells=mass_cells if exploitation else [],
            mass_notes=mass.notes if exploitation else [],
            restore_by_hand=restore_by_hand,
            retests=retests,
            xss_points_tested=tested[2],
            xss_body_points_tested=xss_body_tested,
            crawled_pages=crawled_pages,
            discovered_forms=discovered_forms,
            rendered_pages=rendered_pages,
            captured_requests=captured_requests,
            spec_operations=crawl.spec_operations if crawl is not None else 0,
            spec_points=crawl.spec_points if crawl is not None else 0,
            spec_skipped=list(crawl.spec_skipped) if crawl is not None else [],
            source_operations=crawl.source_operations if crawl is not None else 0,
            source_points=crawl.source_points if crawl is not None else 0,
            source_only=list(crawl.source_only) if crawl is not None else [],
            source_skipped=list(crawl.source_skipped) if crawl is not None else [],
            live_only=list(crawl.live_only) if crawl is not None else [],
            source_unchecked=unchecked_pages(self.roe, crawl),
            accounts_logged_in=logged_in,
            session_refreshes=refreshes,
            errors=errors,
            stopped=was_stopped,
            exploitation=exploitation,
            not_selected=not_selected,
        )
