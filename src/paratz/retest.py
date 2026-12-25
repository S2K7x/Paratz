"""Re-test: replay a saved proof and say *fixed*, *still there* or *not concluded*.

*Still there* (or *came back*) is easy to trust: the same deterministic validator
proved the flaw again, and the result is an ordinary proven finding.

*Fixed* needs a proof of its own. That an attack no longer works is also what an
expired session, a deleted test object, a moved page, a maintenance notice or a
firewall looks like. So *fixed* is said only when the attack is refused **and** a
control shows that the legitimate request next to it still works:

- SQL injection: the original request answers as before, its value still matters,
  and an always-true and an always-false condition get the same answer.
- IDOR: both accounts still read their own object, and the attacker is refused
  the other one, twice.
- Roles, GraphQL fields: the allowed account still gets the content, the role
  under test is refused, and that role's session is shown to be alive.
- Mass assignment: the account still reads its object, and the endpoint answered
  the write without storing the field.
- XSS: the browser loaded the page, and the page still shows the input, encoded.

Everything else is *not concluded*, with the reason. It counts as an error, so a
run with such a result is incomplete and never passes for a clean one.

A proof may hold several experiments (both directions of an IDOR). One that works
is enough for *still there*; *fixed* needs all of them refused.
"""

from __future__ import annotations

import html
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote_plus, urlsplit

from .access import access_plan, permitted_idor_probes
from .agents.access import AccessAgent
from .agents.base import AgentContext
from .agents.graphql import GraphqlFieldAgent, GraphqlObjectAgent
from .agents.idor import IdorAgent, IdorProbe
from .agents.massassign import MassAssignmentAgent
from .agents.sqli import InjectionPoint, SqliAgent
from .agents.xss import XssAgent, XssPoint
from .audit import AuditLog
from .browser.base import BrowserProbe
from .browser.noop import NoopBrowserProbe
from .consensus import ConsensusPolicy, dedup, run_with_consensus
from .discovery import CrawlResult, may_change_state
from .findings import Finding
from .graphql import import_graphql
from .graphql_plan import GraphqlPlan, graphql_plan
from .http import HttpClient, HttpResponse, RequestSpec, TransportError, UrllibHttpClient
from .llm.stub import StubProvider
from .massassign import mass_plan
from .proofs import FIXED, Proof
from .roe import Account, RulesOfEngagement
from .sandbox.noop import NoopSandbox
from .sessions import SessionManager, open_sessions
from .validators.access import _PASSWORD_FIELD, _is_empty, _redirected
from .validators.idor import _same
from .validators.sqli import _contexts, build_context
from .validators.xss import context_by_name, default_contexts, load_payload

STILL, BACK, REPAIRED, UNDECIDED = "still there", "came back", "fixed", "not concluded"

# An application's refusals. A 5xx is a failure and a 429 a rate limit: neither
# says that the check now exists.
_REFUSALS = (400, 401, 403, 404, 410, 422)
# What a filter in front of the application answers to a payload.
_FILTERED = (403, 406, 429)
_CONTROL_VALUE = "paratz-no-such-value"


class Undecided(Exception):
    """The replay cannot tell whether the flaw is fixed: why."""


@dataclass
class Retest:
    """The result for one saved proof."""

    proof: Proof
    verdict: str
    detail: str = ""


@dataclass
class RetestRun:
    results: list[Retest] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    restore_by_hand: list[str] = field(default_factory=list)

    @property
    def fixed(self) -> set[str]:
        return {r.proof.signature for r in self.results if r.verdict == REPAIRED}

    def count(self, *verdicts: str) -> int:
        return sum(1 for r in self.results if r.verdict in verdicts)


def _plain(text: str) -> str:
    """``text`` with the usual encodings undone, so an echoed value is found."""
    return " ".join(unquote_plus(html.unescape(text)).replace('\\"', '"').split())


def _differ(a: HttpResponse, b: HttpResponse, sent: list[str]) -> bool:
    """Do two replies differ by more than an echo of the values that were sent?"""
    if a.status != b.status:
        return True
    bodies = [_plain(a.body), _plain(b.body)]
    for value in sorted(filter(None, map(_plain, sent)), key=len, reverse=True):
        bodies = [body.replace(value, "") for body in bodies]
    return bodies[0].split() != bodies[1].split()


def _refused(url: str, reply: HttpResponse) -> bool:
    return reply.status in _REFUSALS or 300 <= reply.status < 400 or _redirected(url, reply)


class Retester:
    """Replays proofs with the accounts, rules and limits of *this* run."""

    def __init__(
        self,
        ctx: AgentContext,
        accounts: list[Account],
        sessions: SessionManager | None = None,
        crawl: CrawlResult | None = None,
        altered: set[str] | None = None,
    ):
        assert ctx.http is not None
        self.ctx = ctx
        self.http: HttpClient = ctx.http
        self.roe = ctx.roe
        self.accounts = accounts
        self.sessions = sessions
        # Accounts left with a changed value (see the coordinator's mass stage).
        self.altered = altered if altered is not None else set()
        self.restore_by_hand: list[str] = []
        self._crawl = crawl
        self._graphql: dict[str, GraphqlPlan] = {}

    def run(self, proof: Proof) -> tuple[Retest, list[Finding]]:
        findings: list[Finding] = []
        reasons: list[str] = []
        for step in proof.steps:
            try:
                findings += self._replay(step)
            except Undecided as exc:
                reasons.append(str(exc))
            except TransportError as exc:
                reasons.append(f"a request failed: {exc}")
        if findings:
            return self.record(proof, BACK if proof.status == FIXED else STILL), findings
        if reasons:
            detail = "; ".join(dict.fromkeys(reasons))
            return self.record(proof, UNDECIDED, detail), []
        return self.record(proof, REPAIRED), []

    def record(self, proof: Proof, verdict: str, detail: str = "") -> Retest:
        self.ctx.audit.record(
            "retest", signature=proof.signature, title=proof.title, verdict=verdict, detail=detail
        )
        return Retest(proof, verdict, detail)

    # -- shared steps -------------------------------------------------------

    def _replay(self, step: dict[str, Any]) -> list[Finding]:
        """The finding if the proof still works, ``[]`` if fixed, else :class:`Undecided`."""
        if not self.roe.impact_level.allows_exploitation:
            raise Undecided("the impact level is off")
        self._in_scope(step["url"])
        handler = {
            "sqli": self._sqli,
            "xss": self._xss,
            "idor": self._idor,
            "graphql-object": self._graphql_object,
            "graphql-field": self._graphql_field,
            "access": self._access,
            "mass": self._mass,
        }[step["kind"]]
        return handler(step)

    def _in_scope(self, url: str) -> None:
        if not self.ctx.authorize(url):
            raise Undecided("the URL is outside the authorized scope")

    def _detect(self, run: Callable[[], list[Finding]]) -> list[Finding]:
        """The original detection, with the consensus the rules ask for."""
        proven = 0

        def once() -> list[Finding]:
            nonlocal proven
            found = run()
            proven += bool(found)
            return found

        kept = run_with_consensus(once, ConsensusPolicy(runs=self.roe.consensus_runs))
        if proven and not kept:
            raise Undecided("the proof worked in some runs, but not in a majority")
        return kept

    def _account(self, name: str, *owned: str) -> Account:
        account = next((a for a in self.accounts if a.name == name), None)
        if account is None:
            raise Undecided(f"the account '{name}' is not usable")
        if not set(owned) <= set(account.owned_object_ids):
            raise Undecided(f"the rules of engagement no longer say that '{name}' owns this object")
        return account

    def _session_works(self, account: Account, url: str) -> None:
        """A refusal only counts if the refused session is alive.

        Shown by a login of this run, or by a page that an access rule lets this
        role read and that is not served without credentials.
        """
        if account.login is not None and self.sessions is not None and not self.sessions.errors:
            return
        parts = urlsplit(url)
        for rule in self.roe.access_rules:
            if not rule.is_literal or account.role not in (rule.roles or []):
                continue
            page = f"{parts.scheme}://{parts.netloc}" + quote(rule.path, safe="/%:@!$&'()+,;=~")
            if not self.ctx.authorize(page):
                continue
            reply = self.http.get(page, headers=account.headers)
            if (
                reply.status == 200
                and not _redirected(page, reply)
                and not _is_empty(reply)
                and not _same(reply, self.http.get(page))
            ):
                return
        raise Undecided(
            f"the request is refused, but nothing shows that the session of '{account.name}' "
            "still works; give the account a 'login', or add an access rule for a page that "
            f"the role '{account.role}' may read"
        )

    # -- injection ----------------------------------------------------------

    def _point_in_scope(self, spec: RequestSpec, value: str) -> None:
        if spec.location == "path":
            self._in_scope(spec._path_url(value))

    def _sqli(self, step: dict[str, Any]) -> list[Finding]:
        value = step["value"]
        point = InjectionPoint(
            url=step["url"],
            param=step["param"],
            value=value,
            location=step["location"],
            segment_index=step.get("segment_index"),
            siblings=dict(step["siblings"]),
        )
        spec = point.spec()
        self._point_in_scope(spec, value)
        saved = build_context(value, step["boundary"], step["terminator"])
        if saved is None:
            raise Undecided("the saved payload shape cannot be built")
        # The defaults as well: a changed query may only have moved the flaw from
        # one context to the other.
        contexts = [saved, *(c for c in _contexts(value) if c.true_payload != saved.true_payload)]
        found = self._detect(lambda: SqliAgent().run_point(self.ctx, point, contexts))
        if found:
            return found

        before = spec.send(self.http, value)
        if before.status != step["status"]:
            raise Undecided(
                f"the original request now answers HTTP {before.status} instead of {step['status']}"
            )
        for c in contexts:
            true = spec.send(self.http, c.true_payload)
            false = spec.send(self.http, c.false_payload)
            for reply in (true, false):
                self._not_filtered(reply)
            if _differ(true, false, [c.true_payload, c.false_payload]):
                raise Undecided(
                    "an always-true and an always-false condition still get different answers"
                )
        other = spec.send(self.http, _CONTROL_VALUE)
        if not _same(before, spec.send(self.http, value)):
            raise Undecided("the page changes by itself between two requests")
        if not _differ(before, other, [value, _CONTROL_VALUE]):
            raise Undecided(
                "the value makes no difference any more, so this may be another page than before"
            )
        return []

    @staticmethod
    def _not_filtered(reply: HttpResponse) -> None:
        if reply.status in _FILTERED or reply.status >= 500:
            raise Undecided(
                f"the payload is answered with HTTP {reply.status}, which a firewall or a "
                "failing server does too"
            )

    def _xss(self, step: dict[str, Any]) -> list[Finding]:
        browser = self.ctx.browser
        if browser is None or isinstance(browser, NoopBrowserProbe):
            raise Undecided("no browser is available")
        point = XssPoint(
            url=step["url"],
            param=step["param"],
            value=step["value"],
            location=step["location"],
            segment_index=step.get("segment_index"),
            siblings=dict(step["siblings"]),
        )
        spec = point.spec()
        self._point_in_scope(spec, step["value"])
        saved = context_by_name(step["context"])
        assert saved is not None  # checked when the file was read
        contexts = [saved, *(c for c in default_contexts() if c.name != saved.name)]
        found = self._detect(lambda: XssAgent().run_point(self.ctx, point, contexts))
        if found:
            return found

        shown = spec.send(self.http, _CONTROL_VALUE)
        if shown.status != 200 or _CONTROL_VALUE not in shown.body:
            raise Undecided(
                "the page does not show the input any more, so this may be another page than before"
            )
        for c in contexts:
            _, payload, result = load_payload(browser, spec, c)
            if not result.loaded:
                raise Undecided(f"the browser did not load the page ({result.detail})")
            reply = spec.send(self.http, payload)
            self._not_filtered(reply)
            if payload in reply.body:
                raise Undecided("the payload did not run, but the page still returns it unencoded")
        return []

    # -- objects ------------------------------------------------------------

    def _idor(self, step: dict[str, Any]) -> list[Finding]:
        attacker = self._account(step["attacker"], step["attacker_value"])
        victim = self._account(step["victim"], step["victim_value"])
        if step["private"] and not victim.private_text:
            raise Undecided(f"the account '{victim.name}' has no 'private_text' any more")
        probe = IdorProbe(
            url=step["url"],
            param=step["param"],
            attacker=attacker,
            victim=victim,
            victim_value=step["victim_value"],
            attacker_value=step["attacker_value"],
            location=step["location"],
            segment_index=step.get("segment_index"),
            siblings=dict(step["siblings"]),
            private_text=victim.private_text if step["private"] else None,
        )
        if may_change_state(probe.url, probe.param, "", probe.siblings):
            raise Undecided("the name suggests that the request changes data or logs out")
        if not permitted_idor_probes([probe], self.roe.access_rules):
            raise Undecided("the access rules do not forbid this access")
        for value in (probe.victim_value, probe.attacker_value):
            self._point_in_scope(probe.spec(), value)
        found = self._detect(lambda: IdorAgent().run_probe(self.ctx, probe))
        if not found:
            self._object_is_refused(probe)
        return found

    def _object_is_refused(self, probe: IdorProbe) -> None:
        spec = probe.spec()
        attacker, victim = probe.attacker, probe.victim

        def ask(value: str, headers: dict[str, str] | None) -> tuple[str, HttpResponse]:
            url = spec._path_url(value) if spec.location == "path" else spec.url
            return url, spec.send(self.http, value, headers)

        def own_object(account: Account, value: str) -> HttpResponse:
            url, reply = ask(value, account.headers)
            if (
                reply.status != 200
                or _redirected(url, reply)
                or _is_empty(reply)
                or _same(reply, ask(value, None)[1])
            ):
                raise Undecided(
                    f"'{account.name}' does not get its own object any more (HTTP {reply.status}), "
                    "or anyone does"
                )
            return reply

        theirs = own_object(victim, probe.victim_value)
        if probe.private_text and probe.private_text not in theirs.body:
            raise Undecided(f"the object of '{victim.name}' lacks its 'private_text'")
        first = ask(probe.victim_value, attacker.headers)
        # After the refusal, so the session was alive when it was refused.
        mine = own_object(attacker, probe.attacker_value)
        if _same(mine, theirs):
            raise Undecided("both accounts get the same content for their own object")
        for url, reply in (first, ask(probe.victim_value, attacker.headers)):
            # A GraphQL refusal is a reply without data.
            empty = probe.location == "graphql" and reply.status == 200 and _is_empty(reply)
            if not (empty or _refused(url, reply) or _same(reply, mine)):
                raise Undecided(
                    f"'{attacker.name}' gets no identical copy any more, but no refusal either "
                    f"(HTTP {reply.status} with other content)"
                )

    # -- GraphQL ------------------------------------------------------------

    def _graphql_plan(self, url: str) -> GraphqlPlan:
        parts = urlsplit(url)
        origin = f"{parts.scheme}://{parts.netloc}/"
        if origin not in self._graphql:
            crawl = self._crawl
            if crawl is None or not any(s.url.startswith(origin) for s in crawl.graphql):
                crawl = CrawlResult()
                import_graphql(
                    crawl, self.roe, origin, self.http, self.ctx.authorize, self.ctx.audit
                )
            self._graphql[origin] = graphql_plan(self.roe, self.accounts, crawl)
        return self._graphql[origin]

    def _graphql_object(self, step: dict[str, Any]) -> list[Finding]:
        attacker = self._account(step["attacker"], step["attacker_value"])
        victim = self._account(step["victim"], step["victim_value"])
        probe = next(
            (
                p
                for p in self._graphql_plan(step["url"]).objects
                if (p.url, p.param, p.victim_value)
                == (step["url"], step["param"], step["victim_value"])
                and (p.attacker.name, p.victim.name) == (attacker.name, victim.name)
            ),
            None,
        )
        if probe is None:
            raise Undecided("the schema and the rules of engagement no longer give this test")
        found = self._detect(lambda: GraphqlObjectAgent().run_probe(self.ctx, probe))
        if found:
            return found
        narrowed = GraphqlObjectAgent.private_paths(self.http, probe)
        if not narrowed:
            raise Undecided(f"'{victim.name}' does not get its 'private_text' back")
        for one in narrowed:
            self._object_is_refused(one)
        return []

    def _graphql_field(self, step: dict[str, Any]) -> list[Finding]:
        probe = next(
            (
                p
                for p in self._graphql_plan(step["url"]).fields
                if (p.url, p.name, p.actor.role) == (step["url"], step["field"], step["role"])
            ),
            None,
        )
        # The query that worked. The others are tried too, but only this one can
        # show that the flaw is gone.
        routes = [
            (route, value)
            for route, value in (probe.routes if probe else [])
            if (route.spec.param, list(route.parent)) == (step["operation"], step["path"])
        ]
        if probe is None or not routes:
            raise Undecided("the schema and the rules of engagement no longer give this test")
        found = self._detect(lambda: GraphqlFieldAgent().run_probe(self.ctx, probe))
        if found:
            return found
        agent = GraphqlFieldAgent()
        found = agent.run_probe(self.ctx, replace(probe, routes=routes))
        if found or agent.inconclusive:
            raise Undecided(agent.inconclusive or "the proof does not work every time")
        route, value = routes[0]
        headers = None if probe.is_anonymous else probe.actor.headers
        reply = route.spec.read(self.http, value, headers)
        if reply.status != 200 and reply.status not in _REFUSALS:
            raise Undecided(f"the query is answered with HTTP {reply.status}")
        if not probe.is_anonymous:
            self._session_works(probe.actor, probe.url)
        return []

    # -- roles --------------------------------------------------------------

    def _access(self, step: dict[str, Any]) -> list[Finding]:
        probe = next(
            (
                p
                for p in access_plan(step["url"], self.roe, self.accounts).probes
                if (p.url, p.actor.role) == (step["url"], step["role"])
            ),
            None,
        )
        if probe is None:
            raise Undecided(
                f"the rules of engagement no longer give this test for the role '{step['role']}'"
            )
        reasons: list[str] = []

        def run() -> list[Finding]:
            agent = AccessAgent()
            found = agent.run_probe(self.ctx, probe)
            if agent.inconclusive:
                reasons.append(agent.inconclusive)
            return found

        found = self._detect(run)
        if found:
            return found
        if reasons:
            raise Undecided(reasons[0])
        headers = None if probe.is_anonymous else probe.actor.headers
        reply = self.http.get(probe.url, headers=headers)
        login_form = (
            probe.is_anonymous
            and reply.status == 200
            and _PASSWORD_FIELD.search(reply.body) is not None
            and probe.restricted_text not in reply.body
        )
        if not (login_form or _refused(probe.url, reply)):
            raise Undecided(f"no clear refusal (HTTP {reply.status})")
        if not probe.is_anonymous:
            self._session_works(probe.actor, probe.url)
        return []

    # -- mass assignment (changes data: every opt-in is needed again) --------

    def _mass(self, step: dict[str, Any]) -> list[Finding]:
        probe = next(
            (
                p
                for p in mass_plan(step["url"], self.roe, self.accounts).probes
                if (p.url, p.field, p.account.name) == (step["url"], step["field"], step["account"])
            ),
            None,
        )
        if probe is None:
            raise Undecided(
                "this test changes data, and the rules of engagement no longer allow it "
                "('mass_assignment' and 'allow_destructive')"
            )
        if probe.account.name in self.altered:
            raise Undecided("an earlier value of this account could not be restored")
        agent = MassAssignmentAgent()
        try:
            found = agent.run_probe(self.ctx, probe)
        finally:
            if agent.restore_by_hand:
                self.altered.add(probe.account.name)
                self.restore_by_hand.append(agent.restore_by_hand)
        if found:
            return found
        if agent.inconclusive:
            raise Undecided(agent.inconclusive)
        if not (200 <= agent.write_status < 300 or agent.write_status in (400, 403, 409, 422)):
            raise Undecided(f"the update itself is answered with HTTP {agent.write_status}")
        return []


def error_of(result: Retest) -> str:
    return f"re-test {result.proof.title} ({result.proof.target}): {result.detail}"


def run_retest(
    proofs: list[Proof],
    roe: RulesOfEngagement,
    audit_path: str | Path,
    browser: BrowserProbe | None = None,
    http: HttpClient | None = None,
) -> RetestRun:
    """Replay ``proofs`` and nothing else (``paratz retest``)."""
    audit = AuditLog(audit_path)
    base = http or UrllibHttpClient(
        max_requests_per_second=roe.max_requests_per_second, scope_check=roe.scope.is_authorized
    )
    browser = browser or NoopBrowserProbe()
    out = RetestRun()
    # Not a ``run_start``: the dashboard lists scans, and this is not one.
    audit.record(
        "retest_start",
        proofs=len(proofs),
        authorized_by=roe.authorized_by,
        impact_level=roe.impact_level.value,
        consensus_runs=roe.consensus_runs,
    )
    accounts, client, sessions = list(roe.accounts), base, None
    # No credentials are sent when no proof can be replayed.
    if roe.impact_level.allows_exploitation and any(
        roe.scope.is_authorized(s["url"]) for p in proofs for s in p.steps
    ):
        accounts, client, sessions, out.errors = open_sessions(
            accounts, base, roe.scope.is_authorized, audit
        )
    ctx = AgentContext(roe, StubProvider(), NoopSandbox(), audit, client, browser)
    tester = Retester(ctx, accounts, sessions)
    try:
        # The proofs that change data last, as in a scan.
        for proof in sorted(proofs, key=changes_data):
            result, found = tester.run(proof)
            out.results.append(result)
            out.findings += found
    finally:
        browser.close()
    out.findings = dedup(out.findings)
    out.restore_by_hand = tester.restore_by_hand
    out.errors += [error_of(r) for r in out.results if r.verdict == UNDECIDED]
    out.errors += [f"NOT RESTORED: {left}" for left in out.restore_by_hand]
    if sessions is not None:
        out.errors += sessions.errors
    audit.record(
        "retest_end",
        still_there=out.count(STILL, BACK),
        fixed=out.count(REPAIRED),
        not_concluded=out.count(UNDECIDED),
        errors=len(out.errors),
    )
    return out


def changes_data(proof: Proof) -> bool:
    return any(step["kind"] == "mass" for step in proof.steps)
