"""v0.6 slice 2: replaying saved proofs.

Most of these tests are about *fixed*: whatever else makes an attack fail (a dead
session, a deleted object, a firewall, a maintenance page) must not pass for it.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import ClassVar
from unittest import mock

from fixtures.fixable_app import FixableApp
from fixtures.graphql_app import GraphqlApp, Refused
from fixtures.idor_app import make_app as idor_app
from fixtures.mass_assign_app import MassAssignApp
from fixtures.roles_app import make_app as roles_app
from fixtures.vulnerable_app import make_app as sqli_app
from fixtures.xss_app import make_app as xss_app

from paratz import cli, retest, scanning
from paratz.browser.inprocess import InProcessBrowserProbe
from paratz.browser.noop import NoopBrowserProbe
from paratz.http import InProcessHttpClient, TransportError
from paratz.proofs import FIXED, OPEN, ProofError, load_proofs, save_proofs, update_proofs
from paratz.retest import BACK, REPAIRED, STILL, UNDECIDED, run_retest
from paratz.roe import RulesOfEngagement

BASE = "http://localhost"
ALICE = {"name": "alice", "headers": {"X-Session": "alice-sid"}, "owned_object_ids": ["1"]}
BOB = {"name": "bob", "headers": {"X-Session": "bob-sid"}, "owned_object_ids": ["2"]}
LOGIN_PAGE = (200, "<form><input name=u><input type=password name=p></form>")


class _Case(unittest.TestCase):
    app_factory = staticmethod(sqli_app)
    roe_extra: ClassVar[dict] = {}

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.out = self.dir / "out"
        self.app = FixableApp(self.app_factory())
        self.http = InProcessHttpClient(self.app)
        self.browser = NoopBrowserProbe()

    def roe(self, **extra):
        return RulesOfEngagement.from_dict(
            {
                "authorized_by": "test-suite",
                "scope": {"allowed_hosts": ["localhost"]},
                **self.roe_extra,
                **extra,
            }
        )

    def scan(self, target, roe=None, **kwargs):
        """Scan, and return the proofs as they were saved."""
        self.result = scanning.run_scan(
            BASE + target, roe or self.roe(), self.out, None, self.browser, self.http, **kwargs
        )
        self.app.seen.clear()
        return load_proofs(self.out / "proofs.json")

    def replay(self, proofs, roe=None):
        run = run_retest(proofs, roe or self.roe(), self.dir / "a.jsonl", self.browser, self.http)
        self.assertEqual(len(run.results), len(proofs))
        return run

    def verdict(self, proofs, roe=None):
        run = self.replay(proofs, roe)
        (result,) = run.results
        # Only a repeated proof gives a finding; only an open question is an error.
        self.assertEqual(bool(run.findings), result.verdict in (STILL, BACK), result.detail)
        self.assertEqual(bool(run.errors), result.verdict == UNDECIDED, run.errors)
        self.assertEqual(bool(result.detail), result.verdict == UNDECIDED)
        return result.verdict


class TestSqli(_Case):
    def test_still_there_and_fixed(self):
        proofs = self.scan("/item?id=1")
        self.assertEqual(self.verdict(proofs), STILL)
        self.app.moved = {"/item": "/safe"}
        self.assertEqual(self.verdict(proofs), REPAIRED)

    def test_string_context(self):
        proofs = self.scan("/search?name=widget")
        self.assertEqual(proofs[0].steps[0]["boundary"], "'")
        self.assertEqual(self.verdict(proofs), STILL)

    def test_body_and_json_points(self):
        crawl = {
            "/": '<a href="/comment">c</a><form action="/api/search" method="post" '
            'enctype="application/json"><input name="name" value="widget"></form>'
        }
        self.app.override = lambda m, path, *_: (200, crawl[path]) if path in crawl else None
        proofs = self.scan("/")
        self.assertEqual({p.steps[0]["location"] for p in proofs}, {"form", "json"})
        run = self.replay(proofs)
        self.assertEqual([r.verdict for r in run.results], [STILL, STILL])
        self.app.moved = {"/api/search": "/api/lookup"}
        verdicts = {
            p.steps[0]["location"]: r.verdict
            for p, r in zip(proofs, self.replay(proofs).results, strict=True)
        }
        self.assertEqual(verdicts, {"form": STILL, "json": REPAIRED})

    def test_path_point(self):
        self.app.override = lambda m, path, *_: (
            (200, '<a href="/product/1">p</a>') if path == "/" else None
        )
        proofs = self.scan("/")
        self.assertEqual(self.verdict(proofs), STILL)

        def cast(method, path, query, headers, body):
            if path.startswith("/product/"):
                value = path.rpartition("/")[2]
                return (200, "widget") if value == "1" else (400, "bad id")
            return None

        self.app.override = cast
        self.assertEqual(self.verdict(proofs), REPAIRED)

    def test_a_cast_that_ignores_the_payload_is_a_fix(self):
        proofs = self.scan("/item?id=1")

        def intval(method, path, query, headers, body):
            return 200, "widget" if query.get("id", "").split(" ")[0].strip("'") == "1" else "none"

        self.app.override = intval
        self.assertEqual(self.verdict(proofs), REPAIRED)

    def test_a_page_that_repeats_the_input_can_be_fixed(self):
        proofs = self.scan("/item?id=1")

        def echo(method, path, query, headers, body):
            value = query.get("id", "")
            shown = value.replace("'", "&#39;").replace("=", "%3D")
            return 200, f"Results for {shown}: {'widget' if value == '1' else 'none'}"

        self.app.override = echo
        self.assertEqual(self.verdict(proofs), REPAIRED)

    def test_what_only_looks_like_a_fix(self):
        proofs = self.scan("/item?id=1")
        ticks, real = iter(range(1000)), self.app.app

        def payload(query):
            return "AND" in query.get("id", "")

        lookalikes = {
            "page gone": lambda q: (404, "gone"),
            "server down": lambda q: (503, "maintenance"),
            "maintenance page": lambda q: (200, "back soon"),
            "login page": lambda q: LOGIN_PAGE,
            "login page with a return address": lambda q: (200, f"login next=/item?id={q['id']}"),
            "firewall": lambda q: (403, "blocked") if payload(q) else None,
            "rate limit": lambda q: (429, "slow down") if payload(q) else None,
            "payload crashes": lambda q: (500, "error") if payload(q) else None,
            "unstable page": lambda q: (200, f"{next(ticks)}"),
            "unstable original": lambda q: (200, f"{next(ticks)}" if q["id"] == "1" else "none"),
            # Repeating the input hides the flaw from the validator; it is still there.
            "vulnerable, input repeated": lambda q: (200, q["id"] + real("GET", "/item", q)[1]),
        }
        for name, reply in lookalikes.items():
            with self.subTest(name):
                self.app.override = lambda m, p, q, h, b, reply=reply: reply(q)
                self.assertEqual(self.verdict(proofs), UNDECIDED)

    def test_flaw_that_moved_to_another_context_is_still_there(self):
        proofs = self.scan("/item?id=1")
        real = self.app.app

        def quoted(method, path, query, headers, body):
            # The number is now put between quotes, but still not bound.
            reply = real("GET", "/search", {"name": query["id"].replace("1", "widget", 1)})
            return reply

        self.app.override = quoted
        self.assertEqual(self.verdict(proofs), STILL)

    def test_unreachable(self):
        proofs = self.scan("/item?id=1")

        def down(*_):
            raise TransportError("refused")

        self.app.override = down
        self.assertEqual(self.verdict(proofs), UNDECIDED)

    def test_consensus_needs_a_majority(self):
        proofs = self.scan("/item?id=1")
        real, calls = self.app.app, []

        def once(method, path, query, headers, body):
            calls.append(1)
            # Vulnerable for the first detection, repaired afterwards.
            return real("GET", "/item" if len(calls) <= 5 else "/safe", query)

        self.app.override = once
        run = self.replay(proofs, self.roe(consensus_runs=3))
        self.assertEqual(run.results[0].verdict, UNDECIDED)
        self.assertIn("majority", run.results[0].detail)


class TestIdor(_Case):
    app_factory = staticmethod(idor_app)
    roe_extra: ClassVar[dict] = {"accounts": [ALICE, BOB]}

    def proofs(self):
        found = [p for p in self.scan("/profile?id=1") if p.cwe == "CWE-639"]
        self.assertEqual(len(found), 1)
        self.assertEqual(len(found[0].steps), 2)  # both directions
        return found

    def test_still_there_and_fixed(self):
        proofs = self.proofs()
        self.assertEqual(self.verdict(proofs), STILL)
        self.app.moved = {"/profile": "/account"}
        self.assertEqual(self.verdict(proofs), REPAIRED)

    def test_one_open_direction_is_still_there(self):
        proofs = self.proofs()

        def half(method, path, query, headers, body):
            if headers.get("X-Session") == "alice-sid" and query.get("id") == "2":
                return 403, "no"
            return None

        self.app.override = half
        self.assertEqual(self.verdict(proofs), STILL)

    def test_an_id_that_is_ignored_is_a_fix(self):
        proofs = self.proofs()

        def own_only(method, path, query, headers, body):
            who = {"alice-sid": "1", "bob-sid": "2"}.get(headers.get("X-Session"))
            return (200, f"record of {who}") if who else (401, "login")

        self.app.override = own_only
        # Asking for bob's object as alice gives alice's, but asking for one's own is
        # unchanged: refused without an error message.
        self.assertEqual(self.verdict(proofs), REPAIRED)

    def test_what_only_looks_like_a_fix(self):
        proofs = self.proofs()

        def by_session(**replies):
            return lambda m, p, q, h, b: replies.get(h.get("X-Session", "").removesuffix("-sid"))

        def foreign(reply):
            own = {"alice-sid": "1", "bob-sid": "2"}
            return lambda m, p, q, h, b: (
                reply if own.get(h.get("X-Session")) not in (None, q.get("id")) else None
            )

        lookalikes = {
            "attacker logged out": by_session(alice=(401, "login"), bob=(401, "login")),
            "one session expired": by_session(alice=(302, "")),
            "login page for all": lambda *a: LOGIN_PAGE,
            "one session gets the login page": lambda m, p, q, h, b: (
                None if h.get("X-Session") == "alice-sid" else LOGIN_PAGE
            ),
            "object deleted": lambda m, p, q, h, b: (404, "no") if h and q["id"] == "2" else None,
            "partly hidden": foreign((200, "name: someone, email: hidden")),
            "server error": foreign((500, "error")),
            "rate limit": foreign((429, "slow down")),
        }
        self.app.moved = {"/profile": "/account"}  # refused, were it not for the rest
        for name, reply in lookalikes.items():
            with self.subTest(name):
                self.app.override = reply
                self.assertEqual(self.verdict(proofs), UNDECIDED)

    def test_the_rules_of_engagement_decide_again(self):
        proofs = self.proofs()
        stranger = {**BOB, "owned_object_ids": ["3"]}
        roles = [{**ALICE, "role": "a"}, {**BOB, "role": "b"}]
        for name, extra in {
            "account gone": {"accounts": [ALICE]},
            "object no longer owned": {"accounts": [ALICE, stranger]},
            "impact off": {"impact_level": "off"},
            "out of scope": {
                "scope": {"allowed_hosts": ["localhost"], "denied_paths": ["/profile"]}
            },
            "access allowed": {
                "accounts": roles,
                "access_rules": [{"path": "/profile", "all_objects": ["a", "b"]}],
            },
        }.items():
            with self.subTest(name):
                self.app.seen.clear()
                self.assertEqual(self.verdict(proofs, self.roe(**extra)), UNDECIDED)
                self.assertEqual(self.app.seen, [])

    def test_a_request_that_may_change_data_is_not_replayed(self):
        proofs = self.proofs()
        for step in proofs[0].steps:
            step["url"] = f"{BASE}/profile/delete"
        self.assertEqual(self.verdict(proofs), UNDECIDED)
        self.assertEqual(self.app.seen, [])

    def test_the_file_has_no_session_and_no_private_text(self):
        secret = [{**ALICE, "private_text": "001-AA-ALICE"}, {**BOB, "private_text": "002-BB-BOB"}]
        self.app.override = lambda m, path, *_: (
            (200, '<a href="/profile?id=7">p</a>') if path == "/" else None
        )
        roe = self.roe(accounts=secret)
        proofs = self.scan("/", roe)
        text = (self.out / "proofs.json").read_text()
        self.assertTrue(proofs[0].steps[0]["private"])
        for private in ("alice-sid", "bob-sid", "X-Session", "ALICE", "BOB", "corp.test"):
            self.assertNotIn(private, text)
        self.assertEqual(self.verdict(proofs, roe), STILL)
        self.assertEqual(self.verdict(proofs), UNDECIDED)  # the text is not declared any more


class TestAccess(_Case):
    app_factory = staticmethod(roles_app)
    ADMIN: ClassVar[dict] = {
        "name": "admin",
        "role": "admin",
        "headers": {"X-Session": "admin-sid"},
    }
    USER: ClassVar[dict] = {"name": "user", "role": "user", "headers": {"X-Session": "user-sid"}}
    SHARED: ClassVar[dict] = {"path": "/news/1", "roles": ["admin", "user"]}

    def rules(self, *extra, user=None, text=""):
        rule = {"path": "/admin/users", "roles": ["admin"]}
        if text:
            rule = {"path": "/admin/export", "roles": ["admin"], "restricted_text": text}
        return self.roe(accounts=[self.ADMIN, user or self.USER], access_rules=[rule, *extra])

    def test_fixed_needs_a_live_session(self):
        roe = self.rules(self.SHARED)
        proofs = self.scan("/", roe)
        self.assertEqual(self.verdict(proofs, roe), STILL)
        self.app.moved = {"/admin/users": "/admin/audit"}
        self.assertEqual(self.verdict(proofs, roe), REPAIRED)
        # Refused as well, but the reason may be the session.
        self.assertEqual(self.verdict(proofs, self.rules()), UNDECIDED)
        expired = {**self.USER, "headers": {"X-Session": "old"}}
        self.assertEqual(self.verdict(proofs, self.rules(self.SHARED, user=expired)), UNDECIDED)

    def test_refused_with_an_error_or_for_everyone(self):
        roe = self.rules(self.SHARED)
        proofs = self.scan("/", roe)

        def users_page(reply, *sessions):
            return lambda m, p, q, h, b: (
                reply if p == "/admin/users" and h.get("X-Session") in sessions else None
            )

        for override in (
            users_page((503, "busy"), "user-sid"),
            users_page((404, "gone"), "user-sid", "admin-sid"),
            users_page((200, "You may not see this"), "user-sid"),
        ):
            self.app.override = override
            self.assertEqual(self.verdict(proofs, roe), UNDECIDED)

    def test_a_rule_that_now_allows_the_role(self):
        proofs = self.scan("/", self.rules())
        roe = self.roe(
            accounts=[self.ADMIN, self.USER],
            access_rules=[{"path": "/admin/users", "roles": ["admin", "user"]}],
        )
        self.assertEqual(self.verdict(proofs, roe), UNDECIDED)

    def test_page_without_login_check(self):
        roe = self.rules(text="alice;1200")
        proofs = [p for p in self.scan("/", roe) if p.cwe == "CWE-306"]
        self.assertEqual(self.verdict(proofs, roe), STILL)
        self.assertNotIn("alice;1200", (self.out / "proofs.json").read_text())

        def only_admin(refusal):
            return lambda m, p, q, h, b: (
                refusal if p == "/admin/export" and h.get("X-Session") != "admin-sid" else None
            )

        for refusal, expected in (
            ((401, "login"), REPAIRED),
            (LOGIN_PAGE, REPAIRED),
            ((503, "busy"), UNDECIDED),
        ):
            with self.subTest(refusal):
                self.app.override = only_admin(refusal)
                self.assertEqual(self.verdict(proofs, roe), expected)


class FixedGraphql(GraphqlApp):
    fixed = False
    dead = False

    def __call__(self, method, path, query, headers=None, body=None):
        if self.dead and "__schema" not in str(body):
            headers = {k: v for k, v in (headers or {}).items() if v == "root-sid"}
        if path == "/home":
            ok = (headers or {}).get("X-Session")
            return (200, "welcome back") if ok else (401, "login")
        return super().__call__(method, path, query, headers, body)

    def _resolve(self, name, arg, me):
        if self.fixed and name in ("user", "account") and me != "9" and str(arg) != me:
            raise Refused([name])
        return super()._resolve(name, arg, me)

    def _field(self, kind, name, obj, me, path):  # type: ignore[override]
        if self.fixed and name == "salary" and me != "9":
            raise Refused(path)
        return GraphqlApp._field(kind, name, obj, me, path)


class TestGraphql(_Case):
    app_factory = FixedGraphql
    ROOT: ClassVar[dict] = {"name": "root", "role": "admin", "headers": {"X-Session": "root-sid"}}

    def make(self, fields=(), rules=(), texts=True):
        users = [
            {**a, "role": "user", **({"private_text": f"{a['name']}@corp.test"} if texts else {})}
            for a in (ALICE, BOB)
        ]
        return self.roe(
            accounts=[*users, self.ROOT],
            graphql=[{"path": "/graphql", "restricted_fields": {f: ["admin"] for f in fields}}],
            access_rules=list(rules),
        )

    def test_objects(self):
        roe = self.make()
        proofs = self.scan("/", roe)
        self.assertEqual({p.steps[0]["param"] for p in proofs}, {"user(id)", "account(id)"})
        self.assertEqual({r.verdict for r in self.replay(proofs, roe).results}, {STILL})
        self.app.app.fixed = True
        self.assertEqual({r.verdict for r in self.replay(proofs, roe).results}, {REPAIRED})
        self.app.app.dead = True
        self.assertEqual({r.verdict for r in self.replay(proofs, roe).results}, {UNDECIDED})

    def test_restricted_field(self):
        home = {"path": "/home", "roles": ["admin", "user"]}
        roe = self.make(["User.salary"], [home], texts=False)
        proofs = self.scan("/", roe)
        self.assertEqual(self.verdict(proofs, roe), STILL)
        self.app.app.fixed = True
        self.assertEqual(self.verdict(proofs, roe), REPAIRED)
        self.assertEqual(self.verdict(proofs, self.make(["User.salary"], texts=False)), UNDECIDED)
        self.app.app.dead = True
        self.assertEqual(self.verdict(proofs, roe), UNDECIDED)

    def test_a_schema_that_cannot_be_read(self):
        roe = self.make(["User.salary"], texts=False)
        proofs = self.scan("/", roe)
        self.app.app.allow_introspection = False
        self.assertEqual(self.verdict(proofs, roe), UNDECIDED)


class TestMass(_Case):
    app_factory = MassAssignApp
    roe_extra: ClassVar[dict] = {
        "accounts": [ALICE],
        "allow_destructive": True,
        "mass_assignment": [
            {"path": "/api/users/{id}", "account": "alice", "fields": {"role": "admin"}}
        ],
    }

    def test_still_there_is_restored_and_fixed(self):
        proofs = self.scan("/")
        self.assertEqual(self.verdict(proofs), STILL)
        self.assertEqual(self.app.app.record("/api/users/1")["role"], "user")
        for safe in ("/api/strict", "/api/safe"):
            self.app.moved = {"/api/users/1": safe}
            self.assertEqual(self.verdict(proofs), REPAIRED)

    def test_both_opt_ins_are_needed_again(self):
        proofs = self.scan("/")
        for extra in ({"allow_destructive": False}, {"mass_assignment": []}):
            self.app.seen.clear()
            self.assertEqual(self.verdict(proofs, self.roe(**extra)), UNDECIDED)
            self.assertNotIn("PATCH", [method for method, _ in self.app.seen])

    def test_an_endpoint_that_is_gone_is_not_a_fix(self):
        proofs = self.scan("/")
        self.app.override = lambda m, *_: (404, "") if m == "PATCH" else None
        self.assertEqual(self.verdict(proofs), UNDECIDED)

    def test_a_value_that_stays_changed_is_said_loudly(self):
        entry = {"path": "/api/oneway", "account": "alice", "fields": {"role": "admin"}}
        roe = self.roe(mass_assignment=[entry])
        proofs = self.scan("/", roe)
        self.app.app.records.clear()
        run = self.replay(proofs, roe)
        self.assertEqual(run.results[0].verdict, STILL)
        self.assertEqual(len(run.restore_by_hand), 1)
        self.assertTrue(any("NOT RESTORED" in e for e in run.errors))


class TestXss(_Case):
    app_factory = staticmethod(xss_app)

    def setUp(self):
        super().setUp()
        self.browser = InProcessBrowserProbe(self.http)

    def test_still_there_and_fixed(self):
        for target in ("/echo?q=x", "/attr?q=x"):
            with self.subTest(target):
                self.app.moved = {}
                proofs = self.scan(target)
                self.assertEqual(self.verdict(proofs), STILL)
                self.app.moved = {"/echo": "/safe", "/attr": "/safe"}
                self.assertEqual(self.verdict(proofs), REPAIRED)

    def test_what_only_looks_like_a_fix(self):
        proofs = self.scan("/echo?q=x")
        for name, reply in {
            "input not shown": lambda q: (200, "back soon"),
            "firewall": lambda q: (403, "no") if "<" in q else None,
            "returned as text": lambda q: (200, f"<!-- {q} -->"),
        }.items():
            with self.subTest(name):
                self.app.override = lambda m, p, q, h, b, reply=reply: reply(q.get("q", ""))
                self.assertEqual(self.verdict(proofs), UNDECIDED)

    def test_without_a_browser_nothing_is_said(self):
        proofs = self.scan("/echo?q=x")
        self.app.moved = {"/echo": "/safe"}
        self.browser = NoopBrowserProbe()
        self.assertEqual(self.verdict(proofs), UNDECIDED)
        broken = InProcessBrowserProbe(self.http)
        real = broken._detect
        broken._detect = lambda *a: mock.Mock(wraps=real(*a), executed=False, loaded=False)
        self.browser = broken
        self.assertEqual(self.verdict(proofs), UNDECIDED)


class TestLaterScans(_Case):
    def test_fixed_is_remembered_and_a_return_is_noticed(self):
        self.app.override = lambda m, path, *_: (
            (200, '<a href="/item?id=1">i</a>') if path == "/" and linked else None
        )
        linked = True
        proofs = self.scan("/")
        self.assertEqual([p.status for p in proofs], [OPEN])

        # No link leads to the page any more: only the saved proof does.
        linked = False
        self.assertEqual(self.scan("/"), [])
        again = self.scan("/", retest=proofs)
        self.assertEqual([r.verdict for r in self.result.retests], [STILL])
        self.assertEqual([f.cwe for f in self.result.findings], ["CWE-89"])

        self.app.moved = {"/item": "/safe"}
        fixed = self.scan("/", retest=again)
        self.assertEqual([r.verdict for r in self.result.retests], [REPAIRED])
        self.assertEqual((self.result.findings, self.result.errors), ([], []))
        self.assertEqual([p.status for p in fixed], [FIXED])
        self.assertIn("Findings of earlier runs", (self.out / "report.md").read_text())

        self.app.moved = {}
        back = self.scan("/", retest=fixed)
        self.assertEqual([r.verdict for r in self.result.retests], [BACK])
        self.assertEqual([p.status for p in back], [OPEN])

    def test_a_finding_proven_by_the_scan_is_not_replayed(self):
        proofs = self.scan("/item?id=1")
        plain = self.http.request_count
        self.scan("/item?id=1")
        plain, before = self.http.request_count - plain, self.http.request_count
        self.scan("/item?id=1", retest=proofs)
        self.assertEqual([r.verdict for r in self.result.retests], [STILL])
        self.assertEqual(self.http.request_count - before, plain)
        self.assertEqual(len(self.result.findings), 1)

    def test_an_open_question_makes_the_scan_incomplete_and_keeps_the_status(self):
        proofs = self.scan("/item?id=1")
        self.app.override = lambda *_: (200, "back soon")
        kept = self.scan("/", retest=proofs)
        self.assertEqual([r.verdict for r in self.result.retests], [UNDECIDED])
        self.assertEqual(len(self.result.errors), 1)
        self.assertEqual([p.status for p in kept], [OPEN])

    def test_a_reviewed_plan_and_impact_off_replay_nothing(self):
        proofs = self.scan("/item?id=1")
        for roe, extra in ((self.roe(), {"approved": set()}), (self.roe(impact_level="off"), {})):
            kept = self.scan("/", roe, retest=proofs, **extra)
            self.assertEqual(self.result.retests, [])
            self.assertEqual(len(kept), 1)


class TestSessions(_Case):
    """A login made by this run shows that the session is alive."""

    @staticmethod
    def app_factory():
        inner = roles_app()

        def app(method, path, query, headers=None, body=None):
            if path == "/login":
                return 200, "ok", {"Set-Cookie": "sid=user-sid"}
            sid = (headers or {}).get("Cookie", "").removeprefix("sid=")
            return inner(
                method, path, query, {**(headers or {}), **({"X-Session": sid} if sid else {})}
            )

        return app

    def test_login_replaces_the_extra_rule(self):
        user = {
            "name": "user",
            "role": "user",
            "login": {"url": f"{BASE}/login", "fields": {"u": "user", "p": "hunter2"}},
        }
        roe = self.roe(
            accounts=[TestAccess.ADMIN, user],
            access_rules=[{"path": "/admin/users", "roles": ["admin"]}],
        )
        proofs = self.scan("/", roe)
        self.assertEqual(self.verdict(proofs, roe), STILL)
        self.app.moved = {"/admin/users": "/admin/audit"}
        self.assertEqual(self.verdict(proofs, roe), REPAIRED)
        text = (self.out / "proofs.json").read_text() + (self.dir / "a.jsonl").read_text()
        self.assertNotIn("hunter2", text)
        self.assertNotIn("user-sid", text)


class TestProofFile(_Case):
    def bad(self, change):
        self.scan("/item?id=1")
        path = self.out / "proofs.json"
        data = json.loads(path.read_text())
        change(data)
        path.write_text(json.dumps(data))
        with self.assertRaises(ProofError):
            load_proofs(path)

    def test_unusable_files_are_refused(self):
        def step(**values):
            return lambda d: d["proofs"][0]["steps"][0].update(values)

        for change in (
            lambda d: d.update(format=2),
            lambda d: d.update(proofs={}),
            lambda d: d["proofs"].append("x"),
            lambda d: d["proofs"][0].update(status="closed"),
            lambda d: d["proofs"][0].update(severity="awful"),
            lambda d: d["proofs"][0].update(steps=[]),
            lambda d: d["proofs"][0].pop("target"),
            step(kind="shell"),
            step(url="file:///etc/passwd"),
            step(url="http://[broken"),
            step(boundary="'; DROP TABLE items"),
            step(terminator=["--"]),
            step(location="header"),
            step(location="path", segment_index=9),
            step(location="path", segment_index=True),
            step(status=True),
            step(kind="xss", context="<script>evil()</script>"),
        ):
            with self.subTest():
                self.bad(change)

    def test_round_trip_and_missing_file(self):
        proofs = self.scan("/item?id=1")
        save_proofs(self.dir / "copy.json", proofs)
        self.assertEqual(load_proofs(self.dir / "copy.json"), proofs)
        self.assertEqual(update_proofs(proofs, [], set()), proofs)
        with self.assertRaises(ProofError):
            load_proofs(self.dir / "none.json")


class TestCli(_Case):
    def run_cli(self, *args, **roe):
        file = self.dir / "roe.json"
        scope = {"allowed_hosts": ["localhost", "other"]}
        file.write_text(json.dumps({"authorized_by": "tests", "scope": scope, **roe}))

        def scan(*a, **k):
            return scanning.run_scan(*a, **k, http=self.http)

        def replay(*a, **k):
            return retest.run_retest(*a, **k, http=self.http)

        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(cli, "run_scan", scan),
            mock.patch.object(cli, "run_retest", replay),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = cli.main([args[0], "--roe", str(file), "--no-browser", *args[1:]])
        return code, out.getvalue(), err.getvalue()

    def test_scan_fix_retest(self):
        proofs = str(self.out / "proofs.json")
        scan = ("scan", "--out-dir", str(self.out), "--target")
        self.assertEqual(self.run_cli(*scan, f"{BASE}/item?id=1")[0], 1)
        code, out, _ = self.run_cli("retest", "--proofs", proofs)
        self.assertEqual(code, 1)
        self.assertIn(STILL, out)
        self.assertEqual(self.run_cli("retest", "--proofs", proofs, "--fail-on", "critical")[0], 0)

        self.app.moved = {"/item": "/safe"}
        code, out, _ = self.run_cli("retest", "--proofs", proofs)
        self.assertEqual(code, 0)
        self.assertIn(REPAIRED, out)
        self.assertIn(REPAIRED, (self.out / "retest.md").read_text())
        self.assertEqual(load_proofs(proofs)[0].status, FIXED)

        # A scan in the same folder checks it again by itself, also elsewhere on
        # the target, and leaves the findings of other targets alone.
        self.app.moved = {}
        code, out, _ = self.run_cli(*scan, f"{BASE}/static")
        self.assertEqual(code, 1)
        self.assertIn(BACK, out)
        code, out, _ = self.run_cli(*scan, "http://other/static")
        self.assertEqual(code, 0)
        self.assertIn("not re-tested: 1", out)
        self.assertEqual(len(load_proofs(proofs)), 1)

        self.app.override = lambda *_: (503, "busy")
        code, _, err = self.run_cli("retest", "--proofs", proofs)
        self.assertEqual(code, 4)
        self.assertIn("instead of 200", err)

    def test_nothing_is_sent_for_unusable_input(self):
        proofs = self.out / "proofs.json"
        scan = ("scan", "--out-dir", str(self.out), "--target", f"{BASE}/item?id=1")
        self.run_cli(*scan)
        self.app.seen.clear()
        denied = {"scope": {"allowed_hosts": ["elsewhere"]}}
        before = proofs.read_text()
        self.assertEqual(self.run_cli("retest", "--proofs", str(proofs), **denied)[0], 3)
        self.assertEqual(self.run_cli(*scan, **denied)[0], 3)
        self.assertEqual(proofs.read_text(), before)
        proofs.write_text("{}")
        self.assertEqual(self.run_cli("retest", "--proofs", str(proofs))[0], 2)
        self.assertEqual(self.run_cli(*scan)[0], 2)
        self.assertEqual(self.app.seen, [])
        save_proofs(proofs, [])
        self.assertEqual(self.run_cli("retest", "--proofs", str(proofs))[0], 0)


if __name__ == "__main__":
    unittest.main()
