"""v0.4 sessions: scripted per-account login with session refresh.

Through v0.3 an account was a pasted session header, which expires mid-scan and
leaves every later IDOR probe running logged out. These tests prove the slice
that replaces it: an account carries its **login** (form or JSON), Paratz logs it
in through the scope check, keeps the session it gets back (cookies or a bearer
token), and when that session expires mid-run it logs in again and retries — so
the cross-account oracle still proves the IDOR. Failures are honest: a login
that fails leaves the account out and is reported; a session that cannot be
refreshed is reported; nothing secret reaches the audit log.

Everything runs offline against :mod:`tests.fixtures.login_app`, whose sessions
are valid for only ``ttl`` authenticated requests.
"""

from __future__ import annotations

import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from fixtures.login_app import make_app

from paratz.audit import AuditLog
from paratz.coordinator import Coordinator
from paratz.findings import Status
from paratz.http import HttpResponse, InProcessHttpClient, UrllibHttpClient
from paratz.report import to_markdown
from paratz.roe import Account, LoginSpec, RulesOfEngagement
from paratz.sessions import (
    SessionManager,
    SessionRefreshingHttpClient,
    _json_path,
    parse_set_cookies,
)

BASE = "http://localhost"
LOGIN = f"{BASE}/login"


def form_login(user: str, password: str | None = None, **extra) -> dict:
    spec = {"url": LOGIN, "fields": {"username": user, "password": password or f"{user}-pw"}}
    spec.update(extra)
    return spec


def roe_data(alice_login: dict | None, bob_login: dict | None, impact: str = "moderate") -> dict:
    return {
        "authorized_by": "test-suite",
        "scope": {"allowed_hosts": ["localhost"]},
        "impact_level": impact,
        "accounts": [
            {"name": "alice", "owned_object_ids": ["1"], "login": alice_login},
            {"name": "bob", "owned_object_ids": ["2"], "login": bob_login},
        ],
    }


def account(name: str, **login) -> Account:
    spec = LoginSpec.from_dict(form_login(name, **login), name)
    return Account(name=name, owned_object_ids=["1" if name == "alice" else "2"], login=spec)


class TestLoginSpecParsing(unittest.TestCase):
    def test_parses_a_form_login(self):
        roe = RulesOfEngagement.from_dict(roe_data(form_login("alice"), form_login("bob")))
        spec = roe.accounts[0].login
        self.assertIsNotNone(spec)
        self.assertEqual(spec.url, LOGIN)
        self.assertEqual(spec.encoding, "form")
        self.assertEqual(spec.mode, "cookie")
        self.assertEqual(spec.max_refreshes, 3)

    def test_bearer_mode_from_token_field(self):
        spec = LoginSpec.from_dict(
            {"url": LOGIN, "fields": {"u": "a"}, "encoding": "json", "token_json_field": "t"}, "a"
        )
        self.assertEqual(spec.mode, "bearer")
        self.assertEqual(spec.token_header, "Authorization")
        self.assertEqual(spec.token_prefix, "Bearer ")

    def test_account_without_login_is_unchanged(self):
        acc = Account.from_dict({"name": "a", "headers": {"X": "1"}})
        self.assertIsNone(acc.login)

    def test_rejects_bad_specs(self):
        bad = [
            "not-an-object",
            {"fields": {"u": "a"}},  # no url
            {"url": "/login", "fields": {"u": "a"}},  # not absolute
            {"url": "ftp://localhost/login", "fields": {"u": "a"}},
            {"url": LOGIN},  # no fields
            {"url": LOGIN, "fields": {"u": "a"}, "encoding": "xml"},
            {"url": LOGIN, "fields": {"u": "a"}, "max_refreshes": -1},
            {"url": LOGIN, "fields": {"u": "a"}, "max_refreshes": True},
            {"url": LOGIN, "fields": "u=a"},
            {"url": LOGIN, "fields": {"u": "a"}, "failure_marker": 3},
        ]
        for spec in bad:
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                LoginSpec.from_dict(spec, "a")

    def test_template_placeholders_in_login_are_refused(self):
        data = roe_data(form_login("alice", "REPLACE WITH ALICE'S PASSWORD"), form_login("bob"))
        with self.assertRaises(ValueError) as cm:
            RulesOfEngagement.from_dict(data)
        self.assertIn("login.fields", str(cm.exception))


class TestHelpers(unittest.TestCase):
    def test_parse_set_cookies(self):
        cookies = parse_set_cookies(
            ["sid=abc; Path=/; HttpOnly", "theme=dark", "junk", "old=; Max-Age=0"]
        )
        self.assertEqual(cookies, {"sid": "abc", "theme": "dark"})

    def test_json_path(self):
        body = '{"data": {"token": "x1", "list": ["a", "b"]}, "n": 5, "flag": true}'
        self.assertEqual(_json_path(body, "data.token"), "x1")
        self.assertEqual(_json_path(body, "data.list.1"), "b")
        self.assertEqual(_json_path(body, "n"), "5")
        self.assertEqual(_json_path(body, "flag"), "")
        self.assertEqual(_json_path(body, "missing"), "")
        self.assertEqual(_json_path("not json", "a"), "")


class TestSessionManagerLogin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.audit_path = os.path.join(self.tmp.name, "audit.jsonl")
        self.app = make_app()
        self.http = InProcessHttpClient(self.app)

    def tearDown(self):
        self.tmp.cleanup()

    def manager(self, scope=lambda url: url.startswith(BASE), env=None) -> SessionManager:
        return SessionManager(self.http, scope, AuditLog(self.audit_path), env=env or {})

    def test_cookie_login_yields_a_session(self):
        m = self.manager()
        usable, errors = m.login_all([account("alice")])
        self.assertEqual(errors, [])
        self.assertEqual(m.logged_in, 1)
        cookie = usable[0].headers["Cookie"]
        self.assertIn("sid=t1-alice", cookie)
        self.assertIn("theme=dark", cookie)
        # The session is real: the protected page now answers for alice.
        resp = self.http.get(f"{BASE}/profile?id=1", headers=usable[0].headers)
        self.assertEqual(resp.status, 200)
        self.assertIn("alice", resp.body)

    def test_login_keeps_the_role(self):
        alice = account("alice")
        alice.role = "admin"
        (live,), errors = self.manager().login_all([alice])
        self.assertEqual((live.role, errors), ("admin", []))

    def test_login_does_not_mutate_the_roe_account(self):
        original = account("alice")
        usable, _ = self.manager().login_all([original])
        self.assertEqual(original.headers, {})
        self.assertIsNot(usable[0], original)

    def test_static_cookie_is_merged_not_dropped(self):
        acc = account("alice")
        acc.headers = {"Cookie": "lang=en", "X-Api-Key": "k"}
        usable, _ = self.manager().login_all([acc])
        self.assertIn("lang=en", usable[0].headers["Cookie"])
        self.assertIn("sid=", usable[0].headers["Cookie"])
        self.assertEqual(usable[0].headers["X-Api-Key"], "k")

    def test_wrong_password_with_failure_marker_is_a_failed_login(self):
        acc = account("alice", password="nope", failure_marker="Invalid credentials")
        usable, errors = self.manager().login_all([acc])
        self.assertEqual(usable, [])
        self.assertEqual(len(errors), 1)
        self.assertIn("failure marker", errors[0])

    def test_wrong_password_without_marker_fails_on_missing_cookie(self):
        usable, errors = self.manager().login_all([account("alice", password="nope")])
        self.assertEqual(usable, [])
        self.assertIn("no session cookie", errors[0])

    def test_out_of_scope_login_is_refused_and_never_sent(self):
        m = self.manager(scope=lambda url: False)
        usable, errors = m.login_all([account("alice")])
        self.assertEqual(usable, [])
        self.assertIn("outside the authorized scope", errors[0])
        self.assertEqual(self.http.request_count, 0)

    def test_password_from_environment(self):
        spec = LoginSpec.from_dict(
            {
                "url": LOGIN,
                "fields": {"username": "bob"},
                "fields_from_env": {"password": "PARATZ_BOB_PASSWORD"},
            },
            "bob",
        )
        acc = Account("bob", owned_object_ids=["2"], login=spec)
        usable, errors = self.manager(env={"PARATZ_BOB_PASSWORD": "bob-pw"}).login_all([acc])
        self.assertEqual(errors, [])
        self.assertIn("sid=", usable[0].headers["Cookie"])

    def test_missing_environment_variable_is_reported(self):
        spec = LoginSpec.from_dict(
            {"url": LOGIN, "fields_from_env": {"password": "PARATZ_UNSET_VAR"}}, "bob"
        )
        usable, errors = self.manager().login_all([Account("bob", login=spec)])
        self.assertEqual(usable, [])
        self.assertIn("PARATZ_UNSET_VAR", errors[0])
        self.assertEqual(self.http.request_count, 0)

    def test_bearer_login_from_json_reply(self):
        spec = LoginSpec.from_dict(
            {
                "url": f"{BASE}/api/login",
                "encoding": "json",
                "fields": {"username": "bob", "password": "bob-pw"},
                "token_json_field": "data.token",
            },
            "bob",
        )
        usable, errors = self.manager().login_all([Account("bob", login=spec)])
        self.assertEqual(errors, [])
        self.assertEqual(usable[0].headers["Authorization"], "Bearer t1-bob")
        resp = self.http.get(f"{BASE}/profile?id=2", headers=usable[0].headers)
        self.assertEqual(resp.status, 200)

    def test_rejected_json_login_reports_the_status(self):
        spec = LoginSpec.from_dict(
            {
                "url": f"{BASE}/api/login",
                "encoding": "json",
                "fields": {"username": "bob", "password": "bad"},
                "token_json_field": "data.token",
            },
            "bob",
        )
        _, errors = self.manager().login_all([Account("bob", login=spec)])
        self.assertIn("HTTP 401", errors[0])

    def test_audit_never_holds_secrets(self):
        m = self.manager()
        m.login_all([account("alice"), account("bob", password="wrong-pw-xyz")])
        with open(self.audit_path, encoding="utf-8") as fh:
            text = fh.read()
        for secret in ("alice-pw", "wrong-pw-xyz", "t1-alice", "sid="):
            self.assertNotIn(secret, text)
        self.assertIn('"event": "login"', text)


class TestSessionRefresh(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.audit_path = os.path.join(self.tmp.name, "audit.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def setup(self, ttl: int, **login):
        self.app = make_app(ttl=ttl)
        inner = InProcessHttpClient(self.app)
        self.sessions = SessionManager(inner, lambda url: True, AuditLog(self.audit_path), env={})
        usable, errors = self.sessions.login_all([account("alice", **login)])
        self.assertEqual(errors, [])
        self.alice = usable[0]
        self.http = SessionRefreshingHttpClient(inner, self.sessions)

    def test_expired_session_is_refreshed_and_request_retried(self):
        self.setup(ttl=2)
        headers = dict(self.alice.headers)
        for _ in range(5):
            resp = self.http.get(f"{BASE}/profile?id=1", headers=headers)
            self.assertEqual(resp.status, 200)
            self.assertIn("alice", resp.body)
        self.assertGreaterEqual(self.sessions.refreshes, 2)
        self.assertEqual(self.app.logins, 1 + self.sessions.refreshes)
        # The live account now carries the newest session.
        self.assertNotEqual(self.alice.headers["Cookie"], headers["Cookie"])

    def test_stale_headers_are_upgraded_before_sending(self):
        self.setup(ttl=3)
        old = dict(self.alice.headers)
        for _ in range(3):  # spend the first session
            self.assertEqual(self.http.get(f"{BASE}/profile?id=1", headers=old).status, 200)
        # Expired -> one refresh, retried with the new session.
        self.assertEqual(self.http.get(f"{BASE}/profile?id=1", headers=old).status, 200)
        self.assertEqual(self.app.logins, 2)
        # ``old`` is now stale: the wrapper swaps in the current session before
        # sending, so the app never sees the dead token and no login is spent.
        self.assertEqual(self.http.get(f"{BASE}/profile?id=1", headers=old).status, 200)
        self.assertEqual(self.app.logins, 2)

    def test_refresh_limit_is_honoured_and_reported(self):
        self.setup(ttl=1, max_refreshes=1)
        h = self.alice.headers
        statuses = [self.http.get(f"{BASE}/profile?id=1", headers=h).status for _ in range(4)]
        self.assertEqual(self.sessions.refreshes, 1)
        self.assertEqual(statuses[-1], 401)
        self.assertEqual(len(self.sessions.errors), 1)  # reported once, not per request
        self.assertIn("ran logged out", self.sessions.errors[0])

    def test_persistent_401_is_authorization_not_expiry(self):
        self.setup(ttl=1000)
        always_401 = HttpResponse(401, "denied", {}, f"{BASE}/x")
        calls = {"n": 0}

        class Denying(InProcessHttpClient):
            def request(self, method, url, params=None, headers=None, data=None, json_body=None):
                if url.endswith("/denied"):
                    calls["n"] += 1
                    return always_401
                return super().request(method, url, params, headers, data, json_body=json_body)

        self.sessions.http = Denying(self.app)
        http = SessionRefreshingHttpClient(Denying(self.app), self.sessions)
        for _ in range(3):
            self.assertEqual(http.get(f"{BASE}/denied", headers=self.alice.headers).status, 401)
        # One refresh to learn it, then never again for that request.
        self.assertEqual(self.sessions.refreshes, 1)
        self.assertEqual(calls["n"], 4)

    def test_requests_without_an_account_session_pass_through(self):
        self.setup(ttl=1000)
        resp = self.http.get(f"{BASE}/profile?id=1")
        self.assertEqual(resp.status, 401)  # logged out, but nobody to refresh
        self.assertEqual(self.sessions.refreshes, 0)

    def test_redirect_to_login_page_counts_as_logged_out(self):
        self.setup(ttl=1000)
        state = self.sessions.states[0]
        resp = HttpResponse(200, "login form", {}, LOGIN)
        self.assertTrue(self.sessions.looks_logged_out(state, f"{BASE}/profile", resp))
        self.assertFalse(self.sessions.looks_logged_out(state, LOGIN, resp))

    def test_logged_out_marker(self):
        self.setup(ttl=1000, logged_out_marker="Please sign in")
        state = self.sessions.states[0]
        resp = HttpResponse(200, "<p>Please sign in</p>", {}, f"{BASE}/profile")
        self.assertTrue(self.sessions.looks_logged_out(state, f"{BASE}/profile", resp))


class TestCoordinatorScriptedLogin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.audit = os.path.join(self.tmp.name, "audit.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self, data: dict, ttl: int = 1000, target: str = f"{BASE}/profile?id=1"):
        self.app = make_app(ttl=ttl)
        coord = Coordinator(
            roe=RulesOfEngagement.from_dict(data),
            audit_path=self.audit,
            http=InProcessHttpClient(self.app),
        )
        return coord.scan(target)

    def idor(self, result):
        return [f for f in result.findings if f.is_reportable and f.cwe == "CWE-639"]

    def test_scripted_logins_prove_the_idor(self):
        result = self.scan(roe_data(form_login("alice"), form_login("bob")))
        self.assertEqual(result.accounts_logged_in, 2)
        self.assertEqual(result.errors, [])
        found = self.idor(result)
        self.assertEqual(len(found), 1)
        self.assertIs(found[0].status, Status.EXPLOITED)

    def test_idor_is_still_proven_when_sessions_expire_mid_scan(self):
        result = self.scan(roe_data(form_login("alice"), form_login("bob")), ttl=2)
        self.assertGreater(result.session_refreshes, 0)
        self.assertEqual(len(self.idor(result)), 1)
        self.assertEqual(result.errors, [])
        report = to_markdown(result)
        self.assertIn("Accounts logged in by Paratz (scripted login): 2", report)
        self.assertIn("sessions refreshed after expiring", report)

    def test_without_refresh_the_expired_run_proves_nothing_and_says_so(self):
        no_refresh = {"max_refreshes": 0}
        result = self.scan(
            roe_data(form_login("alice", **no_refresh), form_login("bob", **no_refresh)), ttl=1
        )
        self.assertEqual(self.idor(result), [])
        # The run is incomplete and says so, rather than "0 findings".
        self.assertTrue(any("ran logged out" in e for e in result.errors))
        with open(self.audit, encoding="utf-8") as fh:
            self.assertIn("refresh limit", fh.read())

    def test_ownership_enforcing_endpoint_stays_negative(self):
        result = self.scan(
            roe_data(form_login("alice"), form_login("bob")),
            ttl=2,
            target=f"{BASE}/account?id=1",
        )
        self.assertEqual(self.idor(result), [])

    def test_roles_survive_a_scripted_login(self):
        # Losing them would drop the matrix and report an administrator's
        # legitimate read of a user's record as an IDOR.
        data = roe_data(form_login("alice"), form_login("bob"))
        data["accounts"][0]["role"], data["accounts"][1]["role"] = "admin", "user"
        data["access_rules"] = [{"path": "/profile*", "roles": ["admin"]}]
        result = self.scan(data)
        self.assertEqual([f.cwe for f in result.findings], ["CWE-862"])
        self.assertEqual([c.role for c in result.access_cells], ["user"])
        self.assertIn("role admin reads an object of the role user", to_markdown(result))

    def test_failed_login_leaves_the_account_out_and_is_reported(self):
        result = self.scan(roe_data(form_login("alice"), form_login("bob", "wrong")))
        self.assertEqual(result.accounts_logged_in, 1)
        self.assertEqual(result.idor_probes_tested, 0)  # only one usable account
        self.assertTrue(any(e.startswith("login bob:") for e in result.errors))

    def test_impact_off_sends_no_login(self):
        result = self.scan(roe_data(form_login("alice"), form_login("bob"), impact="off"))
        self.assertEqual(result.accounts_logged_in, 0)
        self.assertEqual(self.app.logins, 0)

    def test_mixed_static_and_scripted_accounts(self):
        data = roe_data(form_login("alice"), None)
        data["accounts"][1] = {"name": "bob", "headers": {}, "owned_object_ids": ["2"]}
        # bob has no session at all: the oracle must not invent a finding.
        result = self.scan(data)
        self.assertEqual(result.accounts_logged_in, 1)
        self.assertEqual(self.idor(result), [])


class TestUrllibCookieCapture(unittest.TestCase):
    """The live client keeps a session set on a redirect, not just the last hop."""

    def setUp(self):
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                self.send_response(302)
                self.send_header("Set-Cookie", "sid=live1; Path=/")
                self.send_header("Set-Cookie", "csrf=c2; Path=/")
                self.send_header("Location", "/home")
                self.end_headers()

            def do_GET(self):
                self.send_response(200)
                self.send_header("Set-Cookie", "seen=1")
                self.end_headers()
                self.wfile.write(b"home")

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def test_set_cookies_across_an_in_scope_redirect(self):
        http = UrllibHttpClient(max_requests_per_second=1000, scope_check=lambda u: True)
        resp = http.post(f"{self.base}/login", data={"u": "a"})
        self.assertEqual(resp.status, 200)
        self.assertEqual(
            parse_set_cookies(resp.set_cookies), {"sid": "live1", "csrf": "c2", "seen": "1"}
        )

    def test_set_cookies_on_a_refused_redirect(self):
        http = UrllibHttpClient(max_requests_per_second=1000, scope_check=lambda u: False)
        resp = http.post(f"{self.base}/login", data={"u": "a"})
        self.assertEqual(resp.status, 302)
        self.assertEqual(parse_set_cookies(resp.set_cookies), {"sid": "live1", "csrf": "c2"})


if __name__ == "__main__":
    unittest.main()
