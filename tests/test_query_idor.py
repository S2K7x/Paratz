"""v0.5 slice 4: IDOR through a discovered query parameter.

``?page=2`` behind a login gives two accounts two different pages, exactly like
``?id=2``. Only a text the operator declares private to an account shows whose
data came back, so nothing is tested, let alone reported, without it.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from fixtures.crawl_query_idor_app import make_app

from paratz.audit import AuditLog
from paratz.coordinator import Coordinator, discovered_test_id
from paratz.http import InProcessHttpClient
from paratz.plan import build_plan, discover_for_plan, selectable_ids
from paratz.report import to_markdown
from paratz.roe import RulesOfEngagement
from paratz.sessions import SessionManager
from paratz.validators.idor import IdorValidator

BASE = "http://localhost"
ROOT = f"{BASE}/"
ALICE_TEXT, BOB_TEXT = "001-AA-ALICE", "002-BB-BOB"


def account(name: str, owned: str, text: str | None = None, **extra) -> dict:
    data = {"name": name, "headers": {"X-Session": f"{name}-sid"}, "owned_object_ids": [owned]}
    return {**data, **({} if text is None else {"private_text": text}), **extra}


ALICE, BOB = account("alice", "1", ALICE_TEXT), account("bob", "2", BOB_TEXT)


def make_roe(*accounts: dict, **extra) -> RulesOfEngagement:
    return RulesOfEngagement.from_dict(
        {
            "authorized_by": "test-suite",
            "scope": {"allowed_hosts": ["localhost"]},
            "accounts": list(accounts),
            **extra,
        }
    )


class _Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.audit = Path(tmp.name) / "audit.jsonl"
        self.seen: list[tuple[str, dict, str]] = []
        self.http = InProcessHttpClient(make_app(self.seen))

    def scan(self, roe, **kwargs):
        return Coordinator(roe=roe, audit_path=self.audit, http=self.http, **kwargs).scan(ROOT)

    def with_session(self) -> set[str]:
        return {path for path, _, session in self.seen if session}


class TestScan(_Case):
    def test_only_the_real_idor_is_reported(self):
        result = self.scan(make_roe(ALICE, BOB))
        self.assertEqual(
            [(f.cwe, f.target) for f in result.findings], [("CWE-639", f"{BASE}/profile")]
        )
        self.assertTrue(result.findings[0].is_reportable)
        # The shared pages were really tested, not skipped.
        self.assertEqual(
            self.with_session(), {"/profile", "/account", "/news", "/members", "/search"}
        )
        self.assertEqual(result.idor_query_probes_tested, 10)
        self.assertIn("10 against a discovered query parameter", to_markdown(result))

    def test_state_changing_links_are_listed_and_never_sent_with_a_session(self):
        result = self.scan(make_roe(ALICE, BOB))
        self.assertFalse(self.with_session() & {"/profile/delete", "/logout"})
        report = to_markdown(result)
        self.assertIn(f"parameter 'id' of {BASE}/profile/delete: not tested", report)
        self.assertIn(f"parameter 'next' of {BASE}/logout: not tested", report)

    def test_without_a_private_text_nothing_is_tested_and_the_report_says_so(self):
        result = self.scan(make_roe(account("alice", "1"), account("bob", "2")))
        self.assertEqual((result.findings, result.idor_query_probes_tested), ([], 0))
        self.assertEqual(self.with_session(), set())
        self.assertIn("5 discovered query parameter(s) not tested", to_markdown(result))

    def test_only_the_account_with_a_text_is_a_victim(self):
        result = self.scan(make_roe(account("alice", "1"), BOB))
        self.assertEqual(result.idor_query_probes_tested, 5)
        self.assertEqual(
            [f.title for f in result.findings],
            ["IDOR: account 'alice' can read account 'bob' object via parameter 'id'"],
        )

    def test_private_text_stays_out_of_every_output(self):
        result = self.scan(make_roe(ALICE, BOB))
        out = to_markdown(result) + self.audit.read_text("utf-8") + repr(result.findings)
        self.assertNotIn(ALICE_TEXT, out)
        self.assertNotIn(BOB_TEXT, out)

    def test_all_objects_rule_applies(self):
        users = [{**a, "role": "user"} for a in (ALICE, BOB)]
        rules = [{"path": "/profile", "all_objects": ["user"]}]
        result = self.scan(make_roe(*users, access_rules=rules))
        self.assertEqual(result.findings, [])
        self.assertNotIn("/profile", self.with_session())

    def test_impact_off_sends_nothing(self):
        result = self.scan(make_roe(ALICE, BOB, impact_level="off"))
        self.assertEqual(result.idor_query_probes_tested, 0)
        self.assertEqual(self.with_session(), set())


class TestValidator(unittest.TestCase):
    def confirmed(self, app, text: str) -> bool:
        return (
            IdorValidator()
            .validate(
                InProcessHttpClient(app),
                f"{BASE}/x",
                "id",
                {"X-Session": "alice-sid"},
                "1",
                {"X-Session": "bob-sid"},
                "2",
                private_text=text,
            )
            .confirmed
        )

    @staticmethod
    def app(page, anonymous=None):
        def app(method, path, query, headers=None, body=None):
            if not (headers or {}).get("X-Session"):
                return anonymous(query["id"]) if anonymous else (401, "Login")
            return 200, page(query["id"])

        return app

    def test_text_must_be_the_victims_alone(self):
        secret = {"1": "alice", "2": "bob: s3cret"}.get
        self.assertTrue(self.confirmed(self.app(secret), "s3cret"))
        self.assertFalse(self.confirmed(self.app(secret), "other"))
        self.assertFalse(self.confirmed(self.app(secret), ""))
        # Also on the attacker's own object: a menu or a shared list.
        self.assertFalse(self.confirmed(self.app(lambda i: f"{i} s3cret"), "s3cret"))
        # Also visible without logging in, on an otherwise different page.
        public = self.app(secret, lambda i: (200, f"public s3cret {i}"))
        self.assertFalse(self.confirmed(public, "s3cret"))

    def test_echoed_id_is_not_private_data(self):
        self.assertFalse(self.confirmed(self.app(lambda i: f"Order {i} of 9"), "Order 2 of 9"))


class TestPlan(_Case):
    def setUp(self):
        super().setUp()
        self.roe = make_roe(ALICE, BOB)
        self.crawl = discover_for_plan(
            ROOT, self.roe, self.http, AuditLog(self.audit.with_name("plan.jsonl"))
        )
        self.seen.clear()

    def test_plan_rows_match_the_scan(self):
        plan = build_plan(ROOT, self.roe, False, self.crawl)
        rows = [t for t in plan if t.vuln_class == "idor" and t.id]
        self.assertEqual(len(rows), 10)
        self.assertTrue(all("private text" in t.why for t in rows))
        self.assertTrue([t for t in plan if t.id is None and "/logout" in t.why])
        result = self.scan(self.roe, approved=set(selectable_ids(plan)), discovery=self.crawl)
        self.assertEqual((len(result.findings), result.not_selected), (1, []))

    def test_only_the_approved_direction_runs(self):
        tid = discovered_test_id("idor", "query", f"{BASE}/profile", "id", "alice", "bob")
        result = self.scan(self.roe, approved={tid}, discovery=self.crawl)
        self.assertEqual((len(result.findings), result.idor_query_probes_tested), (1, 1))
        self.assertEqual(self.with_session(), {"/profile"})
        self.assertIn(
            discovered_test_id("idor", "query", f"{BASE}/profile", "id", "bob", "alice"),
            result.not_selected,
        )


class TestSpecification(_Case):
    def test_imported_query_parameter_is_tested(self):
        parameter = {"name": "id", "in": "query", "schema": {"type": "integer"}}
        spec = {"openapi": "3.0.0", "paths": {"/profile": {"get": {"parameters": [parameter]}}}}
        path = self.audit.with_name("openapi.json")
        path.write_text(json.dumps(spec), encoding="utf-8")
        inner = make_app()

        def app(method, path, query, headers=None, body=None):
            return (200, "{}") if path == "/" else inner(method, path, query, headers, body)

        self.http = InProcessHttpClient(app)
        result = self.scan(make_roe(ALICE, BOB, api_specs=[str(path)]))
        self.assertEqual([urlsplit(f.target).path for f in result.findings], ["/profile"])


class TestRoe(unittest.TestCase):
    def test_bad_private_texts_are_refused(self):
        for text in ("", "  ", "abc", 12345, "REPLACE-WITH-A-TEXT"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                make_roe(account("alice", "1", text))
        with self.assertRaises(ValueError):
            make_roe(account("bob", "Bob@corp.test", "bob@corp"))

    def test_a_scripted_login_keeps_the_text(self):
        login = {"url": f"{BASE}/login", "fields": {"u": "bob"}}
        roe = make_roe(account("bob", "2", BOB_TEXT, login=login))

        class Client(InProcessHttpClient):
            def request(self, *args, **kwargs):
                resp = super().request(*args, **kwargs)
                resp.set_cookies = ["session=s"]
                return resp

        with tempfile.TemporaryDirectory() as tmp:
            http = Client(lambda *a, **k: (200, "ok"))
            manager = SessionManager(http, lambda url: True, AuditLog(Path(tmp) / "a.jsonl"))
            (live,), errors = manager.login_all(roe.accounts)
        self.assertEqual((live.private_text, errors), (BOB_TEXT, []))


if __name__ == "__main__":
    unittest.main()
