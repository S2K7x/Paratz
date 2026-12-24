"""v0.5 slice 2: roles, access rules and vertical privilege escalation (GET)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from fixtures.roles_app import make_app

from paratz.audit import AuditLog
from paratz.coordinator import Coordinator
from paratz.http import HttpResponse, InProcessHttpClient, TransportError
from paratz.plan import build_plan, discover_for_plan, selectable_ids
from paratz.report import to_markdown
from paratz.roe import AccessRule, RulesOfEngagement
from paratz.validators.access import AccessValidator, AnonymousAccessValidator
from paratz.web.live import live_summary

BASE = "http://localhost"
ROOT = f"{BASE}/"


def account(name: str, role: str | None, *ids: str) -> dict:
    data = {"name": name, "headers": {"X-Session": f"{name}-sid"}, "owned_object_ids": list(ids)}
    return data if role is None else {**data, "role": role}


ADMIN, SUPPORT = account("admin", "admin"), account("support", "support")
USER, USER2 = account("user", "user", "1"), account("user2", "user", "2")


def admin_only(*paths: str) -> list[dict]:
    return [{"path": p, "roles": ["admin"]} for p in paths]


def get_spec(*paths: str) -> dict:
    return {"openapi": "3.0.0", "paths": {p: {"get": {}} for p in paths}}


class _Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.seen: list[tuple[str, str, str]] = []
        self.http = InProcessHttpClient(make_app(self.seen))

    def roe(self, rules=(), accounts=(ADMIN, USER), spec=None, denied=(), **extra):
        if spec is not None:
            path = self.dir / "openapi.json"
            path.write_text(json.dumps(spec), encoding="utf-8")
            extra["api_specs"] = [str(path)]
        return RulesOfEngagement.from_dict(
            {
                "authorized_by": "test-suite",
                "scope": {"allowed_hosts": ["localhost"], "denied_paths": list(denied)},
                "accounts": list(accounts),
                "access_rules": list(rules),
                **extra,
            }
        )

    def scan(self, roe, http=None, target=ROOT, **kwargs):
        self.audit = self.dir / "audit.jsonl"
        self.audit.unlink(missing_ok=True)
        return Coordinator(roe=roe, audit_path=self.audit, http=http or self.http, **kwargs).scan(
            target
        )

    def outcomes(self, result) -> dict:
        return {(c.url.removeprefix(BASE), c.role): c.outcome for c in result.access_cells}


class TestMatrix(_Case):
    def test_escalation_is_proven_and_enforced_page_is_not_reported(self):
        result = self.scan(self.roe(admin_only("/admin/users", "/admin/audit")))
        self.assertEqual(
            self.outcomes(result),
            {("/admin/users", "user"): "escalation proven", ("/admin/audit", "user"): "denied"},
        )
        (finding,) = result.findings
        self.assertTrue(finding.is_reportable)
        self.assertEqual((finding.cwe, finding.target), ("CWE-862", f"{BASE}/admin/users"))
        self.assertEqual(result.errors, [])

    def test_undecidable_pages_are_shown_but_never_reported(self):
        cases = {
            "/admin/motd": "without logging in",
            "/admin/ui/home": "does not exist",
            "/admin/queue": "without data",
            "/admin/polite": "other content",
            "/admin/once": "second request",
            "/admin/gone": "HTTP 404",
        }
        result = self.scan(self.roe(admin_only(*cases)))
        self.assertEqual(result.findings, [])
        for cell in result.access_cells:
            self.assertEqual(cell.outcome, "not concluded", cell.url)
            self.assertIn(cases[cell.url.removeprefix(BASE)], cell.detail)
        self.assertEqual(len(result.access_cells), len(cases))
        self.assertIn("not concluded: the same reply comes back", to_markdown(result))

    def test_each_role_is_its_own_cell(self):
        result = self.scan(
            self.roe(admin_only("/admin/invoices"), accounts=(ADMIN, SUPPORT, USER, USER2))
        )
        self.assertEqual(
            self.outcomes(result),
            {
                ("/admin/invoices", "support"): "escalation proven",
                ("/admin/invoices", "user"): "denied",
            },
        )
        # A role the rule allows is not tested.
        rules = [{"path": "/admin/invoices", "roles": ["admin", "support"]}]
        result = self.scan(self.roe(rules, accounts=(ADMIN, SUPPORT, USER)))
        self.assertEqual(self.outcomes(result), {("/admin/invoices", "user"): "denied"})

    def test_spec_operations_fill_a_wildcard_rule(self):
        spec = get_spec("/admin/users", "/admin/users/{id}", "/admin/audit", "/news/1")
        spec["paths"]["/admin/users"]["post"] = {}
        rules = admin_only("/admin/*")
        result = self.scan(self.roe(rules, spec=spec))
        self.assertEqual(
            self.outcomes(result),
            {
                ("/admin/users", "user"): "escalation proven",
                ("/admin/users/1", "user"): "escalation proven",
                ("/admin/audit", "user"): "denied",
            },
        )
        self.assertEqual({m for m, _, _ in self.seen}, {"GET"})
        # Without the specification the rule names no page, and the report says so.
        result = self.scan(self.roe(rules))
        self.assertEqual(result.access_cells, [])
        self.assertIn("no GET endpoint is known under it", to_markdown(result))

    def test_first_matching_rule_wins(self):
        rules = [{"path": "/admin/users", "roles": ["admin", "user"]}, *admin_only("/admin/*")]
        result = self.scan(self.roe(rules, spec=get_spec("/admin/users", "/admin/audit")))
        self.assertEqual(self.outcomes(result), {("/admin/audit", "user"): "denied"})

    def test_consensus_keeps_the_finding(self):
        result = self.scan(self.roe(admin_only("/admin/users"), consensus_runs=3))
        (finding,) = result.findings
        self.assertEqual((finding.occurrences, finding.confidence), (3, 1.0))
        self.assertEqual(self.outcomes(result), {("/admin/users", "user"): "escalation proven"})

    def test_missing_account_or_role_is_noted(self):
        for accounts, text in (
            ((USER,), "no usable account has the role admin"),
            ((ADMIN,), "no usable account has a role the rule leaves out"),
        ):
            result = self.scan(self.roe(admin_only("/admin/users"), accounts=accounts))
            self.assertEqual((result.findings, result.access_cells), ([], []))
            self.assertIn(text, "\n".join(result.access_notes))

    def test_network_failure_leaves_the_cell_untested(self):
        class Broken(InProcessHttpClient):
            def request(self, method, url, *args, **kwargs):
                if url.endswith("/admin/users"):
                    raise TransportError("down")
                return super().request(method, url, *args, **kwargs)

        result = self.scan(self.roe(admin_only("/admin/users")), http=Broken(make_app()))
        self.assertEqual(self.outcomes(result), {("/admin/users", "user"): "not tested"})
        self.assertEqual(len(result.errors), 1)


def reserved(path: str, text: str) -> dict:
    return {"path": path, "roles": ["admin"], "restricted_text": text}


class TestAnonymous(_Case):
    """The ``anonymous`` role: a reserved page served without any login."""

    def scan_as_anonymous(self, *rules, **extra):
        return self.scan(self.roe(rules, accounts=(ADMIN,), **extra))

    def test_open_page_is_proven_and_protected_ones_are_denied(self):
        result = self.scan_as_anonymous(
            reserved("/admin/export", "alice;1200"),
            reserved("/admin/audit", "login root"),
            reserved("/admin/payroll", "Payroll:"),
        )
        self.assertEqual(
            self.outcomes(result),
            {
                ("/admin/export", "anonymous"): "escalation proven",
                ("/admin/audit", "anonymous"): "denied",
                ("/admin/payroll", "anonymous"): "denied",
            },
        )
        (finding,) = result.findings
        self.assertTrue(finding.is_reportable)
        self.assertEqual((finding.cwe, finding.target), ("CWE-306", f"{BASE}/admin/export"))
        self.assertIn("Without any credentials", finding.reproduction)
        self.assertNotIn("alice;1200", self.audit.read_text("utf-8") + to_markdown(result))

    def test_undecidable_pages_are_never_reported(self):
        cases = {
            "/admin/export": ("not on the page", "does not contain"),
            "/admin/news": ("Internal news", "other content"),
            "/shell/home": ("Back office", "does not exist"),
            "/admin/gone": ("x", "HTTP 404"),
        }
        result = self.scan_as_anonymous(*(reserved(p, t) for p, (t, _) in cases.items()))
        self.assertEqual(result.findings, [])
        self.assertEqual(len(result.access_cells), len(cases))
        for cell in result.access_cells:
            self.assertEqual(cell.outcome, "not concluded", cell.url)
            self.assertIn(cases[cell.url.removeprefix(BASE)][1], cell.detail)

    def test_without_a_text_the_role_is_noted_not_tested(self):
        result = self.scan_as_anonymous(*admin_only("/admin/export"))
        self.assertEqual((result.findings, result.access_cells), ([], []))
        self.assertIn("not tested without logging in", to_markdown(result))

    def test_safety_controls_apply(self):
        rule = reserved("/admin/export", "alice;1200")
        result = self.scan_as_anonymous(rule, impact_level="off")
        self.assertEqual((self.seen, result.access_cells), ([], []))
        result = self.scan_as_anonymous(rule, denied=["/admin/*"])
        self.assertEqual(result.access_cells, [])
        self.assertFalse([p for _, p, _ in self.seen if p.startswith("/admin")])

    def test_plan_row_is_needed_to_run_it(self):
        roe = self.roe([reserved("/admin/export", "alice;1200")])
        row = f"access:anonymous@{BASE}/admin/export"
        plan = build_plan(ROOT, roe, browser_available=False)
        self.assertIn(row, selectable_ids(plan))
        self.assertIn("without credentials", next(t.why for t in plan if t.id == row))
        result = self.scan(roe, approved={row})
        self.assertEqual([f.cwe for f in result.findings], ["CWE-306"])
        result = self.scan(roe, approved={f"access:user@{BASE}/admin/export"})
        self.assertIn(row, result.not_selected)
        self.assertEqual(result.findings, [])


class TestAnonymousControls(unittest.TestCase):
    def validate(self, reply, privileged=None):
        class Client(InProcessHttpClient):
            def request(self, method, url, params=None, headers=None, data=None, **kw):
                return reply(url, (headers or {}).get("S"))

        headers = {"S": "r"} if privileged is None else privileged
        return AnonymousAccessValidator().validate(
            Client(None), f"{BASE}/a", f"{BASE}/missing", "Admin", "admin", headers
        )

    def undecided(self, reason, reply, **kwargs):
        result = self.validate(reply, **kwargs)
        self.assertFalse(result.confirmed)
        self.assertIn(reason, result.inconclusive)

    def test_expired_session_and_a_text_the_login_page_has(self):
        page = 'Admin login <INPUT name="p" type="password">'
        self.undecided(
            "password field",
            lambda url, who: HttpResponse(200, page if url.endswith("/a") else "none", url=url),
        )

    def test_not_reproduced(self):
        replies = iter(["Admin", "Admin", "none", "changed"])
        self.undecided("second request", lambda url, who: HttpResponse(200, next(replies), url=url))

    def test_allowed_account_without_credentials(self):
        self.undecided(
            "no credentials", lambda url, who: HttpResponse(200, "Admin", url=url), privileged={}
        )

    def test_redirect_to_a_login_page_is_a_denial(self):
        result = self.validate(
            lambda url, who: HttpResponse(200, "Admin", url=url if who else f"{BASE}/login")
        )
        self.assertEqual((result.confirmed, result.inconclusive), (False, ""))


class TestSafety(_Case):
    def test_out_of_scope_pages_are_never_requested(self):
        roe = self.roe(
            admin_only("/admin/users"), spec=get_spec("/admin/audit"), denied=["/admin/*"]
        )
        result = self.scan(roe)
        self.assertFalse([p for _, p, _ in self.seen if p.startswith("/admin")])
        self.assertIn("out of the authorized scope", "\n".join(result.access_notes))
        self.assertIn("GET /admin/audit: out of the authorized scope", result.spec_skipped)

    def test_no_test_without_an_in_scope_control_page(self):
        roe = self.roe(admin_only("/admin/users"), denied=["/admin/paratz-*"])
        result = self.scan(roe)
        self.assertEqual(self.outcomes(result), {("/admin/users", "user"): "not concluded"})
        self.assertFalse([s for _, _, s in self.seen if s])

    def test_impact_off_sends_nothing(self):
        result = self.scan(self.roe(admin_only("/admin/users"), impact_level="off"))
        self.assertEqual((self.seen, result.findings, result.access_cells), ([], [], []))

    def test_crawled_links_are_not_followed_with_the_admin_session(self):
        app = make_app()

        def linked(method, path, query, headers=None, body=None):
            self.seen.append((method, path, (headers or {}).get("X-Session", "")))
            if path == "/":
                return 200, '<a href="/admin/users/delete">x</a>'
            return app(method, path, query, headers, body)

        self.scan(self.roe(admin_only("/admin/*")), http=InProcessHttpClient(linked))
        visits = [s for _, p, s in self.seen if p == "/admin/users/delete"]
        self.assertEqual(set(visits), {""})

    def test_sessions_stay_out_of_audit_and_report(self):
        report = to_markdown(self.scan(self.roe(admin_only("/admin/users"))))
        self.assertIn("| `http://localhost/admin/users` | user | escalation proven |", report)
        self.assertNotIn("-sid", report + self.audit.read_text(encoding="utf-8"))


class TestValidatorControls(unittest.TestCase):
    def validate(self, reply, actor="u"):
        class Client(InProcessHttpClient):
            def request(self, method, url, params=None, headers=None, data=None, **kw):
                return reply(url, (headers or {}).get("S"))

        return AccessValidator().validate(
            Client(None), f"{BASE}/a", f"{BASE}/missing", "user", {"S": actor}, "admin", {"S": "r"}
        )

    def test_both_roles_redirected_to_the_same_page(self):
        def reply(url, who):
            if who and url.endswith("/a"):
                return HttpResponse(200, "home", url=f"{BASE}/home")
            return HttpResponse(404, "none", url=url)

        result = self.validate(reply)
        self.assertFalse(result.confirmed)
        self.assertIn("redirected", result.inconclusive)

    def test_expired_sessions_all_get_the_login_page(self):
        result = self.validate(
            lambda url, who: HttpResponse(200 if url.endswith("/a") else 404, "Log in", url=url)
        )
        self.assertFalse(result.confirmed)
        self.assertIn("without logging in", result.inconclusive)

    def test_same_credentials_prove_nothing(self):
        result = self.validate(lambda url, who: HttpResponse(200, "x", url=url), actor="r")
        self.assertIn("same credentials", result.inconclusive)


class TestObjectPolicy(_Case):
    """Which cross-account reads count as an IDOR, once roles are declared."""

    def idor_targets(self, rules=(), accounts=(USER, USER2)) -> tuple[list[str], object]:
        spec = {
            "openapi": "3.0.0",
            "paths": {
                f"/{name}/{{id}}": {
                    "get": {"parameters": [{"name": "id", "in": "path", "example": 1}]}
                }
                for name in ("news", "records")
            },
        }
        result = self.scan(self.roe(rules, accounts=accounts, spec=spec))
        found = [f.target.removeprefix(BASE) for f in result.findings if f.cwe == "CWE-639"]
        return found, result

    def test_shared_content_is_not_an_idor_once_declared(self):
        self.assertEqual(self.idor_targets()[0], ["/news/1", "/records/1"])
        rules = [{"path": "/news/*", "all_objects": ["user"]}]
        self.assertEqual(self.idor_targets(rules)[0], ["/records/1"])

    def test_admin_reading_a_users_record_is_not_a_finding(self):
        admin = account("admin", "admin", "9")
        found, result = self.idor_targets(accounts=(admin, USER))
        self.assertEqual(found, [])
        self.assertIn("role admin reads an object of the role user", to_markdown(result))
        # Once the policy says who may read everything, the rest is testable.
        found, result = self.idor_targets(
            [{"path": "/*", "all_objects": ["admin"]}], accounts=(admin, USER)
        )
        self.assertEqual(found, ["/news/1", "/records/1"])
        titles = " ".join(f.title for f in result.findings)
        self.assertNotIn("account 'admin' can read", titles)

    def test_accounts_without_a_role_behave_as_before(self):
        accounts = (account("user", None, "1"), account("user2", None, "2"))
        self.assertEqual(self.idor_targets(accounts=accounts)[0], ["/news/1", "/records/1"])


class TestPlan(_Case):
    RULES = admin_only("/admin/users", "/admin/invoices", "/other/*")

    def test_plan_lists_the_cells_and_the_scan_runs_only_the_approved(self):
        roe = self.roe(self.RULES)
        plan = build_plan(ROOT, roe, browser_available=False)
        ids = [t for t in selectable_ids(plan) if t.startswith("access:")]
        users, invoices = (f"access:user@{BASE}/admin/{p}" for p in ("users", "invoices"))
        self.assertEqual(ids, [users, invoices])
        self.assertTrue([t for t in plan if t.id is None and "/other/*" in t.why])

        result = self.scan(roe, approved={invoices})
        self.assertEqual(self.outcomes(result), {("/admin/invoices", "user"): "denied"})
        self.assertIn(users, result.not_selected)
        self.assertNotIn("/admin/users", [p for _, p, _ in self.seen])

    def test_reviewed_spec_operations_are_cells(self):
        roe = self.roe(admin_only("/admin/*"), spec=get_spec("/admin/users"))
        crawl = discover_for_plan(ROOT, roe, self.http, AuditLog(self.dir / "p.jsonl"))
        ids = selectable_ids(build_plan(ROOT, roe, False, crawl))
        self.assertEqual(ids, [f"access:user@{BASE}/admin/users"])
        result = self.scan(roe, approved=set(ids), discovery=crawl)
        self.assertEqual([f.cwe for f in result.findings], ["CWE-862"])
        self.assertEqual(result.not_selected, [])

    def test_impact_off_offers_no_cell(self):
        plan = build_plan(ROOT, self.roe(self.RULES, impact_level="off"), False)
        self.assertEqual(selectable_ids(plan), [])

    def test_live_view_shows_the_stage(self):
        self.scan(self.roe(admin_only("/admin/users")))
        events = [json.loads(line) for line in self.audit.read_text("utf-8").splitlines()]
        live = live_summary(events)
        stage = next(s for s in live["stages"] if s["name"] == "access")
        self.assertEqual((stage["planned"], stage["tested"]), (1, 1))
        self.assertEqual([p["stage"] for p in live["proven"]], ["access"])


class TestRoe(_Case):
    def test_bad_declarations_are_refused(self):
        for rule in (
            "x",
            {"path": "admin", "roles": ["a"]},
            {"path": "/a"},
            {"path": "/a", "roles": []},
            {"path": "/a", "roles": "admin"},
            {"path": "/a", "role": ["admin"]},
            {"path": "/a", "restricted_text": "x"},
            {"path": "/a", "all_objects": ["a"], "restricted_text": "x"},
            {"path": "/a", "roles": ["anonymous"], "restricted_text": "x"},
            {"path": "/a", "roles": ["a"], "restricted_text": " "},
            {"path": "/a", "roles": ["a"], "restricted_text": 3},
        ):
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                self.roe([rule])
        with self.assertRaises(ValueError):
            self.roe(access_rules={"path": "/a"})
        for role in ("anonymous", 3):
            with self.subTest(role=role), self.assertRaises(ValueError):
                self.roe(accounts=[{"name": "x", "role": role}])

    def test_rule_matches_like_denied_paths(self):
        rule = AccessRule("/admin/*", ["admin"])
        for path in ("/admin", "/admin/x", "//admin/x", "/%61dmin/x", "/x/../admin/y"):
            self.assertTrue(rule.covers(BASE + path), path)
        self.assertFalse(rule.covers(f"{BASE}/administrator"))


if __name__ == "__main__":
    unittest.main()
