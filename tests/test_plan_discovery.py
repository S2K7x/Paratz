"""v0.4 (d): discovered inputs and scripted logins in the reviewed plan.

Until this slice a reviewed plan (the web UI's "Threat model") only listed the
query parameters of the target URL, and the coordinator switched discovery off
under a plan — so a UI scan of a parameter-less page could test nothing the
crawler would have found. Now the user can run a **read-only discovery crawl**
at plan time; every input it finds becomes its own approvable row, the scan
**reuses that same crawl** (it never crawls again under a plan) and tests only
the approved inputs. A scripted login sends credentials, so it is a plan row
too: unticked, the account does not log in and takes no part.

Everything runs offline against the in-process fixtures.
"""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

from fixtures.crawl_app import make_app as make_crawl_app
from fixtures.crawl_body_idor_app import make_app as make_body_idor_app
from fixtures.login_app import make_app as make_login_app

from paratz.audit import AuditLog
from paratz.coordinator import Coordinator, discovered_test_id, login_test_id
from paratz.discovery import Crawler
from paratz.findings import Status
from paratz.http import InProcessHttpClient
from paratz.plan import DiscoveryRefused, build_plan, discover_for_plan, selectable_ids
from paratz.roe import RulesOfEngagement
from paratz.web.launch import PLAN_DISCOVERY_AUDIT, LaunchError, ScanManager, plan_for
from paratz.web.runs import _audit_events, discover_runs
from paratz.web.server import make_server

BASE = "http://localhost"
ROOT = f"{BASE}/"
COMMENT_SQLI = discovered_test_id("sqli", "form", f"{BASE}/comment", "body")
ITEM_SQLI = discovered_test_id("sqli", "query", f"{BASE}/item", "id")
PROFILE = f"{BASE}/api/profile-lookup"
ACCOUNT = f"{BASE}/api/account-lookup"


def roe_data(impact: str = "moderate", accounts: list | None = None) -> dict:
    data: dict = {
        "authorized_by": "test-suite",
        "scope": {"allowed_hosts": ["localhost"], "denied_paths": ["/admin"]},
        "impact_level": impact,
    }
    if accounts is not None:
        data["accounts"] = accounts
    return data


def roe(impact: str = "moderate", accounts: list | None = None) -> RulesOfEngagement:
    return RulesOfEngagement.from_dict(roe_data(impact, accounts))


STATIC_ACCOUNTS = [
    {"name": "alice", "headers": {"X-Session": "alice-sid"}, "owned_object_ids": ["1"]},
    {"name": "bob", "headers": {"X-Session": "bob-sid"}, "owned_object_ids": ["2"]},
]


class Recording:
    """Wrap an in-process app and record every (method, path) it receives."""

    def __init__(self, app):
        self.app = app
        self.calls: list[tuple[str, str]] = []

    def __call__(self, method, path, query, headers=None, body=None):
        self.calls.append((method, path))
        return self.app(method, path, query, headers, body)


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def crawl(self, app, r: RulesOfEngagement | None = None):
        r = r or roe()
        audit = AuditLog(self.dir / "plan.jsonl")
        return discover_for_plan(ROOT, r, InProcessHttpClient(app), audit)


class TestDiscoverForPlan(_Tmp):
    def test_crawl_is_read_only_scoped_and_audited(self):
        app = Recording(make_crawl_app())
        crawl = self.crawl(app)
        self.assertGreater(len(crawl.pages), 1)
        self.assertEqual({m for m, _ in app.calls}, {"GET"})  # never a POST
        self.assertNotIn("/admin", [p for _, p in app.calls])  # denied path
        self.assertIn("http://evil.test/x", crawl.skipped_out_of_scope)
        events = [e["event"] for e in _audit_events(self.dir / "plan.jsonl")]
        self.assertEqual(events[0], "plan_discovery_start")
        self.assertEqual(events[-1], "plan_discovery_end")

    def test_refused_out_of_scope_or_impact_off(self):
        audit = AuditLog(self.dir / "plan.jsonl")
        app = Recording(make_crawl_app())
        with self.assertRaises(DiscoveryRefused):
            discover_for_plan("http://evil.test/", roe(), InProcessHttpClient(app), audit)
        with self.assertRaises(DiscoveryRefused):
            discover_for_plan(ROOT, roe("off"), InProcessHttpClient(app), audit)
        self.assertEqual(app.calls, [])


class TestPlanRows(_Tmp):
    def test_discovered_inputs_become_rows(self):
        crawl = self.crawl(make_crawl_app())
        plan = build_plan(ROOT, roe(), browser_available=True, discovery=crawl)
        ids = selectable_ids(plan)
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn(COMMENT_SQLI, ids)
        self.assertIn(ITEM_SQLI, ids)
        self.assertIn(discovered_test_id("xss", "form", f"{BASE}/comment", "body"), ids)
        path = [t for t in plan if t.location == "path"]
        self.assertTrue(path and all(t.param.startswith("path[") for t in path))
        self.assertTrue(all("Discovered" in t.why for t in plan if t.location != "target"))
        # Without the crawl the parameter-less page offers nothing to test.
        self.assertEqual(selectable_ids(build_plan(ROOT, roe(), True)), [])

    def test_no_discovered_rows_at_impact_off_or_without_a_browser_for_xss(self):
        crawl = self.crawl(make_crawl_app())
        self.assertEqual(selectable_ids(build_plan(ROOT, roe("off"), True, crawl)), [])
        plan = build_plan(ROOT, roe(), browser_available=False, discovery=crawl)
        xss = [t for t in plan if t.vuln_class == "xss"]
        self.assertTrue(xss and not any(t.available for t in xss))

    def test_json_fields_are_no_xss_rows_and_idor_rows_need_two_accounts(self):
        crawl = self.crawl(make_body_idor_app())
        plan = build_plan(ROOT, roe(accounts=STATIC_ACCOUNTS), True, crawl)
        ids = selectable_ids(plan)
        self.assertIn(discovered_test_id("idor", "form", PROFILE, "record", "alice", "bob"), ids)
        self.assertIn(discovered_test_id("idor", "form", ACCOUNT, "record", "bob", "alice"), ids)
        one = roe(accounts=STATIC_ACCOUNTS[:1])
        self.assertFalse(
            any(i.startswith("idor:") for i in selectable_ids(build_plan(ROOT, one, True, crawl)))
        )

    def test_scripted_logins_are_rows(self):
        login = {"url": f"{BASE}/login", "fields": {"username": "a", "password": "p"}}
        accounts = [
            {"name": "alice", "owned_object_ids": ["1"], "login": login},
            {"name": "bob", "headers": {"X-Session": "b"}, "owned_object_ids": ["2"]},
        ]
        plan = build_plan(f"{BASE}/profile?id=1", roe(accounts=accounts), False)
        logins = [t for t in plan if t.vuln_class == "login"]
        self.assertEqual([t.id for t in logins], [login_test_id("alice")])
        self.assertEqual(logins[0].url, f"{BASE}/login")
        self.assertNotIn("p", json.dumps(logins[0].to_dict()).split('"'))  # no secret shown
        off = build_plan(f"{BASE}/profile?id=1", roe("off", accounts), False)
        self.assertNotIn(login_test_id("alice"), selectable_ids(off))


class TestCoordinatorReviewedDiscovery(_Tmp):
    def scan(self, app, approved, discovery, r=None, target=ROOT):
        c = Coordinator(
            roe=r or roe(),
            audit_path=self.dir / "audit.jsonl",
            http=InProcessHttpClient(app),
            approved=approved,
            discovery=discovery,
        )
        return c.scan(target), _audit_events(self.dir / "audit.jsonl")

    def test_only_the_approved_discovered_input_is_tested(self):
        crawl = self.crawl(make_crawl_app())
        app = Recording(make_crawl_app())
        result, events = self.scan(app, {COMMENT_SQLI}, crawl)
        self.assertEqual(result.injection_points_tested, 1)
        self.assertEqual(result.body_points_tested, 1)
        (finding,) = result.findings
        self.assertIs(finding.status, Status.EXPLOITED)
        self.assertEqual(finding.cwe, "CWE-89")
        # The reviewed crawl is reused: the scan fetched no page to crawl.
        self.assertNotIn(("GET", "/"), app.calls)
        self.assertNotIn("/item", [p for _, p in app.calls])
        (disc,) = [e for e in events if e["event"] == "discovery"]
        self.assertTrue(disc["reviewed"])
        self.assertIn(ITEM_SQLI, result.not_selected)
        self.assertNotIn(COMMENT_SQLI, result.not_selected)

    def test_unapproved_inputs_are_not_tested(self):
        crawl = self.crawl(make_crawl_app())
        app = Recording(make_crawl_app())
        result, _ = self.scan(app, {ITEM_SQLI}, crawl)
        self.assertEqual(result.injection_points_tested, 1)
        self.assertEqual(result.body_points_tested, 0)
        self.assertNotIn("/comment", [p for _, p in app.calls])
        self.assertEqual(len(result.findings), 1)  # /item?id is vulnerable too

    def test_a_plan_without_a_reviewed_crawl_still_never_crawls(self):
        app = Recording(make_crawl_app())
        result, _ = self.scan(app, {COMMENT_SQLI}, None)
        self.assertEqual((result.crawled_pages, result.injection_points_tested), (0, 0))
        self.assertEqual(app.calls, [])

    def test_impact_off_ignores_the_reviewed_crawl(self):
        crawl = self.crawl(make_crawl_app())
        app = Recording(make_crawl_app())
        result, _ = self.scan(app, {COMMENT_SQLI}, crawl, r=roe("off"))
        self.assertEqual(result.findings, [])
        self.assertEqual(app.calls, [])

    def test_without_a_plan_the_given_crawl_is_ignored(self):
        # The CLI path crawls itself, exactly as before this slice.
        crawl = self.crawl(make_crawl_app())
        app = Recording(make_crawl_app())
        result, _ = self.scan(app, None, crawl)
        self.assertIn(("GET", "/"), app.calls)
        self.assertGreater(result.injection_points_tested, 1)

    def test_approved_body_idor_direction_is_proven_safe_endpoint_untouched(self):
        r = roe(accounts=STATIC_ACCOUNTS)
        crawl = self.crawl(make_body_idor_app(), r)
        tid = discovered_test_id("idor", "form", PROFILE, "record", "alice", "bob")
        app = Recording(make_body_idor_app())
        result, _ = self.scan(app, {tid}, crawl, r=r)
        idor = [f for f in result.findings if f.cwe == "CWE-639"]
        self.assertEqual(len(idor), 1)
        self.assertIs(idor[0].status, Status.EXPLOITED)
        self.assertEqual(result.idor_body_probes_tested, 1)
        self.assertNotIn("/api/account-lookup", [p for _, p in app.calls])

    def test_safe_endpoint_approved_stays_negative(self):
        r = roe(accounts=STATIC_ACCOUNTS)
        crawl = self.crawl(make_body_idor_app(), r)
        ids = {
            discovered_test_id("idor", "form", ACCOUNT, "record", a, v)
            for a, v in (("alice", "bob"), ("bob", "alice"))
        }
        result, _ = self.scan(make_body_idor_app(), ids, crawl, r=r)
        self.assertEqual(result.idor_body_probes_tested, 2)
        self.assertEqual(result.findings, [])


class TestLoginsUnderAPlan(_Tmp):
    def scan(self, approved):
        login = {"url": f"{BASE}/login"}
        accounts = [
            {
                "name": name,
                "owned_object_ids": [oid],
                "login": {**login, "fields": {"username": name, "password": f"{name}-pw"}},
            }
            for name, oid in (("alice", "1"), ("bob", "2"))
        ]
        app = make_login_app()
        c = Coordinator(
            roe=roe(accounts=accounts),
            audit_path=self.dir / "audit.jsonl",
            http=InProcessHttpClient(app),
            approved=approved,
        )
        return c.scan(f"{BASE}/profile?id=1"), app

    def test_approved_logins_prove_the_idor(self):
        approved = {"idor:id:alice>bob", login_test_id("alice"), login_test_id("bob")}
        result, app = self.scan(approved)
        self.assertEqual((result.accounts_logged_in, app.logins), (2, 2))
        self.assertEqual(len([f for f in result.findings if f.cwe == "CWE-639"]), 1)

    def test_an_unticked_login_is_not_performed(self):
        result, app = self.scan({"idor:id:alice>bob", login_test_id("alice")})
        self.assertEqual((result.accounts_logged_in, app.logins), (1, 1))
        self.assertEqual(result.idor_probes_tested, 0)  # bob is out: one account left
        self.assertIn(login_test_id("bob"), result.not_selected)
        self.assertEqual(result.findings, [])


class _Project(_Tmp):
    def setUp(self):
        super().setUp()
        self.runs = self.dir / "paratz-out"
        self.runs.mkdir()
        self.write_roe()

    def write_roe(self, **overrides):
        (self.dir / "paratz.roe.json").write_text(json.dumps({**roe_data(), **overrides}))

    def manager(self, app_factory=make_crawl_app):
        m = ScanManager(self.dir, self.runs)
        m.http_factory = lambda: InProcessHttpClient(app_factory())
        self.addCleanup(m.wait, 10)
        return m


class TestLaunchWithDiscovery(_Project):
    def discover(self, m, **extra):
        body = {"target": ROOT, "acknowledged": True, "browser": False, **extra}
        return m.discover(body)

    def test_discover_then_launch_an_approved_discovered_input(self):
        m = self.manager()
        plan = self.discover(m)
        self.assertTrue(plan["ready"] and plan["discovered"])
        self.assertGreater(plan["discovery"]["pages"], 1)
        self.assertIn(COMMENT_SQLI, [t["id"] for t in plan["items"]])
        # The GET plan endpoint now shows the same rows.
        again = plan_for(self.dir, ROOT, None, False, manager=m)
        self.assertEqual(again["items"], plan["items"])
        self.assertTrue((self.runs / PLAN_DISCOVERY_AUDIT).is_file())
        self.assertEqual(discover_runs(self.runs), [])  # not listed as a scan

        m.start(
            {
                "target": ROOT,
                "acknowledged": True,
                "browser": False,
                "plan": [COMMENT_SQLI],
                "name": "d",
            }
        )
        m.wait(10)
        self.assertEqual(m.status()["proven"], 1)
        events = _audit_events(self.runs / "d" / "audit.jsonl")
        self.assertTrue(any(e["event"] == "discovery" and e["reviewed"] for e in events))

    def test_discovered_id_needs_the_reviewed_crawl(self):
        m = self.manager()
        with self.assertRaises(LaunchError) as ctx:
            m.start(
                {"target": ROOT, "acknowledged": True, "browser": False, "plan": [COMMENT_SQLI]}
            )
        self.assertEqual(ctx.exception.status, 400)

    def test_changing_the_roe_invalidates_the_crawl(self):
        m = self.manager()
        self.discover(m)
        self.write_roe(max_requests_per_second=2)
        self.assertFalse(plan_for(self.dir, ROOT, None, False, manager=m)["discovered"])
        with self.assertRaises(LaunchError):
            m.start(
                {"target": ROOT, "acknowledged": True, "browser": False, "plan": [COMMENT_SQLI]}
            )

    def test_discover_is_gated(self):
        m = self.manager()
        cases = [
            ({"acknowledged": False}, 400),
            ({"target": "http://evil.test/"}, 422),
            ({"impact_level": "off"}, 422),
            ({"impact_level": "deep"}, 400),  # above the RoE's level
            ({"target": ""}, 400),
        ]
        for extra, status in cases:
            with self.assertRaises(LaunchError, msg=extra) as ctx:
                self.discover(m, **extra)
            self.assertEqual(ctx.exception.status, status, extra)
        self.assertFalse(plan_for(self.dir, ROOT, None, False, manager=m)["discovered"])

    def test_plan_reports_whether_discovery_is_possible(self):
        self.assertTrue(plan_for(self.dir, ROOT, None, False)["can_discover"])
        self.assertFalse(plan_for(self.dir, ROOT, "off", False)["can_discover"])


class TestDiscoverHttp(_Project):
    def test_discover_endpoint_needs_the_token(self):
        server = make_server(self.runs, port=0, quiet=True, project_root=self.dir)
        handler = server.RequestHandlerClass
        handler.manager.http_factory = lambda: InProcessHttpClient(make_crawl_app())
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]

        def post(token):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            body = json.dumps({"target": ROOT, "acknowledged": True, "browser": False})
            conn.request(
                "POST",
                "/api/scan/discover",
                body=body,
                headers={
                    "Host": f"127.0.0.1:{port}",
                    "Content-Type": "application/json",
                    "X-Paratz-Token": token,
                },
            )
            resp = conn.getresponse()
            data = json.loads(resp.read() or b"{}")
            conn.close()
            return resp.status, data

        self.assertEqual(post("wrong")[0], 403)
        self.assertFalse((self.runs / PLAN_DISCOVERY_AUDIT).exists())  # nothing was sent
        status, plan = post(handler.token)
        self.assertEqual(status, 200, plan)
        self.assertIn(COMMENT_SQLI, [t["id"] for t in plan["items"]])


class TestCrawlerUnchanged(_Tmp):
    def test_plan_crawl_equals_the_cli_crawl_from_the_target(self):
        # discover_for_plan is the same Crawler a scan runs, seeded with the target.
        app = make_crawl_app()
        audit = AuditLog(self.dir / "a.jsonl")
        r = roe()
        direct = Crawler(
            http=InProcessHttpClient(app), authorize=r.scope.is_authorized, audit=audit
        )
        self.assertEqual(direct.crawl([ROOT]).pages, self.crawl(make_crawl_app()).pages)


if __name__ == "__main__":
    unittest.main()
