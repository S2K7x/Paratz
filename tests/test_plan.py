"""The reviewed test plan (plan.py) and how a launch honours it."""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import quote

from fixtures.vulnerable_app import make_app

from paratz.coordinator import Coordinator
from paratz.http import InProcessHttpClient
from paratz.plan import build_plan, selectable_ids, test_id
from paratz.roe import TEMPLATE as ROE_TEMPLATE
from paratz.roe import RulesOfEngagement
from paratz.web.launch import MAX_PLAN_IDS, LaunchError, ScanManager, plan_for
from paratz.web.live import live_summary
from paratz.web.runs import _audit_events
from paratz.web.server import make_server

TARGET = "http://localhost/item?id=1"
ACCOUNTS = [
    {"name": "alice", "headers": {"Cookie": "s=a"}, "owned_object_ids": ["1"]},
    {"name": "bob", "headers": {"Cookie": "s=b"}, "owned_object_ids": ["2"]},
]


def roe_dict(**overrides) -> dict:
    data = json.loads(json.dumps(ROE_TEMPLATE))
    data.pop("accounts")
    data.update({"authorized_by": "test-suite", **overrides})
    data["scope"] = {"allowed_hosts": ["localhost"]}
    return data


def roe(**overrides) -> RulesOfEngagement:
    return RulesOfEngagement.from_dict(roe_dict(**overrides))


class TestBuildPlan(unittest.TestCase):
    def test_without_accounts_or_browser(self):
        plan = build_plan(TARGET, roe(), browser_available=False)
        self.assertEqual([t.vuln_class for t in plan], ["sqli", "idor", "xss"])
        sqli, idor, xss = plan
        self.assertEqual((sqli.id, sqli.param, sqli.available), ("sqli:id", "id", True))
        self.assertIsNone(idor.id)  # informative row: two accounts needed
        self.assertFalse(idor.available)
        self.assertFalse(xss.available)
        self.assertIn("browser", xss.note)
        self.assertEqual(selectable_ids(plan), ["sqli:id"])

    def test_with_accounts_and_browser(self):
        plan = build_plan(
            "http://localhost/item?id=1&q=x", roe(accounts=ACCOUNTS), browser_available=True
        )
        ids = selectable_ids(plan)
        self.assertEqual(
            ids,
            [
                "sqli:id",
                "sqli:q",
                "idor:id:alice>bob",
                "idor:id:bob>alice",
                "idor:q:alice>bob",
                "idor:q:bob>alice",
                "xss:id",
                "xss:q",
            ],
        )
        self.assertEqual(test_id("idor", "id", "alice", "bob"), "idor:id:alice>bob")

    def test_no_parameters_means_nothing_to_select(self):
        plan = build_plan("http://localhost/", roe(), browser_available=True)
        self.assertEqual(selectable_ids(plan), [])

    def test_impact_off_is_explained(self):
        plan = build_plan(TARGET, roe(impact_level="off"), browser_available=True)
        self.assertIn("no attack is sent", plan[0].note)


class TestCoordinatorHonoursThePlan(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.audit = Path(self.tmp.name) / "audit.jsonl"

    def scan(self, approved):
        c = Coordinator(
            roe=roe(),
            audit_path=self.audit,
            http=InProcessHttpClient(make_app()),
            approved=approved,
        )
        return c.scan(TARGET), _audit_events(self.audit)

    def test_unticked_sqli_is_not_run(self):
        result, events = self.scan({"xss:id"})
        self.assertEqual(result.findings, [])
        self.assertEqual(result.injection_points_tested, 0)
        objectives = [e["objective"] for e in events if e["event"] == "worker_spawn"]
        self.assertEqual(len(objectives), 1)
        self.assertIn("XSS", objectives[0])
        (approved,) = [e for e in events if e["event"] == "plan_approved"]
        self.assertEqual(approved["approved"], ["xss:id"])
        stages = {e["name"]: e["planned"] for e in events if e["event"] == "stage"}
        self.assertEqual(
            stages, {"sqli": 0, "idor": 0, "access": 0, "graphql": 0, "xss": 1, "mass": 0}
        )
        self.assertTrue(live_summary(events)["plan_approved"])

    def test_ticked_sqli_is_proven(self):
        result, _ = self.scan({"sqli:id"})
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.xss_points_tested, 0)

    def test_no_plan_runs_everything(self):
        result, events = self.scan(None)
        self.assertFalse(any(e["event"] == "plan_approved" for e in events))
        self.assertEqual((result.injection_points_tested, result.xss_points_tested), (1, 1))


class _Project(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.project = Path(self.tmp.name)
        self.runs = self.project / "paratz-out"
        self.runs.mkdir()
        (self.project / "paratz.roe.json").write_text(json.dumps(roe_dict()))


class TestLaunchWithPlan(_Project):
    def manager(self):
        m = ScanManager(self.project, self.runs)
        m.http_factory = lambda: InProcessHttpClient(make_app())
        self.addCleanup(m.wait, 10)
        return m

    def start(self, m, plan, **extra):
        return m.start({"target": TARGET, "acknowledged": True, "plan": plan, **extra})

    def test_plan_is_validated(self):
        m = self.manager()
        for bad in (["nope"], ["xss:id"], "sqli:id", [1], ["sqli:id"] * (MAX_PLAN_IDS + 1)):
            with self.assertRaises(LaunchError) as ctx:
                self.start(m, bad, browser=False)
            self.assertEqual(ctx.exception.status, 400, bad)
        with self.assertRaises(LaunchError) as ctx:
            self.start(m, [], browser=False)
        self.assertIn("at least one", ctx.exception.message)
        self.assertEqual(m.status(), {"state": "idle"})

    def test_approved_plan_runs(self):
        m = self.manager()
        self.start(m, ["sqli:id"], name="p", browser=False)
        m.wait(10)
        self.assertEqual(m.status()["proven"], 1)
        events = _audit_events(self.runs / "p" / "audit.jsonl")
        self.assertTrue(any(e["event"] == "plan_approved" for e in events))

    def test_plan_for(self):
        p = plan_for(self.project, TARGET, None, browser=False)
        self.assertTrue(p["ready"])
        self.assertEqual(p["items"][0]["id"], "sqli:id")
        self.assertEqual(p["impact_level"], "moderate")
        self.assertFalse(plan_for(self.project, "http://evil.example/?a=1", None, False)["ready"])
        self.assertFalse(plan_for(self.project, None, None, False)["ready"])
        self.assertIn("above", plan_for(self.project, TARGET, "deep", False)["message"])
        self.assertEqual(plan_for(self.project, TARGET, "off", False)["impact_level"], "off")


class TestPlanHttp(_Project):
    def test_plan_endpoint(self):
        server = make_server(self.runs, port=0, quiet=True, project_root=self.project)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request(
            "GET",
            f"/api/scan/plan?target={quote(TARGET, safe='')}&browser=0",
            headers={"Host": f"127.0.0.1:{port}"},
        )
        resp = conn.getresponse()
        data = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertTrue(data["ready"])
        self.assertEqual([t["vuln_class"] for t in data["items"]], ["sqli", "idor", "xss"])


if __name__ == "__main__":
    unittest.main()
