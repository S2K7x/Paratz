"""Regression tests for the full GUI QA pass (honest statuses and hardening)."""

from __future__ import annotations

import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from fixtures.vulnerable_app import make_app

from paratz.browser import InProcessBrowserProbe
from paratz.coordinator import Coordinator
from paratz.http import InProcessHttpClient
from paratz.report import to_markdown
from paratz.roe import TEMPLATE as ROE_TEMPLATE
from paratz.roe import RulesOfEngagement
from paratz.scope import Scope
from paratz.web.launch import MAX_TARGET_LEN, plan_for, preview, suggest_name
from paratz.web.runs import _model_name, dashboard_summary, runs_in_directory
from paratz.web.server import make_server

TARGET = "http://localhost/item?id=1"


def roe_dict(**overrides) -> dict:
    data = json.loads(json.dumps(ROE_TEMPLATE))
    data.pop("accounts")
    data.update({"authorized_by": "test-suite", **overrides})
    data["scope"] = {"allowed_hosts": ["localhost"]}
    return data


class _Dir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def scan(self, approved=None, browser=False, **roe_overrides):
        c = Coordinator(
            roe=RulesOfEngagement.from_dict(roe_dict(**roe_overrides)),
            audit_path=self.dir / "audit.jsonl",
            http=InProcessHttpClient(make_app()),
            approved=approved,
            browser=InProcessBrowserProbe(InProcessHttpClient(make_app())) if browser else None,
        )
        result = c.scan(TARGET)
        (run,) = runs_in_directory(self.dir)
        return result, run


class TestMapOnly(_Dir):
    def test_impact_off_is_map_only_not_complete(self):
        result, run = self.scan(impact_level="off")
        self.assertFalse(result.exploitation)
        self.assertEqual(result.injection_points_tested, 0)
        self.assertEqual(run.status, "map-only")
        self.assertEqual(run.points_tested, 0)
        report = to_markdown(result)
        self.assertIn("Map only: nothing was attacked", report)
        self.assertIn("Injection points tested: 0", report)

    def test_moderate_is_complete(self):
        result, run = self.scan()
        self.assertTrue(result.exploitation)
        self.assertEqual(run.status, "complete")
        self.assertNotIn("Map only", to_markdown(result))


class TestPartialPlan(_Dir):
    def test_tests_left_out_make_the_run_partial(self):
        result, run = self.scan(approved={"sqli:id"}, browser=True)
        self.assertEqual(result.not_selected, ["xss:id"])
        self.assertEqual(run.status, "partial")
        self.assertEqual(run.not_selected, 1)
        self.assertEqual(run.proven, 1)
        self.assertIn("## Left out of the plan", to_markdown(result))
        self.assertIn("`xss:id`", to_markdown(result))
        self.assertEqual(dashboard_summary([run])["proven"], 1)

    def test_everything_approved_is_complete(self):
        result, run = self.scan(approved={"sqli:id", "xss:id"}, browser=True)
        self.assertEqual(result.not_selected, [])
        self.assertEqual(run.status, "complete")

    def test_xss_without_a_browser_was_not_declined(self):
        # The plan offers no XSS test without a browser: nothing was left out.
        result, run = self.scan(approved={"sqli:id"})
        self.assertEqual(result.not_selected, [])
        self.assertEqual(run.status, "complete")


class TestCredentialsInUrl(unittest.TestCase):
    def test_refused_and_not_echoed(self):
        scope = Scope(allowed_hosts=["localhost"])
        for url in ("http://user:secret@localhost/x", "http://user@localhost/x"):
            decision = scope.authorize(url)
            self.assertFalse(decision.allowed, url)
            self.assertIn("credentials", decision.reason)
            self.assertNotIn("secret", decision.reason)
        self.assertTrue(scope.authorize("http://localhost/x").allowed)


class TestLaunchInputs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.project = Path(self.tmp.name)
        (self.project / "paratz.roe.json").write_text(json.dumps(roe_dict()))

    def test_too_long_target_is_refused_in_preview_and_plan(self):
        long = "http://localhost/item?id=1&q=" + "a" * MAX_TARGET_LEN
        decision = preview(self.project, long)["target"]
        self.assertFalse(decision["allowed"])
        self.assertIn("too long", decision["reason"])
        plan = plan_for(self.project, long, None, False)
        self.assertFalse(plan["ready"])
        self.assertIn("too long", plan["message"])

    def test_ipv6_names(self):
        self.assertRegex(suggest_name("http://[::1]:8080/", 0), r"^ipv6-1-\d{8}-\d{6}$")
        self.assertRegex(suggest_name("http://[::1/", 0), r"^scan-")  # unparsable


class TestOfflineModelName(unittest.TestCase):
    def test_stub_is_shown_as_offline(self):
        self.assertEqual(_model_name({"default": "stub"}), "offline")
        self.assertEqual(
            _model_name({"coordinator": "ollama/qwen2.5-coder:7b"}), "ollama/qwen2.5-coder:7b"
        )


class TestServerTimeout(unittest.TestCase):
    def test_a_body_that_never_comes_does_not_hold_the_thread(self):
        with tempfile.TemporaryDirectory() as d:
            server = make_server(Path(d), port=0, quiet=True)
            server.RequestHandlerClass.timeout = 0.5
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            port = server.server_address[1]
            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            self.addCleanup(sock.close)
            sock.sendall(
                f"POST /api/scans HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                "Content-Type: application/json\r\nContent-Length: 1000\r\n\r\n{}".encode()
            )
            start = time.monotonic()
            data = sock.recv(1024)  # the server gives up and closes
            self.assertLess(time.monotonic() - start, 4)
            self.assertEqual(data, b"")


if __name__ == "__main__":
    unittest.main()
