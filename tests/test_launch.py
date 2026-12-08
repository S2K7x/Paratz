"""Launching a scan from the web UI: the "New scan" screen's backend.

Scans run against the in-process vulnerable fixture (no network). The HTTP
tests exercise the launch guards: per-server token, Origin, JSON body, Host,
read-only mode, and the RoE/scope/impact checks.
"""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from fixtures.vulnerable_app import make_app

from paratz.coordinator import RunResult
from paratz.http import InProcessHttpClient
from paratz.roe import TEMPLATE as ROE_TEMPLATE
from paratz.web.launch import LaunchError, ScanManager, preview, suggest_name
from paratz.web.runs import runs_in_directory
from paratz.web.server import make_server

TARGET = "http://localhost/item?id=1"


def write_roe(project: Path, **overrides) -> None:
    roe = json.loads(json.dumps(ROE_TEMPLATE))
    roe.pop("accounts")
    roe.update({"authorized_by": "test-suite", **overrides})
    roe["scope"] = {"allowed_hosts": ["localhost"], "denied_paths": ["/admin/*"]}
    (project / "paratz.roe.json").write_text(json.dumps(roe))


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.project = Path(self.tmp.name)
        self.runs = self.project / "paratz-out"
        self.runs.mkdir()
        self.addCleanup(self.tmp.cleanup)

    def manager(self) -> ScanManager:
        m = ScanManager(self.project, self.runs)
        # The fixture app holds a SQLite connection, so build it in the scan thread.
        m.http_factory = lambda: InProcessHttpClient(make_app())
        self.addCleanup(m.wait, 10)
        return m


class TestPreview(_Base):
    def test_without_rules_of_engagement(self):
        p = preview(self.project, TARGET)
        self.assertEqual(p["roe"]["state"], "missing")
        self.assertFalse(p["target"]["allowed"])
        self.assertEqual(p["impact_levels"], ["off", "moderate", "deep"])

    def test_scope_decision_and_parsed_roe(self):
        write_roe(self.project)
        p = preview(self.project, TARGET)
        self.assertEqual(p["roe"]["state"], "ok")
        self.assertEqual(p["roe"]["allowed_hosts"], ["localhost"])
        self.assertEqual(p["roe"]["impact_level"], "moderate")
        self.assertTrue(p["target"]["allowed"])
        self.assertTrue(p["suggested_name"].startswith("localhost-"))
        self.assertFalse(preview(self.project, "http://evil.example/")["target"]["allowed"])
        self.assertFalse(preview(self.project, "http://localhost/admin/x")["target"]["allowed"])
        self.assertIsNone(preview(self.project, None)["target"])

    def test_suggest_name(self):
        self.assertRegex(
            suggest_name("https://Staging.Example.com:8443/x", 0),
            r"^staging-example-com-\d{8}-\d{6}$",
        )
        self.assertRegex(suggest_name("not a url", 0), r"^scan-")


class TestScanManager(_Base):
    def start(self, m, **body):
        return m.start({"target": TARGET, "acknowledged": True, **body})

    def assertRefused(self, status, m, **body):
        with self.assertRaises(LaunchError) as ctx:
            m.start(body)
        self.assertEqual(ctx.exception.status, status, ctx.exception.message)

    def test_guards(self):
        m = self.manager()
        self.assertRefused(409, m, target=TARGET, acknowledged=True)  # no RoE yet
        write_roe(self.project)
        self.assertRefused(400, m, target="", acknowledged=True)
        self.assertRefused(400, m, target=TARGET)  # not acknowledged
        self.assertRefused(400, m, target=TARGET, acknowledged="yes")
        self.assertRefused(422, m, target="http://evil.example/", acknowledged=True)
        self.assertRefused(422, m, target="http://localhost/admin/x", acknowledged=True)
        self.assertRefused(400, m, target=TARGET, acknowledged=True, impact_level="deep")
        self.assertRefused(400, m, target=TARGET, acknowledged=True, impact_level="nuke")
        for name in ("../../etc", "a/b", "..", ".hidden", "x" * 65, 5):
            self.assertRefused(400, m, target=TARGET, acknowledged=True, name=name)
        self.assertEqual(m.status(), {"state": "idle"})

    def test_template_roe_is_not_ready(self):
        (self.project / "paratz.roe.json").write_text(json.dumps(ROE_TEMPLATE))
        self.assertRefused(409, self.manager(), target=TARGET, acknowledged=True)

    def test_successful_scan_writes_a_new_folder(self):
        write_roe(self.project)
        m = self.manager()
        job = self.start(m, name="first")
        m.wait(10)
        status = m.status()
        self.assertEqual(status["state"], "done", status)
        self.assertEqual(status["proven"], 1)
        self.assertEqual(Path(job.out_dir), (self.runs / "first").resolve())
        for f in ("audit.jsonl", "report.md", "findings.sarif"):
            self.assertTrue((self.runs / "first" / f).exists(), f)
        (run,) = runs_in_directory(self.runs / "first")
        self.assertEqual(status["run_id"], run.id)
        self.assertEqual(status["recent"][-1]["event"], "run_end")
        # Same name again: a new folder, never the old one.
        job2 = self.start(m, name="first")
        m.wait(10)
        self.assertEqual(Path(job2.out_dir).name, "first-2")
        self.assertEqual(len(runs_in_directory(self.runs / "first")), 1)

    def test_impact_can_be_lowered(self):
        write_roe(self.project)
        m = self.manager()
        self.start(m, name="off", impact_level="off")
        m.wait(10)
        self.assertEqual(m.status()["proven"], 0)
        (run,) = runs_in_directory(self.runs / "off")
        self.assertEqual(run.impact_level, "off")

    def test_one_scan_at_a_time(self):
        write_roe(self.project)
        m = self.manager()
        release = threading.Event()

        def slow(*args, **kwargs):
            release.wait(10)
            raise RuntimeError("stopped by test")

        with mock.patch("paratz.scanning.run_scan", side_effect=slow):
            self.start(m, name="a")
            with self.assertRaises(LaunchError) as ctx:
                self.start(m, name="b")
            self.assertEqual(ctx.exception.status, 409)
            release.set()
            m.wait(10)
        status = m.status()
        self.assertEqual(status["state"], "failed")
        self.assertIn("stopped by test", status["error"])

    def test_stop(self):
        write_roe(self.project)
        m = self.manager()
        with self.assertRaises(LaunchError) as ctx:
            m.stop()
        self.assertEqual(ctx.exception.status, 409)

        started = threading.Event()

        def until_stopped(target, roe, out_dir, provider, browser, http=None, stop=None, **_):
            out_dir.mkdir(parents=True)
            (out_dir / "audit.jsonl").write_text(
                json.dumps({"ts": 1, "event": "run_start", "target": target}) + "\n"
            )
            started.set()
            stop.wait(10)
            return RunResult(target, True, "ok", errors=["stopped"], stopped=True)

        with mock.patch("paratz.scanning.run_scan", side_effect=until_stopped):
            self.start(m, name="s")
            started.wait(10)
            self.assertEqual(m.running_dir(), (self.runs / "s").resolve())
            self.assertEqual(m.status()["live"]["target"], TARGET)
            job = m.stop()
            self.assertTrue(job.stopping)
            m.wait(10)
        self.assertEqual(m.status()["state"], "stopped")
        self.assertIsNone(m.running_dir())


class TestLaunchHttp(_Base):
    def serve(self, read_only=False):
        server = make_server(
            self.runs, port=0, quiet=True, project_root=self.project, read_only=read_only
        )
        handler = server.RequestHandlerClass
        handler.manager.http_factory = lambda: InProcessHttpClient(make_app())
        threading.Thread(target=server.serve_forever, daemon=True).start()

        def stop():
            handler.manager.wait(10)
            server.shutdown()
            server.server_close()

        self.addCleanup(stop)
        return server.server_address[1], handler

    def request(self, port, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        h = {"Host": f"127.0.0.1:{port}", **(headers or {})}
        conn.request(method, path, body=body, headers=h)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, json.loads(data or b"{}")

    def post(self, port, token, body=None, **headers):
        h = {"Content-Type": "application/json", "X-Paratz-Token": token, **headers}
        payload = json.dumps(body if body is not None else {"target": TARGET, "acknowledged": True})
        return self.request(port, "POST", "/api/scans", payload, h)

    def test_launch_over_http(self):
        write_roe(self.project)
        port, handler = self.serve()
        status, meta = self.request(port, "GET", "/api/meta")
        self.assertTrue(meta["launch"]["enabled"])
        token = meta["token"]
        self.assertEqual(self.request(port, "GET", "/api/scans/active")[1], {"state": "idle"})

        self.assertEqual(self.post(port, "")[0], 403)
        self.assertEqual(self.post(port, "wrong")[0], 403)
        self.assertEqual(self.post(port, token, Origin="http://evil.example")[0], 403)
        self.assertEqual(self.post(port, token, **{"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.post(port, token, body=[1])[0], 400)
        self.assertEqual(
            self.post(port, token, {"target": "http://evil.example/", "acknowledged": True})[0], 422
        )

        status, job = self.post(port, token, Origin=f"http://127.0.0.1:{port}")
        self.assertEqual(status, 202, job)
        self.assertEqual(job["state"], "running")
        handler.manager.wait(10)
        status, active = self.request(port, "GET", "/api/scans/active")
        self.assertEqual(active["state"], "done")
        self.assertEqual(active["proven"], 1)
        _, runs = self.request(port, "GET", "/api/runs")
        self.assertEqual(runs["runs"][0]["id"], active["run_id"])

    def test_stop_over_http_and_running_status(self):
        write_roe(self.project)
        port, handler = self.serve()
        token = self.request(port, "GET", "/api/meta")[1]["token"]

        def stop_post(tok):
            h = {"Content-Type": "application/json", "X-Paratz-Token": tok}
            return self.request(port, "POST", "/api/scans/active/stop", "{}", h)

        self.assertEqual(stop_post("")[0], 403)
        self.assertEqual(stop_post(token)[0], 409)  # nothing running

        started = threading.Event()

        def until_stopped(target, roe, out_dir, provider, browser, http=None, stop=None, **_):
            out_dir.mkdir(parents=True)
            (out_dir / "audit.jsonl").write_text(
                json.dumps({"ts": 1, "event": "run_start", "target": target}) + "\n"
            )
            started.set()
            stop.wait(10)
            return RunResult(target, True, "ok", errors=["stopped"], stopped=True)

        with mock.patch("paratz.scanning.run_scan", side_effect=until_stopped):
            self.assertEqual(self.post(port, token)[0], 202)
            started.wait(10)
            _, runs = self.request(port, "GET", "/api/runs")
            self.assertEqual(runs["runs"][0]["status"], "running")
            status, job = stop_post(token)
            self.assertEqual(status, 202, job)
            self.assertTrue(job["stopping"])
            handler.manager.wait(10)
        self.assertEqual(self.request(port, "GET", "/api/scans/active")[1]["state"], "stopped")

    def test_preview_endpoint(self):
        write_roe(self.project)
        port, _ = self.serve()
        status, p = self.request(
            port, "GET", "/api/scan/preview?target=http%3A%2F%2Fevil.example%2F"
        )
        self.assertEqual(status, 200)
        self.assertFalse(p["target"]["allowed"])

    def test_foreign_host_is_refused(self):
        port, handler = self.serve()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/api/scans",
            body="{}",
            headers={
                "Host": "evil.example",
                "Content-Type": "application/json",
                "X-Paratz-Token": handler.token,
            },
        )
        self.assertEqual(conn.getresponse().status, 421)
        conn.close()

    def test_read_only_server(self):
        write_roe(self.project)
        port, handler = self.serve(read_only=True)
        _, meta = self.request(port, "GET", "/api/meta")
        self.assertFalse(meta["launch"]["enabled"])
        self.assertNotIn("token", meta)
        self.assertEqual(self.post(port, handler.token)[0], 403)
        self.assertEqual(self.request(port, "POST", "/api/runs", "{}")[0], 405)

    def test_launch_is_off_unless_bound_to_loopback(self):
        from paratz.web import server as srv

        with mock.patch.object(
            srv.ThreadingHTTPServer,
            "__init__",
            lambda self, addr, handler: (
                setattr(self, "RequestHandlerClass", handler)
                or setattr(self, "server_address", addr)
            ),
        ):
            s = srv.make_server(self.runs, host="192.0.2.10", port=8787, quiet=True)
        self.assertFalse(s.RequestHandlerClass.launch_enabled)
        self.assertIn("127.0.0.1", s.RequestHandlerClass.launch_reason)


if __name__ == "__main__":
    unittest.main()
