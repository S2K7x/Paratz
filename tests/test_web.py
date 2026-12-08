"""Tests for the local read-only web UI (``paratz serve``).

Scan outputs are produced by the real Coordinator (against the in-process
vulnerable fixture), so the dashboard is tested against the real file formats,
not a hand-written imitation. The server is started on a free loopback port.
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

from paratz.coordinator import Coordinator
from paratz.http import InProcessHttpClient
from paratz.roe import RulesOfEngagement
from paratz.sarif import to_sarif
from paratz.web.runs import dashboard_summary, discover_runs, runs_in_directory
from paratz.web.server import allowed_hosts, make_server


def _scan(out_dir: Path, target: str) -> None:
    """Run a real scan into ``out_dir`` the way the CLI does."""
    out_dir.mkdir(parents=True, exist_ok=True)
    roe = RulesOfEngagement.from_dict(
        {"authorized_by": "test-suite", "scope": {"allowed_hosts": ["localhost"]}}
    )
    coord = Coordinator(
        roe=roe, audit_path=out_dir / "audit.jsonl", http=InProcessHttpClient(make_app())
    )
    result = coord.scan(target)
    (out_dir / "findings.sarif").write_text(json.dumps(to_sarif(result.findings)))


class TestRunDiscovery(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_reads_real_scan_outputs(self):
        _scan(self.root / "vuln", "http://localhost/item?id=1")
        _scan(self.root / "safe", "http://localhost/safe?id=1")
        _scan(self.root / "refused", "http://evil.example/item?id=1")
        runs = discover_runs(self.root)
        by_dir = {Path(r.directory).name: r for r in runs}
        self.assertEqual(by_dir["vuln"].status, "complete")
        self.assertEqual(by_dir["vuln"].proven, 1)
        self.assertEqual(by_dir["vuln"].findings[0].rule, "CWE-89")
        self.assertEqual(by_dir["vuln"].findings[0].severity, "high")
        self.assertEqual(by_dir["safe"].proven, 0)
        self.assertEqual(by_dir["refused"].status, "refused")
        self.assertIn("not in authorized scope", by_dir["refused"].reason)
        summary = dashboard_summary(runs)
        self.assertEqual(summary["scans"], 3)
        self.assertEqual(summary["proven"], 1)
        self.assertEqual(summary["refused"], 1)

    def test_several_scans_in_one_directory_are_separate_runs(self):
        out = self.root / "same"
        _scan(out, "http://localhost/item?id=1")
        _scan(out, "http://localhost/safe?id=1")
        runs = runs_in_directory(out)
        self.assertEqual(len(runs), 2)
        self.assertEqual(runs[0].proven, 1)
        self.assertFalse(runs[0].is_latest_in_directory)
        self.assertEqual(runs[0].findings, [])  # findings.sarif belongs to the latest
        self.assertTrue(runs[1].is_latest_in_directory)
        self.assertNotEqual(runs[0].id, runs[1].id)

    def test_incomplete_and_interrupted_runs(self):
        out = self.root / "x"
        out.mkdir()
        lines = [
            {"ts": 1.0, "event": "run_start", "target": "http://a/"},
            {"ts": 2.0, "event": "run_end", "findings": 0, "errors": 2, "injection_points": 2},
            {"ts": 3.0, "event": "run_start", "target": "http://b/"},
        ]
        (out / "audit.jsonl").write_text("\n".join(json.dumps(x) for x in lines))
        first, second = runs_in_directory(out)
        self.assertEqual(first.status, "incomplete")
        self.assertEqual(first.errors, 2)
        self.assertEqual(first.duration, 1.0)
        self.assertEqual(second.status, "interrupted")

    def test_corrupt_files_do_not_break_discovery(self):
        out = self.root / "bad"
        out.mkdir()
        (out / "audit.jsonl").write_text(
            'not json\n[1,2]\n{"event": 5}\n'
            '{"ts": "x", "event": "run_start", "target": "http://a/", "models": [1]}\n'
            '{"event": "run_end", "findings": "many", "errors": null}\n'
        )
        (out / "findings.sarif").write_text("{broken")
        (run,) = runs_in_directory(out)
        self.assertEqual(run.status, "complete")
        self.assertEqual(run.proven, 0)
        self.assertIsNone(run.started)
        self.assertEqual(run.findings, [])

    def test_empty_or_missing_root(self):
        self.assertEqual(discover_runs(self.root), [])
        self.assertEqual(discover_runs(self.root / "nope"), [])


class TestServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        _scan(root / "vuln", "http://localhost/item?id=1")
        cls.server = make_server(root, port=0, quiet=True)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def request(self, path, method="GET", host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Host": host or f"127.0.0.1:{self.port}"}
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp, body

    def test_index_and_static_assets(self):
        for path, ctype in [
            ("/", "text/html"),
            ("/static/app.css", "text/css"),
            ("/static/app.js", "text/javascript"),
            ("/static/favicon.svg", "image/svg+xml"),
        ]:
            with self.subTest(path=path):
                resp, body = self.request(path)
                self.assertEqual(resp.status, 200)
                self.assertTrue(resp.getheader("Content-Type").startswith(ctype))
                self.assertTrue(body)

    def test_ui_loads_nothing_from_the_internet(self):
        _, html = self.request("/")
        _, css = self.request("/static/app.css")
        for text in (html, css):
            self.assertNotIn(b"http://", text.replace(b"http://www.w3.org", b""))
            self.assertNotIn(b"https://", text)

    def test_security_headers(self):
        resp, _ = self.request("/")
        csp = resp.getheader("Content-Security-Policy")
        self.assertIn("default-src 'none'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.getheader("X-Frame-Options"), "DENY")

    def test_runs_api(self):
        resp, body = self.request("/api/runs")
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("Cache-Control"), "no-store")
        data = json.loads(body)
        self.assertEqual(data["summary"]["proven"], 1)
        run = data["runs"][0]
        self.assertNotIn("findings", run)

        resp, body = self.request(f"/api/runs/{run['id']}")
        self.assertEqual(resp.status, 200)
        detail = json.loads(body)
        self.assertEqual(detail["findings"][0]["rule"], "CWE-89")

    def test_unknown_run_and_paths_are_404(self):
        for path in [
            "/api/runs/000000000000",
            "/api/runs/../../etc",
            "/static/../server.py",
            "/static/%2e%2e/server.py",
            "/../../pyproject.toml",
            "/static/",
        ]:
            with self.subTest(path=path):
                resp, _ = self.request(path)
                self.assertEqual(resp.status, 404)

    def test_foreign_host_header_is_refused(self):
        # DNS-rebinding defence: a page on evil.example resolving to 127.0.0.1.
        for host in ["evil.example", f"evil.example:{self.port}", "127.0.0.1:1"]:
            with self.subTest(host=host):
                resp, _ = self.request("/api/runs", host=host)
                self.assertEqual(resp.status, 421)
        resp, _ = self.request("/api/runs", host=f"localhost:{self.port}")
        self.assertEqual(resp.status, 200)

    def test_read_only(self):
        for method in ["POST", "PUT", "PATCH", "DELETE"]:
            with self.subTest(method=method):
                resp, _ = self.request("/api/runs", method=method)
                self.assertEqual(resp.status, 405)

    def test_head(self):
        resp, body = self.request("/", method="HEAD")
        self.assertEqual(resp.status, 200)
        self.assertEqual(body, b"")


class TestAllowedHosts(unittest.TestCase):
    def test_loopback_bind(self):
        hosts = allowed_hosts("127.0.0.1", 8787)
        self.assertIn("127.0.0.1:8787", hosts)
        self.assertIn("localhost:8787", hosts)
        self.assertIn("[::1]:8787", hosts)
        self.assertNotIn("0.0.0.0:8787", hosts)

    def test_wildcard_bind_needs_explicit_names(self):
        hosts = allowed_hosts("0.0.0.0", 8787)
        self.assertNotIn("0.0.0.0:8787", hosts)
        hosts = allowed_hosts("0.0.0.0", 8787, ["mybox.lan"])
        self.assertIn("mybox.lan:8787", hosts)


class TestServeCli(unittest.TestCase):
    def test_missing_runs_dir(self):
        from paratz.cli import main

        with tempfile.TemporaryDirectory() as d:
            # No parent folder: a mistyped path, not a fresh project.
            self.assertEqual(main(["serve", "--runs-dir", str(Path(d) / "a" / "nope")]), 2)
            # A read-only viewer never creates anything.
            self.assertEqual(main(["serve", "--read-only", "--runs-dir", str(Path(d) / "x")]), 2)
            self.assertFalse((Path(d) / "x").exists())

    def test_fresh_project_creates_the_runs_dir(self):
        from paratz.cli import main

        with (
            tempfile.TemporaryDirectory() as d,
            mock.patch("paratz.web.server.make_server", side_effect=OSError("port busy")),
        ):
            runs = Path(d) / "paratz-out"
            self.assertEqual(main(["serve", "--runs-dir", str(runs)]), 2)
            self.assertTrue(runs.is_dir())


if __name__ == "__main__":
    unittest.main()
