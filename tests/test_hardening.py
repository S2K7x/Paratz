"""Regression tests for scope bypasses and robustness issues found in QA.

Each test pins one way the guardrails could be bypassed or the CLI could crash,
so it cannot silently come back. The redirect tests use a throwaway HTTP server
bound to 127.0.0.1 (loopback only, standard library).
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from paratz.cli import main
from paratz.coordinator import Coordinator
from paratz.http import HttpClient, HttpResponse, TransportError, UrllibHttpClient
from paratz.roe import RulesOfEngagement
from paratz.scope import Scope, normalize_path


class TestPathNormalizationBypass(unittest.TestCase):
    """Bug 2: denied_paths must not be bypassable by path tricks."""

    def setUp(self):
        self.s = Scope(allowed_hosts=["app.test.internal"], denied_paths=["/admin/*"])

    def test_variants_of_denied_path_are_denied(self):
        for path in [
            "/admin/x",
            "//admin/x",
            "/./admin/x",
            "/foo/../admin/x",
            "/%61dmin/x",
            "/%2561dmin/x",  # double encoding
            "/admin%2Fx",
            "/admin%2fx",
            "/%2e/admin/x",
            "/foo/%2e%2e/admin/x",
            "/\\admin\\x",
        ]:
            with self.subTest(path=path):
                self.assertFalse(self.s.is_authorized(f"http://app.test.internal{path}"))

    def test_normal_paths_still_allowed(self):
        for path in ["/", "/public", "/administrator", "/api/admin"]:
            with self.subTest(path=path):
                self.assertTrue(self.s.is_authorized(f"http://app.test.internal{path}"))

    def test_normalize_path(self):
        self.assertEqual(normalize_path("//a/./b/../c/"), "/a/c/")
        self.assertEqual(normalize_path(""), "/")
        self.assertEqual(normalize_path("/../../etc"), "/etc")


class TestDirectoryItselfDenied(unittest.TestCase):
    """Bug 3: '/admin/*' must also deny '/admin'."""

    def test_directory_root_denied(self):
        s = Scope(allowed_hosts=["app.test.internal"], denied_paths=["/admin/*"])
        self.assertFalse(s.is_authorized("http://app.test.internal/admin"))
        self.assertFalse(s.is_authorized("http://app.test.internal/admin/"))


class TestCaseInsensitiveEverywhere(unittest.TestCase):
    """Bug 4: matching must not depend on the OS (fnmatch normcase)."""

    def test_uppercase_path_denied_on_every_os(self):
        s = Scope(allowed_hosts=["app.test.internal"], denied_paths=["/admin/*"])
        self.assertFalse(s.is_authorized("http://app.test.internal/ADMIN/x"))
        self.assertFalse(s.is_authorized("http://app.test.internal/Admin"))

    def test_uppercase_pattern(self):
        s = Scope(allowed_hosts=["App.Test.Internal"], denied_hosts=["SECRET.test.internal"])
        self.assertTrue(s.is_authorized("http://app.test.internal/"))
        self.assertFalse(s.is_authorized("http://secret.test.internal/"))


class TestStrictHostPatterns(unittest.TestCase):
    """Bug 5: allow-list wildcards cannot be broader than '*.domain'."""

    def test_broad_patterns_never_authorize(self):
        for pattern, url in [
            ("*", "http://google.com/"),
            ("example.com*", "http://example.com.evil.net/"),
            ("127.0.0.?", "http://127.0.0.9/"),
            ("*example.com", "http://evilexample.com/"),
            ("*.com", "http://anything.com/"),
        ]:
            with self.subTest(pattern=pattern):
                self.assertFalse(Scope(allowed_hosts=[pattern]).is_authorized(url))

    def test_subdomain_wildcard_is_subdomains_only(self):
        s = Scope(allowed_hosts=["*.example.test"])
        self.assertTrue(s.is_authorized("http://a.example.test/"))
        self.assertTrue(s.is_authorized("http://a.b.example.test/"))
        self.assertFalse(s.is_authorized("http://example.test/"))
        self.assertFalse(s.is_authorized("http://evilexample.test/"))

    def test_roe_rejects_broad_patterns(self):
        for pattern in ["*", "example.com*", "127.0.0.?", "*.com", ""]:
            with self.subTest(pattern=pattern), self.assertRaises(ValueError):
                RulesOfEngagement.from_dict(
                    {"authorized_by": "x", "scope": {"allowed_hosts": [pattern]}}
                )


class TestSchemes(unittest.TestCase):
    """Bug 6: only http/https are in scope."""

    def test_non_http_schemes_refused(self):
        s = Scope(allowed_hosts=["127.0.0.1"])
        for url in [
            "file://127.0.0.1/etc/passwd",
            "ftp://127.0.0.1/",
            "gopher://127.0.0.1/",
            "127.0.0.1/",
        ]:
            with self.subTest(url=url):
                self.assertFalse(s.is_authorized(url))
        self.assertTrue(s.is_authorized("HTTPS://127.0.0.1/"))

    def test_invalid_port_refused_not_crash(self):
        s = Scope(allowed_hosts=["127.0.0.1"])
        self.assertFalse(s.is_authorized("http://127.0.0.1:99999/"))


class TestRoeStructure(unittest.TestCase):
    """Bug 8: malformed RoE files give a ValueError, never a traceback."""

    def test_malformed_structures_raise_value_error(self):
        for data in [
            [],
            "text",
            None,
            {"authorized_by": "x", "scope": None},
            {"authorized_by": "x", "scope": []},
            {"authorized_by": "x", "scope": {"allowed_hosts": "127.0.0.1"}},
            {"authorized_by": "x", "scope": {"allowed_hosts": [1]}},
            {"authorized_by": "x", "scope": {"allowed_hosts": ["a.test"], "denied_paths": "/x"}},
            {"authorized_by": None, "scope": {"allowed_hosts": ["a.test"]}},
            {"authorized_by": "x", "scope": {"allowed_hosts": ["a.test"]}, "accounts": "bob"},
            {"authorized_by": "x", "scope": {"allowed_hosts": ["a.test"]}, "accounts": [1]},
            {
                "authorized_by": "x",
                "scope": {"allowed_hosts": ["a.test"]},
                "accounts": [{"name": "a", "headers": ["Cookie: x"]}],
            },
            {
                "authorized_by": "x",
                "scope": {"allowed_hosts": ["a.test"]},
                "accounts": [{"name": "a", "owned_object_ids": "12"}],
            },
            {
                "authorized_by": "x",
                "scope": {"allowed_hosts": ["a.test"]},
                "consensus_runs": None,
            },
        ]:
            with self.subTest(data=data), self.assertRaises(ValueError):
                RulesOfEngagement.from_dict(data)

    def test_cli_returns_2_on_malformed_roe(self):
        with tempfile.TemporaryDirectory() as d:
            for text in ["[]", '{"authorized_by": "x", "scope": null}']:
                p = Path(d) / "roe.json"
                p.write_text(text, encoding="utf-8")
                with self.subTest(text=text):
                    code = main(
                        [
                            "scan",
                            "--target",
                            "http://a.test/",
                            "--roe",
                            str(p),
                            "--out-dir",
                            str(Path(d) / "out"),
                        ]
                    )
                    self.assertEqual(code, 2)

    def test_cli_returns_2_when_roe_is_a_directory(self):
        with tempfile.TemporaryDirectory() as d:
            code = main(
                [
                    "scan",
                    "--target",
                    "http://a.test/",
                    "--roe",
                    d,
                    "--out-dir",
                    str(Path(d) / "out"),
                ]
            )
            self.assertEqual(code, 2)


class _RedirectServer:
    """Loopback server: /go?to=URL answers 302 to URL; anything else is logged."""

    def __init__(self):
        hits = self.hits = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                parts = urlsplit(self.path)
                hits.append((self.headers.get("Host"), parts.path))
                if parts.path == "/go":
                    q = dict(parse_qsl(parts.query))
                    self.send_response(302)
                    self.send_header("Location", q["to"])
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b"landed"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


class TestRedirectsStayInScope(unittest.TestCase):
    """Bug 1: a target must not be able to redirect Paratz out of scope."""

    def test_out_of_scope_redirect_not_followed(self):
        scope = Scope(allowed_hosts=["127.0.0.1"])
        with _RedirectServer() as srv:
            client = UrllibHttpClient(0, timeout=5, scope_check=scope.is_authorized)
            # 'localhost' resolves to the same server but is NOT in scope.
            target = f"http://localhost:{srv.port}/landing"
            r = client.get(f"http://127.0.0.1:{srv.port}/go", {"to": target})
            self.assertEqual(r.status, 302)
            self.assertNotIn("/landing", [path for _, path in srv.hits])

    def test_in_scope_redirect_followed(self):
        scope = Scope(allowed_hosts=["127.0.0.1"])
        with _RedirectServer() as srv:
            client = UrllibHttpClient(0, timeout=5, scope_check=scope.is_authorized)
            target = f"http://127.0.0.1:{srv.port}/landing"
            r = client.get(f"http://127.0.0.1:{srv.port}/go", {"to": target})
            self.assertEqual(r.status, 200)
            self.assertEqual(r.body, "landed")

    def test_redirect_to_denied_path_not_followed(self):
        scope = Scope(allowed_hosts=["127.0.0.1"], denied_paths=["/admin/*"])
        with _RedirectServer() as srv:
            client = UrllibHttpClient(0, timeout=5, scope_check=scope.is_authorized)
            r = client.get(f"http://127.0.0.1:{srv.port}/go", {"to": "/admin/panel"})
            self.assertEqual(r.status, 302)
            self.assertNotIn("/admin/panel", [path for _, path in srv.hits])

    def test_no_scope_check_follows_nothing(self):
        with _RedirectServer() as srv:
            client = UrllibHttpClient(0, timeout=5)
            r = client.get(f"http://127.0.0.1:{srv.port}/go", {"to": "/landing"})
            self.assertEqual(r.status, 302)

    def test_coordinator_wires_scope_into_live_client(self):
        roe = RulesOfEngagement.from_dict(
            {"authorized_by": "t", "scope": {"allowed_hosts": ["127.0.0.1"]}}
        )
        with tempfile.TemporaryDirectory() as d:
            coord = Coordinator(roe=roe, audit_path=os.path.join(d, "a.jsonl"))
            self.assertFalse(coord.http._redirects.scope_check("http://localhost/"))
            self.assertTrue(coord.http._redirects.scope_check("http://127.0.0.1/"))


class _FailingClient(HttpClient):
    name = "failing"

    def request(self, method, url, params=None, headers=None) -> HttpResponse:
        raise TransportError(f"{method} {url}: connection refused")


class TestNetworkErrors(unittest.TestCase):
    """Bug 7: network failures are reported, not a crash with no report."""

    def test_live_client_raises_transport_error(self):
        client = UrllibHttpClient(0, timeout=2)
        with self.assertRaises(TransportError):
            client.get("http://127.0.0.1:1/x")  # nothing listens on port 1

    def test_coordinator_records_errors_and_finishes(self):
        roe = RulesOfEngagement.from_dict(
            {"authorized_by": "t", "scope": {"allowed_hosts": ["localhost"]}}
        )
        with tempfile.TemporaryDirectory() as d:
            audit = os.path.join(d, "a.jsonl")
            coord = Coordinator(roe=roe, audit_path=audit, http=_FailingClient())
            result = coord.scan("http://localhost/item?id=1&q=2")
            self.assertTrue(result.authorized)
            self.assertEqual(result.findings, [])
            self.assertEqual(len(result.errors), 2)
            events = [json.loads(line)["event"] for line in Path(audit).read_text().splitlines()]
            self.assertEqual(events.count("worker_error"), 2)
            self.assertEqual(events[-1], "run_end")

    def test_cli_unreachable_target_exit_4_with_report(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            roe = d / "roe.json"
            roe.write_text(
                json.dumps(
                    {
                        "authorized_by": "t",
                        "scope": {"allowed_hosts": ["127.0.0.1"]},
                        "max_requests_per_second": 100,
                    }
                ),
                encoding="utf-8",
            )
            out = d / "out"
            code = main(
                [
                    "scan",
                    "--target",
                    "http://127.0.0.1:1/item?id=1",
                    "--roe",
                    str(roe),
                    "--out-dir",
                    str(out),
                ]
            )
            self.assertEqual(code, 4)
            report = (out / "report.md").read_text(encoding="utf-8")
            self.assertIn("Errors (scan incomplete)", report)
            self.assertTrue((out / "findings.sarif").exists())


if __name__ == "__main__":
    unittest.main()
