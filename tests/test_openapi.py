"""v0.5 slice 1: OpenAPI / Swagger import.

An API with no pages gives a crawler nothing to test. Its specification lists
the inputs; importing it must reach the flaws through the unchanged validators,
keep the safe endpoints negative, and never widen the scope.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fixtures.openapi_app import PRODUCTION, make_app, spec

from paratz import openapi
from paratz.audit import AuditLog
from paratz.cli import main
from paratz.coordinator import Coordinator, discovered_test_id
from paratz.discovery import CrawlResult, DeclaredPoint
from paratz.http import InProcessHttpClient
from paratz.openapi import SpecError, import_spec, load_spec
from paratz.plan import DiscoveryRefused, build_plan, discover_for_plan, selectable_ids
from paratz.report import to_markdown
from paratz.roe import RulesOfEngagement
from paratz.web.launch import ScanManager

BASE = "http://localhost"
ROOT = f"{BASE}/"
ACCOUNTS = [
    {"name": "alice", "headers": {"X-Session": "alice-sid"}, "owned_object_ids": ["1"]},
    {"name": "bob", "headers": {"X-Session": "bob-sid"}, "owned_object_ids": ["2"]},
]


def roe_data(**extra) -> dict:
    return {
        "authorized_by": "test-suite",
        "scope": {"allowed_hosts": ["localhost"], "denied_paths": ["/v1/admin/*"]},
        "accounts": ACCOUNTS,
        **extra,
    }


class _Tmp(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def write(self, data, name: str = "openapi.json") -> Path:
        path = self.dir / name
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        return path

    def roe(self, **extra) -> RulesOfEngagement:
        return RulesOfEngagement.from_dict(roe_data(**extra))

    def load(self, data, authorize=lambda url: True, target: str = ROOT) -> CrawlResult:
        crawl = CrawlResult()
        import_spec(crawl, self.write(data), target, authorize, AuditLog(self.dir / "a.jsonl"))
        return crawl

    def scan(self, roe: RulesOfEngagement, seen: list | None = None, **kwargs):
        return Coordinator(
            roe=roe,
            audit_path=self.dir / "audit.jsonl",
            http=InProcessHttpClient(make_app(seen)),
            **kwargs,
        ).scan(ROOT)


def one(paths: dict, **root) -> dict:
    return {"openapi": "3.0.0", "paths": paths, **root}


class TestScanWithSpec(_Tmp):
    def test_flaws_are_proven_only_with_the_spec_and_safe_endpoints_stay_negative(self):
        self.assertEqual(self.scan(self.roe()).findings, [])

        result = self.scan(self.roe(api_specs=[str(self.write(spec()))]))
        self.assertEqual(result.errors, [])
        self.assertTrue(all(f.is_reportable for f in result.findings))
        text = "\n".join(f.reproduction + f.description for f in result.findings)
        for hit in ("/v1/item", "/v1/product/", "/v1/api/search", "/v1/orders", "/v1/api/profile/"):
            self.assertIn(hit, text)
        for safe in ("/v1/safe", "/v1/api/lookup", "/v1/api/account/"):
            self.assertNotIn(safe, text)
        # Exactly these: the public catalogue /product/{id} is a SQLi, not an IDOR.
        self.assertEqual(sorted(f.cwe for f in result.findings), ["CWE-639"] + ["CWE-89"] * 4)
        self.assertEqual(result.spec_operations, 10)

    def test_only_get_and_post_are_sent_and_only_in_scope(self):
        seen: list[tuple[str, str]] = []
        result = self.scan(self.roe(api_specs=[str(self.write(spec()))]), seen)
        self.assertEqual({m for m, _ in seen}, {"GET", "POST"})
        self.assertFalse([p for _, p in seen if p.startswith("/v1/admin")])
        skipped = "\n".join(result.spec_skipped)
        self.assertIn("DELETE /product/{productId}: DELETE operations are not tested", skipped)
        self.assertIn("GET /admin/{id}: out of the authorized scope", skipped)
        self.assertIn("body field tags", skipped)
        report = to_markdown(result)
        self.assertIn("API operations and inputs not tested", report)
        self.assertIn("10 operations read", report)

    def test_impact_off_imports_and_sends_nothing(self):
        seen: list[tuple[str, str]] = []
        result = self.scan(self.roe(api_specs=[str(self.write(spec()))], impact_level="off"), seen)
        self.assertEqual((seen, result.spec_points, result.findings), ([], 0, []))

    def test_unusable_spec_makes_the_run_incomplete(self):
        result = self.scan(self.roe(api_specs=[str(self.dir / "missing.json")]))
        self.assertEqual(len(result.errors), 1)
        self.assertIn("missing.json", result.errors[0])

    def test_audit_has_counts_but_no_example_values(self):
        data = spec()
        data["components"]["schemas"]["Name"]["properties"]["name"]["example"] = "s3cret-sample"
        self.load(data)
        log = (self.dir / "a.jsonl").read_text()
        self.assertIn("openapi_import", log)
        self.assertNotIn("s3cret-sample", log)


class TestImport(_Tmp):
    def test_the_spec_never_chooses_the_host(self):
        crawl = self.load(spec())
        self.assertTrue(crawl.declared)
        for point in crawl.declared:
            self.assertTrue(point.url.startswith(f"{BASE}/v1/"), point.url)
            self.assertNotIn(PRODUCTION, point.url)

    def test_hostile_path_keys_stay_on_the_target(self):
        op = {"get": {"parameters": [{"name": "q", "in": "query"}]}}
        crawl = self.load(one({"@evil.test/x": op, "//evil.test/x": op, "x-note": op}))
        self.assertEqual([p.url for p in crawl.declared], [f"{BASE}//evil.test/x"])

    def test_optional_parameters_stay_out_of_each_others_requests(self):
        params = [
            {"name": "tenant", "in": "query", "required": True, "example": "acme"},
            {"name": "q", "in": "query", "schema": {"type": "string"}},
            {"name": "sort", "in": "query", "schema": {"enum": ["asc", "desc"]}},
            {"name": "X-Trace", "in": "header", "schema": {"type": "string"}},
        ]
        crawl = self.load(one({"/s": {"get": {"parameters": params}}}))
        self.assertEqual(
            crawl.input_points(),
            [
                (f"{BASE}/s", "tenant", "acme"),
                (f"{BASE}/s?tenant=acme", "q", "test"),
                (f"{BASE}/s?tenant=acme", "sort", "asc"),
            ],
        )
        self.assertEqual(crawl.spec_skipped, ["GET /s: not tested: header parameter X-Trace"])

    def test_path_parameters(self):
        params = [
            {"name": "slug", "in": "path", "schema": {"type": "string", "example": "a/b c"}},
            {"name": "dots", "in": "path", "example": ".."},
        ]
        crawl = self.load(one({"/p/{slug}/{dots}/r-{n}": {"get": {"parameters": params}}}))
        url = f"{BASE}/p/a%2Fb%20c/1/r-test"
        self.assertEqual(
            crawl.path_input_points(),
            [(url, "path[2]", "a/b c", 2), (url, "path[3]", "1", 3)],
        )
        self.assertIn("part of a segment", crawl.spec_skipped[0])

    def test_a_crawled_value_wins_over_a_sample(self):
        crawl = CrawlResult(links=[f"{BASE}/u/77", f"{BASE}/i?id=9"])
        crawl.declared = [
            DeclaredPoint("path", f"{BASE}/u/1", "path[2]", "1", segment_index=2),
            DeclaredPoint("query", f"{BASE}/i", "id", "1"),
        ]
        self.assertEqual(crawl.path_input_points(), [(f"{BASE}/u/77", "path[2]", "77", 2)])
        self.assertEqual(crawl.input_points(), [(f"{BASE}/i", "id", "9")])

    def test_json_body_composition_types_and_siblings(self):
        schema = {
            "allOf": [
                {"$ref": "#/components/schemas/Base"},
                {"required": ["n"], "properties": {"n": {"type": ["integer", "null"]}}},
            ]
        }
        base = {
            "required": ["when"],
            "properties": {
                "when": {"type": "string", "format": "date"},
                "extra": {"type": "string"},
            },
        }
        crawl = self.load(
            one(
                {
                    "/b/{id}": {
                        "parameters": [{"name": "id", "in": "path"}],
                        "post": {
                            "requestBody": {"content": {"application/json": {"schema": schema}}}
                        },
                    }
                },
                components={"schemas": {"Base": base}},
            )
        )
        points = {p: (value, sib) for _, p, value, sib in crawl.json_input_points()}
        self.assertEqual(points["n"], ("1", {"when": "2024-01-01"}))
        self.assertEqual(points["extra"], ("test", {"when": "2024-01-01", "n": 1}))
        self.assertEqual(crawl.body_input_points(), [])
        self.assertEqual(crawl.spec_skipped, ["POST /b/{id}: not tested: path parameter id"])

    def test_swagger_2(self):
        crawl = self.load(
            {
                "swagger": "2.0",
                "host": PRODUCTION,
                "basePath": "/api",
                "paths": {
                    "/login": {
                        "post": {
                            "parameters": [
                                {"name": "user", "in": "formData", "type": "string"},
                                {
                                    "name": "n",
                                    "in": "formData",
                                    "type": "integer",
                                    "required": True,
                                },
                            ]
                        }
                    },
                    "/find": {
                        "post": {
                            "parameters": [
                                {
                                    "name": "b",
                                    "in": "body",
                                    "schema": {"properties": {"q": {"type": "string"}}},
                                }
                            ]
                        }
                    },
                    "/xml": {
                        "post": {
                            "consumes": ["application/xml"],
                            "parameters": [{"name": "b", "in": "body", "schema": {}}],
                        }
                    },
                },
            }
        )
        self.assertEqual(
            crawl.body_input_points(),
            [
                (f"{BASE}/api/login", "user", "test", {"n": "1"}),
                (f"{BASE}/api/login", "n", "1", {}),
            ],
        )
        self.assertEqual(crawl.json_input_points(), [(f"{BASE}/api/find", "q", "test", {})])
        self.assertIn("neither JSON nor form-encoded", crawl.spec_skipped[0])

    def test_circular_and_remote_references_terminate(self):
        node = {
            "required": ["child", "name"],
            "properties": {
                "name": {"type": "string"},
                "child": {"$ref": "#/components/schemas/Node"},
                "far": {"$ref": "https://evil.test/schema.json"},
            },
        }
        crawl = self.load(
            one(
                {
                    "/n": {
                        "post": {
                            "requestBody": {
                                "content": {
                                    "application/json": {
                                        "schema": {"$ref": "#/components/schemas/Node"}
                                    }
                                }
                            }
                        }
                    },
                    "/loop": {"$ref": "#/paths/~1loop"},
                },
                components={"schemas": {"Node": node}},
            )
        )
        self.assertEqual({p.param for p in crawl.declared}, {"name", "far"})

    def test_import_is_bounded_and_says_so(self):
        op = {"get": {"parameters": [{"name": "q", "in": "query"}]}}
        with mock.patch.object(openapi, "MAX_POINTS", 3):
            crawl = self.load(one({f"/p{i}": op for i in range(5)}))
        self.assertEqual(len(crawl.declared), 3)
        self.assertIn("import stops at", crawl.spec_skipped[-1])

    def test_unusual_text_is_always_sendable(self):
        op = {"get": {"parameters": [{"name": "q", "in": "query", "example": "\ud800"}]}}
        crawl = self.load(one({"/caf\u00e9 bar": op}))
        self.assertEqual(crawl.input_points(), [(f"{BASE}/caf%C3%A9%20bar", "q", "?")])

    def test_malformed_parts_do_not_crash(self):
        crawl = self.load(
            one(
                {
                    "/a": None,
                    "/b": {"get": []},
                    "/c": {"get": {"parameters": [None, {"name": 3, "in": []}, "x"]}},
                    "/d": {"post": {"requestBody": {"content": {"application/json": None}}}},
                },
                servers=[{"url": "http://[bad"}],
            )
        )
        self.assertEqual(crawl.declared, [])


class TestLoadSpec(_Tmp):
    def test_rejected_files(self):
        for bad in ("{", "[]", '{"paths": {}}', '{"openapi": "3.0.0"}', '{"swagger": "1.2"}'):
            with self.subTest(bad), self.assertRaises(SpecError):
                load_spec(self.write(bad))
        with self.assertRaises(SpecError):
            load_spec(self.dir / "nope.json")
        with mock.patch.object(openapi, "MAX_SPEC_BYTES", 5), self.assertRaises(SpecError):
            load_spec(self.write(spec()))

    def test_yaml_without_pyyaml_is_a_clear_error(self):
        path = self.write("openapi: 3.0.0\npaths: {}\n", "api.yaml")
        with (
            mock.patch.dict("sys.modules", {"yaml": None}),
            self.assertRaisesRegex(SpecError, r"paratz\[yaml\]"),
        ):
            load_spec(path)

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "PyYAML not installed")
    def test_yaml_is_loaded_safely(self):
        self.assertEqual(
            load_spec(self.write("openapi: 3.0.0\npaths: {}\n", "a.yaml"))["paths"], {}
        )
        dated = load_spec(self.write("openapi: 3.0.0\npaths: {/a: {x: 2024-01-02}}\n", "d.yaml"))
        self.assertEqual(dated["paths"]["/a"]["x"], "2024-01-02")
        bomb = "openapi: 3.0.0\npaths: {}\na0: &a0 [x, x, x, x, x, x, x, x, x, x]\n" + "".join(
            f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 10)}]\n" for i in range(1, 9)
        )
        with self.assertRaisesRegex(SpecError, "too many values"):
            load_spec(self.write(bomb, "bomb.yaml"))
        with self.assertRaises(SpecError):
            load_spec(self.write("openapi: 3.0.0\npaths: &p {/a: *p}\n", "cycle.yaml"))
        with self.assertRaises(SpecError):
            load_spec(self.write("openapi: !!python/object/apply:os.getcwd []\n", "b.yaml"))


class TestReviewedPlan(_Tmp):
    def test_inputs_are_rows_and_only_approved_ones_are_attacked(self):
        r = self.roe(api_specs=[str(self.write(spec()))])
        seen: list[tuple[str, str]] = []
        audit = AuditLog(self.dir / "plan.jsonl")
        crawl = discover_for_plan(ROOT, r, InProcessHttpClient(make_app(seen)), audit)
        # Importing sends nothing: only the crawl's GET of the target.
        self.assertEqual(seen, [("GET", "/")])
        ids = selectable_ids(build_plan(ROOT, r, True, crawl))
        item = discovered_test_id("sqli", "query", f"{BASE}/v1/item", "id")
        self.assertIn(item, ids)
        self.assertIn(discovered_test_id("sqli", "json", f"{BASE}/v1/api/search", "name"), ids)

        seen.clear()
        result = self.scan(r, seen, approved={item}, discovery=crawl)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual({p for _, p in seen if p.startswith("/v1")}, {"/v1/item"})
        self.assertEqual(result.spec_operations, 10)

    def test_unusable_spec_is_refused_before_any_traffic(self):
        seen: list[tuple[str, str]] = []
        r = self.roe(api_specs=[str(self.write("{"))])
        with self.assertRaises(DiscoveryRefused):
            discover_for_plan(
                ROOT, r, InProcessHttpClient(make_app(seen)), AuditLog(self.dir / "p.jsonl")
            )
        self.assertEqual(seen, [])

    def test_web_ui_uses_the_spec_named_next_to_the_roe(self):
        self.write(spec(), "shop.json")
        self.write(roe_data(api_specs=["shop.json"]), "paratz.roe.json")
        manager = ScanManager(self.dir, self.dir / "runs")
        manager.http_factory = lambda: InProcessHttpClient(make_app())
        plan = manager.discover({"target": ROOT, "acknowledged": True, "browser": False})
        ids = [t["id"] for t in plan["items"]]
        self.assertIn(discovered_test_id("sqli", "path", f"{BASE}/v1/product/1", "path[3]"), ids)


class TestRoeAndCli(_Tmp):
    def test_spec_paths_are_relative_to_the_roe_and_checked(self):
        path = self.write(roe_data(api_specs=["shop.json"]), "roe.json")
        self.assertEqual(RulesOfEngagement.load(path).api_specs, [str(self.dir / "shop.json")])
        with self.assertRaisesRegex(ValueError, "'api_specs' must be a list"):
            self.roe(api_specs="shop.json")

    def test_cli_rejects_a_bad_spec_before_scanning(self):
        roe = self.write(roe_data(), "roe.json")
        out = self.dir / "out"
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(
                ["scan", "--target", ROOT, "--roe", str(roe), "--out-dir", str(out)]
                + ["--openapi", str(self.dir / "nope.json")]
            )
        self.assertEqual(code, 2)
        self.assertIn("invalid API specification", err.getvalue())
        self.assertFalse(out.exists())

    def test_cli_passes_the_spec_to_the_scan(self):
        roe = self.write(roe_data(), "roe.json")
        out = io.StringIO()
        with (
            mock.patch("paratz.coordinator.UrllibHttpClient") as client,
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            client.return_value = InProcessHttpClient(make_app())
            code = main(
                ["scan", "--target", ROOT, "--roe", str(roe), "--no-browser"]
                + ["--out-dir", str(self.dir / "out"), "--openapi", str(self.write(spec()))]
            )
        self.assertEqual(code, 1)  # proven findings reach the severity gate
        self.assertIn("API operations read: 10", out.getvalue())
