"""v0.7 slice 1: routes read from Flask source, reconciled with the live side.

The source tells Paratz where to look. A flaw there must still be proven by the
unchanged validators against the live application; the safe twins must stay
negative; and what the source shows as changing data must never be requested.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from fixtures.whitebox_app import make_app

from paratz import source
from paratz.audit import AuditLog
from paratz.cli import main
from paratz.coordinator import Coordinator, discovered_test_id
from paratz.discovery import CrawlResult, DeclaredPoint, DiscoveredForm
from paratz.http import InProcessHttpClient
from paratz.plan import DiscoveryRefused, build_plan, discover_for_plan, selectable_ids
from paratz.report import to_markdown
from paratz.roe import RulesOfEngagement
from paratz.source import SourceError, load_source
from paratz.web.launch import ScanManager
from paratz.whitebox import import_source

BASE = "http://localhost"
ROOT = f"{BASE}/"
SHOP = Path(__file__).parent / "fixtures" / "flask_src" / "shop"
ACCOUNTS = [
    {"name": "alice", "headers": {"X-Session": "alice-sid"}, "owned_object_ids": ["1"]},
    {"name": "bob", "headers": {"X-Session": "bob-sid"}, "owned_object_ids": ["2"]},
]


def roe_data(**extra) -> dict:
    return {
        "authorized_by": "test-suite",
        "scope": {"allowed_hosts": ["localhost"]},
        "accounts": ACCOUNTS,
        **extra,
    }


class _Tmp(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def roe(self, **extra) -> RulesOfEngagement:
        return RulesOfEngagement.from_dict(roe_data(**extra))

    def tree(self, files: dict[str, str] | str, root: str = "src") -> source.SourceTree:
        """Read a source tree given as {path: code}, or one module's code."""
        files = {"app.py": files} if isinstance(files, str) else files
        for name, code in files.items():
            path = self.dir / root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(textwrap.dedent(code), encoding="utf-8")
        return load_source(self.dir / root)

    def routes(self, files: dict[str, str] | str) -> list[str]:
        tree = self.tree(files)
        self.notes = "\n".join(tree.notes)
        return [f"{'/'.join(r.methods)} {r.template}" for r in tree.routes]

    def reconcile(self, code, crawl: CrawlResult | None = None, authorize=lambda url: True):
        crawl = crawl or CrawlResult()
        audit = AuditLog(self.dir / "a.jsonl")
        import_source(crawl, [self.tree(code)], ROOT, authorize, audit)
        return crawl

    def scan(self, roe: RulesOfEngagement, seen: list | None = None, **kwargs):
        return Coordinator(
            roe=roe,
            audit_path=self.dir / "audit.jsonl",
            http=InProcessHttpClient(make_app(seen)),
            **kwargs,
        ).scan(ROOT)


class TestScanWithSource(_Tmp):
    def test_unlinked_flaws_are_proven_only_with_the_source(self):
        self.assertEqual(self.scan(self.roe()).findings, [])

        result = self.scan(self.roe(source_dirs=[str(SHOP)]))
        self.assertEqual(result.errors, [])
        self.assertTrue(all(f.is_reportable for f in result.findings))
        proven = sorted((f.cwe, f.target.split("?")[0]) for f in result.findings)
        self.assertEqual([cwe for cwe, _ in proven], ["CWE-639", "CWE-89", "CWE-89"])
        text = "\n".join(f.reproduction + f.description for f in result.findings)
        for hit in ("/api/v1/customers/", "/internal/reports/search", "/api/v1/orders/lookup"):
            self.assertIn(hit, text)
        for safe in ("/api/v1/invoices/", "/internal/reports/find"):
            self.assertNotIn(safe, text)

    def test_nothing_that_may_change_data_is_requested(self):
        seen: list[tuple[str, str]] = []
        result = self.scan(self.roe(source_dirs=[str(SHOP)]), seen)
        self.assertEqual({m for m, _ in seen}, {"GET", "POST"})
        paths = {p for _, p in seen}
        # By its path, and by the name of its handler only.
        self.assertFalse([p for p in paths if "purge" in p or "archive" in p])
        # A route without inputs is listed, not requested.
        self.assertNotIn("/admin/export", paths)
        self.assertFalse([p for p in paths if "legacy" in p])
        skipped = "\n".join(result.source_skipped)
        for expected in (
            "GET /internal/reports/{report_id}/purge (reports.py:27): nothing added",
            "GET /internal/reports/archive (reports.py:32): nothing added",
            "DELETE /api/v1/customers/{customer_id} (api.py:22): DELETE operations",
            "its blueprint is not registered",
            "__init__.py:33: the path, host or methods of this route are not plain text",
        ):
            self.assertIn(expected, skipped)

    def test_report_shows_both_sides_of_the_difference(self):
        result = self.scan(self.roe(source_dirs=[str(SHOP)]))
        only = "\n".join(result.source_only)
        self.assertIn("GET /admin/export (__init__.py:29)", only)
        self.assertNotIn("GET /item ", only)
        self.assertNotIn("GET / ", only)
        self.assertEqual(result.live_only, ["/help"])
        report = to_markdown(result)
        self.assertIn("## Source code compared with the live application", report)
        self.assertIn("- `GET /admin/export (__init__.py:29)`", report)
        self.assertIn("- `/help`", report)
        self.assertNotIn("Source code compared", to_markdown(self.scan(self.roe())))

    def test_scope_is_not_widened(self):
        seen: list[tuple[str, str]] = []
        scope = {"allowed_hosts": ["localhost"], "denied_paths": ["/internal/*"]}
        result = self.scan(self.roe(source_dirs=[str(SHOP)], scope=scope), seen)
        self.assertFalse([p for _, p in seen if p.startswith("/internal")])
        self.assertIn("out of the authorized scope", "\n".join(result.source_skipped))

    def test_impact_off_reads_and_sends_nothing(self):
        seen: list[tuple[str, str]] = []
        result = self.scan(self.roe(source_dirs=[str(SHOP)], impact_level="off"), seen)
        self.assertEqual((seen, result.source_operations, result.findings), ([], 0, []))

    def test_missing_source_makes_the_run_incomplete(self):
        result = self.scan(self.roe(source_dirs=[str(self.dir / "gone")]))
        self.assertEqual(len(result.errors), 1)
        self.assertIn("gone", result.errors[0])

    def test_source_routes_need_a_covering_rule_for_a_privileged_session(self):
        accounts = [{**ACCOUNTS[0], "role": "admin"}, {**ACCOUNTS[1], "role": "user"}]
        rules = [{"path": "/elsewhere/*", "roles": ["admin"]}]
        seen: list[tuple[str, str]] = []
        roe = self.roe(source_dirs=[str(SHOP)], accounts=accounts, access_rules=rules)
        result = self.scan(roe, seen)
        self.assertEqual(result.access_cells, [])
        self.assertNotIn(("GET", "/admin/export"), seen)

    def test_audit_has_counts_only(self):
        self.scan(self.roe(source_dirs=[str(SHOP)]))
        lines = (self.dir / "audit.jsonl").read_text().splitlines()
        entry = next(line for line in lines if "source_import" in line)
        self.assertIn('"files": 3', entry)
        self.assertNotIn("customers", entry)


class TestReadRoutes(_Tmp):
    def test_the_source_is_never_run(self):
        marker = self.dir / "ran"
        self.tree(
            f"""
            from flask import Flask
            open({str(marker)!r}, "w").close()
            app = Flask(__name__)
            @app.route("/a")
            def a(): return ""
            """
        )
        self.assertFalse(marker.exists())

    def test_blueprint_prefixes(self):
        got = self.routes(
            {
                "shop/__init__.py": """
                    from flask import Flask
                    from shop.a import a as first
                    import shop.b
                    from .c import missing_registration
                    def create_app(app=None):
                        app = Flask(__name__)
                        app.register_blueprint(first)
                        app.register_blueprint(shop.b.outer, url_prefix="/v" + "2/")
                        return app
                    """,
                "shop/a.py": """
                    import flask
                    BASE = "/a"
                    a = flask.Blueprint("a", __name__, url_prefix=f"{BASE}/x")
                    @a.route("/one")
                    def one(): return ""
                    @a.route("")
                    def bare(): return ""
                    """,
                "shop/b.py": """
                    from flask import Blueprint as BP
                    outer = BP("o", __name__, url_prefix="/ignored")
                    inner = BP("i", __name__, url_prefix="/in")
                    outer.register_blueprint(inner)
                    @inner.post("/two")
                    async def two(): return ""
                    @outer.route("/three", methods=("GET", "HEAD", "PUT"))
                    def three(): return ""
                    """,
                "shop/c.py": """
                    from flask import Blueprint
                    missing_registration = Blueprint("m", __name__, url_prefix="/m")
                    @missing_registration.route("/lost")
                    def lost(): return ""
                    """,
            }
        )
        self.assertEqual(got, ["GET /a/x/one", "GET /a/x", "POST /v2/in/two", "GET/PUT /v2/three"])
        self.assertIn("shop/c.py:4: its blueprint is not registered", self.notes)

    def test_what_is_uncertain_is_reported_not_guessed(self):
        got = self.routes(
            """
            import os
            from flask import Flask, Blueprint
            app = Flask(__name__)
            P = "/one"
            P = "/two"
            odd = Blueprint("odd", __name__, url_prefix=os.environ["X"])
            app.register_blueprint(odd)
            hosted = Blueprint("h", __name__, subdomain="intern")
            app.register_blueprint(hosted)
            app.register_blueprint(make(), url_prefix="/x")
            twin = Blueprint("t1", __name__, url_prefix="/t1")
            twin = Blueprint("t2", __name__, url_prefix="/t2")
            app.register_blueprint(twin)
            @odd.route("/a")
            def a(): return ""
            @hosted.route("/b")
            def b(): return ""
            @app.route(P)
            def c(): return ""
            @app.route("/d", methods=METHODS)
            def d(): return ""
            @app.route("/e", **options)
            def e(): return ""
            @app.route("/f", host="other.example")
            def f(): return ""
            @app.route("/<custom:g>")
            def g(): return ""
            @app.route("/<a><b>")
            def h(a, b): return ""
            @thing.route("/i")
            def i(): return ""
            @twin.route("/j")
            def j(): return ""
            app.add_url_rule("/k", view_func=K.as_view("k"))
            api.add_resource(L, "/l")
            @app.route("/ok")
            def ok(): return ""
            """
        )
        self.assertEqual(got, ["GET /ok"])
        for line in (11, 14, 15, 17, 19, 21, 23, 25, 27, 29, 32, 34, 35, 36):
            self.assertIn(f"app.py:{line}:", self.notes)

    def test_other_ways_to_attach_a_route(self):
        got = self.routes(
            """
            from flask import Flask
            def page(): return ""
            def register(app):
                app.add_url_rule("/a", "a", page, methods=["POST"])
                @app.route("/b/")
                def b(): return ""
            class Site:
                def __init__(self):
                    self.app = Flask(__name__)
                    self.app.add_url_rule("/c", view_func=page)
            @cache.get("/not-a-route")
            def cached(): return ""
            """
        )
        self.assertEqual(sorted(got), ["GET /b/", "GET /c", "POST /a"])
        self.assertEqual(self.notes, "")

    def test_inputs_a_handler_reads(self):
        tree = self.tree(
            """
            import flask
            from flask import Flask, request as req
            app = Flask(__name__)
            @app.route("/a", methods=["POST"])
            def a():
                body = req.get_json(silent=True) or {}
                form = flask.request.form
                n = int(form["n"])
                body["written"] = 1
                other = {}
                other.get("unrelated")
                if (more := req.json) and more.get("m"):
                    pass
                body.get(n)
                return body["x"], body.get("x"), req.values.get("v"), req.headers.get("H")
            @app.route("/b")
            def b():
                a = req.args
                return a.get("page", 3, type=int), a.getlist("tag"), req.cookies["c"]
            """
        )
        a, b = tree.routes
        self.assertEqual(
            {(i.location, i.name, i.required, i.integer, i.default) for i in a.inputs},
            {
                ("form", "n", True, True, None),
                ("json", "m", False, False, None),
                ("json", "x", True, False, None),
                ("query", "v", False, False, None),
                ("form", "v", False, False, None),
                ("header", "H", False, False, None),
            },
        )
        self.assertEqual(
            {(i.location, i.name, i.required, i.integer, i.default) for i in b.inputs},
            {
                ("query", "page", False, True, "3"),
                ("query", "tag", False, False, None),
                ("cookie", "c", True, False, None),
            },
        )

    def test_files_left_out(self):
        page = "from flask import Flask\napp = Flask(__name__)\n@app.route('/%s')\ndef f(): ...\n"
        outside = self.dir / "outside"
        outside.mkdir()
        (outside / "far.py").write_text(page % "far")
        root = self.dir / "src"
        root.mkdir()
        (root / "linked").symlink_to(outside, target_is_directory=True)
        (root / "link.py").symlink_to(outside / "far.py")
        got = self.routes(
            {
                "app.py": page % "ok",
                "tests/t.py": page % "t",
                "test_app.py": page % "t2",
                ".hidden/h.py": page % "h",
                "node_modules/n.py": page % "n",
                "myenv/pyvenv.cfg": "",
                "myenv/e.py": page % "e",
                "old.py": "print 'python 2'\n",
                "nul.py": "x = 1\0\n",
            }
        )
        self.assertEqual(got, ["GET /ok"])
        self.assertIn("old.py: could not be parsed", self.notes)
        self.assertIn("nul.py: could not be parsed", self.notes)

    def test_hostile_or_huge_input_ends_with_a_note(self):
        with mock.patch.object(source, "MAX_ROUTES", 1), mock.patch.object(source, "MAX_FILES", 3):
            got = self.routes(
                {
                    "a.py": """
                        from flask import Flask, Blueprint
                        app = Flask(__name__)
                        loop = Blueprint("l", __name__)
                        loop.register_blueprint(loop)
                        @loop.route("/loop")
                        def l(): return ""
                        @app.route("/1")
                        def one(): return ""
                        @app.route("/2")
                        def two(): return ""
                        """,
                    "b.py": "from c import x\n@x.route('/x')\ndef f(): ...\n",
                    "c.py": "from b import x\n",
                    "d.py": "",
                }
            )
        self.assertEqual(got, ["GET /1"])
        self.assertIn("reading stops at 1 routes", self.notes)
        self.assertIn("reading stops at 3 files", self.notes)
        with mock.patch.object(source, "MAX_FILE_BYTES", 5):
            self.assertIn("larger than", "".join(self.tree({}).notes))
        deep = "x = " + "(" * 5000 + ")" * 5000
        self.assertIn("could not be parsed", "".join(self.tree({"deep.py": deep}).notes))

    def test_unusable_folders(self):
        with self.assertRaisesRegex(SourceError, "does not exist"):
            load_source(self.dir / "nope")
        with self.assertRaisesRegex(SourceError, "no Flask routes"):
            self.tree("print('hello')")


APP = "from flask import Flask, request\napp = Flask(__name__)\n"


class TestReconcile(_Tmp):
    def test_a_live_value_replaces_the_sample_and_is_not_tested_twice(self):
        code = (
            APP
            + """
@app.route("/user/<name>")
def user(name): return request.args.get("tab", "all")
@app.route("/user/new")
def new(): return ""
@app.route("/item/<int:n>")
def item(n): return request.args["q"]
"""
        )
        crawl = CrawlResult(
            links=[f"{BASE}/user/new", f"{BASE}/user/alice%20b", f"{BASE}/item/7?q=red"]
        )
        self.reconcile(code, crawl)
        # '/user/new' has a route of its own, so it is not a user called 'new'.
        self.assertEqual(
            [(d.location, d.url, d.param, d.value) for d in crawl.declared],
            [
                ("query", f"{BASE}/user/alice%20b", "tab", "all"),
                ("path", f"{BASE}/user/alice%20b", "path[2]", "alice b"),
            ],
        )
        self.assertEqual((crawl.source_only, crawl.live_only), ([], ["/"]))

    def test_a_specification_and_forms_count_as_known(self):
        code = (
            APP
            + """
@app.route("/s")
def s(): return request.args["q"], request.args.get("hidden")
@app.route("/f", methods=["POST"])
def f(): return request.form["a"], request.form["b"]
"""
        )
        crawl = CrawlResult(forms=[DiscoveredForm(f"{BASE}/f", "POST", {"a": "1"})])
        crawl.declared = [DeclaredPoint("query", f"{BASE}/s", "q", "x")]
        crawl.declared_gets = [f"{BASE}/s?q=x"]
        self.reconcile(code, crawl)
        added = crawl.declared[1:]
        self.assertEqual(
            [(d.param, d.siblings) for d in added], [("hidden", {}), ("b", {"a": "test"})]
        )
        self.assertEqual((crawl.spec_points, crawl.source_points), (1, 2))
        self.assertEqual(crawl.source_only, [])

    def test_names_that_suggest_a_change_and_scope(self):
        code = (
            APP
            + """
@app.route("/jobs", methods=["POST"])
def jobs(): return request.form["cancel"]
@app.route("/do/<action>")
def do(action): return ""
@app.route("/private")
def private(): return request.args["x"]
@app.route("/session/logout")
def bye(): return request.args["next"]
@app.route("/u/<name>")
def user(name): return ""
"""
        )
        crawl = CrawlResult(links=[f"{BASE}/do/delete", f"{BASE}/u/blocked"])
        refused = ("/private", "/u/blocked")
        self.reconcile(code, crawl, authorize=lambda url: not any(r in url for r in refused))
        self.assertEqual(crawl.declared, [])
        skipped = "\n".join(crawl.source_skipped)
        self.assertIn("cancel (its name suggests a change of data)", skipped)
        self.assertIn("path[2] (its name suggests a change of data)", skipped)
        self.assertIn("GET /session/logout (app.py:10): nothing added", skipped)
        self.assertIn("path[2] (out of the authorized scope)", skipped)
        self.assertIn("GET /private (app.py:8): out of the authorized scope", skipped)

    def test_the_host_is_always_the_target(self):
        crawl = self.reconcile(
            APP + '@app.route("//evil.test/<x>")\ndef e(x): ...\n'
            '@app.route("/a{b} é/<x>")\ndef f(x): ...\n'
            '@app.route("/c\\ud800/<x>")\ndef g(x): ...\n'
        )
        self.assertEqual(len(crawl.declared), 2)
        for point in crawl.declared:
            self.assertTrue(point.url.startswith(f"{BASE}/"), point.url)
            point.url.encode("ascii")
        self.assertIn("not one Paratz can fill in", crawl.source_skipped[0])

    def test_no_source_changes_nothing(self):
        crawl = CrawlResult()
        import_source(crawl, [], ROOT, lambda url: True, AuditLog(self.dir / "a.jsonl"))
        self.assertEqual(crawl, CrawlResult())
        self.assertFalse((self.dir / "a.jsonl").exists())


class TestPlanRoeAndCli(_Tmp):
    def write(self, data: dict, name: str) -> Path:
        path = self.dir / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_inputs_are_rows_and_only_approved_ones_are_attacked(self):
        roe = self.roe(source_dirs=[str(SHOP)])
        seen: list[tuple[str, str]] = []
        audit = AuditLog(self.dir / "plan.jsonl")
        crawl = discover_for_plan(ROOT, roe, InProcessHttpClient(make_app(seen)), audit)
        self.assertEqual({p for _, p in seen}, {"/", "/item", "/help"})  # the crawl only
        row = discovered_test_id("sqli", "query", f"{BASE}/internal/reports/search?year=test", "q")
        self.assertIn(row, selectable_ids(build_plan(ROOT, roe, True, crawl)))

        seen.clear()
        result = self.scan(roe, seen, approved={row}, discovery=crawl)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual({p for _, p in seen}, {"/internal/reports/search"})
        self.assertEqual(result.live_only, ["/help"])

    def test_unusable_source_is_refused_before_any_traffic(self):
        seen: list[tuple[str, str]] = []
        with self.assertRaises(DiscoveryRefused):
            discover_for_plan(
                ROOT,
                self.roe(source_dirs=[str(self.dir / "gone")]),
                InProcessHttpClient(make_app(seen)),
                AuditLog(self.dir / "p.jsonl"),
            )
        self.assertEqual(seen, [])

    def test_web_ui_uses_the_source_named_next_to_the_roe(self):
        (self.dir / "code").mkdir()
        for path in SHOP.glob("*.py"):
            (self.dir / "code" / path.name).write_bytes(path.read_bytes())
        roe = self.write(roe_data(source_dirs=["code"]), "paratz.roe.json")
        self.assertEqual(RulesOfEngagement.load(roe).source_dirs, [str(self.dir / "code")])
        manager = ScanManager(self.dir, self.dir / "runs")
        manager.http_factory = lambda: InProcessHttpClient(make_app())
        plan = manager.discover({"target": ROOT, "acknowledged": True, "browser": False})
        self.assertGreater(plan["discovery"]["source_points"], 0)
        self.assertEqual(plan["discovery"]["spec_points"], 0)
        with self.assertRaisesRegex(ValueError, "'source_dirs' must be a list"):
            self.roe(source_dirs="code")

    def run_cli(self, folder: Path) -> tuple[int, str, str]:
        roe = self.write(roe_data(), "roe.json")
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch("paratz.coordinator.UrllibHttpClient") as client,
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            client.return_value = InProcessHttpClient(make_app())
            code = main(
                ["scan", "--target", ROOT, "--roe", str(roe), "--no-browser"]
                + ["--out-dir", str(self.dir / "out"), "--source", str(folder)]
            )
        return code, out.getvalue(), err.getvalue()

    def test_cli(self):
        code, _, err = self.run_cli(self.dir / "gone")
        self.assertEqual(code, 2)
        self.assertIn("unusable source code", err)
        self.assertFalse((self.dir / "out").exists())
        code, out, _ = self.run_cli(SHOP)
        self.assertEqual(code, 1)  # proven findings reach the severity gate
        self.assertIn("source code operations read: 11", out)


if __name__ == "__main__":
    unittest.main()
