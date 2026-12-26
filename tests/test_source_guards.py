"""v0.7 slice 2: login and role checks read from Flask source.

What the source shows is a hint. A missing check is a finding only when the role
differential proves it live, under a policy the operator declared; and a route that
may change data is never requested with a privileged session.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

from fixtures.office_app import make_app

from paratz.access import access_plan, access_test_id, unchecked_pages
from paratz.audit import AuditLog
from paratz.cli import main
from paratz.coordinator import Coordinator
from paratz.discovery import CrawlResult
from paratz.http import InProcessHttpClient
from paratz.plan import build_plan, discover_for_plan, selectable_ids
from paratz.report import to_markdown
from paratz.roe import RulesOfEngagement
from paratz.source import load_source
from paratz.whitebox import import_source

BASE = "http://localhost"
ROOT = f"{BASE}/"
OFFICE = Path(__file__).parent / "fixtures" / "flask_src" / "office"
RULES = [
    {"path": "/admin/orders", "roles": ["admin"], "restricted_text": "alice;1200"},
    {"path": "/admin/*", "roles": ["admin"]},
]


class _Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.seen: list[tuple[str, str, str]] = []

    def roe(self, rules=RULES, source=OFFICE, denied=(), **extra) -> RulesOfEngagement:
        return RulesOfEngagement.from_dict(
            {
                "authorized_by": "test-suite",
                "scope": {"allowed_hosts": ["localhost"], "denied_paths": list(denied)},
                "accounts": [
                    {"name": "root", "role": "admin", "headers": {"X-Session": "admin-sid"}},
                    {"name": "alice", "role": "user", "headers": {"X-Session": "user-sid"}},
                ],
                "access_rules": list(rules),
                "source_dirs": [str(source)] if source else [],
                **extra,
            }
        )

    def scan(self, roe, **kwargs):
        http = InProcessHttpClient(make_app(self.seen))
        return Coordinator(roe=roe, audit_path=self.dir / "a.jsonl", http=http, **kwargs).scan(ROOT)

    def tree(self, code: str | dict[str, str]):
        files = {"app.py": code} if isinstance(code, str) else code
        for name, text in files.items():
            path = self.dir / "src" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(textwrap.dedent(text), encoding="utf-8")
        return load_source(self.dir / "src")

    def handler(self, body: str, before: str = "", helpers: str = ""):
        """The route of one handler, given its body and the decorators below the route."""
        code = "from flask import *\napp = Flask(__name__)\n" + textwrap.dedent(helpers)
        code += f"\n@app.route('/x')\n{before}\ndef page():\n" + textwrap.indent(
            textwrap.dedent(body).strip() or "pass", "    "
        )
        (route,) = self.tree(code).routes
        return route

    def imported(self, tree, crawl=None, authorize=lambda url: True) -> CrawlResult:
        crawl = crawl or CrawlResult()
        import_source(crawl, [tree], ROOT, authorize, AuditLog(self.dir / "i.jsonl"))
        return crawl


class TestScan(_Case):
    def outcomes(self, result) -> dict:
        return {(c.url.removeprefix(BASE), c.role): c.outcome for c in result.access_cells}

    def test_missing_checks_are_proven_and_sound_ones_denied(self):
        # The wildcard rule alone knows no page.
        without = self.scan(self.roe(rules=RULES[1:], source=None))
        self.assertEqual((without.findings, without.access_cells), ([], []))

        result = self.scan(self.roe())
        self.assertEqual(result.errors, [])
        outcomes = self.outcomes(result)
        self.assertEqual(outcomes["/admin/salaries", "user"], "escalation proven")
        self.assertEqual(outcomes["/admin/orders", "anonymous"], "escalation proven")
        for page in ("/admin/audit", "/admin/settings", "/admin/users/1"):
            self.assertEqual(outcomes[page, "user"], "denied")
        found = {f.cwe: f for f in result.findings}
        self.assertEqual(set(found), {"CWE-862", "CWE-306"})
        self.assertTrue(all(f.is_reportable for f in result.findings))
        self.assertIn("app.py:33 (check seen: @login_required)", found["CWE-862"].description)
        self.assertIn(
            "@admin_only is above the route, so Flask does not apply it",
            found["CWE-306"].description,
        )

    def test_a_route_that_changes_data_is_never_requested(self):
        result = self.scan(self.roe())
        self.assertNotIn("/admin/totals", {path for _, path, _ in self.seen})
        notes = "\n".join(result.access_notes)
        self.assertIn("/admin/totals (app.py:64): not requested, its handler may change", notes)
        self.assertEqual({m for m, _, _ in self.seen}, {"GET"})

    def test_without_a_rule_no_session_is_sent_and_nothing_is_reported(self):
        result = self.scan(self.roe(rules=[]))
        self.assertEqual((result.findings, result.access_cells), ([], []))
        self.assertEqual({s for _, _, s in self.seen}, {""})
        # The unapplied check first; pages with a check are not listed.
        self.assertEqual(
            [line.split(" (")[0] for line in result.source_unchecked],
            ["GET /admin/orders", "GET /", "GET /status"],
        )
        report = to_markdown(result)
        self.assertIn("### No login or role check recognised", report)
        self.assertIn("These are not findings", report)

    def test_safety_controls_apply(self):
        self.scan(self.roe(denied=["/admin/salaries"]))
        self.assertNotIn("/admin/salaries", {path for _, path, _ in self.seen})
        self.seen.clear()
        self.scan(self.roe(impact_level="off"))
        self.assertEqual(self.seen, [])

    def test_audit_has_counts_only(self):
        self.scan(self.roe(rules=[]))
        lines = (self.dir / "a.jsonl").read_text().splitlines()
        entry = next(line for line in lines if "source_import" in line)
        self.assertIn('"unchecked": 3', entry)
        self.assertNotIn("orders", entry)

    def test_plan_rows_and_approval(self):
        roe = self.roe(rules=RULES[1:])
        http = InProcessHttpClient(make_app(self.seen))
        crawl = discover_for_plan(ROOT, roe, http, AuditLog(self.dir / "p.jsonl"))
        self.assertEqual({s for _, _, s in self.seen}, {""})
        rows = build_plan(ROOT, roe, True, crawl)
        salaries = f"access:user@{BASE}/admin/salaries"
        self.assertIn(salaries, selectable_ids(rows))
        self.assertIn("check seen: @login_required", next(r.why for r in rows if r.id == salaries))
        hint = next(r for r in rows if "no login or role check on 2 page(s)" in r.why)
        self.assertEqual((hint.id, hint.available), (None, False))

        self.seen.clear()
        result = self.scan(roe, approved={salaries}, discovery=crawl)
        self.assertEqual([f.cwe for f in result.findings], ["CWE-862"])
        self.assertEqual({s for _, p, s in self.seen if p == "/admin/audit"}, set())

    def test_cli_names_the_count(self):
        path = self.dir / "roe.json"
        data = {"authorized_by": "t", "scope": {"allowed_hosts": ["localhost"]}}
        path.write_text(json.dumps(data), encoding="utf-8")
        out = io.StringIO()
        argv = ["scan", "--target", "http://localhost:9/", "--roe", str(path), "--no-browser"]
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            main([*argv, "--out-dir", str(self.dir / "out"), "--source", str(OFFICE)])
        self.assertIn("without a recognised login or role check: 3", out.getvalue())


class TestChecks(_Case):
    def test_decorators(self):
        for code, expected in {
            "@login_required": ["@login_required"],
            "@auth.login_required(role='admin')": ["@auth.login_required"],
            "@jwt_required()": ["@jwt_required"],
            "@jwt_required(optional=True)": [],
            "@csrf.exempt": [],
            "@login_exempt": [],
            "@cache.cached(60)": [],
            "@author_page": [],
            "@gate": ["@gate (answers 403)"],
            "@plain": [],
        }.items():
            helpers = """
            def gate(view):
                def inner(): return view() if g.ok else abort(403)
                return inner
            def plain(view): return view
            """
            self.assertEqual(self.handler("", code, helpers).checks, expected, code)

    def test_in_the_handler(self):
        for body, expected in {
            "if not current_user.is_admin:\n    return 'no'\nreturn 'data'": "tests is_admin",
            "if 'user_id' not in session:\n    raise Exception": "tests session",
            "if g.member is None:\n    abort(404)": "tests g.member",
            "require_role('admin')": "calls require_role()",
            "raise Forbidden": "uses Forbidden",
            "return 'no', 401": "answers 401",
            # A greeting, a query and a missing row turn nobody away for who they are.
            "x = 1\nif current_user.name:\n    x = 2\nreturn x": "",
            "if db.session.query(X):\n    return 1": "",
            "if row is None:\n    abort(404)": "",
            "check_stock()": "",
            # Checked for POST only.
            "if request.method == 'POST':\n    abort(403)\nreturn 'data'": "",
        }.items():
            wanted = [f"the handler {expected}"] if expected else []
            self.assertEqual(self.handler(body).checks, wanted, body)

    def test_hooks_reach_the_routes_below_them(self):
        tree = self.tree("""
            from flask import Blueprint, Flask, abort
            from elsewhere import mystery
            app = Flask(__name__)
            outer = Blueprint("outer", __name__, url_prefix="/outer")
            inner = Blueprint("inner", __name__, url_prefix="/inner")
            other = Blueprint("other", __name__, url_prefix="/other")
            outer.register_blueprint(inner)
            app.register_blueprint(outer)
            app.register_blueprint(other)
            @outer.before_request
            def stop(): abort(401)
            other.before_request(mystery)
            @app.get("/a")
            def a(): pass
            @inner.get("/b")
            def b(): pass
            @other.get("/c")
            def c(): pass
        """)
        self.assertEqual(
            {r.template: r.checks for r in tree.routes},
            {
                "/a": [],
                "/outer/inner/b": ["before_request stop (answers 401)"],
                "/other/c": ["before_request mystery (not readable)"],
            },
        )

    def test_application_wide_hooks(self):
        tree = self.tree("""
            from flask import Blueprint, Flask, redirect
            app = Flask(__name__)
            bp = Blueprint("bp", __name__)
            app.register_blueprint(bp)
            @bp.before_app_request
            def gate():
                if not session.get("user"):
                    return redirect("/login")
            @app.get("/a")
            def a(): pass
        """)
        self.assertEqual(tree.routes[0].checks, ["before_request gate (tests session)"])

    def test_decorators_of_add_url_rule_are_applied(self):
        tree = self.tree("""
            from flask import Flask
            app = Flask(__name__)
            @login_required
            def a(): pass
            app.add_url_rule("/a", view_func=a)
        """)
        self.assertEqual(
            (tree.routes[0].checks, tree.routes[0].unapplied), (["@login_required"], [])
        )


class TestWrites(_Case):
    def test_what_counts_as_a_change(self):
        for body in (
            "db.session.commit()",
            "Order(1).save()",
            "query('  delete from t')",
            "query(f'UPDATE {t} SET x = 1')",
            "query(SQL)",
            "cancel_order(1)",
            "requests.post('http://x')",
            "open('f', 'w')",
            "open('f', mode)",
            "Path('f').open('a')",
            "get_db().commit()",
            "helper()",
            "if request.method == 'GET':\n    db.session.commit()",
        ):
            helpers = "SQL = 'INSERT INTO t VALUES (1)'\ndef helper(): return deeper()\n"
            helpers += "def deeper(): db.session.commit()\n"
            self.assertTrue(self.handler(body, helpers=helpers).writes, body)

    def test_what_does_not(self):
        for body in (
            "'Update the page.'\nreturn query('SELECT 1')",
            "return send_file('a')",
            "open('f')",
            "open('f', 'rb')",
            "if request.method == 'POST':\n    db.session.commit()\nreturn 1",
            "if form.validate_on_submit():\n    db.session.commit()\nreturn 1",
            "return page()",  # recursion ends
        ):
            self.assertEqual(self.handler(body).writes, "", body)

    def test_code_too_deep_to_follow_counts_as_a_change(self):
        chain = "".join(f"def f{i}(): return f{i + 1}()\n" for i in range(9)) + "def f9(): pass\n"
        self.assertIn("more code", self.handler("f0()", helpers=chain).writes)

    def test_large_source_is_read_in_reasonable_time(self):
        code = "from flask import Flask\napp = Flask(__name__)\n"
        code += "".join(
            f"def h{i}(): return h{(i + 1) % 400}() + h{i // 2}()\n" for i in range(400)
        )
        code += "".join(f"@app.get('/r{i}')\ndef r{i}(): return h{i}()\n" for i in range(400))
        start = time.monotonic()
        self.assertEqual(len(self.tree(code).routes), 400)
        self.assertLess(time.monotonic() - start, 20)


class TestPages(_Case):
    APP = """
        from flask import Flask
        app = Flask(__name__)
        @app.get("/orders/<int:n>")
        def order(n): pass
        @app.get("/run/<job>")
        def job(job): pass
        @app.get("/jobs/<name>")
        def show(name): pass
        @app.get("/jobs/test")
        def nightly(): db.session.commit()
        @app.post("/only-post")
        def only_post(): pass
        @app.get("/quiet")
        def reset_all(): pass
    """

    def pages(self, **kwargs) -> dict:
        return {
            p.url.removeprefix(BASE): p
            for p in self.imported(self.tree(self.APP), **kwargs).source_pages
        }

    def test_only_real_ids_come_from_links(self):
        links = [f"{BASE}/orders/42?next=/x", f"{BASE}/run/evil"]
        pages = self.pages(crawl=CrawlResult(links=links))
        self.assertIn("/orders/42", pages)
        self.assertNotIn("/run/evil", pages)
        self.assertNotIn("/only-post", pages)

    def test_every_route_that_may_serve_the_page_must_be_harmless(self):
        pages = self.pages()
        self.assertIn("may change data", pages["/jobs/test"].held_back)
        self.assertIn("its name suggests", pages["/quiet"].held_back)
        self.assertEqual(pages["/orders/1"].held_back, "")

    def test_a_specified_page_is_not_tested_twice(self):
        roe = self.roe(rules=[{"path": p, "roles": ["admin"]} for p in ("/orders/*", "/run/*")])
        crawl = CrawlResult(declared_gets=[f"{BASE}/orders/7", f"{BASE}/run/daily"])
        self.imported(self.tree(self.APP), crawl)
        probes = access_plan(ROOT, roe, roe.accounts, crawl).probes
        self.assertEqual(
            [access_test_id(p) for p in probes],
            [f"access:user@{BASE}/orders/7", f"access:user@{BASE}/run/daily"],
        )
        self.assertFalse([u for u in unchecked_pages(roe, crawl) if "/orders/" in u])

    def test_a_page_the_operator_names_exactly_is_their_decision(self):
        roe = self.roe(rules=[{"path": "/quiet", "roles": ["admin"]}])
        plan = access_plan(ROOT, roe, roe.accounts, self.imported(self.tree(self.APP)))
        self.assertEqual([p.url for p in plan.probes], [f"{BASE}/quiet"])
        self.assertNotIn("not requested", "\n".join(plan.notes))

    def test_scope(self):
        pages = self.pages(authorize=lambda url: "/orders/" not in url)
        self.assertNotIn("/orders/1", pages)


if __name__ == "__main__":
    unittest.main()
