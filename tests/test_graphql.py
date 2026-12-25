"""v0.5 slice 6: GraphQL schema import, per-object and per-field authorization."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fixtures.graphql_app import GraphqlApp, introspection

from paratz import cli
from paratz.audit import AuditLog
from paratz.coordinator import Coordinator
from paratz.discovery import STATE_CHANGING
from paratz.graphql import Arg, GraphqlError, TypeRef, load_schema_file, parse_schema, routes
from paratz.http import InProcessHttpClient, TransportError
from paratz.plan import DiscoveryRefused, build_plan, discover_for_plan, selectable_ids
from paratz.report import to_markdown
from paratz.roe import RulesOfEngagement
from paratz.sarif import to_sarif
from paratz.web.live import live_summary

ROOT = "http://localhost/"
URL = "http://localhost/graphql"
ALICE = {
    "name": "alice",
    "role": "user",
    "headers": {"X-Session": "alice-sid"},
    "owned_object_ids": ["1"],
    "private_text": "alice@corp.test",
}
BOB = {
    "name": "bob",
    "role": "user",
    "headers": {"X-Session": "bob-sid"},
    "owned_object_ids": ["2"],
    "private_text": "bob@corp.test",
}
ADMIN = {"name": "root", "role": "admin", "headers": {"X-Session": "root-sid"}}


def make_roe(fields=(), accounts=(ALICE, BOB, ADMIN), schema=None, scope=None, **extra):
    rule = {"path": "/graphql", "restricted_fields": {f: ["admin"] for f in fields}}
    if schema:
        rule["schema"] = str(schema)
    return RulesOfEngagement.from_dict(
        {
            "authorized_by": "test-suite",
            "scope": {"allowed_hosts": ["localhost"], **(scope or {})},
            "accounts": list(accounts),
            "graphql": [rule],
            **extra,
        }
    )


class _Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.audit = self.dir / "audit.jsonl"
        self.app = GraphqlApp()
        self.http = InProcessHttpClient(self.app)

    def scan(self, roe, **kwargs):
        return Coordinator(roe=roe, audit_path=self.audit, http=self.http, **kwargs).scan(ROOT)

    def events(self) -> list[dict]:
        return [json.loads(line) for line in self.audit.read_text("utf-8").splitlines()]

    def sent(self) -> str:
        return "\n".join(q for q, _, _ in self.app.queries)

    @staticmethod
    def cells(result) -> dict[tuple[str, str], tuple[str, str]]:
        return {(c.what, c.who): (c.outcome, c.detail) for c in result.graphql_cells}


class TestObjects(_Case):
    def test_only_the_broken_operations_are_reported(self):
        result = self.scan(make_roe(accounts=[ALICE, BOB]))
        self.assertEqual(
            [(f.cwe, f.signature.rpartition(":")[2], f.occurrences) for f in result.findings],
            [("CWE-639", "user(id)", 2), ("CWE-639", "account(id)", 2)],
        )
        self.assertTrue(all(f.is_reportable and f.target == URL for f in result.findings))
        self.assertEqual(result.errors, [])
        cells = self.cells(result)
        way = "alice reads bob"
        self.assertEqual(cells["order(orderId)", way][0], "not proven")
        for shared in ("member(id)", "echo(id)"):
            self.assertEqual(cells[shared, way][0], "not concluded", shared)
        self.assertIn("without logging in", cells["open(id)", way][1])

    def test_the_proof_asks_for_the_leaking_field_alone(self):
        result = self.scan(make_roe(accounts=[ALICE, BOB]))
        finding = next(f for f in result.findings if "account(id)" in f.title)
        self.assertIn("{ account(id: $v) { email } }", finding.reproduction)

    def test_private_text_stays_out_of_every_output(self):
        result = self.scan(make_roe(["User.salary"]))
        outputs = to_markdown(result) + json.dumps(to_sarif(result.findings))
        outputs += self.audit.read_text("utf-8")
        outputs += json.dumps([f.to_dict() for f in result.findings])
        for secret in ("bob@corp.test", "alice@corp.test", "EUR-", "-sid"):
            self.assertNotIn(secret, outputs)

    def test_only_safe_query_operations_are_sent(self):
        result = self.scan(make_roe(["User.salary", "User.ssn"]))
        for forbidden in ("mutation", "deleteUser", "search", "deleteEverything", "friends"):
            self.assertNotIn(forbidden, self.sent())
        notes = "\n".join(result.graphql_notes)
        self.assertIn("query 'deleteUser': the name suggests", notes)
        self.assertIn("query 'search': it needs other arguments", notes)
        self.assertIn("2 mutation(s) are never sent", notes)

    def test_nothing_is_tested_without_the_declarations_it_needs(self):
        plain = {k: v for k, v in BOB.items() if k != "private_text"}
        result = self.scan(make_roe(accounts=[ALICE, plain]))
        self.assertNotIn(("user(id)", "alice reads bob"), self.cells(result))
        self.assertIn("objects of bob are not tested", "\n".join(result.graphql_notes))
        result = self.scan(make_roe(accounts=[ALICE]))
        self.assertEqual((result.findings, result.graphql_cells), ([], []))
        self.assertIn("two accounts", "\n".join(result.graphql_notes))

    def test_access_rules_say_who_may_read_every_object(self):
        rules = [{"path": "/graphql", "all_objects": ["user"]}]
        result = self.scan(make_roe(accounts=[ALICE, BOB], access_rules=rules))
        self.assertEqual((result.findings, result.graphql_cells), ([], []))

    def test_an_id_that_is_no_integer_is_not_sent_as_one(self):
        named = {**BOB, "owned_object_ids": ["2", "b-2"]}
        result = self.scan(make_roe(accounts=[ALICE, named]))
        self.assertIn("order(orderId) takes an integer", "\n".join(result.graphql_notes))
        ids = {v["v"] for q, v, _ in self.app.queries if " order(" in q}
        self.assertEqual(ids, {1, 2})


class TestFields(_Case):
    def outcome(self, name, role="user"):
        result = self.scan(make_roe([name], accounts=[ALICE, ADMIN]))
        findings = [f for f in result.findings if name in f.title]
        return self.cells(result)[name, role], findings

    def test_unchecked_field_is_proven_for_the_role(self):
        (outcome, _), (finding,) = self.outcome("User.salary")
        self.assertEqual((outcome, finding.cwe), ("unauthorized read proven", "CWE-862"))
        self.assertIn("role 'user' can read", finding.title)

    def test_guarded_masked_and_empty_fields_are_not_reported(self):
        for name, expected in (
            ("User.taxId", "denied"),
            ("User.badge", "not concluded"),
            ("User.flag", "not concluded"),
            ("Query.auditLog", "denied"),
            ("Query.feed", "not concluded"),
        ):
            with self.subTest(name=name):
                (outcome, _), findings = self.outcome(name)
                self.assertEqual((outcome, findings), (expected, []))

    def test_a_leak_on_another_query_path_is_found(self):
        (outcome, _), (finding,) = self.outcome("User.ssn")
        self.assertEqual(outcome, "unauthorized read proven")
        self.assertIn("users { nodes { id ssn } }", finding.reproduction)

    def test_equal_values_on_different_objects_prove_nothing(self):
        # Only ``me`` is left: each account reads "free" on its own record.
        schema = introspection()
        query = schema["__schema"]["types"][0]
        query["fields"] = [f for f in query["fields"] if f["name"] == "me"]
        path = self.dir / "schema.json"
        path.write_text(json.dumps(schema), encoding="utf-8")
        result = self.scan(make_roe(["User.plan"], accounts=[ALICE, ADMIN], schema=path))
        self.assertEqual(result.findings, [])
        self.assertEqual(self.cells(result)["User.plan", "user"][0], "not concluded")

    def test_open_to_anyone_is_one_finding(self):
        result = self.scan(make_roe(["Query.prices"], accounts=[ALICE, ADMIN]))
        (finding,) = result.findings
        self.assertEqual((finding.cwe, finding.occurrences), ("CWE-306", 2))
        self.assertIn("open to anyone", finding.title)

    def test_untestable_rules_are_listed(self):
        roe = make_roe(["User.nope", "User.friends", "Mutation.rename"], accounts=[ALICE, ADMIN])
        notes = "\n".join(self.scan(roe).graphql_notes)
        self.assertIn("User.nope: not in the schema", notes)
        self.assertIn("User.friends: no query operation", notes)
        self.assertIn("Mutation.rename: no query operation", notes)
        notes = "\n".join(self.scan(make_roe(["User.salary"], accounts=[ALICE])).graphql_notes)
        self.assertIn("no usable account has the role admin", notes)

    def test_a_server_that_answers_everything_proves_nothing(self):
        class Mock(GraphqlApp):
            def __call__(self, method, path, query, headers=None, body=None):
                if path == "/graphql" and "__schema" not in body["query"]:
                    root = body["query"].split("{")[1].split("(")[0].split()[0]
                    value = {"id": "1", "salary": 7}
                    return 200, json.dumps({"data": {root: value}})
                return super().__call__(method, path, query, headers, body)

        self.http = InProcessHttpClient(Mock())
        result = self.scan(make_roe(["User.salary"], accounts=[ALICE, ADMIN]))
        self.assertEqual(result.findings, [])
        self.assertIn("does not exist", self.cells(result)["User.salary", "user"][1])

    def test_an_unstable_leak_is_not_believed(self):
        real = GraphqlApp()
        calls = {"alice": 0}

        def flaky(method, path, query, headers=None, body=None):
            text = (body or {}).get("query", "")
            if (headers or {}).get("X-Session") == "alice-sid" and "salary" in text:
                calls["alice"] += 1
                if calls["alice"] % 2 == 0:
                    return 200, '{"data": null, "errors": [{"message": "no"}]}'
            return real(method, path, query, headers, body)

        self.http = InProcessHttpClient(flaky)
        result = self.scan(make_roe(["User.salary"], accounts=[ALICE, ADMIN]))
        self.assertEqual(result.findings, [])


class TestSchema(_Case):
    def test_introspection_carries_no_credentials(self):
        seen = []

        def spy(method, path, query, headers=None, body=None):
            if "__schema" in (body or {}).get("query", ""):
                seen.append(dict(headers or {}))
            return self.app(method, path, query, headers, body)

        self.http = InProcessHttpClient(spy)
        self.scan(make_roe())
        self.assertEqual(seen, [{"Content-Type": "application/json"}])

    def test_refused_introspection_is_said_and_a_file_replaces_it(self):
        self.app.allow_introspection = False
        result = self.scan(make_roe())
        self.assertEqual(result.graphql_cells, [])
        self.assertIn("introspection was refused", "\n".join(result.graphql_notes))
        path = self.dir / "schema.json"
        path.write_text(json.dumps({"data": introspection()}), encoding="utf-8")
        result = self.scan(make_roe(accounts=[ALICE, BOB], schema=path))
        self.assertEqual(len(result.findings), 2)

    def test_names_from_the_target_cannot_change_a_query(self):
        schema = introspection()
        evil = "x } } mutation { deleteEverything"
        types = schema["__schema"]["types"]
        types[0]["fields"][0]["name"] = evil  # an operation
        types[0]["fields"][1]["args"][0]["name"] = evil  # an argument
        types[2]["fields"][1]["name"] = evil  # a field
        types.append({"kind": "OBJECT", "name": evil, "fields": types[2]["fields"]})
        parsed = parse_schema(schema)
        self.assertNotIn(evil, parsed.types)
        self.assertNotIn(evil, parsed.types["User"])
        self.assertNotIn("account", parsed.queries)
        self.assertEqual(parsed.mutations, 2)
        for name in ("User.salary", "User.plan"):
            for route in routes(parsed, name, STATE_CHANGING):
                self.assertNotIn("mutation", route.spec.query)

    def test_unusable_schemas_are_errors(self):
        for data in (None, [], {}, {"__schema": {}}, {"__schema": {"queryType": {"name": "Q"}}}):
            with self.subTest(data=data), self.assertRaises(GraphqlError):
                parse_schema(data)
        path = self.dir / "schema.graphql"
        path.write_text("type Query { a: Int }", encoding="utf-8")
        with self.assertRaisesRegex(GraphqlError, "not SDL"):
            load_schema_file(path)
        with self.assertRaises(GraphqlError):
            load_schema_file(self.dir / "missing.json")

    def test_object_id_arguments(self):
        def arg(name, type_name, kind="SCALAR", is_list=False):
            return Arg(name, TypeRef(type_name, kind, True, is_list)).is_object_id

        self.assertTrue(arg("after", "ID") and arg("orderId", "Int") and arg("user_id", "String"))
        self.assertTrue(arg("id", "Int") and arg("uuid", "UUID"))
        self.assertFalse(arg("paid", "Boolean") or arg("valid", "String") or arg("first", "Int"))
        self.assertFalse(arg("ids", "ID", is_list=True) or arg("id", "Filter", "INPUT_OBJECT"))


class TestSafetyAndPlan(_Case):
    def test_scope_and_impact_level_come_first(self):
        result = self.scan(make_roe(["User.salary"], scope={"denied_paths": ["/graphql"]}))
        self.assertEqual((result.graphql_cells, result.findings), ([], []))
        self.assertIn("out of the authorized scope", "\n".join(result.graphql_notes))
        result = self.scan(make_roe(["User.salary"], impact_level="off"))
        self.assertEqual((result.graphql_cells, result.graphql_notes), ([], []))
        self.assertNotIn(("POST", "/graphql"), self.app.paths)

    def test_rules_are_checked_when_the_file_is_loaded(self):
        for rule in (
            "x",
            {"path": "graphql"},
            {"path": "//evil.test/graphql"},
            {"path": "/graphql?x=1"},
            {"path": "/graphql", "fields": {}},
            {"path": "/graphql", "restricted_fields": ["User.salary"]},
            {"path": "/graphql", "restricted_fields": {"salary": ["admin"]}},
            {"path": "/graphql", "restricted_fields": {"User.salary": []}},
            {"path": "/graphql", "restricted_fields": {"User.salary": ["anonymous"]}},
        ):
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                RulesOfEngagement.from_dict(
                    {
                        "authorized_by": "t",
                        "scope": {"allowed_hosts": ["localhost"]},
                        "graphql": [rule],
                    }
                )

    def test_plan_and_scan_agree(self):
        roe = make_roe(["User.salary", "User.taxId"])
        rows = [t for t in build_plan(ROOT, roe, False) if t.vuln_class == "graphql"]
        self.assertEqual([(t.id, t.available) for t in rows], [(None, False)])

        crawl = discover_for_plan(ROOT, roe, self.http, AuditLog(self.dir / "plan.jsonl"))
        self.assertEqual(self.app.queries, [])  # only the introspection query was sent
        plan = build_plan(ROOT, roe, False, crawl)
        ids = {t for t in selectable_ids(plan) if t.startswith("graphql:")}
        self.assertIn(f"graphql:object:user(id):alice>bob@{URL}", ids)
        self.assertIn(f"graphql:field:User.salary:user@{URL}", ids)
        self.assertIn(f"graphql:field:User.salary:anonymous@{URL}", ids)

        chosen = f"graphql:field:User.salary:user@{URL}"
        result = self.scan(roe, approved={chosen}, discovery=crawl)
        self.assertEqual(list(self.cells(result)), [("User.salary", "user")])
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(ids - set(result.not_selected), {chosen})
        self.assertNotIn(" email", self.sent())

    def test_an_unusable_file_stops_before_any_traffic(self):
        roe = make_roe(schema=self.dir / "missing.json")
        with self.assertRaises(DiscoveryRefused):
            discover_for_plan(ROOT, roe, self.http, AuditLog(self.dir / "plan.jsonl"))
        self.assertEqual(self.app.paths, [])
        file = self.dir / "paratz.roe.json"
        file.write_text(
            json.dumps(
                {
                    "authorized_by": "t",
                    "scope": {"allowed_hosts": ["localhost"]},
                    "graphql": [{"path": "/graphql", "schema": "missing.json"}],
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(
            RulesOfEngagement.load(file).graphql[0].schema, str(self.dir / "missing.json")
        )
        argv = ["scan", "--target", ROOT, "--roe", str(file), "--out-dir", str(self.dir / "o")]
        err = io.StringIO()
        with mock.patch.object(cli, "run_scan") as run, contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(argv), 2)
        run.assert_not_called()
        self.assertIn("missing.json", err.getvalue())

    def test_an_unreachable_endpoint_makes_the_run_incomplete(self):
        def down(method, path, query, headers=None, body=None):
            if path == "/graphql":
                raise TransportError("connection refused")
            return self.app(method, path, query, headers, body)

        self.http = InProcessHttpClient(down)
        result = self.scan(make_roe())
        self.assertTrue(any("connection refused" in e for e in result.errors))

    def test_consensus_live_view_and_report(self):
        result = self.scan(make_roe(["User.salary"], consensus_runs=3))
        live = live_summary(self.events())
        stage = next(s for s in live["stages"] if s["name"] == "graphql")
        self.assertEqual(stage["planned"], stage["tested"])
        self.assertEqual(stage["planned"], len(result.graphql_cells))
        self.assertEqual({p["stage"] for p in live["proven"]}, {"graphql"})
        report = to_markdown(result)
        self.assertIn("## GraphQL authorization", report)
        self.assertIn("| `User.salary` | user | unauthorized read proven |", report)
        self.assertIn("| `User.salary` | anonymous | denied |", report)


if __name__ == "__main__":
    unittest.main()
