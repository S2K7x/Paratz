"""v0.5 slice 5: mass assignment, the one test that changes data.

Half of these tests are about safety: nothing is written without both opt-ins,
and whatever happens after a write, the original value is put back or the run
says loudly that it was not.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fixtures.mass_assign_app import MassAssignApp

from paratz import cli
from paratz.coordinator import Coordinator
from paratz.http import InProcessHttpClient, TransportError
from paratz.massassign import mass_test_id
from paratz.plan import build_plan, selectable_ids
from paratz.report import to_markdown
from paratz.roe import RulesOfEngagement
from paratz.web.live import live_summary

BASE = "http://localhost"
ROOT = f"{BASE}/"
USER = "/api/users/{id}"


def entry(path: str = USER, fields: dict | None = None, **extra) -> dict:
    return {"path": path, "account": "alice", "fields": fields or {"role": "admin"}, **extra}


def make_roe(*entries: dict, destructive: bool = True, scope: dict | None = None, **extra):
    return RulesOfEngagement.from_dict(
        {
            "authorized_by": "test-suite",
            "scope": {"allowed_hosts": ["localhost"], **(scope or {})},
            "allow_destructive": destructive,
            "accounts": [
                {
                    "name": "alice",
                    "headers": {"X-Session": "alice-sid"},
                    "owned_object_ids": ["1"],
                }
            ],
            "mass_assignment": list(entries),
            **extra,
        }
    )


class _Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.audit = Path(tmp.name) / "audit.jsonl"
        self.app = MassAssignApp()
        self.http = InProcessHttpClient(self.app)

    def scan(self, roe, **kwargs):
        return Coordinator(roe=roe, audit_path=self.audit, http=self.http, **kwargs).scan(ROOT)

    def events(self, *kinds: str) -> list[dict]:
        lines = self.audit.read_text("utf-8").splitlines()
        return [e for e in map(json.loads, lines) if e["event"] in kinds]

    def outcome(self, result) -> tuple[str, str]:
        (cell,) = result.mass_cells
        return cell.outcome, cell.detail


class TestProof(_Case):
    def test_vulnerable_endpoint_is_proven_and_restored(self):
        result = self.scan(make_roe(entry()))
        (finding,) = result.findings
        self.assertTrue(finding.is_reportable)
        self.assertEqual((finding.cwe, finding.target), ("CWE-915", f"{BASE}/api/users/1"))
        self.assertEqual(self.app.record("/api/users/1")["role"], "user")
        # One field per request, and never more than the write and its undo.
        self.assertEqual([b for _, b in self.app.writes], [{"role": "admin"}, {"role": "user"}])
        self.assertEqual((result.errors, result.restore_by_hand), ([], []))
        report = to_markdown(result)
        self.assertIn("accepted (proven): also different afterwards: version", report)
        self.assertNotIn("Restore by hand", report)

    def test_safe_endpoints_are_not_reported(self):
        for path in ("/api/safe", "/api/echo", "/api/strict"):
            with self.subTest(path=path):
                result = self.scan(make_roe(entry(path)))
                self.assertEqual(result.findings, [])
                self.assertEqual(self.outcome(result), ("ignored or refused", ""))
                self.assertEqual(self.app.record(path)["role"], "user")

    def test_a_value_changed_by_the_application_is_not_proof_but_is_restored(self):
        result = self.scan(make_roe(entry("/api/coerce")))
        self.assertEqual(result.findings, [])
        self.assertEqual(self.outcome(result)[0], "not concluded")
        self.assertEqual(self.app.record("/api/coerce")["role"], "user")

    def test_nothing_is_written_when_it_could_not_be_undone_or_judged(self):
        for case in (
            entry(fields={"credit": 100}),  # not shown in the object
            entry(fields={"role": "user"}),  # already has that value
            entry("/api/ticking"),  # changes by itself
            entry("/api/nested"),  # not where the rule says
            entry("/api/missing"),
        ):
            with self.subTest(case=case):
                result = self.scan(make_roe(case))
                self.assertEqual((result.findings, self.app.writes), ([], []))
                self.assertEqual(self.outcome(result)[0], "not concluded")
                self.assertIn("nothing was written", self.outcome(result)[1])

    def test_nested_object_and_separate_read_path(self):
        result = self.scan(make_roe(entry("/api/nested", object="data.user")))
        self.assertEqual(len(result.findings), 1)
        # Writing one record and reading another one proves nothing.
        result = self.scan(make_roe(entry(USER, read_path="/api/safe")))
        self.assertEqual(result.findings, [])

    def test_true_is_not_one(self):
        self.app.record("/api/users/1")["is_admin"] = 1
        result = self.scan(make_roe(entry(fields={"is_admin": True})))
        self.assertEqual(len(result.findings), 1)
        self.assertIs(type(self.app.record("/api/users/1")["is_admin"]), int)

    def test_consensus_does_not_repeat_the_write(self):
        result = self.scan(make_roe(entry(), consensus_runs=3))
        self.assertEqual((len(result.findings), len(self.app.writes)), (1, 2))


class TestSafety(_Case):
    def test_no_write_without_allow_destructive(self):
        result = self.scan(make_roe(entry(), destructive=False))
        self.assertEqual((self.app.writes, result.mass_cells), ([], []))
        self.assertIn("'allow_destructive' is not true", to_markdown(result))

    def test_allow_destructive_alone_writes_nothing(self):
        result = self.scan(make_roe())
        self.assertEqual((self.app.writes, result.mass_cells), ([], []))

    def test_no_write_with_impact_off(self):
        result = self.scan(make_roe(entry(), impact_level="off"))
        self.assertEqual((self.app.writes, self.app.reads, result.findings), ([], 0, []))

    def test_no_write_out_of_scope(self):
        result = self.scan(make_roe(entry(), scope={"denied_paths": ["/api/users/*"]}))
        self.assertEqual((self.app.writes, result.mass_cells), ([], []))
        self.assertIn("out of the authorized scope", result.mass_notes[0])

    def test_the_worker_checks_the_gates_itself(self):
        from paratz.agents.base import AgentContext
        from paratz.agents.massassign import MassAssignmentAgent
        from paratz.audit import AuditLog
        from paratz.llm.stub import StubProvider
        from paratz.massassign import mass_plan
        from paratz.sandbox.noop import NoopSandbox

        good = make_roe(entry())
        (probe,) = mass_plan(ROOT, good, good.accounts).probes
        for roe in (
            make_roe(entry(), destructive=False),
            make_roe(entry(), impact_level="off"),
            make_roe(entry(), scope={"denied_paths": ["/api/*"]}),
        ):
            ctx = AgentContext(
                roe=roe,
                provider=StubProvider(),
                sandbox=NoopSandbox(),
                audit=AuditLog(self.audit),
                http=self.http,
            )
            self.assertEqual(MassAssignmentAgent().run_probe(ctx, probe), [])
        self.assertEqual((self.app.writes, self.app.reads), ([], 0))

    def test_original_value_is_audited_before_the_write(self):
        logged: list[int] = []
        app = self.app

        def spy(method, *args):
            if method == "PATCH":
                logged.append(len(self.events("data_write")))
            return app(method, *args)

        self.http = InProcessHttpClient(spy)
        self.scan(make_roe(entry()))
        self.assertEqual(logged, [1, 1])
        (write,) = self.events("data_write")
        self.assertEqual((write["original"], write["value"]), ("user", "admin"))
        self.assertIs(self.events("data_restore")[0]["restored"], True)

    def test_failed_restore_is_loud_and_stops_that_account(self):
        roe = make_roe(entry("/api/oneway"), entry())
        result = self.scan(roe)
        self.assertEqual(len(result.findings), 1)
        self.assertIn("could NOT be restored", result.findings[0].description)
        self.assertIn('it was "user"', result.restore_by_hand[0])
        self.assertTrue(any(e.startswith("NOT RESTORED") for e in result.errors))
        self.assertIn("## Restore by hand", to_markdown(result))
        # The second test did not run: the account may be an administrator now.
        self.assertEqual({path for path, _ in self.app.writes}, {"/api/oneway"})
        self.assertEqual(result.mass_cells[1].outcome, "not tested")

    def test_the_cli_warns_even_when_the_severity_gate_fires(self):
        roe = make_roe(entry("/api/oneway"))
        result = self.scan(roe)
        err = io.StringIO()
        with (
            mock.patch.object(cli.RulesOfEngagement, "load", return_value=roe),
            mock.patch.object(cli, "run_scan", return_value=result),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(err),
        ):
            args = ["scan", "--target", ROOT, "--roe", str(self.audit), "--no-browser"]
            code = cli.main([*args, "--out-dir", str(self.audit.parent / "out")])
        self.assertEqual(code, 1)
        self.assertIn("WARNING: not restored", err.getvalue())

    def failing_after_write(self, error: BaseException):
        """The first request after the write that reached the target fails."""
        state = {"armed": False, "done": False}
        app = self.app

        def flaky(method, *args):
            if state["armed"] and not state["done"]:
                state["done"] = True
                raise error
            state["armed"] = state["armed"] or method == "PATCH"
            return app(method, *args)

        self.http = InProcessHttpClient(flaky)

    def test_restored_after_a_network_failure(self):
        self.failing_after_write(TransportError("connection reset"))
        result = self.scan(make_roe(entry()))
        self.assertEqual(self.app.record("/api/users/1")["role"], "user")
        self.assertEqual((result.findings, result.restore_by_hand), ([], []))
        self.assertEqual(self.outcome(result)[0], "not concluded")
        self.assertEqual(len(result.errors), 1)

    def test_restored_after_ctrl_c(self):
        self.failing_after_write(KeyboardInterrupt())
        with self.assertRaises(KeyboardInterrupt):
            self.scan(make_roe(entry()))
        self.assertEqual(self.app.record("/api/users/1")["role"], "user")

    def test_a_field_that_disappears_is_put_back(self):
        app = self.app

        def dropping(method, path, query, headers=None, body=None):
            if method == "PATCH" and body == {"role": "admin"}:
                del app.record(path)["role"]
                return 200, "{}"
            return app(method, path, query, headers, body)

        self.http = InProcessHttpClient(dropping)
        result = self.scan(make_roe(entry()))
        self.assertEqual(self.outcome(result)[0], "not concluded")
        self.assertEqual(self.app.record("/api/users/1")["role"], "user")


class TestRules(unittest.TestCase):
    def test_paths_that_may_name_another_object_are_refused(self):
        for path in (
            "/api/users/2",
            "/api/users/1",
            "/api/users/00a1b2c3d4",
            "/api/users/*",
            "/api/users/{name}",
            "/api/users/../2",
            "/api/users/%32",
            "/api/users?id=2",
            "//evil.test/x",
            "http://evil.test/x",
            None,
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                make_roe(entry(path))
            with self.subTest(read_path=path), self.assertRaises(ValueError):
                make_roe(entry("/api/me", read_path=path))

    def test_bad_entries_are_refused(self):
        for bad in (
            "x",
            entry(account="nobody"),
            {"path": "/api/me", "account": "alice"},
            {"path": "/api/me", "account": "alice", "fields": ["role"]},
            entry(fields={"role": "REPLACE-WITH-A-VALUE"}),
            entry(feilds={}),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                make_roe(bad)
        with self.assertRaises(ValueError):
            make_roe(mass_assignment={"path": "/api/me"})


class TestPlanAndLive(_Case):
    def test_only_approved_writes_run(self):
        roe = make_roe(entry(fields={"role": "admin", "is_admin": True}))
        rows = [t for t in build_plan(ROOT, roe, False) if t.vuln_class == "mass"]
        self.assertEqual([t.param for t in rows], ["role", "is_admin"])
        self.assertTrue(all("CHANGES DATA" in t.impact for t in rows))
        result = self.scan(roe, approved={rows[1].id})
        self.assertEqual([c.field for c in result.mass_cells], ["is_admin"])
        self.assertEqual(result.not_selected, [rows[0].id])
        self.assertEqual({k for _, b in self.app.writes for k in b}, {"is_admin"})

    def test_plan_offers_nothing_without_the_opt_in(self):
        plan = build_plan(ROOT, make_roe(entry(), destructive=False), False)
        self.assertTrue(any(t.vuln_class == "mass" for t in plan))
        self.assertFalse([i for i in selectable_ids(plan) if i.startswith("mass:")])

    def test_live_view_and_ids(self):
        from paratz.massassign import mass_plan

        roe = make_roe(entry())
        (probe,) = mass_plan(ROOT, roe, roe.accounts).probes
        self.assertEqual(mass_test_id(probe), f"mass:role:alice@{BASE}/api/users/1")
        self.scan(roe)
        live = live_summary([json.loads(x) for x in self.audit.read_text().splitlines()])
        stage = next(s for s in live["stages"] if s["name"] == "mass")
        self.assertEqual((stage["planned"], stage["tested"]), (1, 1))
        self.assertEqual([p["stage"] for p in live["proven"]], ["mass"])


if __name__ == "__main__":
    unittest.main()
