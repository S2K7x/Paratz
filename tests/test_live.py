"""The Live run view (web/live.py) and stopping a scan (Coordinator ``stop``)."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path

from fixtures.vulnerable_app import make_app

from paratz.coordinator import Coordinator
from paratz.http import InProcessHttpClient
from paratz.roe import TEMPLATE as ROE_TEMPLATE
from paratz.roe import RulesOfEngagement
from paratz.web.live import live_summary
from paratz.web.runs import _audit_events, dashboard_summary, runs_in_directory

TARGET = "http://localhost/item?id=1"


def roe(**overrides) -> RulesOfEngagement:
    data = json.loads(json.dumps(ROE_TEMPLATE))
    data.pop("accounts")
    data.update({"authorized_by": "test-suite", **overrides})
    data["scope"] = {"allowed_hosts": ["localhost"]}
    return RulesOfEngagement.from_dict(data)


class _Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def scan(self, stop=None, **roe_overrides):
        c = Coordinator(
            roe=roe(**roe_overrides),
            audit_path=self.dir / "audit.jsonl",
            http=InProcessHttpClient(make_app()),
            stop=stop,
        )
        return c.scan(TARGET)


class TestLiveFromARealScan(_Tmp):
    def test_summary_of_a_finished_scan(self):
        self.scan()
        live = live_summary(_audit_events(self.dir / "audit.jsonl"))
        self.assertEqual(live["phase"], "done")
        self.assertEqual(live["target"], TARGET)
        stages = {s["name"]: s for s in live["stages"]}
        self.assertEqual((stages["sqli"]["planned"], stages["sqli"]["tested"]), (1, 1))
        self.assertEqual(stages["idor"]["planned"], 0)  # no accounts in the RoE
        self.assertEqual(stages["xss"]["planned"], 1)
        self.assertEqual(live["proven_total"], 1)
        self.assertEqual(live["proven"][0]["stage"], "sqli")
        self.assertEqual(live["proven"][0]["param"], "id")
        self.assertEqual(live["workers_total"], 2)
        self.assertTrue(all(w["state"] != "running" for w in live["workers"]))
        self.assertEqual(live["workers"][0]["n"], 2)  # newest first

    def test_impact_off_skips_every_worker(self):
        self.scan(impact_level="off")
        live = live_summary(_audit_events(self.dir / "audit.jsonl"))
        self.assertEqual(live["proven_total"], 0)
        self.assertEqual({w["state"] for w in live["workers"]}, {"skipped"})
        sqli = live["stages"][0]
        self.assertEqual((sqli["tested"], sqli["skipped"]), (1, 1))


class TestStop(_Tmp):
    def test_stop_before_any_worker(self):
        stop = threading.Event()
        stop.set()
        result = self.scan(stop=stop)
        self.assertTrue(result.stopped)
        self.assertEqual(result.findings, [])
        self.assertIn("stopped by the user", result.errors[0])
        events = _audit_events(self.dir / "audit.jsonl")
        kinds = [e["event"] for e in events]
        self.assertEqual(kinds.count("run_stopped"), 1)
        self.assertNotIn("worker_spawn", kinds)
        self.assertTrue(events[-1]["stopped"])
        (run,) = runs_in_directory(self.dir)
        self.assertEqual(run.status, "stopped")
        self.assertEqual(run.points_tested, 0)
        self.assertEqual(live_summary(events)["phase"], "stopped")
        self.assertEqual(dashboard_summary([run])["scans"], 1)

    def test_not_stopping_changes_nothing(self):
        result = self.scan(stop=threading.Event())
        self.assertFalse(result.stopped)
        self.assertEqual(result.errors, [])
        (run,) = runs_in_directory(self.dir)
        self.assertEqual(run.status, "complete")


def ev(event, **fields):
    return {"ts": 0, "event": event, **fields}


class TestConsensusVerdicts(unittest.TestCase):
    def events(self, confirmations, end=False):
        out = [
            ev("run_start", target=TARGET, consensus_runs=3),
            ev("stage", name="sqli", planned=1),
        ]
        for ok in confirmations:
            out += [
                ev(
                    "worker_spawn",
                    objective="prove or refute SQL injection",
                    url=TARGET,
                    param="id",
                ),
                ev("validate", vuln_class="sql_injection", url=TARGET, param="id", confirmed=ok),
                ev("worker_done", url=TARGET, param="id", findings=0),
            ]
        if end:
            out.append(ev("run_end", findings=0, errors=0))
        return out

    def test_majority_proves(self):
        live = live_summary(self.events([True, False, True], end=True))
        self.assertEqual(live["proven_total"], 1)
        self.assertEqual((live["proven"][0]["confirmed"], live["proven"][0]["runs"]), (2, 3))
        self.assertEqual(live["stages"][0]["tested"], 1)  # one point, three runs

    def test_still_checking_while_a_majority_is_possible(self):
        live = live_summary(self.events([True]))
        self.assertEqual(live["proven_total"], 0)
        self.assertEqual(len(live["checking"]), 1)
        self.assertEqual(live["workers"][0]["state"], "done")

    def test_dropped_once_the_majority_is_out_of_reach(self):
        live = live_summary(self.events([True, False, False], end=True))
        self.assertEqual(live["dropped_total"], 1)
        self.assertEqual(live["dropped"][0]["reason"], "not reproduced by a majority of runs")
        live = live_summary(self.events([False, False]))
        self.assertEqual(live["dropped"][0]["reason"], "not confirmed")

    def test_running_worker_and_latest_run_only(self):
        old = [ev("run_start", target="http://old/"), ev("run_end")]
        live = live_summary(
            [
                *old,
                ev("run_start", target=TARGET),
                ev("stage", name="sqli", planned=2),
                ev("worker_spawn", objective="x", url=TARGET, param="id"),
            ]
        )
        self.assertEqual(live["target"], TARGET)
        self.assertEqual(live["phase"], "sqli")
        self.assertEqual(live["workers"][0]["state"], "running")
        self.assertEqual(live["workers"][0]["stage"], "sqli")
        self.assertIsNone(live["stages"][1]["planned"])

    def test_garbage_is_ignored(self):
        live = live_summary([{"event": "worker_done"}, {"event": "stage", "name": "nope"}, {}])
        self.assertEqual(live["workers_total"], 0)


if __name__ == "__main__":
    unittest.main()
