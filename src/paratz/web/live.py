"""The "Live run" view: what a scan is doing, derived from its audit log.

Everything here is computed from ``audit.jsonl`` alone — the same append-only
record a reviewer reads after the fact — so the live view can never show
something the audit log does not back up:

- ``stage`` events give how many points each class will test (coverage);
- ``worker_spawn`` / ``worker_done`` / ``worker_skip`` / ``worker_error`` give
  the short-lived workers and their outcome;
- ``validate`` events give each proof attempt; with consensus, a point is
  *proven* once a strict majority of its runs confirmed it, exactly like
  ``consensus.run_with_consensus`` decides.
"""

from __future__ import annotations

from typing import Any

STAGES = [
    ("sqli", "SQLi"),
    ("idor", "IDOR"),
    ("access", "Roles"),
    ("graphql", "GraphQL"),
    ("xss", "XSS"),
    ("mass", "Mass assignment"),
]
VULN_STAGE = {
    "sql_injection": "sqli",
    "idor": "idor",
    "access": "access",
    "graphql": "graphql",
    "reflected_xss": "xss",
    "mass_assignment": "mass",
}
OBJECTIVE_STAGE = {
    "SQL injection": "sqli",
    "IDOR": "idor",
    "privilege escalation": "access",
    "GraphQL": "graphql",
    "XSS": "xss",
    "mass assignment": "mass",
}
MAX_WORKERS = 8
MAX_LISTED = 50


def _key(e: dict[str, Any]) -> tuple:
    return (e.get("url"), e.get("param"), e.get("attacker"), e.get("victim"))


def _int(value: Any, default: int = 0) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def _stage_of_objective(objective: Any) -> str | None:
    for word, stage in OBJECTIVE_STAGE.items():
        if isinstance(objective, str) and word in objective:
            return stage
    return None


def live_summary(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize the latest run in ``events`` for the Live run screen."""
    # Only the latest run of the file (a launch always uses a new folder, but
    # be safe with CLI folders reused by hand).
    start = 0
    for i, e in enumerate(events):
        if e.get("event") == "run_start":
            start = i
    events = events[start:]

    out: dict[str, Any] = {
        "phase": "starting",
        "target": None,
        "impact_level": None,
        "consensus_runs": 1,
        "map": None,
        "stopped": False,
        "refused": None,
        "merged": 0,
        "plan_approved": False,
    }
    stages: dict[str, dict[str, Any]] = {
        name: {
            "name": name,
            "label": label,
            "planned": None,
            "tested": set(),
            "skipped": 0,
            "errors": 0,
        }
        for name, label in STAGES
    }
    workers: list[dict[str, Any]] = []
    validations: dict[tuple, dict[str, Any]] = {}
    current_stage: str | None = None

    def running_worker() -> dict[str, Any] | None:
        if workers and workers[-1]["state"] == "running":
            return workers[-1]
        return None

    for e in events:
        kind = e.get("event")
        if kind == "run_start":
            out["target"] = e.get("target")
            out["impact_level"] = e.get("impact_level")
            out["consensus_runs"] = max(1, _int(e.get("consensus_runs"), 1))
        elif kind == "map":
            out["map"] = {
                "in_scope": _int(e.get("in_scope")),
                "out_of_scope": _int(e.get("out_of_scope")),
            }
            out["phase"] = "mapping"
        elif kind == "stage" and e.get("name") in stages:
            current_stage = e["name"]
            stages[current_stage]["planned"] = _int(e.get("planned"))
            out["phase"] = current_stage
        elif kind == "worker_spawn":
            stage = _stage_of_objective(e.get("objective")) or current_stage
            workers.append(
                {
                    "n": len(workers) + 1,
                    "stage": stage,
                    "url": e.get("url"),
                    "param": e.get("param"),
                    "attacker": e.get("attacker"),
                    "victim": e.get("victim"),
                    "state": "running",
                    "findings": 0,
                    "confirmed": None,
                }
            )
        elif kind in ("worker_done", "worker_skip", "worker_error"):
            w = running_worker()
            if w is None:
                continue
            w["state"] = {"worker_done": "done", "worker_skip": "skipped"}.get(kind, "error")
            w["findings"] = _int(e.get("findings"))
            if kind == "worker_error":
                w["error"] = str(e.get("error", ""))[:200]
            if w["stage"] in stages:
                s = stages[w["stage"]]
                s["tested"].add(_key(w))
                if kind == "worker_skip":
                    s["skipped"] += 1
                elif kind == "worker_error":
                    s["errors"] += 1
        elif kind == "validate":
            stage = VULN_STAGE.get(str(e.get("vuln_class")))
            key = (stage, *_key(e))
            v = validations.setdefault(
                key,
                {
                    "stage": stage,
                    "url": e.get("url"),
                    "param": e.get("param"),
                    "attacker": e.get("attacker"),
                    "victim": e.get("victim"),
                    "confirmed": 0,
                    "runs": 0,
                    "technique": None,
                },
            )
            v["runs"] += 1
            if e.get("confirmed") is True:
                v["confirmed"] += 1
                v["technique"] = e.get("technique") or v["technique"]
            w = running_worker()
            if w is not None:
                w["confirmed"] = e.get("confirmed") is True
        elif kind == "plan_approved":
            out["plan_approved"] = True
        elif kind == "dedup":
            out["merged"] = max(0, _int(e.get("raw")) - _int(e.get("deduped")))
        elif kind == "run_stopped":
            out["stopped"] = True
        elif kind == "run_refused":
            out["phase"] = "refused"
            out["refused"] = e.get("reason")
        elif kind == "run_end":
            out["phase"] = "stopped" if e.get("stopped") else "done"

    quorum = out["consensus_runs"]
    proven, checking, dropped = [], [], []
    for v in validations.values():
        if v["confirmed"] * 2 > quorum:
            proven.append(v)
        elif out["phase"] not in ("done", "stopped") and (
            (v["confirmed"] + max(0, quorum - v["runs"])) * 2 > quorum
        ):
            checking.append(v)
        else:
            v["reason"] = (
                "not reproduced by a majority of runs" if v["confirmed"] else "not confirmed"
            )
            dropped.append(v)

    out["stages"] = [
        {**s, "tested": len(s["tested"])} for s in (stages[name] for name, _ in STAGES)
    ]
    out["workers_total"] = len(workers)
    out["workers"] = workers[-MAX_WORKERS:][::-1]
    out["proven"] = proven[:MAX_LISTED]
    out["proven_total"] = len(proven)
    out["checking"] = checking[:MAX_LISTED]
    out["dropped"] = dropped[-MAX_LISTED:][::-1]
    out["dropped_total"] = len(dropped)
    return out
