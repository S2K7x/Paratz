"""The test plan: what a scan *would* test, before anything is sent.

The web UI's "Threat model" screen shows this plan so the user can review it,
untick tests, and approve. The approved test ids are then handed to the
``Coordinator``, which runs only those (``approved=``) and records the choice
in the audit log. Without a plan (``paratz scan``), every test runs as before.

The plan is computed from exactly what the coordinator uses — the query
parameters of the target URL and the accounts in the rules of engagement — so
it never promises a test the scan would not run, and never hides one it would.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from .coordinator import idor_probes, injection_points, test_id
from .roe import RulesOfEngagement

__all__ = ["CLASSES", "PlannedTest", "build_plan", "selectable_ids", "test_id"]

CLASSES = {
    "sqli": {
        "label": "SQL injection",
        "validator": "boolean differential: an always-true and an always-false "
        "condition must change the response, reproducibly",
        "impact": "read-only requests",
    },
    "idor": {
        "label": "Access control / IDOR",
        "validator": "the attacker account reads an object the victim owns, "
        "compared with the attacker's own object",
        "impact": "read-only requests",
    },
    "xss": {
        "label": "Reflected XSS",
        "validator": "the payload must execute in a headless browser",
        "impact": "non-destructive",
    },
}


@dataclass
class PlannedTest:
    id: str | None  # None for an informative row that cannot be selected
    vuln_class: str
    label: str
    url: str
    param: str | None
    why: str
    validator: str
    impact: str
    available: bool = True
    note: str | None = None
    attacker: str | None = None
    victim: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_plan(target: str, roe: RulesOfEngagement, browser_available: bool) -> list[PlannedTest]:
    """Every test the coordinator would run against ``target``, in run order."""
    points = injection_points(target)
    exploit = roe.impact_level.allows_exploitation
    off_note = None if exploit else "impact level off: the point is listed, no attack is sent"
    plan: list[PlannedTest] = []

    def item(cls: str, **fields: Any) -> PlannedTest:
        info = CLASSES[cls]
        return PlannedTest(
            vuln_class=cls,
            label=info["label"],
            validator=info["validator"],
            impact=info["impact"],
            **fields,
        )

    for p in points:
        plan.append(
            item(
                "sqli",
                id=test_id("sqli", p.param),
                url=p.url,
                param=p.param,
                why=f"Query parameter '{p.param}' of the target URL; if it reaches a SQL "
                "query, true and false conditions answer differently.",
                note=off_note,
            )
        )

    if len(roe.accounts) < 2:
        plan.append(
            item(
                "idor",
                id=None,
                url=target,
                param=None,
                why="Cross-account access needs two authorized accounts, each with "
                "the object ids it owns.",
                available=False,
                note="add two accounts to paratz.roe.json to enable it",
            )
        )
    else:
        seen: set[str] = set()
        for probe in idor_probes(target, roe.accounts):
            tid = test_id("idor", probe.param, probe.attacker.name, probe.victim.name)
            if tid in seen:
                continue
            seen.add(tid)
            plan.append(
                item(
                    "idor",
                    id=tid,
                    url=probe.url,
                    param=probe.param,
                    attacker=probe.attacker.name,
                    victim=probe.victim.name,
                    why=f"'{probe.param}' may reference an object: account "
                    f"'{probe.attacker.name}' tries to read objects owned by "
                    f"'{probe.victim.name}' (ids from your rules of engagement).",
                    note=off_note,
                )
            )

    for p in points:
        plan.append(
            item(
                "xss",
                id=test_id("xss", p.param),
                url=p.url,
                param=p.param,
                why=f"Query parameter '{p.param}' may be echoed into the page.",
                available=browser_available,
                note=off_note
                if browser_available
                else "needs a browser to be proven (pip install 'paratz[browser]')",
            )
        )
    return plan


def selectable_ids(plan: list[PlannedTest]) -> list[str]:
    return [t.id for t in plan if t.available and t.id is not None]
