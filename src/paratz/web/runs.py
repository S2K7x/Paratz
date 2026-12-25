"""Read past scans from disk for the local web UI.

The UI is a *viewer*: it never writes, and it reads only what ``paratz scan``
already produced. A scan output directory holds:

- ``audit.jsonl``  — append-only; one ``run_start`` per scan, then ``run_end``
  (finished) or ``run_refused`` (out of scope). Several scans into the same
  directory append several runs, so the audit log is the run history.
- ``findings.sarif`` — the proven findings of the *latest* scan in that
  directory (it is overwritten on each scan).

The runs root is the directory itself plus its immediate sub-directories, so
both ``--out-dir paratz-out`` and ``--out-dir runs/<name>`` layouts work. Every
file is parsed defensively: a corrupt line or file degrades to "unknown", it
never breaks the dashboard.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

AUDIT_FILE = "audit.jsonl"
SARIF_FILE = "findings.sarif"
REPORT_FILE = "report.md"
# Bounds so a huge or hostile file cannot exhaust memory.
MAX_AUDIT_BYTES = 20 * 1024 * 1024
MAX_SARIF_BYTES = 10 * 1024 * 1024


@dataclass
class FindingSummary:
    title: str
    rule: str
    severity: str
    target: str
    message: str
    status: str
    occurrences: int = 1


@dataclass
class RunSummary:
    id: str
    directory: str
    target: str
    # complete | partial (tests left out of the plan) | map-only (impact off)
    # | incomplete | stopped | refused | interrupted | running
    status: str
    started: float | None
    ended: float | None
    authorized_by: str = ""
    impact_level: str = ""
    model: str = ""
    proven: int = 0
    points_tested: int = 0
    errors: int = 0
    not_selected: int = 0
    reason: str = ""
    is_latest_in_directory: bool = False
    findings: list[FindingSummary] = field(default_factory=list)

    @property
    def duration(self) -> float | None:
        if self.started is None or self.ended is None:
            return None
        return max(0.0, self.ended - self.started)

    def to_dict(self, with_findings: bool = False) -> dict[str, Any]:
        data = asdict(self)
        data["duration"] = self.duration
        if not with_findings:
            data.pop("findings")
        return data


# Statuses whose findings.sarif describes the run (stopped runs keep what they proved).
FINISHED = ("complete", "partial", "map-only", "incomplete", "stopped")


def _read_bounded(path: Path, limit: int) -> str | None:
    try:
        if not path.is_file() or path.stat().st_size > limit:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _audit_events(path: Path) -> list[dict[str, Any]]:
    text = _read_bounded(path, MAX_AUDIT_BYTES)
    if text is None:
        return []
    events = []
    for line in text.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict) and isinstance(event.get("event"), str):
            events.append(event)
    return events


def _number(value: Any) -> float | None:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _count(value: Any) -> int:
    return int(value) if isinstance(value, int) and not isinstance(value, bool) else 0


def _model_name(models: Any) -> str:
    if isinstance(models, dict):
        value = models.get("coordinator") or models.get("default")
        if value is None and models:
            value = next(iter(models.values()))
        if value is None:
            return ""
        # The built-in offline engine is called "stub" internally.
        return "offline" if str(value) == "stub" else str(value)
    return ""


def _run_id(directory: Path, started: float | None, index: int) -> str:
    raw = f"{directory.resolve()}|{started}|{index}"
    return hashlib.sha256(raw.encode()).hexdigest()[:12]


def _findings_from_sarif(path: Path) -> list[FindingSummary]:
    text = _read_bounded(path, MAX_SARIF_BYTES)
    if text is None:
        return []
    try:
        data = json.loads(text)
        run = data["runs"][0]
        rules = {r.get("id"): r for r in run["tool"]["driver"].get("rules", [])}
        results = run.get("results", [])
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        return []
    findings = []
    for res in results:
        if not isinstance(res, dict):
            continue
        props = res.get("properties") or {}
        rule_id = str(res.get("ruleId", ""))
        rule = rules.get(rule_id) or {}
        try:
            # Files written before v0.6 have the URL only in the location.
            target = (
                props.get("target")
                or res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            )
        except (KeyError, IndexError, TypeError):
            target = ""
        findings.append(
            FindingSummary(
                title=str(rule.get("name") or rule_id),
                rule=rule_id,
                severity=str(props.get("severity", "")),
                target=str(target),
                message=str((res.get("message") or {}).get("text", "")),
                status=str(props.get("status", "")),
                occurrences=_count(props.get("occurrences")) or 1,
            )
        )
    return findings


def runs_in_directory(directory: Path) -> list[RunSummary]:
    """All runs recorded in one scan output directory, oldest first."""
    events = _audit_events(directory / AUDIT_FILE)
    runs: list[RunSummary] = []
    current: RunSummary | None = None
    for event in events:
        kind = event["event"]
        ts = _number(event.get("ts"))
        if kind == "run_start":
            current = RunSummary(
                id=_run_id(directory, ts, len(runs)),
                directory=str(directory),
                target=str(event.get("target", "")),
                status="interrupted",  # until a run_end / run_refused says otherwise
                started=ts,
                ended=None,
                authorized_by=str(event.get("authorized_by", "")),
                impact_level=str(event.get("impact_level", "")),
                model=_model_name(event.get("models")),
            )
            runs.append(current)
        elif current is None:
            continue
        elif kind == "run_refused":
            current.status = "refused"
            current.ended = ts
            current.reason = str(event.get("reason", ""))
            current = None
        elif kind == "run_end":
            current.ended = ts
            current.proven = _count(event.get("findings"))
            current.errors = _count(event.get("errors"))
            current.points_tested = max(
                0,
                _count(event.get("injection_points"))
                + _count(event.get("idor_probes"))
                + _count(event.get("access_probes"))
                + _count(event.get("graphql_probes"))
                + _count(event.get("xss_points"))
                + _count(event.get("mass_probes"))
                - _count(event.get("not_tested")),  # stopped before reaching them
            )
            current.not_selected = _count(event.get("not_selected"))
            if event.get("stopped"):
                current.status = "stopped"
            elif current.errors:
                current.status = "incomplete"
            elif event.get("exploitation") is False:
                current.status = "map-only"
            elif current.not_selected:
                current.status = "partial"
            else:
                current.status = "complete"
            current = None

    if runs:
        latest = runs[-1]
        latest.is_latest_in_directory = True
        # findings.sarif is rewritten by every scan, so it only describes the
        # latest run of this directory.
        if latest.status in FINISHED:
            latest.findings = _findings_from_sarif(directory / SARIF_FILE)
    return runs


def discover_runs(root: Path) -> list[RunSummary]:
    """Runs under ``root`` and its immediate sub-directories, newest first."""
    root = Path(root)
    directories = [root]
    try:
        directories += sorted(p for p in root.iterdir() if p.is_dir() and not p.is_symlink())
    except OSError:
        pass
    runs: list[RunSummary] = []
    for directory in directories:
        if (directory / AUDIT_FILE).is_file():
            runs.extend(runs_in_directory(directory))
    runs.sort(key=lambda r: r.started or 0.0, reverse=True)
    return runs


def dashboard_summary(runs: list[RunSummary]) -> dict[str, Any]:
    """The dashboard's headline numbers, computed only from real runs."""
    finished = [r for r in runs if r.status in FINISHED]
    return {
        "scans": len(runs),
        "proven": sum(r.proven for r in finished),
        "incomplete": sum(1 for r in runs if r.status == "incomplete"),
        "refused": sum(1 for r in runs if r.status == "refused"),
        "targets": len({r.target for r in runs}),
    }
