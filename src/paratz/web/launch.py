"""Launching a scan from the web UI (``paratz serve``).

The browser never gets more power than the CLI: a launch goes through the same
rules of engagement and the same ``Coordinator`` (``scanning.run_scan``), and
adds these limits on top:

- the RoE is read from the project's ``paratz.roe.json`` and is never edited
  here, so authorization stays a deliberate act in a file;
- the target is checked against the RoE scope *before* anything starts;
- the user reviews the test plan (``plan.py``) and only approved tests run;
  an optional read-only discovery crawl (GET only, scope-checked) adds the
  inputs it finds to that plan, and the scan reuses that reviewed crawl;
- the impact level can only be lowered from the RoE's level, never raised;
- one scan at a time, which the UI can stop (between two workers); each launch writes into a new folder under the runs
  directory (an existing folder is never reused or overwritten);
- the HTTP layer (``server.py``) only accepts a launch from this machine, with
  a per-server secret token, a JSON body, and a matching ``Origin``.
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .. import onboarding
from ..audit import AuditLog
from ..browser import build_browser
from ..discovery import CrawlResult
from ..http import UrllibHttpClient
from ..llm import build_provider
from ..plan import DiscoveryRefused, build_plan, discover_for_plan, selectable_ids
from ..roe import ImpactLevel, RulesOfEngagement
from .live import live_summary
from .runs import _audit_events, runs_in_directory

IMPACT_ORDER = [ImpactLevel.OFF, ImpactLevel.MODERATE, ImpactLevel.DEEP]
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAX_TARGET_LEN = 2048
MAX_PLAN_IDS = 5000  # an imported API specification can add hundreds of rows
RECENT_EVENTS = 6
# Plan-time discovery crawls are audited here, in the runs directory (a file,
# not a run folder, so the dashboard does not list it as a scan).
PLAN_DISCOVERY_AUDIT = "plan-discovery.audit.jsonl"
# A reviewed crawl is reused by a launch only while it is this fresh.
DISCOVERY_TTL_SECONDS = 30 * 60


class LaunchError(Exception):
    """A launch that must not start; ``status`` is the HTTP status to answer."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def load_roe(project: Path) -> tuple[RulesOfEngagement | None, str, str]:
    """(roe or None, state, message) for the project's rules of engagement."""
    state, message = onboarding.roe_state(project)
    if state != "ok":
        return None, state, message
    return RulesOfEngagement.load(project / onboarding.ROE_FILE), state, message


def suggest_name(target: str, now: float | None = None) -> str:
    try:
        host = (urlsplit(target).hostname or "scan").lower()
    except ValueError:
        host = "scan"
    slug = re.sub(r"[^a-z0-9]+", "-", host).strip("-")[:40] or "scan"
    if ":" in host:  # IPv6: "::1" would otherwise become just "1"
        slug = f"ipv6-{slug}"
    return f"{slug}-{time.strftime('%Y%m%d-%H%M%S', time.localtime(now))}"


def _browser_available() -> bool:
    import importlib.util

    return importlib.util.find_spec("playwright") is not None


def preview(project: Path, target: str | None) -> dict[str, Any]:
    """What a launch would use: the parsed RoE, the scope decision, the models."""
    roe, state, message = load_roe(project)
    source, models = onboarding.configured_models(project, _env())
    out: dict[str, Any] = {
        "roe": {"state": state, "message": message, "file": str(project / onboarding.ROE_FILE)},
        "target": None,
        "models": {"source": source, "configured": models},
        "browser_available": _browser_available(),
        "impact_levels": [level.value for level in IMPACT_ORDER],
    }
    if roe is not None:
        out["roe"].update(
            authorized_by=roe.authorized_by,
            allowed_hosts=roe.scope.allowed_hosts,
            denied_hosts=roe.scope.denied_hosts,
            allowed_cidrs=roe.scope.allowed_cidrs,
            denied_paths=roe.scope.denied_paths,
            impact_level=roe.impact_level.value,
            allow_destructive=roe.allow_destructive,
            max_requests_per_second=roe.max_requests_per_second,
            consensus_runs=roe.consensus_runs,
            accounts=[a.name for a in roe.accounts],
        )
    if target:
        target = target.strip()
        if len(target) > MAX_TARGET_LEN:
            out["target"] = {
                "allowed": False,
                "reason": f"the target URL is too long (max {MAX_TARGET_LEN} characters)",
            }
            out["suggested_name"] = suggest_name(target[:MAX_TARGET_LEN])
            return out
        if roe is None:
            out["target"] = {"allowed": False, "reason": "no valid rules of engagement yet"}
        else:
            decision = roe.scope.authorize(target)
            out["target"] = {"allowed": decision.allowed, "reason": decision.reason}
        out["suggested_name"] = suggest_name(target)
    return out


def plan_for(
    project: Path,
    target: str | None,
    impact_level: str | None,
    browser: bool,
    manager: ScanManager | None = None,
) -> dict[str, Any]:
    """The test plan a launch with these settings would run, for review.

    With a ``manager`` holding a fresh discovery crawl for the same settings,
    the plan also lists the inputs that crawl found.
    """
    roe, state, message = load_roe(project)
    out: dict[str, Any] = {"ready": False, "message": "", "items": [], "target": target}
    if roe is None:
        out["message"] = f"rules of engagement are not ready ({state}): {message}"
        return out
    if not target:
        out["message"] = "enter a target on the New scan screen first"
        return out
    target = target.strip()
    if len(target) > MAX_TARGET_LEN:
        out["message"] = f"the target URL is too long (max {MAX_TARGET_LEN} characters)"
        return out
    decision = roe.scope.authorize(target)
    if not decision.allowed:
        out["message"] = f"refused: {decision.reason}"
        return out
    try:
        roe = ScanManager._impact(roe, impact_level)
    except LaunchError as exc:
        out["message"] = exc.message
        return out
    discovery = manager.reviewed_discovery(target, roe, browser) if manager else None
    items = build_plan(target, roe, browser and _browser_available(), discovery)
    out.update(
        ready=True,
        target=target,
        items=[t.to_dict() for t in items],
        discovered=discovery is not None,
        discovery={
            "pages": len(discovery.pages),
            "forms": len(discovery.forms),
            "rendered_pages": len(discovery.rendered_pages),
            "spec_points": discovery.spec_points,
            "source_points": discovery.source_points,
        }
        if discovery is not None
        else None,
        can_discover=roe.impact_level.allows_exploitation,
        impact_level=roe.impact_level.value,
        max_requests_per_second=roe.max_requests_per_second,
        consensus_runs=roe.consensus_runs,
    )
    return out


def _env() -> dict[str, str]:
    import os

    return dict(os.environ)


@dataclass
class ScanJob:
    target: str
    name: str
    out_dir: str
    impact_level: str
    started: float
    state: str = "running"  # running | done | stopped | failed
    ended: float | None = None
    error: str | None = None
    proven: int = 0
    errors: int = 0
    authorized: bool = True
    run_id: str | None = None
    stopping: bool = False
    exploitation: bool = True
    not_selected: int = 0
    recent: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ScanManager:
    """Runs at most one scan at a time, in a background thread."""

    def __init__(self, project: Path, runs_root: Path):
        self.project = project
        self.runs_root = runs_root
        self._lock = threading.Lock()
        self._job: ScanJob | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        # Test seams: build the HttpClient (inside the scan thread) and the
        # BrowserProbe instead of the real ones.
        self.http_factory = None
        self.browser_probe = None
        # The latest plan-time discovery crawl: (key, finished_at, result).
        self._discovery: tuple[tuple, float, CrawlResult] | None = None

    # ---- plan-time discovery ---------------------------------------------
    def _discovery_key(self, target: str, roe: RulesOfEngagement, browser: bool) -> tuple:
        # Any change to the RoE file, the target, the impact level or the
        # browser choice invalidates a reviewed crawl.
        try:
            digest = hashlib.sha256((self.project / onboarding.ROE_FILE).read_bytes()).hexdigest()
        except OSError:
            digest = ""
        return (target, roe.impact_level.value, bool(browser), digest)

    def reviewed_discovery(
        self, target: str, roe: RulesOfEngagement, browser: bool
    ) -> CrawlResult | None:
        """The fresh discovery crawl for exactly these settings, if any."""
        held = self._discovery
        if held is None or not roe.impact_level.allows_exploitation:
            return None
        key, finished, crawl = held
        if key != self._discovery_key(target, roe, browser):
            return None
        if time.time() - finished > DISCOVERY_TTL_SECONDS:
            return None
        return crawl

    def discover(self, body: dict[str, Any]) -> dict[str, Any]:
        """Run the read-only discovery crawl for a plan; return the new plan.

        Same gates as a launch (valid RoE, in-scope target, acknowledged
        authorization, impact level not above the RoE's) plus: not while a
        scan is running, and never at impact ``off``. The crawl sends GET
        requests only and is written to the runs directory's
        ``plan-discovery.audit.jsonl``.
        """
        target = body.get("target")
        if not isinstance(target, str) or not target.strip():
            raise LaunchError(400, "a target URL is required")
        target = target.strip()
        if len(target) > MAX_TARGET_LEN:
            raise LaunchError(400, "the target URL is too long")
        if body.get("acknowledged") is not True:
            raise LaunchError(400, "confirm that you are authorized to test this target")
        roe, state, message = load_roe(self.project)
        if roe is None:
            raise LaunchError(409, f"rules of engagement are not ready ({state}): {message}")
        roe = self._impact(roe, body.get("impact_level"))
        use_browser = body.get("browser", True) is not False
        if self._job is not None and self._job.state == "running":
            raise LaunchError(409, "a scan is running; discover inputs after it finishes")

        http = (
            self.http_factory()
            if self.http_factory
            else UrllibHttpClient(
                max_requests_per_second=roe.max_requests_per_second,
                scope_check=roe.scope.is_authorized,
            )
        )
        built = None
        browser = self.browser_probe if use_browser else None
        if browser is None and use_browser and _browser_available():
            built = browser = build_browser(enabled=True)
        try:
            self.runs_root.mkdir(parents=True, exist_ok=True)
            crawl = discover_for_plan(
                target, roe, http, AuditLog(self.runs_root / PLAN_DISCOVERY_AUDIT), browser
            )
        except DiscoveryRefused as exc:
            raise LaunchError(422, str(exc)) from None
        finally:
            if built is not None and hasattr(built, "close"):
                built.close()
        self._discovery = (self._discovery_key(target, roe, use_browser), time.time(), crawl)
        return plan_for(self.project, target, body.get("impact_level"), use_browser, manager=self)

    # ---- validation -----------------------------------------------------
    def _out_dir(self, name: str) -> Path:
        if not NAME_RE.match(name) or ".." in name:
            raise LaunchError(400, "the scan name may only use letters, digits, '.', '_' and '-'")
        root = self.runs_root.resolve()
        candidate = root / name
        suffix = 2
        while candidate.exists():
            candidate = root / f"{name}-{suffix}"
            suffix += 1
        if candidate.resolve().parent != root:
            raise LaunchError(400, "the scan folder must be directly inside the runs directory")
        return candidate

    @staticmethod
    def _impact(roe: RulesOfEngagement, requested: str | None) -> RulesOfEngagement:
        if not requested:
            return roe
        try:
            level = ImpactLevel(requested)
        except ValueError:
            raise LaunchError(400, f"unknown impact level {requested!r}") from None
        if IMPACT_ORDER.index(level) > IMPACT_ORDER.index(roe.impact_level):
            raise LaunchError(
                400,
                f"impact level {level.value!r} is above what your rules of engagement "
                f"allow ({roe.impact_level.value!r}); raise it in {onboarding.ROE_FILE} if authorized",
            )
        return replace(roe, impact_level=level)

    def _approved(
        self,
        target: str,
        roe: RulesOfEngagement,
        browser: bool,
        plan: Any,
        discovery: CrawlResult | None = None,
    ):
        """The approved test ids, checked against the plan these settings give.

        No ``plan`` in the request means every test (API clients, as the CLI).
        """
        if plan is None:
            return None
        if not isinstance(plan, list) or len(plan) > MAX_PLAN_IDS:
            raise LaunchError(400, "plan must be a list of test ids")
        allowed = set(
            selectable_ids(build_plan(target, roe, browser and _browser_available(), discovery))
        )
        chosen = set()
        for tid in plan:
            if not isinstance(tid, str) or tid not in allowed:
                raise LaunchError(400, f"unknown or unavailable test in the plan: {tid!r}")
            chosen.add(tid)
        if allowed and not chosen:
            raise LaunchError(400, "select at least one test in the plan")
        return chosen

    # ---- launch ---------------------------------------------------------
    def start(self, body: dict[str, Any]) -> ScanJob:
        target = body.get("target")
        if not isinstance(target, str) or not target.strip():
            raise LaunchError(400, "a target URL is required")
        target = target.strip()
        if len(target) > MAX_TARGET_LEN:
            raise LaunchError(400, "the target URL is too long")
        if body.get("acknowledged") is not True:
            raise LaunchError(400, "confirm that you are authorized to test this target")

        roe, state, message = load_roe(self.project)
        if roe is None:
            raise LaunchError(409, f"rules of engagement are not ready ({state}): {message}")
        decision = roe.scope.authorize(target)
        if not decision.allowed:
            raise LaunchError(422, f"refused: {decision.reason}")
        roe = self._impact(roe, body.get("impact_level"))

        name = body.get("name") or suggest_name(target)
        if not isinstance(name, str):
            raise LaunchError(400, "the scan name must be text")
        use_browser = body.get("browser", True) is not False
        # A reviewed discovery crawl is only used with a reviewed plan.
        discovery = (
            self.reviewed_discovery(target, roe, use_browser)
            if body.get("plan") is not None
            else None
        )
        approved = self._approved(target, roe, use_browser, body.get("plan"), discovery)

        models_file = self.project / onboarding.MODELS_FILE
        try:
            provider = build_provider(models_path=models_file if models_file.exists() else None)
        except (FileNotFoundError, ValueError) as exc:
            raise LaunchError(409, f"invalid models config: {exc}") from None

        with self._lock:
            if self._job is not None and self._job.state == "running":
                raise LaunchError(409, "a scan is already running; wait for it to finish")
            out_dir = self._out_dir(name)
            job = ScanJob(
                target=target,
                name=out_dir.name,
                out_dir=str(out_dir),
                impact_level=roe.impact_level.value,
                started=time.time(),
            )
            self._job = job
            self._stop = threading.Event()
            self._thread = threading.Thread(
                target=self._run,
                args=(job, roe, out_dir, provider, use_browser, self._stop, approved, discovery),
                name=f"paratz-scan-{job.name}",
                daemon=True,
            )
            self._thread.start()
        return job

    def _run(
        self,
        job: ScanJob,
        roe,
        out_dir: Path,
        provider,
        use_browser: bool,
        stop,
        approved=None,
        discovery=None,
    ) -> None:
        from ..scanning import run_scan

        try:
            browser = self.browser_probe or build_browser(
                enabled=use_browser and _browser_available()
            )
            result = run_scan(
                job.target,
                roe,
                out_dir,
                provider,
                browser,
                http=self.http_factory() if self.http_factory else None,
                stop=stop,
                approved=approved,
                discovery=discovery,
            )
            job.authorized = result.authorized
            job.proven = sum(1 for f in result.findings if f.is_reportable)
            job.errors = len(result.errors)
            job.exploitation = result.exploitation
            job.not_selected = len(result.not_selected)
            job.state = "stopped" if result.stopped else "done"
        except Exception as exc:  # noqa: BLE001 (report any failure to the UI)
            job.state = "failed"
            job.error = f"{type(exc).__name__}: {exc}"
        finally:
            job.ended = time.time()
            runs = runs_in_directory(out_dir) if out_dir.exists() else []
            job.run_id = runs[-1].id if runs else None

    def running_dir(self) -> Path | None:
        """Output folder of the scan in progress, if any."""
        job = self._job
        return Path(job.out_dir).resolve() if job and job.state == "running" else None

    def stop(self) -> ScanJob:
        """Ask the running scan to stop after the worker in progress."""
        with self._lock:
            job = self._job
            if job is None or job.state != "running":
                raise LaunchError(409, "no scan is running")
            job.stopping = True
            self._stop.set()
        return job

    # ---- status ---------------------------------------------------------
    def status(self) -> dict[str, Any]:
        job = self._job
        if job is None:
            return {"state": "idle"}
        data = job.to_dict()
        events = _audit_events(Path(job.out_dir) / "audit.jsonl")
        data["events"] = len(events)
        data["recent"] = [
            {
                k: e[k]
                for k in ("event", "objective", "stage", "url", "param", "vuln_class", "confirmed")
                if k in e
            }
            for e in events[-RECENT_EVENTS:]
        ]
        data["live"] = live_summary(events)
        return data

    def wait(self, timeout: float | None = None) -> None:
        """Block until the current scan ends (tests and shutdown)."""
        thread = self._thread
        if thread is not None:
            thread.join(timeout)
