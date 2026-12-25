"""Onboarding: the first run, and guidance that grows with the user.

Shared by the CLI (``paratz setup``, ``paratz doctor``, the one-line tips after
commands) and the web UI (the getting-started checklist and contextual tips).

Principles (from common developer-tool onboarding practice):

- **Time to first value**: one guided command (``paratz setup``) gets a new user
  from install to a scan-ready project; it is safe to re-run and never
  overwrites a file.
- **Derived, not stored, progress**: checklist steps are computed from what is
  on disk (rules of engagement, models config, scan outputs), so they are always
  true, survive reinstalls, and need no account.
- **Progressive disclosure**: advanced advice (CI gate, per-scan output dirs,
  a hosted "head" model) appears only once it becomes relevant.
- **Fits the machine**: the model suggested is sized to this host
  (``llm.sizing``), never larger.
- **Quiet**: CLI tips go to stderr, only on a terminal, each shown at most
  twice; ``PARATZ_NO_TIPS=1`` turns them off.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .hostinfo import HostProfile, OllamaStatus
from .llm.sizing import Recommendation, fit_warning, is_local_model

ROE_FILE = "paratz.roe.json"
MODELS_FILE = "paratz.models.json"
DEFAULT_RUNS_DIR = "paratz-out"
TIP_MAX_SHOWS = 2
_MODEL_ENV = (
    "PARATZ_MODEL",
    "PARATZ_COORDINATOR_MODEL",
    "PARATZ_WORKER_MODEL",
    "PARATZ_CODE_MODEL",
)


@dataclass
class Step:
    id: str
    title: str
    done: bool
    detail: str
    command: str | None = None
    optional: bool = False


@dataclass
class Tip:
    id: str
    level: str  # "info" | "warn"
    text: str
    command: str | None = None


# ---- project state ----------------------------------------------------------
def roe_state(project: Path) -> tuple[str, str]:
    """("missing" | "template" | "invalid" | "ok", message) for the project RoE."""
    from .roe import RulesOfEngagement

    path = project / ROE_FILE
    if not path.exists():
        return "missing", f"no {ROE_FILE} in {project}"
    try:
        roe = RulesOfEngagement.load(path)
    except (OSError, ValueError) as exc:
        if "placeholder" in str(exc):
            return "template", str(exc)
        return "invalid", str(exc)
    hosts = ", ".join(roe.scope.allowed_hosts) or "nothing"
    return "ok", f"authorized by {roe.authorized_by}; in scope: {hosts}"


def configured_models(project: Path, env: dict[str, str]) -> tuple[str, list[str]]:
    """Where the model routing comes from, and the models it names."""
    path = project / MODELS_FILE
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return "file", []
        specs = [data.get("default")] if isinstance(data, dict) else []
        roles = data.get("roles") if isinstance(data, dict) else None
        if isinstance(roles, dict):
            specs += [v for k, v in roles.items() if not str(k).startswith("_")]
        models = []
        for spec in specs:
            model = spec.get("model") if isinstance(spec, dict) else spec
            if isinstance(model, str) and model and model not in models:
                models.append(model)
        return "file", models
    models = [env[k] for k in _MODEL_ENV if env.get(k)]
    if models:
        return "env", list(dict.fromkeys(models))
    return "offline", []


# ---- checklist + tips -----------------------------------------------------------
def checklist(
    project: Path,
    runs: list[Any],
    env: dict[str, str] | None = None,
    recommendation: Recommendation | None = None,
) -> list[Step]:
    env = os.environ if env is None else env
    roe, roe_msg = roe_state(project)
    source, models = configured_models(project, env)
    scanned = [r for r in runs if getattr(r, "status", "") != "refused"]

    if source == "offline":
        if recommendation and recommendation.model:
            model_detail = (
                f"Optional. Running offline. This machine can run {recommendation.model} "
                f"({recommendation.label}) — {recommendation.reason}"
            )
        else:
            model_detail = "Optional. Running offline: the built-in engine needs no AI model."
    else:
        model_detail = f"Using {', '.join(models) or 'a models config'} ({source})."

    return [
        Step(
            "setup",
            "Set up Paratz on this machine",
            done=roe != "missing" or source != "offline" or bool(runs),
            detail="Checks your machine and prepares the project files.",
            command="paratz setup",
        ),
        Step(
            "roe",
            "Write your rules of engagement",
            done=roe == "ok",
            detail=(
                roe_msg
                if roe == "ok"
                else "Who authorized the test and what is in scope. Paratz refuses any target outside it."
            ),
            command="paratz init-roe" if roe == "missing" else f"edit {ROE_FILE}",
        ),
        Step(
            "model",
            "Choose an AI model",
            done=source != "offline",
            detail=model_detail,
            command="paratz init-models",
            optional=True,
        ),
        Step(
            "scan",
            "Run your first scan",
            done=bool(scanned),
            detail="Scan a target you are authorized to test. Each scan gets its own folder.",
            command=f"paratz scan --target URL --roe {ROE_FILE} --out-dir {DEFAULT_RUNS_DIR}/first",
        ),
        Step(
            "review",
            "Review the results",
            done=False,  # the UI marks this once a scan detail has been opened
            detail="Open a scan to see each proven finding and its evidence.",
            command=f"paratz serve --runs-dir {DEFAULT_RUNS_DIR}",
        ),
    ]


def tips(
    project: Path,
    runs: list[Any],
    host: HostProfile | None = None,
    ollama: OllamaStatus | None = None,
    recommendation: Recommendation | None = None,
    env: dict[str, str] | None = None,
) -> list[Tip]:
    """Advice that applies to where this user is now, most important first."""
    env = os.environ if env is None else env
    out: list[Tip] = []
    source, models = configured_models(project, env)

    if host is not None:
        for model in models:
            warning = fit_warning(model, host, ollama.models if ollama else None, env)
            if warning:
                out.append(Tip(f"too-big:{model}", "warn", warning, "paratz doctor"))
        local = [m for m in models if is_local_model(m)]
        if local and ollama is not None and not ollama.reachable:
            out.append(
                Tip(
                    "ollama-down",
                    "warn",
                    f"Your config uses a local model, but Ollama is not answering at {ollama.base_url}. Start it, or install it from ollama.com.",
                    "ollama serve",
                )
            )
        elif local and ollama is not None and ollama.reachable:
            for model in local:
                name = model.split("/", 1)[1]
                if name not in ollama.models and f"{name}:latest" not in ollama.models:
                    out.append(
                        Tip(
                            f"pull:{name}",
                            "warn",
                            f"{name} is configured but not downloaded yet.",
                            f"ollama pull {name}",
                        )
                    )

    # Runs that attacked something (a map-only run sent no attack).
    finished = [
        r
        for r in runs
        if getattr(r, "status", "") in ("complete", "partial", "incomplete", "stopped")
    ]
    if any(getattr(r, "status", "") == "map-only" for r in runs):
        out.append(
            Tip(
                "map-only",
                "info",
                "A map-only scan ran with impact level off: it listed the points and sent no attack, so its 0 findings proves nothing.",
            )
        )
    if any(getattr(r, "status", "") == "refused" for r in runs):
        out.append(
            Tip(
                "refused",
                "info",
                "A refused scan means the target was outside your rules of engagement. Nothing was sent to it. Add the host to scope.allowed_hosts only if you are authorized to test it.",
            )
        )
    if any(getattr(r, "status", "") == "incomplete" for r in runs):
        out.append(
            Tip(
                "incomplete",
                "info",
                "An incomplete scan could not test some points (often the target was unreachable). No findings on those points proves nothing; fix the cause and scan again.",
            )
        )
    if finished and not any(getattr(r, "proven", 0) for r in finished):
        out.append(
            Tip(
                "zero-is-a-result",
                "info",
                "0 proven findings is a real result: Paratz reports only what it exploited, never guesses.",
            )
        )
    if source == "offline" and recommendation and recommendation.model and finished:
        out.append(
            Tip(
                "try-a-model",
                "info",
                f"Your scans run on the offline engine. This machine can run {recommendation.model} to plan smarter attacks.",
                "paratz init-models",
            )
        )
    dirs = {getattr(r, "directory", "") for r in runs}
    if len(runs) >= 3 and len(dirs) < len(runs):
        out.append(
            Tip(
                "out-dir-per-scan",
                "info",
                "Several scans share an output folder, so only the latest keeps its findings. Give each scan its own --out-dir.",
                f"paratz scan ... --out-dir {DEFAULT_RUNS_DIR}/<name>",
            )
        )
    if len(finished) >= 3:
        out.append(
            Tip(
                "ci-gate",
                "info",
                "Run Paratz in CI with the GitHub Action (see the README), or any other CI: 'paratz scan' exits 1 when a proven finding reaches --fail-on (default: high), and findings.sarif uploads to code scanning.",
                "paratz scan ... --fail-on medium",
            )
        )
    return out


# ---- CLI tips (rate-limited) ----------------------------------------------------
def _state_path(env: dict[str, str]) -> Path:
    home = env.get("PARATZ_HOME")
    return Path(home) if home else Path.home() / ".paratz" / "state.json"


def _load_state(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def tips_enabled(env: dict[str, str] | None = None, stream: Any = None) -> bool:
    env = os.environ if env is None else env
    stream = sys.stderr if stream is None else stream
    if env.get("PARATZ_NO_TIPS") or env.get("CI"):
        return False
    isatty = getattr(stream, "isatty", None)
    return bool(isatty and isatty())


def next_cli_tip(candidates: list[Tip], env: dict[str, str] | None = None) -> Tip | None:
    """The first tip not yet shown TIP_MAX_SHOWS times; records that it was shown."""
    env = os.environ if env is None else env
    path = _state_path(env)
    state = _load_state(path)
    shown = state.get("tips_shown") if isinstance(state.get("tips_shown"), dict) else {}
    for tip in candidates:
        count = shown.get(tip.id, 0)
        if tip.level == "warn" or (isinstance(count, int) and count < TIP_MAX_SHOWS):
            shown[tip.id] = (count if isinstance(count, int) else 0) + 1
            state["tips_shown"] = shown
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(state, indent=2), encoding="utf-8")
            except OSError:
                pass  # tips are a nicety; never fail a command over them
            return tip
    return None


def as_dicts(items: list[Step] | list[Tip]) -> list[dict]:
    return [asdict(i) for i in items]
