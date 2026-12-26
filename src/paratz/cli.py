"""Command-line interface.

    paratz                (welcome + what to do next)
    paratz setup          (guided first run, sized to this machine)
    paratz doctor [--json]
    paratz version
    paratz init-roe [--out paratz.roe.json]
    paratz scan --target URL --roe paratz.roe.json [--openapi FILE]
                [--source DIR] [--out-dir OUT]
    paratz retest --proofs OUT/proofs.json --roe paratz.roe.json
    paratz serve [--runs-dir DIR] [--port 8787]   (local read-only web UI)

The scan exit code is non-zero when a proven finding at or above the severity
gate exists (so it can fail a CI job); it is also non-zero when the target is
refused for being out of scope.

Exit codes: 0 ok, 1 severity gate reached, 2 invalid/missing rules of
engagement, API specification, source folder or proof file, 3 target refused (out of scope), 4 scan incomplete (some injection
points could not be tested, e.g. the target was unreachable, or an earlier finding
could neither be proven again nor shown to be fixed).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from .browser import build_browser
from .findings import Severity, max_severity
from .graphql import GraphqlError, load_schema_file
from .graphql_plan import PROVEN as GRAPHQL_PROVEN
from .llm import build_provider
from .llm import write_template as write_models_template
from .massassign import PROVEN
from .openapi import SpecError, load_spec
from .proofs import PROOFS_FILE, ProofError, load_proofs, save_proofs, update_proofs
from .report import retest_markdown
from .retest import Retest, run_retest
from .roe import RulesOfEngagement, write_template
from .scanning import run_scan
from .source import SourceError, load_source


def _cmd_version(_args: argparse.Namespace) -> int:
    print(f"paratz {__version__}")
    return 0


def _cmd_init_roe(args: argparse.Namespace) -> int:
    out = Path(args.out)
    if out.exists() and not args.force:
        print(f"refusing to overwrite existing {out} (use --force)", file=sys.stderr)
        return 1
    write_template(out)
    print(f"wrote rules-of-engagement template to {out}")
    print("Edit it to name who authorized the test and set the scope before scanning.")
    return 0


def _host_context(probe_ollama: bool = True):
    """Detect this machine, the local Ollama server, and the model that fits."""
    from .hostinfo import detect_host
    from .hostinfo import probe_ollama as _probe
    from .llm.sizing import recommend

    host = detect_host()
    ollama = _probe() if probe_ollama else None
    return host, ollama, recommend(host, ollama)


def _cmd_init_models(args: argparse.Namespace) -> int:
    out = Path(args.out)
    if out.exists() and not args.force:
        print(f"refusing to overwrite existing {out} (use --force)", file=sys.stderr)
        return 1
    model = args.model
    _host, ollama, rec = _host_context()
    if model is None:
        model = rec.model
        if model:
            print(f"This machine: {rec.reason}")
            print(f"Suggested model: {model} ({rec.label}).")
        else:
            print(rec.reason)
            print("Writing the template anyway; edit it if you want to use a hosted model.")
    write_models_template(out, model=model, api_base=ollama.base_url if ollama else None)
    print(f"wrote model-routing template to {out}")
    if model and rec.pull_command and model == rec.model:
        print(f"Download it once with: {rec.pull_command}")
    print("Edit it to pick your models, then scan with: paratz scan ... --models " + str(out))
    print("API keys are read from the environment (e.g. ANTHROPIC_API_KEY), never this file.")
    print("Delete the file (or omit --models) to run fully offline.")
    return 0


def _cmd_models(args: argparse.Namespace) -> int:
    """Show which model each task role resolves to, without running a scan."""
    try:
        provider = build_provider(models_path=args.models)
    except (FileNotFoundError, ValueError) as exc:
        print(f"invalid models config: {exc}", file=sys.stderr)
        return 2
    describe = getattr(provider, "describe", None)
    routing = describe() if callable(describe) else {"default": getattr(provider, "name", "?")}
    source = args.models or "environment / offline default"
    print(f"model routing (source: {source}):")
    for role, model in routing.items():
        print(f"  {role:<16} -> {model}")
    if routing == {"default": "stub"}:
        print("\nRunning fully offline (deterministic stub, no API key).")
        print("Power it up: set PARATZ_COORDINATOR_MODEL, or 'paratz init-models'.")
    else:
        from .llm.sizing import fit_warning

        host, ollama, _rec = _host_context()
        for model in dict.fromkeys(routing.values()):
            warning = fit_warning(model, host, ollama.models if ollama else None)
            if warning:
                print(f"\nWARNING: {warning}")
    return 0


# ---- onboarding -------------------------------------------------------------
_MARK = {"ok": "[ok]", "warn": "[!!]", "fail": "[xx]", "info": "[--]"}


def _fmt_gb(value: float | None) -> str:
    return f"{value:.1f} GB" if value is not None else "unknown"


def _doctor_report(project: Path, runs_dir: Path) -> dict:
    import importlib.util
    import platform

    from .llm.config import _config_from_env
    from .onboarding import checklist, configured_models, roe_state, tips
    from .web.runs import discover_runs

    host, ollama, rec = _host_context()
    runs = discover_runs(runs_dir)
    roe, roe_msg = roe_state(project)
    source, models = configured_models(project, dict(os.environ))
    checks = []

    def add(status: str, name: str, detail: str, fix: str | None = None) -> None:
        checks.append({"status": status, "name": name, "detail": detail, "fix": fix})

    py_ok = sys.version_info >= (3, 11)
    add(
        "ok" if py_ok else "fail",
        "Python",
        platform.python_version(),
        None if py_ok else "Paratz needs Python 3.11+",
    )
    gpu = host.best_gpu
    add(
        "info",
        "Machine",
        f"{host.os} {host.arch}, {host.cpu_count} CPU threads, RAM {_fmt_gb(host.ram_gb)}"
        f" ({_fmt_gb(host.ram_available_gb)} free), "
        + (f"GPU {gpu.name} {gpu.vram_gb:.1f} GB" if gpu else "no supported GPU (CPU inference)"),
    )
    if rec.model:
        add(
            "info",
            "Model that fits",
            f"{rec.model} ({rec.label}) - {rec.reason}",
            rec.pull_command,
        )
    else:
        add("info", "Model that fits", rec.reason)

    if ollama is not None and ollama.reachable:
        installed = ", ".join(sorted(ollama.models)) or "no models yet"
        add(
            "ok",
            "Ollama",
            f"running at {ollama.base_url} (v{ollama.version}); installed: {installed}",
        )
    else:
        local_needed = any(m.startswith(("ollama/", "ollama_chat/")) for m in models)
        add(
            "warn" if local_needed else "info",
            "Ollama",
            f"not reachable at {ollama.base_url if ollama else '?'}",
            "Install it from https://ollama.com to run a local model (optional).",
        )

    if source == "offline":
        add(
            "info",
            "AI routing",
            "offline engine (no model, no API key)",
            "paratz init-models  # optional",
        )
    else:
        add("ok", "AI routing", f"{', '.join(models) or '?'} (from {source})")
        if importlib.util.find_spec("litellm") is None:
            add(
                "fail",
                "LLM support",
                "models are configured but 'litellm' is not installed",
                "pip install 'paratz[llm]'",
            )
        missing_keys = [env for m in models if (env := _key_env_for(m)) and not os.environ.get(env)]
        if missing_keys:
            add(
                "fail",
                "API keys",
                f"missing {', '.join(sorted(set(missing_keys)))}",
                "set the variable in your shell (never in a file)",
            )
        if source == "env" and _config_from_env(dict(os.environ)) is None:
            add("warn", "AI routing", "PARATZ_* variables look empty")

    roe_status = {"ok": "ok", "missing": "warn", "template": "warn", "invalid": "fail"}[roe]
    roe_fix = {
        "missing": "paratz init-roe",
        "template": "edit paratz.roe.json",
        "invalid": "fix paratz.roe.json",
    }.get(roe)
    add(roe_status, "Rules of engagement", roe_msg, roe_fix)

    has_browser = importlib.util.find_spec("playwright") is not None
    add(
        "ok" if has_browser else "info",
        "Headless browser",
        "playwright installed (XSS can be proven)"
        if has_browser
        else "not installed: XSS is skipped",
        None if has_browser else "pip install 'paratz[browser]' && playwright install chromium",
    )
    add("info", "Scans", f"{len(runs)} found in {runs_dir}")

    steps = checklist(project, runs, recommendation=rec)
    return {
        "checks": checks,
        "host": host.to_dict(),
        "ollama": ollama.to_dict() if ollama else None,
        "recommendation": rec.to_dict(),
        "steps": [s.__dict__ for s in steps],
        "tips": [t.__dict__ for t in tips(project, runs, host, ollama, rec)],
    }


def _key_env_for(model: str) -> str | None:
    from .llm.config import _default_key_env

    return _default_key_env(model)


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = _doctor_report(Path(args.project_dir), Path(args.runs_dir))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"paratz {__version__} doctor\n")
        for c in report["checks"]:
            print(f"  {_MARK[c['status']]} {c['name']}: {c['detail']}")
            if c["fix"]:
                print(f"       -> {c['fix']}")
        todo = [s for s in report["steps"] if not s["done"] and s["id"] != "review"]
        if todo:
            step = todo[0]
            print(f"\nNext step: {step['title']}\n  {step['command']}")
        for tip in report["tips"]:
            if tip["level"] == "warn":
                print(f"\nWARNING: {tip['text']}")
    return 1 if any(c["status"] == "fail" for c in report["checks"]) else 0


def _ask(prompt: str, default: str = "") -> str:
    try:
        answer = input(f"{prompt}{f' [{default}]' if default else ''}: ").strip()
    except EOFError:
        return default
    return answer or default


def _yes(prompt: str, default: bool = True) -> bool:
    answer = _ask(f"{prompt} ({'Y/n' if default else 'y/N'})").lower()
    return default if not answer else answer.startswith(("y", "o"))  # o: "oui"


def _cmd_setup(args: argparse.Namespace) -> int:
    """Guided first run. Safe to re-run: it never overwrites an existing file."""
    from .onboarding import MODELS_FILE, ROE_FILE, roe_state
    from .roe import TEMPLATE as ROE_TEMPLATE

    project = Path(args.project_dir)
    interactive = not args.yes and sys.stdin.isatty()
    print(
        "Paratz setup\n\n"
        "Paratz attacks a web target you are AUTHORIZED to test, and reports only\n"
        "what it can prove with a reproducible exploit. It runs on this machine;\n"
        "nothing is sent anywhere except to the target and the AI model you choose.\n"
    )

    # 1. The machine.
    print("1/3  Checking this machine...")
    host, ollama, rec = _host_context()
    gpu = host.best_gpu
    print(
        f"     RAM {_fmt_gb(host.ram_gb)}, "
        + (f"GPU {gpu.name} ({gpu.vram_gb:.1f} GB)" if gpu else "no supported GPU")
    )
    print(f"     {rec.reason}\n")

    # 2. The AI model (optional, sized to the machine).
    print("2/3  AI model (optional - Paratz also works fully offline)")
    models_path = project / MODELS_FILE
    if models_path.exists():
        print(f"     {MODELS_FILE} already exists; leaving it as is.\n")
    elif args.offline or not rec.model:
        print("     Staying offline: no model, no download, no API key.\n")
    else:
        use = (
            _yes(f"     Use {rec.model} ({rec.label}, needs ~{rec.need_gb:.1f} GB)?")
            if interactive
            else True
        )
        if use:
            write_models_template(
                models_path, model=rec.model, api_base=ollama.base_url if ollama else None
            )
            print(f"     wrote {models_path}")
            if ollama is None or not ollama.reachable:
                print("     Ollama is not running: install it from https://ollama.com, then:")
            if rec.pull_command:
                print(f"       {rec.pull_command}")
            print()
        else:
            print("     OK, staying offline. Run 'paratz init-models' later to change that.\n")

    # 3. Rules of engagement.
    print("3/3  Rules of engagement (who authorized the test, what is in scope)")
    roe_path = project / ROE_FILE
    state, _msg = roe_state(project)
    if state != "missing":
        print(f"     {ROE_FILE} already exists ({state}); leaving it as is.\n")
    else:
        roe = json.loads(json.dumps(ROE_TEMPLATE))
        filled = False
        if interactive:
            who = _ask("     Who authorized this test (name or email)")
            target = _ask("     Host you are authorized to test (e.g. staging.example.com)")
            if who and target:
                roe["authorized_by"] = who
                roe["scope"]["allowed_hosts"] = [target]
                roe.pop("accounts", None)  # optional; only for IDOR tests
                filled = True
        roe_path.write_text(json.dumps(roe, indent=2) + "\n", encoding="utf-8")
        print(f"     wrote {roe_path}")
        if not filled:
            print("     Edit it: replace every 'REPLACE WITH' value before scanning.")
        print()

    print("Next:")
    print("  paratz doctor                         # check everything")
    print(f"  paratz scan --target URL --roe {ROE_FILE} --out-dir paratz-out/first")
    print("  paratz serve                          # see results in your browser")
    return 0


def _print_tip(project: Path, runs_dir: Path, host=None, ollama=None, rec=None) -> None:
    """One short, relevant tip after a command (terminal only, rate-limited)."""
    from .onboarding import next_cli_tip, tips, tips_enabled
    from .web.runs import discover_runs

    if not tips_enabled():
        return
    try:
        tip = next_cli_tip(tips(project, discover_runs(runs_dir), host, ollama, rec))
    except Exception:  # noqa: BLE001 (a tip must never break a command)
        return
    if tip:
        print(f"\ntip: {tip.text}", file=sys.stderr)
        if tip.command:
            print(f"     {tip.command}", file=sys.stderr)


def _cmd_welcome() -> int:
    from .onboarding import ROE_FILE

    print(f"paratz {__version__} - AI pentesting that proves before it reports.\n")
    if not Path(ROE_FILE).exists():
        print("New here? One command prepares everything for this machine:\n")
        print("  paratz setup\n")
    else:
        print("  paratz doctor    check your setup and what to do next")
        print("  paratz scan      scan an authorized target")
        print("  paratz serve     open the dashboard\n")
    print("All commands: paratz --help")
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    try:
        roe = RulesOfEngagement.load(args.roe)
    except FileNotFoundError:
        print(f"rules of engagement not found: {args.roe}", file=sys.stderr)
        print("Create one with: paratz init-roe", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"invalid rules of engagement: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"could not read rules of engagement {args.roe}: {exc}", file=sys.stderr)
        return 2

    # Check the API specifications before any traffic: a typo in a file name
    # should not cost a scan.
    roe.api_specs += [s for s in args.openapi if s not in roe.api_specs]
    try:
        for spec in roe.api_specs:
            load_spec(spec)
        for rule in roe.graphql:
            if rule.schema:
                load_schema_file(rule.schema)
    except (SpecError, GraphqlError) as exc:
        print(f"invalid API specification: {exc}", file=sys.stderr)
        return 2
    roe.source_dirs += [s for s in args.source if s not in roe.source_dirs]
    try:
        for folder in roe.source_dirs:
            load_source(folder)
    except SourceError as exc:
        print(f"unusable source code: {exc}", file=sys.stderr)
        return 2

    out_dir = Path(args.out_dir)
    # Findings of earlier runs are checked again: those of --retest, or those of
    # the last scan in this folder, for this target only.
    replayed, kept = [], []
    source = Path(args.retest) if args.retest else out_dir / PROOFS_FILE
    if args.retest or source.exists():
        try:
            earlier = load_proofs(source)
        except ProofError as exc:
            print(f"invalid proof file: {exc}", file=sys.stderr)
            return 2
        parts = urlsplit(args.target)
        for proof in earlier:
            same = proof.origin == (parts.scheme, parts.netloc)
            (replayed if args.retest or same else kept).append(proof)
    out_dir.mkdir(parents=True, exist_ok=True)

    try:
        provider = build_provider(models_path=args.models)
    except (FileNotFoundError, ValueError) as exc:
        print(f"invalid models config: {exc}", file=sys.stderr)
        return 2

    # Offline check only (no network): warn before a long scan if a local model
    # is clearly too big for this machine.
    describe = getattr(provider, "describe", None)
    used = describe().values() if callable(describe) else [getattr(provider, "name", "")]
    if any(str(m).startswith(("ollama/", "ollama_chat/")) for m in used):
        from .hostinfo import detect_host
        from .llm.sizing import fit_warning

        host = detect_host()
        for model in dict.fromkeys(used):
            if warning := fit_warning(str(model), host):
                print(f"WARNING: {warning}", file=sys.stderr)

    browser = build_browser(enabled=not args.no_browser)

    result = run_scan(args.target, roe, out_dir, provider, browser, retest=replayed, keep=kept)

    if not result.authorized:
        print(f"REFUSED: {result.reason}", file=sys.stderr)
        _print_tip(Path.cwd(), out_dir.resolve().parent)
        return 3

    print(f"Scanned {args.target}")
    print(f"  candidate seed paths (in scope): {len(result.endpoints)}")
    print(f"  pages crawled: {result.crawled_pages}  forms discovered: {result.discovered_forms}")
    if result.rendered_pages:
        print(
            f"  pages rendered: {result.rendered_pages}  "
            f"XHR/fetch calls captured: {result.captured_requests}"
        )
    if result.spec_operations:
        print(
            f"  API operations read: {result.spec_operations}  "
            f"inputs imported: {result.spec_points}  not tested: {len(result.spec_skipped)}"
        )
    if result.source_operations or result.source_skipped:
        print(
            f"  source code operations read: {result.source_operations}  "
            f"only in the source: {len(result.source_only)}  "
            f"inputs added: {result.source_points}  not tested: {len(result.source_skipped)}"
        )
        if result.source_unchecked:
            print(
                f"  pages without a recognised login or role check: "
                f"{len(result.source_unchecked)} (see the report; not findings)"
            )
    print(f"  injection points tested: {result.injection_points_tested}")
    if result.access_cells or result.access_notes:
        proven = sum(1 for c in result.access_cells if c.outcome == "escalation proven")
        undecided = sum(1 for c in result.access_cells if c.outcome.startswith("not "))
        print(
            f"  authorization matrix: {len(result.access_cells)} role/page checks, "
            f"{proven} escalation(s) proven, "
            f"{undecided + len(result.access_notes)} not decided (see the report)"
        )
    if result.graphql_cells or result.graphql_notes:
        proven = sum(1 for c in result.graphql_cells if c.outcome == GRAPHQL_PROVEN)
        print(
            f"  GraphQL: {len(result.graphql_cells)} checks, {proven} proven, "
            f"{len(result.graphql_notes)} note(s) on what was not tested (see the report)"
        )
    if result.mass_cells or result.mass_notes:
        accepted = sum(1 for c in result.mass_cells if c.outcome == PROVEN)
        print(
            f"  mass assignment: {len(result.mass_cells)} field(s) tried, {accepted} accepted, "
            f"{len(result.mass_notes)} entry(ies) not tested (see the report)"
        )
    if result.accounts_logged_in:
        print(
            f"  accounts logged in: {result.accounts_logged_in}"
            f"  sessions refreshed: {result.session_refreshes}"
        )
    if result.retests:
        _print_retests(result.retests)
    if kept:
        print(f"  earlier findings on other targets, not re-tested: {len(kept)}")
    print(f"  proven findings: {sum(1 for f in result.findings if f.is_reportable)}")
    print(f"  highest proven severity: {result.highest_severity}")
    if not result.exploitation:
        print("  impact level off: points were listed, nothing was attacked")
    if result.errors:
        print(f"  ERRORS: {len(result.errors)} injection point(s) could not be tested")
    print(f"  report: {out_dir / 'report.md'}")
    # Whatever the exit code below: somebody has to act on these.
    for left in result.restore_by_hand:
        print(f"WARNING: not restored, check it now: {left}", file=sys.stderr)

    code = 0
    gate = Severity(args.fail_on)
    top = max_severity(result.findings)
    if top is not None and top.rank >= gate.rank:
        print(f"severity gate: {top.value} >= {gate.value}", file=sys.stderr)
        code = 1
    elif result.errors:
        for err in result.errors:
            print(f"error: {err}", file=sys.stderr)
        code = 4
    _print_tip(Path.cwd(), out_dir.resolve().parent)
    return code


def _print_retests(results: list[Retest]) -> None:
    print(f"  findings of earlier runs: {len(results)}")
    for r in results:
        print(f"    [{r.verdict}] {r.proof.title} ({r.proof.target})")


def _cmd_retest(args: argparse.Namespace) -> int:
    """Replay the saved proofs and nothing else: is each finding fixed?"""
    try:
        roe = RulesOfEngagement.load(args.roe)
    except (OSError, ValueError) as exc:
        print(f"invalid rules of engagement: {exc}", file=sys.stderr)
        return 2
    path = Path(args.proofs)
    try:
        proofs = load_proofs(path)
    except ProofError as exc:
        print(f"invalid proof file: {exc}", file=sys.stderr)
        return 2
    if not proofs:
        print("No proven findings to re-test.")
        return 0
    if not any(roe.scope.is_authorized(p.target) for p in proofs):
        print("REFUSED: every finding is outside the authorized scope", file=sys.stderr)
        return 3

    out_dir = Path(args.out_dir) if args.out_dir else path.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    run = run_retest(
        proofs, roe, out_dir / "audit.jsonl", build_browser(enabled=not args.no_browser)
    )
    (out_dir / "retest.md").write_text(retest_markdown(run), encoding="utf-8")
    # Keep the results, so that a later run can say "came back".
    save_proofs(path, update_proofs(proofs, run.findings, run.fixed))

    _print_retests(run.results)
    print(f"  report: {out_dir / 'retest.md'}")
    for left in run.restore_by_hand:
        print(f"WARNING: not restored, check it now: {left}", file=sys.stderr)
    for err in run.errors:
        print(f"error: {err}", file=sys.stderr)
    gate = Severity(args.fail_on)
    top = max_severity(run.findings)
    if top is not None and top.rank >= gate.rank:
        print(f"severity gate: {top.value} >= {gate.value}", file=sys.stderr)
        return 1
    return 4 if run.errors else 0


def _cmd_serve(args: argparse.Namespace) -> int:
    """Start the local, read-only web UI over the scan output directories."""
    from .web.server import LOOPBACK_NAMES, make_server

    runs_dir = Path(args.runs_dir)
    if not runs_dir.is_dir():
        # On a fresh project the UI is where the first scan is launched, so
        # create the runs folder — but only next to an existing folder (a
        # mistyped path is an error) and never for a read-only viewer.
        if args.read_only or not runs_dir.parent.is_dir() or runs_dir.exists():
            print(f"runs directory not found: {runs_dir}", file=sys.stderr)
            print("Scan first (paratz scan ... --out-dir DIR) or pass --runs-dir.", file=sys.stderr)
            return 2
        runs_dir.mkdir()
        print(f"created the runs directory: {runs_dir.resolve()}")
    if args.host not in LOOPBACK_NAMES:
        print(
            f"WARNING: serving on {args.host}, not only this machine. Scan results "
            "describe a target's vulnerabilities and the UI has no login: anyone "
            "who can reach this address can read them.",
            file=sys.stderr,
        )
    try:
        server = make_server(
            runs_dir,
            host=args.host,
            port=args.port,
            extra_hosts=args.allow_host,
            read_only=args.read_only,
        )
    except OSError as exc:
        print(f"could not start the UI on {args.host}:{args.port}: {exc}", file=sys.stderr)
        return 2
    host, port = server.server_address[:2]
    shown = f"[{host}]" if ":" in host else host
    if host in ("0.0.0.0", "::"):
        shown = "127.0.0.1"
    handler = server.RequestHandlerClass
    mode = "scans can be launched" if handler.launch_enabled else "read-only"
    print(f"Paratz UI ({mode}) on http://{shown}:{port}/")
    print(f"  reading scans from: {runs_dir.resolve()}")
    if handler.launch_enabled:
        print(f"  launches use the rules of engagement in: {handler.project_root.resolve()}")
    print("  press Ctrl+C to stop")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        server.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="paratz", description="AI penetration testing tool")
    parser.add_argument("--version", action="version", version=f"paratz {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_setup = sub.add_parser(
        "setup", help="guided first run: check this machine, pick a model that fits, write the RoE"
    )
    p_setup.add_argument("--project-dir", default=".", help="where to write the project files")
    p_setup.add_argument("--yes", action="store_true", help="non-interactive: accept the defaults")
    p_setup.add_argument("--offline", action="store_true", help="do not configure an AI model")
    p_setup.set_defaults(func=_cmd_setup)

    p_doctor = sub.add_parser("doctor", help="check your setup and show the next step")
    p_doctor.add_argument("--project-dir", default=".")
    p_doctor.add_argument("--runs-dir", default="paratz-out")
    p_doctor.add_argument("--json", action="store_true", help="machine-readable output")
    p_doctor.set_defaults(func=_cmd_doctor)

    sub.add_parser("version", help="print the version").set_defaults(func=_cmd_version)

    p_init = sub.add_parser("init-roe", help="write a rules-of-engagement template")
    p_init.add_argument("--out", default="paratz.roe.json")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=_cmd_init_roe)

    p_initm = sub.add_parser("init-models", help="write a model-routing template")
    p_initm.add_argument("--out", default="paratz.models.json")
    p_initm.add_argument("--force", action="store_true")
    p_initm.add_argument(
        "--model", default=None, help="model to use (default: the largest that fits this machine)"
    )
    p_initm.set_defaults(func=_cmd_init_models)

    p_models = sub.add_parser("models", help="show which model each task role uses")
    p_models.add_argument("--models", default=None, help="model-routing config file")
    p_models.set_defaults(func=_cmd_models)

    p_scan = sub.add_parser("scan", help="scan an authorized target")
    p_scan.add_argument("--target", required=True, help="target URL (must be in scope)")
    p_scan.add_argument("--roe", default="paratz.roe.json", help="rules of engagement file")
    p_scan.add_argument(
        "--models",
        default=None,
        help="model-routing config file (omit to use PARATZ_* env or offline stub)",
    )
    p_scan.add_argument(
        "--openapi",
        action="append",
        default=[],
        metavar="FILE",
        help="local OpenAPI 3.x / Swagger 2.0 file whose inputs to test (repeatable)",
    )
    p_scan.add_argument(
        "--source",
        action="append",
        default=[],
        metavar="DIR",
        help="local source folder of the target (Flask) whose routes to test; "
        "parsed, never run (repeatable)",
    )
    p_scan.add_argument("--out-dir", default="paratz-out", help="output directory")
    p_scan.add_argument(
        "--no-browser",
        action="store_true",
        help="disable the headless browser (skips XSS proof; needs paratz[browser] otherwise)",
    )
    p_scan.add_argument(
        "--fail-on",
        default="high",
        choices=[s.value for s in Severity],
        help="exit non-zero if a proven finding reaches this severity",
    )
    p_scan.add_argument(
        "--retest",
        default=None,
        metavar="FILE",
        help="proofs.json of an earlier scan whose findings to check again "
        "(default: the one in --out-dir, if any)",
    )
    p_scan.set_defaults(func=_cmd_scan)

    p_retest = sub.add_parser("retest", help="replay saved proofs: is each finding fixed?")
    p_retest.add_argument(
        "--proofs", default="paratz-out/proofs.json", help="proofs.json written by a scan"
    )
    p_retest.add_argument("--roe", default="paratz.roe.json", help="rules of engagement file")
    p_retest.add_argument(
        "--out-dir", default=None, help="where to write retest.md (default: next to the proofs)"
    )
    p_retest.add_argument("--no-browser", action="store_true", help="do not re-test XSS")
    p_retest.add_argument(
        "--fail-on",
        default="high",
        choices=[s.value for s in Severity],
        help="exit non-zero if a finding of this severity is still there",
    )
    p_retest.set_defaults(func=_cmd_retest)

    p_serve = sub.add_parser("serve", help="start the local read-only web UI")
    p_serve.add_argument(
        "--runs-dir",
        default="paratz-out",
        help="scan output directory to read (and its sub-directories)",
    )
    p_serve.add_argument(
        "--host", default="127.0.0.1", help="address to bind (default: this machine only)"
    )
    p_serve.add_argument("--port", type=int, default=8787)
    p_serve.add_argument(
        "--allow-host",
        action="append",
        default=[],
        metavar="NAME",
        help="extra Host name the UI may be reached by (repeatable)",
    )
    p_serve.add_argument(
        "--read-only", action="store_true", help="view scans only; do not allow launching one"
    )
    p_serve.set_defaults(func=_cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        return _cmd_welcome()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
