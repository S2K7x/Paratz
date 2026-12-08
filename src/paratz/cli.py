"""Command-line interface.

    paratz version
    paratz init-roe [--out paratz.roe.json]
    paratz scan --target URL --roe paratz.roe.json [--out-dir OUT]
    paratz serve [--runs-dir DIR] [--port 8787]   (local read-only web UI)

The scan exit code is non-zero when a proven finding at or above the severity
gate exists (so it can fail a CI job); it is also non-zero when the target is
refused for being out of scope.

Exit codes: 0 ok, 1 severity gate reached, 2 invalid/missing rules of
engagement, 3 target refused (out of scope), 4 scan incomplete (some injection
points could not be tested, e.g. the target was unreachable).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .browser import build_browser
from .coordinator import Coordinator
from .findings import Severity, max_severity
from .llm import build_provider
from .llm import write_template as write_models_template
from .report import to_markdown
from .roe import RulesOfEngagement, write_template
from .sarif import to_sarif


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


def _cmd_init_models(args: argparse.Namespace) -> int:
    out = Path(args.out)
    if out.exists() and not args.force:
        print(f"refusing to overwrite existing {out} (use --force)", file=sys.stderr)
        return 1
    write_models_template(out)
    print(f"wrote model-routing template to {out}")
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

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    try:
        provider = build_provider(models_path=args.models)
    except (FileNotFoundError, ValueError) as exc:
        print(f"invalid models config: {exc}", file=sys.stderr)
        return 2

    browser = build_browser(enabled=not args.no_browser)

    coordinator = Coordinator(
        roe=roe, audit_path=out_dir / "audit.jsonl", provider=provider, browser=browser
    )
    result = coordinator.scan(args.target)

    (out_dir / "report.md").write_text(to_markdown(result), encoding="utf-8")
    (out_dir / "findings.sarif").write_text(
        json.dumps(to_sarif(result.findings), indent=2), encoding="utf-8"
    )

    if not result.authorized:
        print(f"REFUSED: {result.reason}", file=sys.stderr)
        return 3

    print(f"Scanned {args.target}")
    # The mapper lists candidate paths; it does not request them (no crawling yet).
    print(f"  candidate endpoints listed (in scope, not fetched): {len(result.endpoints)}")
    print(f"  injection points tested: {result.injection_points_tested}")
    print(f"  proven findings: {sum(1 for f in result.findings if f.is_reportable)}")
    print(f"  highest proven severity: {result.highest_severity}")
    if result.errors:
        print(f"  ERRORS: {len(result.errors)} injection point(s) could not be tested")
    print(f"  report: {out_dir / 'report.md'}")

    gate = Severity(args.fail_on)
    top = max_severity(result.findings)
    if top is not None and top.rank >= gate.rank:
        print(f"severity gate: {top.value} >= {gate.value}", file=sys.stderr)
        return 1
    if result.errors:
        for err in result.errors:
            print(f"error: {err}", file=sys.stderr)
        return 4
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    """Start the local, read-only web UI over the scan output directories."""
    from .web.server import LOOPBACK_NAMES, make_server

    runs_dir = Path(args.runs_dir)
    if not runs_dir.is_dir():
        print(f"runs directory not found: {runs_dir}", file=sys.stderr)
        print("Scan first (paratz scan ... --out-dir DIR) or pass --runs-dir.", file=sys.stderr)
        return 2
    if args.host not in LOOPBACK_NAMES:
        print(
            f"WARNING: serving on {args.host}, not only this machine. Scan results "
            "describe a target's vulnerabilities and the UI has no login: anyone "
            "who can reach this address can read them.",
            file=sys.stderr,
        )
    try:
        server = make_server(runs_dir, host=args.host, port=args.port, extra_hosts=args.allow_host)
    except OSError as exc:
        print(f"could not start the UI on {args.host}:{args.port}: {exc}", file=sys.stderr)
        return 2
    host, port = server.server_address[:2]
    shown = f"[{host}]" if ":" in host else host
    if host in ("0.0.0.0", "::"):
        shown = "127.0.0.1"
    print(f"Paratz UI (read-only) on http://{shown}:{port}/")
    print(f"  reading scans from: {runs_dir.resolve()}")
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
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("version", help="print the version").set_defaults(func=_cmd_version)

    p_init = sub.add_parser("init-roe", help="write a rules-of-engagement template")
    p_init.add_argument("--out", default="paratz.roe.json")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=_cmd_init_roe)

    p_initm = sub.add_parser("init-models", help="write a model-routing template")
    p_initm.add_argument("--out", default="paratz.models.json")
    p_initm.add_argument("--force", action="store_true")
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
    p_scan.set_defaults(func=_cmd_scan)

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
    p_serve.set_defaults(func=_cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
