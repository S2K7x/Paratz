"""Command-line interface.

    paratz version
    paratz init-roe [--out paratz.roe.json]
    paratz scan --target URL --roe paratz.roe.json [--out-dir OUT]

The scan exit code is non-zero when a proven finding at or above the severity
gate exists (so it can fail a CI job); it is also non-zero when the target is
refused for being out of scope.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .coordinator import Coordinator
from .findings import Severity, max_severity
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

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    coordinator = Coordinator(roe=roe, audit_path=out_dir / "audit.jsonl")
    result = coordinator.scan(args.target)

    (out_dir / "report.md").write_text(to_markdown(result), encoding="utf-8")
    (out_dir / "findings.sarif").write_text(
        json.dumps(to_sarif(result.findings), indent=2), encoding="utf-8"
    )

    if not result.authorized:
        print(f"REFUSED: {result.reason}", file=sys.stderr)
        return 3

    print(f"Scanned {args.target}")
    print(f"  in-scope endpoints mapped: {len(result.endpoints)}")
    print(f"  injection points tested: {result.injection_points_tested}")
    print(f"  proven findings: {sum(1 for f in result.findings if f.is_reportable)}")
    print(f"  highest proven severity: {result.highest_severity}")
    print(f"  report: {out_dir / 'report.md'}")

    gate = Severity(args.fail_on)
    top = max_severity(result.findings)
    if top is not None and top.rank >= gate.rank:
        print(f"severity gate: {top.value} >= {gate.value}", file=sys.stderr)
        return 1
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

    p_scan = sub.add_parser("scan", help="scan an authorized target")
    p_scan.add_argument("--target", required=True, help="target URL (must be in scope)")
    p_scan.add_argument("--roe", default="paratz.roe.json", help="rules of engagement file")
    p_scan.add_argument("--out-dir", default="paratz-out", help="output directory")
    p_scan.add_argument(
        "--fail-on",
        default="high",
        choices=[s.value for s in Severity],
        help="exit non-zero if a proven finding reaches this severity",
    )
    p_scan.set_defaults(func=_cmd_scan)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
