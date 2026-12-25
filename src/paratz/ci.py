"""The GitHub Action's scan step (``action.yml``), as testable Python.

It runs the same ``paratz scan`` as the terminal, with inputs from ``INPUT_*``
environment variables (never pasted into a shell script), and adds what a
workflow needs: step outputs and a job summary.

The step itself succeeds whatever the scan says; ``action.yml`` uploads the
SARIF file and then exits with the ``exit-code`` output. That order matters:
the scan that fails the build is the one whose findings have to be uploaded.

Code scanning closes every alert that a new upload no longer lists. A scan that
was refused, was cut short or tested nothing would therefore show open flaws as
fixed, so ``upload`` is true only for a scan that ran to its end and had
something to test.

Job logs and summaries of a public repository are public. The summary says how
many flaws were proven, not where they are.
"""

from __future__ import annotations

import os
import secrets
import sys
import traceback
from collections import Counter
from collections.abc import Mapping
from pathlib import Path

from .cli import main as cli_main
from .findings import Severity
from .proofs import PROOFS_FILE
from .web.runs import RunSummary, runs_in_directory

DEFAULT_ROE = "paratz.roe.json"

# What each exit code of ``paratz scan`` means for the job.
_VERDICT = {
    0: "Passed: no proven finding reaches the severity gate",
    1: "Failed: a proven finding reaches the severity gate",
    2: "Failed: invalid input or rules of engagement, nothing was scanned",
    3: "Failed: the target is outside the authorized scope, nothing was scanned",
    4: "Failed: the scan is incomplete, so finding nothing proves nothing",
}


def _get(env: Mapping[str, str], name: str, default: str = "") -> str:
    return env.get(f"INPUT_{name}", "").strip() or default


def scan_args(env: Mapping[str, str], out_dir: Path) -> list[str]:
    """The ``paratz scan`` arguments for the action's inputs.

    ``--name=value`` keeps a value that starts with a dash from being read as
    an option. The action installs no browser, so XSS is off.
    """
    args = [
        "scan",
        f"--target={_get(env, 'TARGET')}",
        f"--roe={_get(env, 'ROE', DEFAULT_ROE)}",
        f"--fail-on={_get(env, 'FAIL_ON', 'high')}",
        f"--out-dir={out_dir}",
        "--no-browser",
    ]
    if _get(env, "RETEST"):
        args.append(f"--retest={_get(env, 'RETEST')}")
    specs = (line.strip() for line in _get(env, "OPENAPI").splitlines())
    return args + [f"--openapi={spec}" for spec in specs if spec]


def _run_cli(args: list[str]) -> int:
    """Run the CLI with workflow commands switched off.

    The runner obeys any output line that starts with ``::``, and the CLI prints
    text that comes from the target.
    """
    token = secrets.token_hex(16)
    print(f"::stop-commands::{token}", flush=True)
    try:
        return cli_main(args)
    except SystemExit as exc:  # argparse, on an invalid choice
        return exc.code if isinstance(exc.code, int) else 2
    except Exception:  # noqa: BLE001 - a crash must not pass for "gate reached" (1)
        traceback.print_exc()
        return 4
    finally:
        sys.stderr.flush()
        print(f"\n::{token}::", flush=True)


def summary(code: int, run: RunSummary | None, fail_on: str) -> str:
    """The job summary, in Markdown. Counts only: no URL, parameter or payload."""
    lines = ["## Paratz scan", "", f"**{_VERDICT.get(code, 'Failed')}** (`{fail_on}`)", ""]
    if run is not None and run.status != "refused":
        counts = Counter(f.severity for f in run.findings)
        lines += [
            "| | |",
            "|---|---|",
            f"| Status | {run.status} |",
            *[
                f"| Proven, {s.value} | {counts[s.value]} |"
                for s in sorted(Severity, key=lambda s: -s.rank)
                if counts[s.value]
            ],
            f"| Proven findings | {len(run.findings)} |",
            f"| Not tested because of an error | {run.errors} |",
            "",
        ]
        if run.status == "map-only":
            lines += ["The impact level is `off`: nothing was attacked.", ""]
        elif not run.points_tested:
            lines += ["No input was found, so nothing was tested.", ""]
        lines += ["XSS was not tested: the action has no browser.", ""]
    return "\n".join(lines)


def _append(path: str | None, text: str) -> None:
    if path:
        with Path(path).open("a", encoding="utf-8") as fh:
            fh.write(text + "\n")


def main(env: Mapping[str, str] | None = None) -> int:
    env = os.environ if env is None else env
    out_dir = Path(_get(env, "OUT_DIR", "paratz-out"))
    known = len(runs_in_directory(out_dir))

    if _get(env, "TARGET"):
        code = _run_cli(scan_args(env, out_dir))
    else:
        print("the 'target' input is empty", file=sys.stderr)
        code = 2

    # Only a run recorded by this step: the directory may hold older ones.
    runs = runs_in_directory(out_dir)
    run = runs[-1] if len(runs) > known else None
    scanned = run is not None and run.status not in ("refused", "interrupted")
    upload = scanned and run.status == "complete" and run.points_tested > 0
    if scanned and not upload:
        print(
            f"::warning title=Paratz::Not suitable for upload (status: {run.status}, tests: "
            f"{run.points_tested}): code scanning would close the alerts it did not re-test."
        )

    outputs = {
        "exit-code": code,
        "status": run.status if run else "not-run",
        "proven": run.proven if run else 0,
        "upload": str(upload).lower(),
        "report": out_dir / "report.md" if scanned else "",
        "sarif": out_dir / "findings.sarif" if scanned else "",
        "proofs": out_dir / PROOFS_FILE if scanned else "",
    }
    for name, value in outputs.items():
        # The delimiter form: a line break in a path cannot add an output.
        mark = secrets.token_hex(16)
        _append(env.get("GITHUB_OUTPUT"), f"{name}<<{mark}\n{value}\n{mark}")
    _append(
        env.get("GITHUB_STEP_SUMMARY"),
        summary(code, run if scanned else None, _get(env, "FAIL_ON", "high")),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
