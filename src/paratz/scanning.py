"""Run one scan and write its outputs — shared by ``paratz scan`` and the web UI.

Both entry points go through the same ``Coordinator`` (scope enforced in code,
audit log, validators), so a scan launched from the browser is exactly the scan
the CLI would run, with the same files in the same output directory.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path

from .browser import BrowserProbe
from .coordinator import Coordinator, RunResult
from .discovery import CrawlResult
from .http import HttpClient
from .llm import LLMProvider
from .report import to_markdown
from .roe import RulesOfEngagement
from .sarif import to_sarif


def run_scan(
    target: str,
    roe: RulesOfEngagement,
    out_dir: Path,
    provider: LLMProvider | None,
    browser: BrowserProbe | None,
    http: HttpClient | None = None,
    stop: threading.Event | None = None,
    approved: set[str] | None = None,
    discovery: CrawlResult | None = None,
) -> RunResult:
    """Scan ``target`` and write audit.jsonl, report.md and findings.sarif.

    Setting ``stop`` ends the scan early; the outputs are still written.
    ``approved`` limits the scan to the reviewed plan's test ids (plan.py);
    ``discovery`` is the reviewed discovery crawl whose approved inputs it tests.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    coordinator = Coordinator(
        roe=roe,
        audit_path=out_dir / "audit.jsonl",
        provider=provider,
        browser=browser,
        http=http,
        stop=stop,
        approved=approved,
        discovery=discovery,
    )
    result = coordinator.scan(target)
    (out_dir / "report.md").write_text(to_markdown(result), encoding="utf-8")
    (out_dir / "findings.sarif").write_text(
        json.dumps(to_sarif(result.findings), indent=2), encoding="utf-8"
    )
    return result
