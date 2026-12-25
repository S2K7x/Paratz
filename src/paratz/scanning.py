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
from .proofs import PROOFS_FILE, Proof, save_proofs, update_proofs
from .report import to_markdown
from .retest import REPAIRED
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
    retest: list[Proof] | None = None,
    keep: list[Proof] | None = None,
) -> RunResult:
    """Scan ``target``; write audit.jsonl, report.md, findings.sarif and proofs.json.

    Setting ``stop`` ends the scan early; the outputs are still written.
    ``approved`` limits the scan to the reviewed plan's test ids (plan.py);
    ``discovery`` is the reviewed discovery crawl whose approved inputs it tests.
    ``retest`` are proofs of earlier runs to replay, ``keep`` proofs to carry over
    into the new proofs.json without replaying them.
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
        retest=retest,
    )
    result = coordinator.scan(target)
    (out_dir / "report.md").write_text(to_markdown(result), encoding="utf-8")
    (out_dir / "findings.sarif").write_text(
        json.dumps(to_sarif(result.findings), indent=2), encoding="utf-8"
    )
    # A refused scan knows nothing new about earlier findings.
    if result.authorized:
        fixed = {r.proof.signature for r in result.retests if r.verdict == REPAIRED}
        earlier = [*(retest or []), *(keep or [])]
        save_proofs(out_dir / PROOFS_FILE, update_proofs(earlier, result.findings, fixed))
    return result
