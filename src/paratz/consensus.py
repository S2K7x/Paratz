"""Consensus and de-duplication for findings.

Two trust/quality mechanisms from the architecture:

- **Consensus (XBOW-style).** A detection is run several times and a finding is
  kept only if a quorum of runs agrees. Paratz's validators are deterministic, so
  this is not about taming a noisy model — it guards against *flaky targets*
  (timing, caching, load balancers) and gives a principled confidence number:
  ``confidence = agreements / runs``. With ``runs == 1`` (the default) it is a
  no-op fast path, so behaviour is unchanged unless consensus is turned on.

- **De-duplication.** The same underlying flaw can be detected more than once —
  most visibly a horizontal IDOR, which is found once per attacker/victim
  direction. Findings that share a *signature* are merged into one, combining
  their evidence, keeping the highest severity, and recording how many
  detections it represents (``occurrences``). One bug is reported once.

Neither mechanism can turn an unproven candidate into a finding: both only ever
filter or merge findings a deterministic validator already proved.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from typing import Any

from .findings import Evidence, Finding, Severity


def signature_of(finding: Finding) -> str:
    """The identity used to group findings. Explicit ``signature`` wins; else a
    stable fallback from class + location so exact repeats still collapse."""
    if finding.signature:
        return finding.signature
    return f"{finding.cwe or finding.title}|{finding.target}"


@dataclass(frozen=True)
class ConsensusPolicy:
    """How many times to run a detection, and how many must agree."""

    runs: int = 1
    threshold: int | None = None  # default: strict majority

    def __post_init__(self) -> None:
        if self.runs < 1:
            raise ValueError("consensus runs must be >= 1")
        if self.threshold is not None and not (1 <= self.threshold <= self.runs):
            raise ValueError("consensus threshold must be between 1 and runs")

    @property
    def resolved_threshold(self) -> int:
        if self.threshold is not None:
            return self.threshold
        return (self.runs // 2) + 1  # strict majority


def _max_severity(findings: list[Finding]) -> Severity:
    return max((f.severity for f in findings), key=lambda s: s.rank)


def _merge_evidence(findings: list[Finding]) -> list[Evidence]:
    """Concatenate evidence across findings, dropping exact duplicates."""
    seen: set[tuple] = set()
    merged: list[Evidence] = []
    for f in findings:
        for e in f.evidence:
            key = (e.description, e.request, e.response)
            if key not in seen:
                seen.add(key)
                merged.append(e)
    return merged


def merge_replay(groups: Iterable[list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """The experiments of several findings, each once."""
    merged: list[dict[str, Any]] = []
    for step in (s for group in groups for s in group):
        if step not in merged:
            merged.append(step)
    return merged


def _merge(findings: list[Finding], *, occurrences: int, confidence: float) -> Finding:
    """One representative finding for a group, keeping the strongest attributes."""
    base = max(findings, key=lambda f: (f.severity.rank, f.confidence))
    return replace(
        base,
        severity=_max_severity(findings),
        confidence=confidence,
        occurrences=occurrences,
        evidence=_merge_evidence(findings),
        replay=merge_replay(f.replay for f in findings),
    )


def run_with_consensus(
    detect: Callable[[], list[Finding]],
    policy: ConsensusPolicy,
) -> list[Finding]:
    """Run ``detect`` ``policy.runs`` times; keep findings a quorum agrees on.

    ``detect`` should perform one independent detection (a fresh ephemeral
    worker) and return the proven findings. A finding's signature counts as
    agreed in a run if that run produced at least one finding with it. Kept
    findings carry ``confidence = agreements / runs`` and ``occurrences =
    agreements``.
    """
    if policy.runs == 1:
        return detect()  # fast path: identical to a single detection

    runs_findings = [detect() for _ in range(policy.runs)]

    # Which signatures each run produced, and all findings per signature.
    agreements: dict[str, int] = {}
    by_sig: dict[str, list[Finding]] = {}
    for found in runs_findings:
        seen_this_run: set[str] = set()
        for f in found:
            sig = signature_of(f)
            by_sig.setdefault(sig, []).append(f)
            if sig not in seen_this_run:
                seen_this_run.add(sig)
                agreements[sig] = agreements.get(sig, 0) + 1

    threshold = policy.resolved_threshold
    kept: list[Finding] = []
    for sig, count in agreements.items():
        if count >= threshold:
            kept.append(_merge(by_sig[sig], occurrences=count, confidence=count / policy.runs))
    return kept


def dedup(findings: list[Finding]) -> list[Finding]:
    """Merge findings that share a signature into one, preserving order.

    Combines evidence, keeps the highest severity and confidence, and sums
    occurrences. The clearest case is a horizontal IDOR found once per direction:
    both collapse into a single endpoint finding carrying both directions'
    evidence.
    """
    order: list[str] = []
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        sig = signature_of(f)
        if sig not in groups:
            groups[sig] = []
            order.append(sig)
        groups[sig].append(f)

    merged: list[Finding] = []
    for sig in order:
        group = groups[sig]
        if len(group) == 1:
            merged.append(group[0])
            continue
        occurrences = sum(f.occurrences for f in group)
        confidence = max(f.confidence for f in group)
        merged.append(_merge(group, occurrences=occurrences, confidence=confidence))
    return merged
