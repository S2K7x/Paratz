"""The findings data model.

A finding is only worth reporting once it has been PROVEN. The ``status`` field
tracks where a candidate sits in that lifecycle; the severity gate used by CI
(and by the SARIF export) counts only findings whose status is ``EXPLOITED``.
This mirrors Shannon's "no exploit, no report" rule.
"""

from __future__ import annotations

import enum
import uuid
from dataclasses import dataclass, field
from typing import Any


class Severity(enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        order = ["info", "low", "medium", "high", "critical"]
        return order.index(self.value)


class Status(enum.Enum):
    """Lifecycle of a candidate finding."""

    CANDIDATE = "candidate"  # suspected, not yet tested
    UNVERIFIED = "unverified"  # tested, could not be demonstrated
    EXPLOITED = "exploited"  # proven with a reproducible PoC -> reportable
    FALSE_POSITIVE = "false_positive"  # validated as not exploitable
    DISMISSED = "dismissed"  # dismissed by a human


@dataclass
class Evidence:
    """A single step of proof: a request/response pair or a tool transcript."""

    description: str
    request: str | None = None
    response: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    title: str
    severity: Severity
    target: str
    cwe: str | None = None
    status: Status = Status.CANDIDATE
    confidence: float = 0.0  # 0.0 - 1.0
    description: str = ""
    reproduction: str = ""
    remediation: str = ""
    evidence: list[Evidence] = field(default_factory=list)
    # Dedup/consensus identity: findings that describe the same underlying flaw
    # share a signature (e.g. both directions of one IDOR endpoint). Empty means
    # "derive one" (see consensus.signature_of).
    signature: str = ""
    # How many independent detections this finding represents after dedup /
    # consensus (1 = a single detection).
    occurrences: int = 1
    # How to run the proof again: one plain dict per experiment (see
    # ``proofs.py``). Names accounts, never their sessions or private texts.
    replay: list[dict[str, Any]] = field(default_factory=list)
    id: str = field(default_factory=lambda: str(uuid.uuid4()))

    @property
    def is_reportable(self) -> bool:
        """Only proven findings are reported. This is the core trust rule."""
        return self.status is Status.EXPLOITED

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value,
            "target": self.target,
            "cwe": self.cwe,
            "status": self.status.value,
            "confidence": self.confidence,
            "signature": self.signature,
            "occurrences": self.occurrences,
            "description": self.description,
            "reproduction": self.reproduction,
            "remediation": self.remediation,
            "evidence": [
                {
                    "description": e.description,
                    "request": e.request,
                    "response": e.response,
                    "extra": e.extra,
                }
                for e in self.evidence
            ],
        }


def max_severity(findings: list[Finding]) -> Severity | None:
    """Highest severity among reportable findings, or None if there are none."""
    reportable = [f.severity for f in findings if f.is_reportable]
    if not reportable:
        return None
    return max(reportable, key=lambda s: s.rank)
