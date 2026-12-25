"""SARIF 2.1.0 export.

SARIF lets findings be uploaded to GitHub code scanning and read by other
tools. Only reportable (proven) findings are emitted, matching the severity
gate used in CI.

Code scanning is made for source files, so a finding on a URL needs three
adjustments: a *relative* location (an upload with ``https://`` locations is
rejected), a numeric ``security-severity`` per rule, and a fingerprint that is the
same in every scan, or each scan would open the same alert again.
"""

from __future__ import annotations

import hashlib
import re
import urllib.parse
from typing import Any

from . import __version__
from .consensus import signature_of
from .findings import Finding, Severity

_SARIF_LEVEL = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}

# Code scanning's bands: over 9.0 critical, 7.0 high, 4.0 medium, below that low.
_SECURITY_SEVERITY = {
    Severity.INFO: 1.0,
    Severity.LOW: 3.0,
    Severity.MEDIUM: 5.5,
    Severity.HIGH: 8.0,
    Severity.CRITICAL: 9.5,
}


def _location(target: str) -> str:
    """The URL's path as a relative URI: ``https://app/api/users?id=1`` -> ``api/users``.

    ``properties.target`` keeps the full URL.
    """
    parts = urllib.parse.urlsplit(target).path.split("/")
    # Dot segments would leave the repository; a ":" would read as a scheme.
    kept = [urllib.parse.quote(p, safe="%@") for p in parts if p not in ("", ".", "..")]
    return "/".join(kept) or "(root)"


def _fingerprint(finding: Finding) -> str:
    """Stable across scans and hosts (a preview deployment gets a new host each time)."""
    signature = re.sub(r"https?://[^/?#\s]+", "", signature_of(finding), count=1)
    raw = f"{finding.cwe or finding.title}|{signature}"
    return f"{hashlib.sha256(raw.encode()).hexdigest()[:32]}:1"


def to_sarif(findings: list[Finding]) -> dict[str, Any]:
    reportable = [f for f in findings if f.is_reportable]
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in reportable:
        rule_id = f.cwe or f.title
        score = _SECURITY_SEVERITY[f.severity]
        rule = rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f"{f.title}, proven by Paratz."},
                "help": {"text": f.remediation or f.title},
                "properties": {"tags": ["security"], "security-severity": str(score)},
            },
        )
        # One score per rule: the worst of its findings, so none is understated.
        if score > float(rule["properties"]["security-severity"]):
            rule["properties"]["security-severity"] = str(score)
        results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f.description or f.title},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _location(f.target)},
                            "region": {"startLine": 1},  # required by code scanning
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": _fingerprint(f)},
                "properties": {
                    "target": f.target,
                    "severity": f.severity.value,
                    "confidence": f.confidence,
                    "status": f.status.value,
                    "occurrences": f.occurrences,
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Paratz",
                        "version": __version__,
                        "informationUri": "https://github.com/S2K7x/Paratz",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
