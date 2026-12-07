"""SARIF 2.1.0 export.

SARIF lets findings be uploaded to GitHub code scanning and read by other
tools. Only reportable (proven) findings are emitted, matching the severity
gate used in CI.
"""

from __future__ import annotations

from typing import Any

from . import __version__
from .findings import Finding, Severity

_SARIF_LEVEL = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}


def to_sarif(findings: list[Finding]) -> dict[str, Any]:
    reportable = [f for f in findings if f.is_reportable]
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in reportable:
        rule_id = f.cwe or f.title
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
            },
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f.description or f.title},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.target},
                        }
                    }
                ],
                "properties": {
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
