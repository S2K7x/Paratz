"""Rules of Engagement (RoE): the signed-off contract for a run.

Loaded from a JSON file (``paratz.roe.json``). JSON keeps v0.1 dependency-free
and runnable offline; a YAML loader is an optional extra for later. The RoE
carries the authorization the operator is responsible for: who authorized the
test, the scope, the impact level, and the testing window.
"""

from __future__ import annotations

import enum
import json
from dataclasses import dataclass
from pathlib import Path

from .scope import Scope


class ImpactLevel(enum.Enum):
    """How aggressive the run may be (modeled on XBOW's off/moderate/deep)."""

    OFF = "off"  # recon and mapping only, no exploitation attempts
    MODERATE = "moderate"  # safe, non-destructive exploitation
    DEEP = "deep"  # fuller exploitation, still non-destructive

    @property
    def allows_exploitation(self) -> bool:
        return self is not ImpactLevel.OFF


@dataclass
class RulesOfEngagement:
    authorized_by: str
    scope: Scope
    impact_level: ImpactLevel = ImpactLevel.MODERATE
    allow_destructive: bool = False  # never true without explicit sign-off
    max_requests_per_second: float = 2.0
    notes: str = ""

    @classmethod
    def from_dict(cls, data: dict) -> RulesOfEngagement:
        authorized_by = str(data.get("authorized_by", "")).strip()
        if not authorized_by:
            raise ValueError(
                "rules of engagement must name who authorized the test "
                "('authorized_by'); Paratz will not run without it"
            )
        scope_data = data.get("scope", {})
        scope = Scope(
            allowed_hosts=list(scope_data.get("allowed_hosts", [])),
            denied_hosts=list(scope_data.get("denied_hosts", [])),
            allowed_cidrs=list(scope_data.get("allowed_cidrs", [])),
            denied_paths=list(scope_data.get("denied_paths", [])),
        )
        if not (scope.allowed_hosts or scope.allowed_cidrs):
            raise ValueError(
                "rules of engagement must define an allow list "
                "('scope.allowed_hosts' or 'scope.allowed_cidrs')"
            )
        return cls(
            authorized_by=authorized_by,
            scope=scope,
            impact_level=ImpactLevel(data.get("impact_level", "moderate")),
            allow_destructive=bool(data.get("allow_destructive", False)),
            max_requests_per_second=float(data.get("max_requests_per_second", 2.0)),
            notes=str(data.get("notes", "")),
        )

    @classmethod
    def load(cls, path: str | Path) -> RulesOfEngagement:
        text = Path(path).read_text(encoding="utf-8")
        return cls.from_dict(json.loads(text))


TEMPLATE = {
    "authorized_by": "REPLACE WITH THE NAME/EMAIL OF WHOEVER AUTHORIZED THIS TEST",
    "scope": {
        "allowed_hosts": ["localhost", "*.test.internal"],
        "denied_hosts": [],
        "allowed_cidrs": [],
        "denied_paths": ["/admin/*", "/billing/*"],
    },
    "impact_level": "moderate",
    "allow_destructive": False,
    "max_requests_per_second": 2.0,
    "notes": "Only test systems you are authorized to test.",
}


def write_template(path: str | Path) -> None:
    Path(path).write_text(json.dumps(TEMPLATE, indent=2) + "\n", encoding="utf-8")
