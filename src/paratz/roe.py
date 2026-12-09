"""Rules of Engagement (RoE): the signed-off contract for a run.

Loaded from a JSON file (``paratz.roe.json``). JSON keeps v0.1 dependency-free
and runnable offline; a YAML loader is an optional extra for later. The RoE
carries the authorization the operator is responsible for: who authorized the
test, the scope, the impact level, and the testing window.
"""

from __future__ import annotations

import enum
import ipaddress
import json
import math
from dataclasses import dataclass, field
from pathlib import Path

from .scope import Scope, validate_allowed_host_pattern

# Markers left in the `init-roe` template. A RoE that still contains one has not
# been filled in, so it does not record a real authorization and is refused.
PLACEHOLDER_MARKERS = ("REPLACE WITH", "REPLACE-WITH")


def _has_placeholder(value: str) -> bool:
    return any(marker in value.upper() for marker in PLACEHOLDER_MARKERS)


def _strict_bool(data: dict, key: str, default: bool) -> bool:
    """A JSON boolean only: the string "false" must not silently become True."""
    value = data.get(key, default)
    if not isinstance(value, bool):
        raise ValueError(f"'{key}' must be true or false (a JSON boolean), got {value!r}")  # noqa: TRY004
    return value


def _rate_limit(data: dict) -> float:
    """Requests per second: a finite number > 0 (0 or less would disable it)."""
    value = data.get("max_requests_per_second", 2.0)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"'max_requests_per_second' must be a number, got {value!r}")  # noqa: TRY004
    value = float(value)
    if not math.isfinite(value) or value <= 0:
        raise ValueError(
            f"'max_requests_per_second' must be greater than 0, got {value!r} "
            "(0 or a negative value would remove the rate limit)"
        )
    return value


def _validate_cidrs(cidrs: list[str]) -> None:
    for cidr in cidrs:
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError as exc:
            raise ValueError(f"invalid CIDR in 'scope.allowed_cidrs': {cidr!r} ({exc})") from exc


def _consensus_runs(data: dict) -> int:
    value = data.get("consensus_runs", 1)
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ValueError(f"'consensus_runs' must be an integer, got {value!r}")  # noqa: TRY004
    return max(1, int(value))


def _positive_int(data: dict, key: str, default: int) -> int:
    """A bounded positive integer (crawl limits); 1 at minimum."""
    value = data.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"'{key}' must be an integer, got {value!r}")  # noqa: TRY004
    return max(1, int(value))


def _account_list(data: dict) -> list:
    accounts = data.get("accounts")
    if accounts is None:
        return []
    if not isinstance(accounts, list):
        raise ValueError(  # noqa: TRY004 - ValueError is the clean CLI error
            f"'accounts' must be a list of objects, got {type(accounts).__name__}"
        )
    return accounts


def _string_list(section: dict, key: str) -> list[str]:
    """A scope list must be a JSON array of strings (a bare string is an error,
    not a list of single characters)."""
    value = section.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"'scope.{key}' must be a list of strings, got {value!r}")
    return list(value)


@dataclass
class Account:
    """A test account the operator authorized Paratz to use.

    Two or more accounts are what let Paratz prove authorization flaws such as
    IDOR: one account tries to reach another's objects. ``headers`` carries
    whatever authenticates the account (a session cookie, bearer token, ...);
    ``owned_object_ids`` lists object references the account legitimately owns,
    which the validator uses as the victim's objects and the attacker's own
    control object.
    """

    name: str
    headers: dict[str, str] = field(default_factory=dict)
    owned_object_ids: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict) -> Account:
        if not isinstance(data, dict):
            raise ValueError(  # noqa: TRY004 - ValueError is the clean CLI error
                f"each account must be a JSON object, got {type(data).__name__}"
            )
        name = str(data.get("name") or "").strip()
        if not name:
            raise ValueError("each account must have a non-empty 'name'")
        headers = data.get("headers")
        if headers is None:
            headers = {}
        if not isinstance(headers, dict):
            raise ValueError(f"account {name!r}: 'headers' must be a JSON object")  # noqa: TRY004
        owned = data.get("owned_object_ids")
        if owned is None:
            owned = []
        if not isinstance(owned, list):
            raise ValueError(f"account {name!r}: 'owned_object_ids' must be a list")  # noqa: TRY004
        return cls(
            name=name,
            headers={str(k): str(v) for k, v in headers.items()},
            owned_object_ids=[str(v) for v in owned],
        )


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
    # How many times each detection is run for consensus (quorum = strict
    # majority). 1 (default) = single detection, no consensus overhead.
    consensus_runs: int = 1
    # Discovery (v0.4): walk the target to find more of its surface. Off by
    # default so a scan still does exactly what the operator saw before; when
    # on, the crawler stays inside the authorized scope and within these caps.
    crawl: bool = False
    crawl_max_pages: int = 50
    crawl_max_depth: int = 3
    accounts: list[Account] = field(default_factory=list)
    notes: str = ""

    @classmethod
    def from_dict(cls, data: dict) -> RulesOfEngagement:
        # Every structural problem becomes a ValueError (a clean CLI message),
        # never an AttributeError/TypeError traceback; hence noqa TRY004 below.
        if not isinstance(data, dict):
            raise ValueError(  # noqa: TRY004
                f"rules of engagement must be a JSON object, got {type(data).__name__}"
            )
        authorized_by = str(data.get("authorized_by") or "").strip()
        if not authorized_by:
            raise ValueError(
                "rules of engagement must name who authorized the test "
                "('authorized_by'); Paratz will not run without it"
            )
        scope_data = data.get("scope")
        if scope_data is None:
            scope_data = {}
        if not isinstance(scope_data, dict):
            raise ValueError(  # noqa: TRY004
                f"'scope' must be a JSON object, got {type(scope_data).__name__}"
            )
        scope = Scope(
            allowed_hosts=_string_list(scope_data, "allowed_hosts"),
            denied_hosts=_string_list(scope_data, "denied_hosts"),
            allowed_cidrs=_string_list(scope_data, "allowed_cidrs"),
            denied_paths=_string_list(scope_data, "denied_paths"),
        )
        if not (scope.allowed_hosts or scope.allowed_cidrs):
            raise ValueError(
                "rules of engagement must define an allow list "
                "('scope.allowed_hosts' or 'scope.allowed_cidrs')"
            )
        for pattern in scope.allowed_hosts:
            error = validate_allowed_host_pattern(pattern)
            if error:
                raise ValueError(error)
        _validate_cidrs(scope.allowed_cidrs)
        accounts = [Account.from_dict(a) for a in _account_list(data)]
        roe = cls(
            authorized_by=authorized_by,
            scope=scope,
            impact_level=ImpactLevel(data.get("impact_level", "moderate")),
            allow_destructive=_strict_bool(data, "allow_destructive", False),
            max_requests_per_second=_rate_limit(data),
            consensus_runs=_consensus_runs(data),
            crawl=_strict_bool(data, "crawl", False),
            crawl_max_pages=_positive_int(data, "crawl_max_pages", 50),
            crawl_max_depth=_positive_int(data, "crawl_max_depth", 3),
            accounts=accounts,
            notes=str(data.get("notes", "")),
        )
        roe._refuse_placeholders()
        return roe

    def _refuse_placeholders(self) -> None:
        """Refuse a RoE that still carries the `init-roe` template placeholders."""
        fields = [("authorized_by", self.authorized_by)]
        for account in self.accounts:
            fields += [(f"accounts[{account.name}].headers", v) for v in account.headers.values()]
            fields += [
                (f"accounts[{account.name}].owned_object_ids", v) for v in account.owned_object_ids
            ]
        unfilled = [name for name, value in fields if _has_placeholder(value)]
        if unfilled:
            raise ValueError(
                "rules of engagement still contain template placeholders in "
                f"{', '.join(unfilled)}; edit the file (or remove the example "
                "accounts) before scanning"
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
    "consensus_runs": 1,
    "accounts": [
        {
            "name": "account-a",
            "headers": {"Cookie": "session=REPLACE-WITH-ACCOUNT-A-SESSION"},
            "owned_object_ids": ["REPLACE-WITH-AN-ID-ACCOUNT-A-OWNS"],
        },
        {
            "name": "account-b",
            "headers": {"Cookie": "session=REPLACE-WITH-ACCOUNT-B-SESSION"},
            "owned_object_ids": ["REPLACE-WITH-AN-ID-ACCOUNT-B-OWNS"],
        },
    ],
    "notes": (
        "Only test systems you are authorized to test. 'accounts' is optional "
        "and is used only for authorization tests such as IDOR; remove it if "
        "you have no test accounts."
    ),
}


def write_template(path: str | Path) -> None:
    Path(path).write_text(json.dumps(TEMPLATE, indent=2) + "\n", encoding="utf-8")
