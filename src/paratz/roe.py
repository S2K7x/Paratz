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
import re
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .discovery import _looks_like_id
from .scope import Scope, _match, normalize_path, validate_allowed_host_pattern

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


def _account_list(data: dict) -> list:
    accounts = data.get("accounts")
    if accounts is None:
        return []
    if not isinstance(accounts, list):
        raise ValueError(  # noqa: TRY004 - ValueError is the clean CLI error
            f"'accounts' must be a list of objects, got {type(accounts).__name__}"
        )
    return accounts


def _string_list(section: dict, key: str, where: str = "scope.") -> list[str]:
    """A list setting must be a JSON array of strings (a bare string is an error,
    not a list of single characters)."""
    value = section.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"'{where}{key}' must be a list of strings, got {value!r}")
    return list(value)


def _str_map(data: dict, key: str, where: str) -> dict[str, str]:
    value = data.get(key)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{where}: '{key}' must be a JSON object")  # noqa: TRY004
    return {str(k): str(v) for k, v in value.items()}


def _optional_str(data: dict, key: str, where: str) -> str:
    value = data.get(key)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"{where}: '{key}' must be a string")  # noqa: TRY004
    return value


@dataclass
class LoginSpec:
    """How Paratz logs an account in by itself (v0.4 scripted login).

    Instead of pasting a session cookie that expires mid-scan, the operator
    describes the login form: Paratz POSTs ``fields`` to ``url`` (form-encoded,
    or as a JSON object with ``encoding="json"``) and keeps the session the
    application hands back — its ``Set-Cookie`` cookies, or, with
    ``token_json_field``, a token read from the JSON reply and sent as
    ``<token_header>: <token_prefix><token>``. When a later request comes back
    logged out (401, ``logged_out_marker`` in the body, or a redirect to the
    login page), the session is refreshed by logging in again, at most
    ``max_refreshes`` times per account.

    Secrets need not live in the RoE file: ``fields_from_env`` maps a field to
    the environment variable holding its value (e.g. ``{"password":
    "PARATZ_ALICE_PASSWORD"}``), read only when the login is sent. Credentials
    and session values are never written to the audit log or the report.
    """

    url: str
    fields: dict[str, str] = field(default_factory=dict)
    fields_from_env: dict[str, str] = field(default_factory=dict)
    encoding: str = "form"  # "form" or "json"
    token_json_field: str = ""  # dotted path in a JSON reply, e.g. "data.token"
    token_header: str = "Authorization"
    token_prefix: str = "Bearer "
    failure_marker: str = ""  # text that only a failed login page shows
    logged_out_marker: str = ""  # text that only a logged-out page shows
    max_refreshes: int = 3

    @property
    def mode(self) -> str:
        """``bearer`` when the session is a token from the reply, else ``cookie``."""
        return "bearer" if self.token_json_field else "cookie"

    @classmethod
    def from_dict(cls, data: object, account: str) -> LoginSpec:
        where = f"account {account!r} login"
        if not isinstance(data, dict):
            raise ValueError(f"{where} must be a JSON object")  # noqa: TRY004
        url = str(data.get("url") or "").strip()
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError(f"{where}: 'url' must be an absolute http(s) URL, got {url!r}")
        encoding = str(data.get("encoding", "form"))
        if encoding not in ("form", "json"):
            raise ValueError(f"{where}: 'encoding' must be 'form' or 'json', got {encoding!r}")
        fields = _str_map(data, "fields", where)
        from_env = _str_map(data, "fields_from_env", where)
        if not fields and not from_env:
            raise ValueError(f"{where}: give the login form's 'fields' (or 'fields_from_env')")
        refreshes = data.get("max_refreshes", 3)
        if isinstance(refreshes, bool) or not isinstance(refreshes, int) or refreshes < 0:
            raise ValueError(f"{where}: 'max_refreshes' must be an integer >= 0")
        token_header = _optional_str(data, "token_header", where) or "Authorization"
        prefix = data.get("token_prefix", "Bearer ")
        if not isinstance(prefix, str):
            raise ValueError(f"{where}: 'token_prefix' must be a string")  # noqa: TRY004
        return cls(
            url=url,
            fields=fields,
            fields_from_env=from_env,
            encoding=encoding,
            token_json_field=_optional_str(data, "token_json_field", where),
            token_header=token_header,
            token_prefix=prefix,
            failure_marker=_optional_str(data, "failure_marker", where),
            logged_out_marker=_optional_str(data, "logged_out_marker", where),
            max_refreshes=refreshes,
        )


@dataclass
class Account:
    """A test account the operator authorized Paratz to use.

    Two or more accounts are what let Paratz prove authorization flaws such as
    IDOR: one account tries to reach another's objects. ``headers`` carries
    whatever authenticates the account (a session cookie, bearer token, ...);
    ``owned_object_ids`` lists object references the account legitimately owns,
    which the validator uses as the victim's objects and the attacker's own
    control object. ``login``, when given, lets Paratz obtain (and refresh) the
    session itself instead of relying on a pasted, expiring cookie. ``role``
    (``user``, ``admin``, any name) places the account in the authorization
    matrix, together with the RoE's ``access_rules``. ``private_text`` is a text
    that only this account's own objects contain. A discovered query parameter
    may be a page number as well as an object reference, and both change the
    reply; only this text shows whose data came back, so such parameters are
    tested for IDOR only against accounts that declare one.
    """

    name: str
    headers: dict[str, str] = field(default_factory=dict)
    owned_object_ids: list[str] = field(default_factory=list)
    login: LoginSpec | None = None
    role: str = ""
    private_text: str = ""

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
        login = data.get("login")
        role = _optional_str(data, "role", f"account {name!r}").strip()
        if role.lower() == ANONYMOUS:
            raise ValueError(
                f"account {name!r}: the role {ANONYMOUS!r} is reserved for requests "
                "without credentials"
            )
        text = _optional_str(data, "private_text", f"account {name!r}").strip()
        if data.get("private_text") is not None and len(text) < MIN_PRIVATE_TEXT:
            raise ValueError(
                f"account {name!r}: 'private_text' must have at least {MIN_PRIVATE_TEXT} characters"
            )
        # A page that merely echoes the requested id would contain it.
        if text and any(text.casefold() in str(v).casefold() for v in owned):
            raise ValueError(
                f"account {name!r}: 'private_text' must not be part of an owned object id; "
                "give a text from the object's content"
            )
        return cls(
            name=name,
            headers={str(k): str(v) for k, v in headers.items()},
            owned_object_ids=[str(v) for v in owned],
            login=LoginSpec.from_dict(login, name) if login is not None else None,
            role=role,
            private_text=text,
        )


# The role of a request without credentials; no account can declare it.
ANONYMOUS = "anonymous"

# Shorter texts turn up on unrelated pages by chance.
MIN_PRIVATE_TEXT = 4


@dataclass
class AccessRule:
    """What the operator says the application's own access policy is for a path.

    Whether a role *should* read a page is a decision of the application's
    owner. It cannot be observed from outside, so Paratz never guesses it: it
    only tests a role against a rule written here.

    - ``roles``: the only roles meant to read this path. Another role that
      reads it is a vertical privilege escalation.
    - ``restricted_text``: a text that only the restricted page contains. It
      lets Paratz test the page without any credentials too: without it, a page
      open to everyone cannot be told from a login page. Needs ``roles``.
    - ``all_objects``: the roles meant to read *every* object under this path,
      whoever owns it (a support team, or every user for a shared catalogue).
      They are not probed for IDOR there; an empty list means nobody.

    ``path`` is a glob matched like ``scope.denied_paths``. For ``roles`` and for
    ``all_objects``, the first rule that matches the path and carries it applies.
    """

    path: str
    roles: list[str] | None = None
    all_objects: list[str] | None = None
    restricted_text: str = ""

    @classmethod
    def from_dict(cls, data: object) -> AccessRule:
        if not isinstance(data, dict):
            raise ValueError("each entry of 'access_rules' must be a JSON object")  # noqa: TRY004
        path = data.get("path")
        if not isinstance(path, str) or not path.startswith("/"):
            raise ValueError(f"access rule: 'path' must start with '/', got {path!r}")
        where = f"access rule {path!r}"
        # A misspelt key would silently drop part of the policy.
        unknown = sorted(set(data) - {"path", "roles", "all_objects", "restricted_text"})
        if unknown:
            raise ValueError(f"{where}: unknown setting(s) {', '.join(map(str, unknown))}")
        roles, all_objects = (
            [r.strip() for r in _string_list(data, key, where=f"{where}: ")]
            if data.get(key) is not None
            else None
            for key in ("roles", "all_objects")
        )
        if roles is None and all_objects is None:
            raise ValueError(f"{where}: give 'roles' and/or 'all_objects'")
        if roles is not None and not roles:
            raise ValueError(f"{where}: 'roles' must name at least one role")
        text = _optional_str(data, "restricted_text", where).strip()
        if data.get("restricted_text") is not None:
            if not text:
                raise ValueError(f"{where}: 'restricted_text' must not be empty")
            if roles is None or ANONYMOUS in (r.lower() for r in roles):
                raise ValueError(
                    f"{where}: 'restricted_text' needs 'roles', without {ANONYMOUS!r}: it "
                    "tests whether the page can be read without logging in"
                )
        return cls(path=path, roles=roles, all_objects=all_objects, restricted_text=text)

    @property
    def is_literal(self) -> bool:
        """True when ``path`` names one page rather than a pattern."""
        return not any(c in self.path for c in "*?[")

    def covers(self, url: str) -> bool:
        path = normalize_path(urllib.parse.urlsplit(url).path)
        # '/admin/*' also covers '/admin' itself, as in scope.denied_paths.
        return _match(path, self.path) or (
            self.path.endswith("/*") and _match(path, self.path[:-2])
        )


@dataclass
class MassAssignmentRule:
    """Fields an account must not be able to set on its *own* object.

    The only setting that makes Paratz change data (it puts the original value
    back), so it is written out per endpoint, never inferred, and it does nothing
    unless ``allow_destructive`` is true as well.

    - ``path``: receives ``PATCH`` with one field. ``{id}`` stands for the
      account's first ``owned_object_ids`` entry; a literal id is refused, so a
      typing error cannot point the write at somebody else's object.
    - ``read_path``: a ``GET`` that returns the stored object as JSON
      (default: ``path``). ``object`` is the dotted path to it in the reply.
    - ``fields``: each protected field and the value to try.
    """

    path: str
    account: str
    fields: dict[str, Any]
    read_path: str
    object_path: str = ""

    @classmethod
    def from_dict(cls, data: object, accounts: list[Account]) -> MassAssignmentRule:
        if not isinstance(data, dict):
            raise ValueError("each entry of 'mass_assignment' must be a JSON object")  # noqa: TRY004
        where = f"mass_assignment {data.get('path')!r}"
        unknown = sorted(set(data) - {"path", "account", "fields", "read_path", "object"})
        if unknown:
            raise ValueError(f"{where}: unknown setting(s) {', '.join(map(str, unknown))}")
        account = next((a for a in accounts if a.name == data.get("account")), None)
        if account is None:
            raise ValueError(f"{where}: 'account' must name one of the accounts")
        path = data.get("path")
        read_path = data.get("read_path", path)
        for key, value in (("path", path), ("read_path", read_path)):
            _own_object_path(value, f"{where}: '{key}'", account)
        fields = data.get("fields")
        if not isinstance(fields, dict) or not fields or not all(k.strip() for k in fields):
            raise ValueError(f"{where}: 'fields' must map at least one field to the value to try")
        if any(isinstance(v, str) and _has_placeholder(v) for v in fields.values()):
            raise ValueError(f"{where}: 'fields' still contains a template placeholder")
        return cls(
            path=path,
            account=account.name,
            fields=dict(fields),
            read_path=read_path,
            object_path=_optional_str(data, "object", where),
        )


@dataclass
class GraphqlRule:
    """A GraphQL endpoint of the target, and the fields it must not show everyone.

    - ``path``: the endpoint, on the target's own origin.
    - ``schema``: a saved introspection result (JSON). Without it Paratz sends one
      introspection query, without credentials, when it discovers inputs.
    - ``restricted_fields``: ``"Type.field"`` -> the only roles meant to read it.
      Like ``access_rules``, this is the operator's knowledge, never guessed.
    """

    path: str
    schema: str = ""
    restricted_fields: dict[str, list[str]] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: object) -> GraphqlRule:
        if not isinstance(data, dict):
            raise ValueError("each entry of 'graphql' must be a JSON object")  # noqa: TRY004
        path = data.get("path")
        where = f"graphql {path!r}"
        unknown = sorted(set(data) - {"path", "schema", "restricted_fields"})
        if unknown:
            raise ValueError(f"{where}: unknown setting(s) {', '.join(map(str, unknown))}")
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or path.startswith("//")
            or any(c in path for c in "?#*\\")
            or not path.isprintable()
        ):
            raise ValueError(f"{where}: 'path' must be a plain path that starts with one '/'")
        fields = data.get("restricted_fields")
        if fields is None:
            fields = {}
        if not isinstance(fields, dict):
            raise ValueError(f"{where}: 'restricted_fields' must be a JSON object")  # noqa: TRY004
        restricted: dict[str, list[str]] = {}
        for name in fields:
            if not re.fullmatch(r"[_A-Za-z][_0-9A-Za-z]*\.[_A-Za-z][_0-9A-Za-z]*", name):
                raise ValueError(f"{where}: write restricted fields as 'Type.field', got {name!r}")
            roles = [r.strip() for r in _string_list(fields, name, where=f"{where}: ")]
            if not roles or not all(roles) or ANONYMOUS in (r.lower() for r in roles):
                raise ValueError(
                    f"{where}: {name!r} must name the roles that may read it, without {ANONYMOUS!r}"
                )
            restricted[name] = roles
        return cls(path, _optional_str(data, "schema", where), restricted)


def _own_object_path(path: object, where: str, account: Account) -> None:
    """Refuse a path that may name anything but the account's own object."""
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise ValueError(f"{where} must start with a single '/', got {path!r}")
    if any(c in path for c in "?#*[]%\\") or not path.isprintable():
        raise ValueError(f"{where} must be a plain path, without a query, pattern or encoding")
    segments = path.split("/")
    for segment in segments:
        if segment in (".", "..") or (segment != "{id}" and ("{" in segment or "}" in segment)):
            raise ValueError(f"{where}: unexpected path segment {segment!r}")
        if _looks_like_id(segment) or segment in account.owned_object_ids:
            raise ValueError(
                f"{where}: write {{id}} instead of {segment!r}; it stands for the first "
                "object id the account owns"
            )
    if "{id}" in segments and not account.owned_object_ids:
        raise ValueError(f"{where}: {{id}} needs 'owned_object_ids' on the account")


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
    accounts: list[Account] = field(default_factory=list)
    # Local OpenAPI/Swagger files describing the target's API (see openapi.py).
    # They only add inputs to test; the scope above still decides every URL.
    api_specs: list[str] = field(default_factory=list)
    # Local source folders of the target (see source.py). Like a specification
    # they only add inputs; the code is parsed, never run.
    source_dirs: list[str] = field(default_factory=list)
    # The application's intended access policy, for the authorization matrix.
    # Rules never widen the scope: every URL still passes the check above.
    access_rules: list[AccessRule] = field(default_factory=list)
    # GraphQL endpoints; only ``query`` operations are ever sent (see graphql.py).
    graphql: list[GraphqlRule] = field(default_factory=list)
    # Protected fields to try to set on a test account's own object. These tests
    # change data and restore it; inert unless ``allow_destructive`` is true.
    mass_assignment: list[MassAssignmentRule] = field(default_factory=list)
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
        rules = data.get("access_rules")
        if rules is not None and not isinstance(rules, list):
            raise ValueError("'access_rules' must be a list of objects")
        mass = data.get("mass_assignment")
        if mass is not None and not isinstance(mass, list):
            raise ValueError("'mass_assignment' must be a list of objects")
        graphql = data.get("graphql")
        if graphql is not None and not isinstance(graphql, list):
            raise ValueError("'graphql' must be a list of objects")
        roe = cls(
            authorized_by=authorized_by,
            scope=scope,
            impact_level=ImpactLevel(data.get("impact_level", "moderate")),
            allow_destructive=_strict_bool(data, "allow_destructive", False),
            max_requests_per_second=_rate_limit(data),
            consensus_runs=_consensus_runs(data),
            accounts=accounts,
            api_specs=_string_list(data, "api_specs", where=""),
            source_dirs=_string_list(data, "source_dirs", where=""),
            access_rules=[AccessRule.from_dict(r) for r in rules or []],
            graphql=[GraphqlRule.from_dict(g) for g in graphql or []],
            mass_assignment=[MassAssignmentRule.from_dict(m, accounts) for m in mass or []],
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
            fields.append((f"accounts[{account.name}].private_text", account.private_text))
            if account.login is not None:
                fields.append((f"accounts[{account.name}].login.url", account.login.url))
                fields += [
                    (f"accounts[{account.name}].login.fields", v)
                    for v in account.login.fields.values()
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
        roe = cls.from_dict(json.loads(text))
        # Relative specification and source paths are relative to the RoE file.
        roe.api_specs = [str(Path(path).parent / spec) for spec in roe.api_specs]
        roe.source_dirs = [str(Path(path).parent / folder) for folder in roe.source_dirs]
        for rule in roe.graphql:
            if rule.schema:
                rule.schema = str(Path(path).parent / rule.schema)
        return roe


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
        "you have no test accounts. Instead of a pasted session header, an "
        "account can carry a 'login' block (url, fields, fields_from_env) and "
        "Paratz logs in and refreshes the session itself."
    ),
}


def write_template(path: str | Path) -> None:
    Path(path).write_text(json.dumps(TEMPLATE, indent=2) + "\n", encoding="utf-8")
