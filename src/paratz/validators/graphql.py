"""Deterministic validator for GraphQL field-level authorization.

The operator declares which roles may read a field (``restricted_fields``); this
experiment establishes who actually can:

    privileged : an allowed role reads the field            -> the real values
    actor      : the role under test sends the same query   -> under test
    control    : the role under test asks for an operation
                 that does not exist                        -> mock-server control

Confirmed only when ALL hold, reproducibly:

1. ``privileged`` gets at least one value that is not empty.
2. ``actor`` gets the same value *on the same object* (matched by the object's id
   where the query can return several). A masked value differs, so it is no proof.
3. ``control`` returns no data: the endpoint does not answer everything alike.

Unlike a web page, the reply names the field it carries, so it cannot be a login
page. That is why a request without credentials can be judged here without the
``restricted_text`` a page needs.
"""

from __future__ import annotations

import json
from typing import Any

from ..findings import Evidence
from ..graphql import GraphqlSpec, Route
from ..http import HttpClient
from .access import _has_data
from .base import ValidationResult

TECHNIQUE = "GraphQL field role differential"
MISSING_OPERATION = "paratzNoSuchField"

# (id of the object, value of the field), both as canonical JSON.
Reading = tuple[str, str]


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


def _objects(value: Any, path: tuple[str, ...]) -> list[dict]:
    if isinstance(value, list):
        return [o for v in value for o in _objects(v, path)]
    if not isinstance(value, dict):
        return []
    return _objects(value.get(path[0]), path[1:]) if path else [value]


def readings(route: Route, value: Any) -> tuple[set[Reading], bool]:
    """The non-empty values of the restricted field, and whether any came back.

    The second item is also true for ``false``, ``0`` or ``""``: values that
    prove nothing, but show that the field was not refused.
    """
    if not route.leaf:
        found = [("", value)]
    else:
        found = [
            (_canonical(o.get(route.anchor)) if route.anchor else "", o.get(route.leaf))
            for o in _objects(value, route.parent)
        ]
        if route.anchor:
            found = [(key, v) for key, v in found if key != "null"]
    return (
        {(key, _canonical(v)) for key, v in found if _has_data(v)},
        any(v is not None for _, v in found),
    )


class GraphqlFieldValidator:
    """Proves (or refutes) that a role reads a field reserved for other roles."""

    vuln_class = "graphql"

    def validate(
        self,
        http: HttpClient,
        route: Route,
        value: str,
        role: str,
        actor_headers: dict[str, str] | None,
        privileged_role: str,
        privileged_headers: dict[str, str],
    ) -> ValidationResult:
        def undecided(reason: str) -> ValidationResult:
            return ValidationResult(False, TECHNIQUE, reason, inconclusive=reason)

        spec = route.spec
        if not privileged_headers:
            return undecided(f"the '{privileged_role}' account carries no credentials")
        if actor_headers == privileged_headers:
            return undecided("both accounts carry the same credentials")

        privileged = spec.read(http, value, privileged_headers)
        allowed, _ = readings(route, privileged.value)
        if privileged.status != 200 or not allowed:
            return undecided(f"the '{privileged_role}' account itself got no value for the field")

        actor = spec.read(http, value, actor_headers)
        got, answered = readings(route, actor.value)
        if actor.status != 200 or not answered:
            return ValidationResult(False, TECHNIQUE, f"'{role}' got no value for the field")
        shared = got & allowed
        if not shared:
            return undecided(f"'{role}' got other or empty values than '{privileged_role}'")

        control = GraphqlSpec.build(spec.url, MISSING_OPERATION, None, None)
        if control.read(http, "", actor_headers).value is not None:
            return undecided("the endpoint also returns data for a field that does not exist")

        # A real flaw behaves the same way again.
        again, _ = readings(route, spec.read(http, value, actor_headers).value)
        shared &= again
        if not shared:
            return undecided("the values were not the same on a second request")

        who = "without credentials" if actor_headers is None else f"as {role}"
        return ValidationResult(
            confirmed=True,
            technique=TECHNIQUE,
            detail=(
                f"The rules of engagement reserve this field for other roles than '{role}', yet "
                f"a query sent {who} received the same value(s) for the same object(s) as the "
                f"'{privileged_role}' account, reproducibly. A field that does not exist returns "
                "no data, so this is not a generic reply. The values are left out of this report."
            ),
            evidence=[
                Evidence(
                    description=f"'{privileged_role}' (allowed) reads the field",
                    request=f"{spec.describe(value)} as {privileged_role}",
                    response=f"HTTP {privileged.status}, {len(allowed)} value(s)",
                ),
                Evidence(
                    description=f"'{role}' (not allowed) receives the same value(s)",
                    request=f"{spec.describe(value)} {who}",
                    response=f"HTTP {actor.status}, {len(shared)} identical value(s)",
                ),
                Evidence(
                    description="A field that does not exist returns no data",
                    request=f"{control.describe('')} {who}",
                ),
                Evidence(description=f"Reproduced: '{role}' read the field on a second request."),
            ],
        )
