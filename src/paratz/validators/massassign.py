"""Deterministic validator for mass assignment (write, read back, restore).

Mass assignment (CWE-915) is an endpoint that stores every field it is sent, so
a user who adds ``"role": "admin"`` to a profile update becomes one. Whether it
happens can only be seen by writing, so this is the one experiment that changes
data. It works on one field of the test account's own object and puts it back:

    before  : read the object twice   -> the field exists and holds still
    write   : PATCH {field: probe}    -> only that field is sent
    after   : read the object again   -> under test
    restore : PATCH {field: original}, then read again to check

Confirmed only when a separate read shows exactly the probe value where the
original one was. The reply to the ``PATCH`` proves nothing: an application may
echo a field that it does not store.

Nothing is written unless the original value is known, because it could not be
put back. Restoring is attempted whatever happens after the write (a network
failure, Ctrl-C), and ``not_restored`` is set when it could not be verified.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ..findings import Evidence
from ..http import HttpClient, HttpResponse, TransportError
from .access import _redirected
from .base import ValidationResult

TECHNIQUE = "write, read back, restore"
RESTORE_ATTEMPTS = 2


def same_value(a: Any, b: Any) -> bool:
    """JSON equality. Python's ``==`` would take ``True`` for ``1``."""
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def read_object(url: str, resp: HttpResponse, object_path: str) -> dict[str, Any] | None:
    """The JSON object at ``object_path`` (dotted, may be empty) of a reply."""
    if resp.status != 200 or _redirected(url, resp):
        return None
    try:
        value = json.loads(resp.body)
    except (ValueError, RecursionError):
        return None
    for key in object_path.split(".") if object_path else []:
        value = value.get(key) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else None


@dataclass
class MassAssignmentValidator:
    """Proves (or refutes) that an account can set one protected field."""

    vuln_class = "mass_assignment"
    cwe = "CWE-915"

    # What happened to the data, for the audit log and the report.
    written: bool = False
    write_status: int = 0
    not_restored: bool = False
    # Other fields that differ from before once the field was put back
    # (an ``updated_at``, or a side effect of the write).
    also_changed: tuple[str, ...] = ()

    def validate(
        self,
        http: HttpClient,
        url: str,
        read_url: str,
        field: str,
        probe: Any,
        headers: dict[str, str],
        object_path: str = "",
        before_write: Callable[[Any], None] = lambda original: None,
    ) -> ValidationResult:
        """``before_write`` gets the original value before anything is sent."""

        def undecided(reason: str) -> ValidationResult:
            return ValidationResult(False, TECHNIQUE, reason, inconclusive=reason)

        def read() -> dict[str, Any] | None:
            return read_object(read_url, http.get(read_url, headers=headers), object_path)

        before = read()
        if before is None:
            return undecided("the account cannot read the object as JSON; nothing was written")
        if field not in before:
            return undecided(
                "the field is not in the object that is read back, so it could not be "
                "restored; nothing was written"
            )
        original = before[field]
        if same_value(original, probe):
            return undecided("the field already has that value; nothing was written")
        again = read()
        if again is None or not same_value(again.get(field), original):
            return undecided("the field changes by itself between two reads; nothing was written")

        before_write(original)
        self.written = True
        unchanged = False
        try:
            reply = http.request("PATCH", url, headers=headers, json_body={field: probe})
            self.write_status = reply.status
            after = read()
            unchanged = after is not None and field in after and same_value(after[field], original)
        finally:
            if not unchanged:
                self._restore(http, url, read, field, before, headers)

        if unchanged:
            return ValidationResult(
                False, TECHNIQUE, f"the field kept its value (PATCH: HTTP {reply.status})"
            )
        if after is None:
            return undecided("the object could not be read after the write")
        if field not in after or not same_value(after[field], probe):
            return undecided("the write changed the field, but not to the value that was sent")

        shown, was = json.dumps(probe), json.dumps(original)
        restored = (
            "could NOT be restored" if self.not_restored else "was restored and read back again"
        )
        return ValidationResult(
            confirmed=True,
            technique=TECHNIQUE,
            detail=(
                f"The rules of engagement say this account must not be able to set '{field}'. "
                f"It sent that field in an update of its own object, and a separate read then "
                f"showed {shown} instead of {was}: the application stored it. "
                f"The original value {restored}."
            ),
            evidence=[
                Evidence(
                    description="Before: the field, the same in two reads",
                    request=f"GET {read_url}",
                    response=f"{field} = {was}",
                ),
                Evidence(
                    description="The account sends the protected field",
                    request=f"PATCH {url} [json body: {json.dumps({field: probe})}]",
                    response=f"HTTP {reply.status}",
                ),
                Evidence(
                    description="After: a separate read shows the value was stored",
                    request=f"GET {read_url}",
                    response=f"{field} = {shown}",
                ),
                Evidence(description=f"The original value {restored}."),
            ],
        )

    def _restore(
        self,
        http: HttpClient,
        url: str,
        read: Callable[[], dict[str, Any] | None],
        field: str,
        before: dict[str, Any],
        headers: dict[str, str],
    ) -> None:
        self.not_restored = True  # until a read shows otherwise
        for _ in range(RESTORE_ATTEMPTS):
            try:
                http.request("PATCH", url, headers=headers, json_body={field: before[field]})
                now = read()
            except TransportError:
                continue
            if now is not None and field in now and same_value(now[field], before[field]):
                self.not_restored = False
                self.also_changed = tuple(
                    sorted(
                        k
                        for k in {*before, *now}
                        if (k in before) != (k in now) or not same_value(before.get(k), now.get(k))
                    )
                )
                return
