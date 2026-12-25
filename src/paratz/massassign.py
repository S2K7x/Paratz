"""Which mass-assignment tests a scan runs (see ``validators/massassign.py``).

These tests write data, so nothing is discovered or guessed: each one comes from
a ``mass_assignment`` entry of the rules of engagement, and runs only if
``allow_destructive`` is true there as well. The reviewed plan and the
coordinator both use :func:`mass_plan`, so they cannot disagree. See ADR-0009.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import quote, urlsplit

from .agents.massassign import MassAssignmentProbe
from .roe import Account, RulesOfEngagement

PROVEN, REFUSED = "accepted (proven)", "ignored or refused"


@dataclass
class MassCell:
    """One tested field, as the report shows it."""

    url: str
    field: str
    account: str
    outcome: str = "not tested"  # PROVEN | REFUSED | "not concluded" | "not tested"
    detail: str = ""


@dataclass
class MassPlan:
    probes: list[MassAssignmentProbe] = field(default_factory=list)
    # Declared entries that could not be turned into a test, and why.
    notes: list[str] = field(default_factory=list)


def mass_test_id(probe: MassAssignmentProbe) -> str:
    return f"mass:{probe.field}:{probe.account.name}@{probe.url}"


def mass_plan(target: str, roe: RulesOfEngagement, accounts: list[Account]) -> MassPlan:
    """One probe per declared field; ``accounts`` are the usable ones."""
    plan = MassPlan()
    parts = urlsplit(target)
    origin = f"{parts.scheme}://{parts.netloc}"
    by_name = {a.name: a for a in accounts}
    seen: set[str] = set()
    for entry in roe.mass_assignment:
        where = f"PATCH {entry.path} (fields {', '.join(entry.fields)})"
        if not roe.allow_destructive:
            plan.notes.append(
                f"{where}: this test changes data, and 'allow_destructive' is not true"
            )
            continue
        account = by_name.get(entry.account)
        if account is None:
            plan.notes.append(f"{where}: the account '{entry.account}' is not usable")
            continue
        own_id = quote(account.owned_object_ids[0], safe="") if account.owned_object_ids else ""
        url, read_url = (
            origin + quote(path, safe="/{}%:@!$&'()+,;=~").replace("{id}", own_id)
            for path in (entry.path, entry.read_path)
        )
        outside = [u for u in (url, read_url) if not roe.scope.is_authorized(u)]
        if outside:
            plan.notes.append(f"{where}: {outside[0]} is out of the authorized scope")
            continue
        for name, value in entry.fields.items():
            probe = MassAssignmentProbe(
                url, read_url, account, name, value, object_path=entry.object_path
            )
            if mass_test_id(probe) not in seen:
                seen.add(mass_test_id(probe))
                plan.probes.append(probe)
    return plan
