"""Saved proofs: what a later run needs to repeat the proof of each finding.

``paratz scan`` writes ``proofs.json`` next to the report. A proof names the
experiment (class, URL, parameter, object ids, *names* of accounts and roles) and
nothing that authorizes it. Sessions, passwords, private texts and the rules
themselves are read from the rules of engagement again when it is replayed, and
SQL and script payloads are rebuilt by Paratz from a named shape. A saved file
can therefore ask for a test, but not bring its own payload or permission.

The file still says where a target is vulnerable: treat it like the report.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import __version__
from .consensus import merge_replay, signature_of
from .findings import Finding, Severity
from .validators.sqli import ALLOWED_BOUNDARIES, ALLOWED_TERMINATORS
from .validators.xss import CATALOG

PROOFS_FILE = "proofs.json"
FORMAT = 1
MAX_BYTES = 10 * 1024 * 1024
OPEN, FIXED = "open", "fixed"

_TEXT = (str,)
_POINT = {"url": _TEXT, "param": _TEXT, "location": _TEXT, "siblings": (dict,)}
# kind -> the fields a step must have, and their types.
_STEPS: dict[str, dict[str, tuple[type, ...]]] = {
    "sqli": {**_POINT, "value": _TEXT, "boundary": _TEXT, "terminator": _TEXT, "status": (int,)},
    "xss": {**_POINT, "value": _TEXT, "context": _TEXT},
    "idor": {
        **_POINT,
        "attacker": _TEXT,
        "victim": _TEXT,
        "victim_value": _TEXT,
        "attacker_value": _TEXT,
        "private": (bool,),
    },
    "graphql-object": {
        "url": _TEXT,
        "param": _TEXT,
        "attacker": _TEXT,
        "victim": _TEXT,
        "victim_value": _TEXT,
        "attacker_value": _TEXT,
    },
    "graphql-field": {
        "url": _TEXT,
        "field": _TEXT,
        "role": _TEXT,
        "operation": _TEXT,
        "path": (list,),
    },
    "access": {"url": _TEXT, "role": _TEXT},
    "mass": {"url": _TEXT, "field": _TEXT, "account": _TEXT},
}
_LOCATIONS = {
    "sqli": ("query", "form", "json", "path"),
    "idor": ("query", "form", "json", "path"),
    "xss": ("query", "form", "path"),
}


class ProofError(ValueError):
    """The proof file cannot be used."""


@dataclass
class Proof:
    """One proven finding and the experiments that prove it."""

    signature: str
    title: str
    severity: str
    target: str
    cwe: str | None = None
    # ``fixed`` once a re-test showed it; the proof is kept, so that a flaw that
    # comes back is noticed.
    status: str = OPEN
    steps: list[dict[str, Any]] = field(default_factory=list)

    @property
    def origin(self) -> tuple[str, str]:
        parts = urlsplit(self.target)
        return parts.scheme, parts.netloc


def _check_step(step: Any) -> None:
    if not isinstance(step, dict) or step.get("kind") not in _STEPS:
        raise ProofError("a step has an unknown 'kind'")
    kind = step["kind"]
    for name, types in _STEPS[kind].items():
        value = step.get(name)
        if not isinstance(value, types) or (isinstance(value, bool) and bool not in types):
            raise ProofError(f"a '{kind}' step has no valid '{name}'")
    if urlsplit(step["url"]).scheme not in ("http", "https"):
        raise ProofError(f"a '{kind}' step has no http(s) 'url'")
    if kind in _LOCATIONS:
        if step["location"] not in _LOCATIONS[kind]:
            raise ProofError(f"a '{kind}' step has an unknown 'location'")
        index = step.get("segment_index")
        segments = len(urlsplit(step["url"]).path.split("/"))
        if step["location"] == "path" and (type(index) is not int or not 0 < index < segments):
            raise ProofError(f"a '{kind}' step has no valid 'segment_index'")
    if kind == "sqli" and (
        step["boundary"] not in ALLOWED_BOUNDARIES or step["terminator"] not in ALLOWED_TERMINATORS
    ):
        raise ProofError("a 'sqli' step has an unknown payload shape")
    if kind == "xss" and step["context"] not in CATALOG:
        raise ProofError("an 'xss' step has an unknown 'context'")


def load_proofs(path: str | Path) -> list[Proof]:
    """Read a proof file. Raises :class:`ProofError` rather than skip an entry:
    a proof that is silently left out would look like nothing to re-test."""
    path = Path(path)
    try:
        if path.stat().st_size > MAX_BYTES:
            raise ProofError(f"{path}: larger than {MAX_BYTES} bytes")
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ProofError(f"cannot read {path}: {exc.strerror or exc}") from exc
    except (ValueError, RecursionError) as exc:
        if isinstance(exc, ProofError):
            raise
        raise ProofError(f"{path} is not valid JSON") from exc
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise ProofError(f"{path}: not a Paratz proof file of format {FORMAT}")
    entries = data.get("proofs")
    if not isinstance(entries, list):
        raise ProofError(f"{path}: 'proofs' must be a list")
    proofs = []
    for number, entry in enumerate(entries, 1):
        try:
            proofs.append(_proof(entry))
        except ValueError as exc:  # ProofError, or a URL that cannot be parsed
            raise ProofError(f"{path}: proof {number}: {exc}") from exc
    return proofs


def _proof(entry: Any) -> Proof:
    if not isinstance(entry, dict):
        raise ProofError("must be an object")
    for name in ("signature", "title", "severity", "target"):
        if not isinstance(entry.get(name), str) or not entry[name]:
            raise ProofError(f"no valid '{name}'")
    if entry["severity"] not in [s.value for s in Severity]:
        raise ProofError("unknown 'severity'")
    if entry.get("status") not in (OPEN, FIXED):
        raise ProofError(f"'status' must be '{OPEN}' or '{FIXED}'")
    if not isinstance(entry.get("cwe"), (str, type(None))):
        raise ProofError("no valid 'cwe'")
    if not isinstance(entry.get("steps"), list) or not entry["steps"]:
        raise ProofError("'steps' must be a list with at least one step")
    for step in entry["steps"]:
        _check_step(step)
    urlsplit(entry["target"])
    return Proof(**{name: entry.get(name) for name in Proof.__dataclass_fields__})


def save_proofs(path: str | Path, proofs: list[Proof]) -> None:
    """Write the file in one move, so that an interruption cannot truncate it."""
    path = Path(path)
    data = {"format": FORMAT, "tool": __version__, "proofs": [asdict(p) for p in proofs]}
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def update_proofs(
    earlier: Iterable[Proof], findings: list[Finding], fixed: set[str]
) -> list[Proof]:
    """The proofs after a run: every finding open, every earlier proof kept.

    ``fixed`` has the signatures that the run showed to be fixed. An earlier
    proof that the run did not decide keeps its status.
    """
    known = {p.signature: p for p in earlier}
    for f in findings:
        if not (f.is_reportable and f.replay):
            continue
        signature = signature_of(f)
        old = known.get(signature)
        known[signature] = Proof(
            signature=signature,
            title=f.title,
            severity=f.severity.value,
            target=f.target,
            cwe=f.cwe,
            steps=merge_replay([f.replay, old.steps if old else []]),
        )
    for signature in fixed:
        known[signature].status = FIXED
    return list(known.values())
