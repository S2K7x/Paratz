"""Deterministic SQL-injection validator (boolean-based differential oracle).

The oracle does not look for SQL error strings (those are easy to fake and easy
to suppress). Instead it runs a differential experiment the application's own
logic answers:

    baseline  : param = V                 (the original value)
    true-probe: param = V <AND 1=1>       (a condition that is always true)
    false-probe: param = V <AND 1=2>      (a condition that is always false)

If the parameter is concatenated into a SQL query, the database evaluates the
injected condition, so:

    response(true-probe)  == response(baseline)   (query unchanged in effect)
    response(false-probe) != response(baseline)   (query now matches nothing)

A target that is *not* injectable treats the whole payload as a literal value,
so the true-probe already differs from the baseline and the oracle stays
negative. A static page makes every response equal, so the false-probe does not
differ and the oracle stays negative too. The experiment is repeated once to
require the behaviour to be reproducible before it is believed.

Two injection contexts are tried: numeric (payload appended bare) and
single-quoted string (payload breaks out of the quotes). Error strings, when
present, are attached as corroborating evidence only — never as the proof.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..findings import Evidence
from ..http import HttpClient, HttpResponse
from .base import ValidationResult, Validator

# Corroborating only; never the sole basis for a confirmation.
_SQL_ERROR_SIGNATURES = (
    "sql syntax",
    "sqlite3.",
    "syntaxerror",
    "unrecognized token",
    "psycopg2",
    "ora-0",
    "you have an error in your sql",
    "unclosed quotation mark",
    'near "',
)


@dataclass
class _Context:
    name: str
    true_payload: str
    false_payload: str


# The model-guided step may only pick a context SHAPE from these whitelists.
# Paratz builds the probe payloads itself, always as the harmless 1=1 / 1=2
# boolean differential — so no model output can introduce destructive SQL.
ALLOWED_BOUNDARIES = frozenset({"", "'", '"', ")", "')", '")', "'))", "`"})
ALLOWED_TERMINATORS = frozenset({"", "-- -", "--", "#", "/*"})


def _contexts(value: str) -> list[_Context]:
    """The deterministic default contexts, tried when nothing else is supplied."""
    return [
        _Context("numeric", f"{value} AND 1=1", f"{value} AND 1=2"),
        _Context("string", f"{value}' AND '1'='1", f"{value}' AND '1'='2"),
    ]


def build_context(value: str, boundary: str, terminator: str, name: str = "") -> _Context | None:
    """Build one boolean-differential context from a (boundary, terminator) shape.

    Returns ``None`` if the shape is not in the whitelist or cannot form a
    well-balanced probe. The injected condition is always ``1=1`` / ``1=2``.
    """
    if boundary not in ALLOWED_BOUNDARIES or terminator not in ALLOWED_TERMINATORS:
        return None

    if terminator:
        # Comment style: break out, inject the boolean, comment out the rest.
        true = f"{value}{boundary} AND 1=1{terminator}"
        false = f"{value}{boundary} AND 1=2{terminator}"
    elif boundary == "":
        true, false = f"{value} AND 1=1", f"{value} AND 1=2"
    elif boundary == "'":
        true, false = f"{value}' AND '1'='1", f"{value}' AND '1'='2"
    elif boundary == '"':
        true, false = f'{value}" AND "1"="1', f'{value}" AND "1"="2'
    else:
        # A parenthesis/compound boundary cannot be re-balanced without a
        # comment terminator; skip rather than emit malformed SQL.
        return None

    label = name.strip() or f"{boundary or 'numeric'} {terminator}".strip()
    return _Context(label, true, false)


def _same(a: HttpResponse, b: HttpResponse) -> bool:
    return a.status == b.status and a.normalized_body == b.normalized_body


def _has_sql_error(resp: HttpResponse) -> bool:
    low = resp.body.lower()
    return any(sig in low for sig in _SQL_ERROR_SIGNATURES)


class SqliValidator(Validator):
    vuln_class = "sql_injection"
    cwe = "CWE-89"

    def validate(
        self,
        http: HttpClient,
        url: str,
        param: str,
        baseline_value: str,
        contexts: list[_Context] | None = None,
        *,
        method: str = "GET",
        location: str = "query",
        body: dict[str, str] | None = None,
    ) -> ValidationResult:
        """Prove or refute injection at ``param``.

        ``contexts`` is the ordered list of context shapes to try; when omitted,
        the deterministic defaults (numeric + single-quoted string) are used. The
        model-guided step passes a wider, prioritized list here — but every
        context is still only a boolean differential, and proof is unchanged.

        ``location`` says where the tested parameter is injected: ``"query"``
        (the default, merged into the URL query, exactly as through v0.3),
        ``"form"`` (an ``application/x-www-form-urlencoded`` body field) or
        ``"json"`` (a JSON body field). For a body location ``body`` carries the
        sibling fields that ride along, and ``method`` the method to use (POST by
        convention). The differential oracle is identical in every location.
        """

        def send(value: str) -> HttpResponse:
            if location == "query":
                return http.request(method, url, params={param: value})
            merged = dict(body or {})
            merged[param] = value
            if location == "json":
                return http.request(method, url, json_body=merged)
            return http.request(method, url, data=merged)

        def where(value: str) -> str:
            if location == "query":
                return f"GET {url} [{param}={value}]"
            return f"{method} {url} [{location} body: {param}={value}]"

        baseline = send(baseline_value)

        for ctx in contexts or _contexts(baseline_value):
            true_resp = send(ctx.true_payload)
            false_resp = send(ctx.false_payload)

            true_matches = _same(true_resp, baseline)
            false_differs = not _same(false_resp, baseline)
            if not (true_matches and false_differs):
                continue

            # Reproduce once: a real injection behaves the same way again.
            true_again = send(ctx.true_payload)
            false_again = send(ctx.false_payload)
            if not (_same(true_again, baseline) and not _same(false_again, baseline)):
                continue

            corroborating = ""
            if _has_sql_error(false_resp) or _has_sql_error(true_resp):
                corroborating = " A database error string was also observed (corroborating)."

            evidence = [
                Evidence(
                    description=f"Baseline: {param}={baseline_value!r}",
                    request=where(baseline_value),
                    response=f"HTTP {baseline.status}, {len(baseline.body)} bytes",
                ),
                Evidence(
                    description=(
                        f"Always-true probe ({ctx.name} context): "
                        f"{param}={ctx.true_payload!r} -> same as baseline"
                    ),
                    request=where(ctx.true_payload),
                    response=f"HTTP {true_resp.status}, {len(true_resp.body)} bytes",
                ),
                Evidence(
                    description=(
                        f"Always-false probe ({ctx.name} context): "
                        f"{param}={ctx.false_payload!r} -> differs from baseline"
                    ),
                    request=where(ctx.false_payload),
                    response=f"HTTP {false_resp.status}, {len(false_resp.body)} bytes",
                ),
                Evidence(description="Reproduced: true/false behaviour held on a second run."),
            ]
            return ValidationResult(
                confirmed=True,
                technique=f"boolean-based blind ({ctx.name} context)",
                detail=(
                    f"Parameter {param!r} is injectable: an always-true condition left the "
                    f"response identical to the baseline while an always-false condition "
                    f"changed it, reproducibly.{corroborating}"
                ),
                evidence=evidence,
            )

        return ValidationResult(
            confirmed=False,
            technique="boolean-based blind",
            detail=f"No boolean differential observed for parameter {param!r}; not injectable.",
        )
