"""SQL-injection worker: a short-lived agent with a single injection point.

The coordinator spawns one of these per candidate (url, parameter) pair. The
worker holds no state across runs (that is what "ephemeral" means here: each
mission starts clean and cannot be polluted by a sibling's findings). It
re-checks scope, then hands the decision to the deterministic validator. It
emits a finding only when the validator *proves* the vulnerability, so the
finding is born EXPLOITED or not at all.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..findings import Finding, Severity, Status
from ..http import RequestSpec
from ..knowledge import SQLI_METHODOLOGY
from ..llm.base import Message, Role
from ..validators.sqli import SqliValidator, _Context, _contexts, build_context
from .base import Agent, AgentContext


@dataclass
class InjectionPoint:
    url: str
    param: str
    value: str  # the original (baseline) value of the parameter
    # Where the parameter lives in the request. v0.3 points are query parameters
    # on a GET; v0.4 adds form-body points (a discovered POST form field),
    # carrying the form's other fields so the baseline request stays realistic,
    # path points (a REST-style identifier in one URL path segment), and JSON
    # points (a field of a JSON object body, as an API endpoint expects).
    location: str = "query"  # "query" | "form" | "json" | "path"
    method: str = "GET"
    siblings: dict[str, str] = field(default_factory=dict)
    # For a path point, which path segment of ``url`` the value occupies.
    segment_index: int | None = None

    def spec(self) -> RequestSpec:
        """How the validator must send a probe for this point."""
        if self.location == "form":
            return RequestSpec.form(self.url, self.param, self.siblings)
        if self.location == "json":
            return RequestSpec.json(self.url, self.param, self.siblings)
        if self.location == "path":
            return RequestSpec.path(self.url, self.segment_index, self.param)
        return RequestSpec.query(self.url, self.param)


class SqliAgent(Agent):
    objective = "prove or refute SQL injection at one injection point"
    role = Role.worker("sqli")

    # Cap on how many contexts the model may add on top of the defaults.
    MAX_MODEL_CONTEXTS = 8

    def run(self, ctx: AgentContext, target: str) -> dict:
        raise NotImplementedError("SqliAgent.run_point is the entry point; see Coordinator")

    def _model_contexts(self, ctx: AgentContext, point: InjectionPoint) -> list[_Context]:
        """Ask the routed model which context shapes to try, grounded in method.

        The model returns only (boundary, terminator) *shapes*; Paratz builds the
        actual boolean probes via ``build_context``, so the payloads are safe by
        construction. Any error or junk degrades to no extra contexts — the
        deterministic defaults always run regardless.
        """
        messages = [
            Message("system", SQLI_METHODOLOGY),
            Message(
                "user",
                f"Injection point: parameter {point.param!r} at {point.url}\n"
                f"Baseline value: {point.value!r}\n"
                "Choose the context shapes to try, best first.",
            ),
        ]
        try:
            reply = ctx.ask(messages, role=self.role)
        except Exception as exc:  # noqa: BLE001 - a model fault must not stop proving
            ctx.audit.record("sqli_suggest_error", error=type(exc).__name__)
            return []

        shapes = _parse_shapes(reply)
        contexts: list[_Context] = []
        seen: set[tuple[str, str]] = set()
        for shape in shapes:
            built = build_context(
                point.value,
                boundary=shape.get("boundary", ""),
                terminator=shape.get("terminator", ""),
                name=str(shape.get("name", "")),
            )
            if built is None:
                continue
            key = (built.true_payload, built.false_payload)
            if key in seen:
                continue
            seen.add(key)
            contexts.append(built)
            if len(contexts) >= self.MAX_MODEL_CONTEXTS:
                break
        return contexts

    def run_point(
        self, ctx: AgentContext, point: InjectionPoint, contexts: list[_Context] | None = None
    ) -> list[Finding]:
        """``contexts`` (a re-test) replaces the defaults and the model's ideas."""
        if ctx.http is None:
            raise ValueError("SqliAgent requires an HTTP client in its context")

        # Defence in depth: never touch a URL that is not authorized, even
        # though the coordinator already authorized the target.
        if not ctx.authorize(point.url):
            return []

        if not ctx.roe.impact_level.allows_exploitation:
            ctx.audit.record(
                "worker_skip",
                objective=self.objective,
                url=point.url,
                param=point.param,
                reason="impact_level=off",
            )
            return []

        # Defaults always run first (deterministic, offline-safe); the model may
        # append prioritized extra contexts, each still a boolean differential.
        extra = self._model_contexts(ctx, point) if contexts is None else []
        contexts = list(contexts or _contexts(point.value))
        seen = {(c.true_payload, c.false_payload) for c in contexts}
        for c in extra:
            if (c.true_payload, c.false_payload) not in seen:
                contexts.append(c)
        if extra:
            ctx.audit.record(
                "sqli_contexts",
                url=point.url,
                param=point.param,
                defaults=len(_contexts(point.value)),
                model_added=len(extra),
            )

        spec = point.spec()
        validator = SqliValidator()
        result = validator.validate(
            ctx.http, point.url, point.param, point.value, contexts=contexts, spec=spec
        )
        ctx.audit.record(
            "validate",
            vuln_class=validator.vuln_class,
            url=point.url,
            param=point.param,
            location=point.location,
            confirmed=result.confirmed,
            technique=result.technique,
        )
        if not result.confirmed:
            return []

        where = {
            "form": "form field",
            "json": "JSON body field",
            "path": "path segment",
        }.get(point.location, "parameter")
        carrier = {
            "form": "request body",
            "json": "JSON request body",
            "path": f"path segment {point.segment_index}",
        }.get(point.location, "query string")
        # The location is folded into the signature so a body field, a path
        # segment and a query parameter of the same name on the same URL stay
        # distinct findings (and dedup never collapses two real flaws into one).
        signature = (
            f"sqli:{point.url}:path{point.segment_index}"
            if point.location == "path"
            else f"sqli:{point.url}:{point.location}:{point.param}"
            if point.location in ("form", "json")
            else f"sqli:{point.url}:{point.param}"
        )
        finding = Finding(
            title=f"SQL injection in {where} '{point.param}'",
            severity=Severity.HIGH,
            target=point.url,
            cwe=validator.cwe,
            status=Status.EXPLOITED,
            confidence=0.99,
            description=result.detail,
            reproduction=(
                f"Against {spec.method} {point.url}, compare the responses to "
                f"{point.param}={point.value} (baseline), an always-true variant, "
                f"and an always-false variant, sent in the {carrier}. "
                f"Technique: {result.technique}."
            ),
            remediation=(
                "Use parameterized queries / prepared statements; never build SQL by "
                "string concatenation. Apply least-privilege database accounts and "
                "input validation as defence in depth."
            ),
            evidence=result.evidence,
            signature=signature,
            replay=[
                {
                    "kind": "sqli",
                    "url": point.url,
                    "param": point.param,
                    "value": point.value,
                    "location": point.location,
                    "segment_index": point.segment_index,
                    "siblings": dict(point.siblings),
                    **result.replay,
                }
            ],
        )
        return [finding]


def _parse_shapes(reply: str) -> list[dict]:
    """Extract a list of context-shape dicts from an untrusted model reply.

    Accepts a bare JSON array or one embedded in prose/code fences. Returns only
    dict items; invalid shapes are filtered later by ``build_context`` against
    its whitelists. Never raises — a malformed reply yields no shapes.
    """
    if not reply:
        return []
    text = reply.strip()
    start, end = text.find("["), text.rfind("]")
    if start == -1 or end == -1 or end <= start:
        return []
    try:
        data = json.loads(text[start : end + 1])
    except (ValueError, json.JSONDecodeError):
        return []
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]
