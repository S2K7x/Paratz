"""Reflected-XSS worker: a short-lived agent for one injection point.

The coordinator spawns one per candidate (url, parameter). Like every worker it
is ephemeral, re-checks scope, respects the impact gate, and hands the decision
to a deterministic validator — here one that proves XSS by **execution in a real
headless browser**, never by reflection. A finding is emitted only when the
validator proves it, so it is born EXPLOITED or not at all.

A model-guided step (grounded in a cited methodology brief) chooses which
injection contexts to try; Paratz builds every (marker-only) payload itself, so
no model output becomes script.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..findings import Finding, Severity, Status
from ..http import RequestSpec
from ..knowledge import XSS_METHODOLOGY
from ..llm.base import Message, Role
from ..validators.xss import XssContext, XssValidator, context_by_name, default_contexts
from .base import Agent, AgentContext


@dataclass
class XssPoint:
    url: str
    param: str
    value: str
    # Where the injection lives in the request. v0.3 tested query parameters on a
    # GET; v0.4 also reaches a REST-style identifier carried in one URL path
    # segment (the ``5`` in ``/product/5``), surfaced by the crawler and never
    # appearing as a named parameter, and a field of a discovered POST form
    # (``form``), which the browser reaches by submitting the form.
    location: str = "query"  # "query" | "path" | "form"
    # For a path point, which path segment of ``url`` the injection occupies.
    segment_index: int | None = None
    # For a form point, the form's other fields, submitted unchanged.
    siblings: dict[str, str] = field(default_factory=dict)

    def spec(self) -> RequestSpec:
        """How the browser oracle must place a payload for this injection point."""
        if self.location == "form":
            return RequestSpec.form(self.url, self.param, self.siblings)
        if self.location == "path":
            return RequestSpec.path(self.url, self.segment_index, self.param)
        return RequestSpec.query(self.url, self.param)


class XssAgent(Agent):
    objective = "prove or refute reflected XSS at one injection point"
    role = Role.worker("xss")

    MAX_MODEL_CONTEXTS = 6

    def run(self, ctx: AgentContext, target: str) -> dict:
        raise NotImplementedError("XssAgent.run_point is the entry point; see Coordinator")

    def run_point(
        self, ctx: AgentContext, point: XssPoint, contexts: list[XssContext] | None = None
    ) -> list[Finding]:
        """``contexts`` (a re-test) replaces the defaults and the model's ideas."""
        if ctx.browser is None:
            raise ValueError("XssAgent requires a browser probe in its context")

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

        extra = self._model_contexts(ctx, point) if contexts is None else []
        contexts = list(contexts or default_contexts())
        seen = {c.name for c in contexts}
        for c in extra:
            if c.name not in seen:
                contexts.append(c)
                seen.add(c.name)
        if extra:
            ctx.audit.record(
                "xss_contexts",
                url=point.url,
                param=point.param,
                defaults=len(default_contexts()),
                model_added=len(extra),
            )

        validator = XssValidator()
        spec = point.spec()
        result = validator.validate(
            ctx.browser, point.url, point.param, point.value, contexts, spec=spec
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

        technique = f"Technique: {result.technique}."
        if point.location == "path":
            where = f"path segment {point.segment_index}"
            reproduction = (
                f"Load {point.url} with path segment {point.segment_index} set to a script "
                f"payload; it executes in a browser. {technique}"
            )
        elif point.location == "form":
            where = f"POST body field '{point.param}'"
            reproduction = (
                f"Submit the POST form to {point.url} with field {point.param} set to a "
                f"script payload; the response page executes it in a browser. {technique}"
            )
        else:
            where = f"parameter '{point.param}'"
            reproduction = (
                f"Load {point.url} with {point.param} set to a script payload; it executes "
                f"in a browser. {technique}"
            )
        finding = Finding(
            title=f"Reflected XSS in {where}",
            severity=Severity.HIGH,
            target=point.url,
            cwe=validator.cwe,
            status=Status.EXPLOITED,
            confidence=0.99,
            description=result.detail,
            reproduction=reproduction,
            remediation=(
                "Contextually output-encode untrusted data (HTML, attribute, JS, URL "
                "encoding as appropriate); prefer safe templating that auto-escapes. Add a "
                "Content-Security-Policy as defence in depth."
            ),
            evidence=result.evidence,
            # The location is folded in so a path-segment, a POST-body and a
            # query-parameter XSS on the same URL stay distinct findings.
            signature=_signature(point),
            replay=[
                {
                    "kind": "xss",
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

    def _model_contexts(self, ctx: AgentContext, point: XssPoint) -> list[XssContext]:
        """Ask the routed model which XSS contexts to try; map names to templates.

        The model returns only context *names* from the catalog; Paratz owns the
        payloads. Any error or junk degrades to no extra contexts — the defaults
        always run.
        """
        messages = [
            Message("system", XSS_METHODOLOGY),
            Message(
                "user",
                f"Injection point: parameter {point.param!r} at {point.url}\n"
                f"Baseline value: {point.value!r}\n"
                "Choose the injection contexts to try, best first.",
            ),
        ]
        try:
            reply = ctx.ask(messages, role=self.role)
        except Exception as exc:  # noqa: BLE001 - a model fault must not stop proving
            ctx.audit.record("xss_suggest_error", error=type(exc).__name__)
            return []

        contexts: list[XssContext] = []
        seen: set[str] = set()
        for name in _parse_context_names(reply):
            built = context_by_name(name)
            if built is None or built.name in seen:
                continue
            seen.add(built.name)
            contexts.append(built)
            if len(contexts) >= self.MAX_MODEL_CONTEXTS:
                break
        return contexts


def _signature(point: XssPoint) -> str:
    if point.location == "path":
        return f"xss:{point.url}:path{point.segment_index}"
    if point.location == "form":
        return f"xss:{point.url}:body:{point.param}"
    return f"xss:{point.url}:{point.param}"


def _parse_context_names(reply: str) -> list[str]:
    """Extract a list of context-name strings from an untrusted model reply."""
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
    return [item for item in data if isinstance(item, str)]
