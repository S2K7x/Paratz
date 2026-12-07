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
from dataclasses import dataclass

from ..findings import Finding, Severity, Status
from ..knowledge import XSS_METHODOLOGY
from ..llm.base import Message, Role
from ..validators.xss import XssContext, XssValidator, context_by_name, default_contexts
from .base import Agent, AgentContext


@dataclass
class XssPoint:
    url: str
    param: str
    value: str


class XssAgent(Agent):
    objective = "prove or refute reflected XSS at one injection point"
    role = Role.worker("xss")

    MAX_MODEL_CONTEXTS = 6

    def run(self, ctx: AgentContext, target: str) -> dict:
        raise NotImplementedError("XssAgent.run_point is the entry point; see Coordinator")

    def run_point(self, ctx: AgentContext, point: XssPoint) -> list[Finding]:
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

        contexts = default_contexts()
        extra = self._model_contexts(ctx, point)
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
        result = validator.validate(ctx.browser, point.url, point.param, point.value, contexts)
        ctx.audit.record(
            "validate",
            vuln_class=validator.vuln_class,
            url=point.url,
            param=point.param,
            confirmed=result.confirmed,
            technique=result.technique,
        )
        if not result.confirmed:
            return []

        finding = Finding(
            title=f"Reflected XSS in parameter '{point.param}'",
            severity=Severity.HIGH,
            target=point.url,
            cwe=validator.cwe,
            status=Status.EXPLOITED,
            confidence=0.99,
            description=result.detail,
            reproduction=(
                f"Load {point.url} with {point.param} set to a script payload; it executes "
                f"in a browser. Technique: {result.technique}."
            ),
            remediation=(
                "Contextually output-encode untrusted data (HTML, attribute, JS, URL "
                "encoding as appropriate); prefer safe templating that auto-escapes. Add a "
                "Content-Security-Policy as defence in depth."
            ),
            evidence=result.evidence,
            signature=f"xss:{point.url}:{point.param}",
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
