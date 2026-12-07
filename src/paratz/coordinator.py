"""The coordinator: a persistent orchestrator that directs worker agents.

The coordinator is the one long-lived component. It authorizes the target,
maps the surface, then for each injection point it **spawns a fresh, ephemeral
worker** with a single objective (an XBOW idea: short-lived agents with one
mission and no shared state). A worker only ever returns a finding that a
deterministic validator has proven, so every finding in a ``RunResult`` is
EXPLOITED (Shannon's "no exploit, no report").

v0.2 covered SQL injection end to end. v0.3 adds IDOR: when the rules of
engagement provide two or more authorized accounts, the coordinator spawns
ephemeral IDOR workers that try to read one account's objects from another.
Later versions add XSS, multi-agent consensus, dedup, and the
prove -> fix -> retest loop.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from .agents.base import AgentContext
from .agents.idor import IdorAgent, IdorProbe
from .agents.mapper import MapperAgent
from .agents.sqli import InjectionPoint, SqliAgent
from .audit import AuditLog
from .findings import Finding, max_severity
from .http import HttpClient, UrllibHttpClient
from .llm.base import LLMProvider
from .llm.stub import StubProvider
from .roe import Account, RulesOfEngagement
from .sandbox.base import Sandbox
from .sandbox.noop import NoopSandbox


@dataclass
class RunResult:
    target: str
    authorized: bool
    reason: str
    endpoints: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    injection_points_tested: int = 0
    idor_probes_tested: int = 0

    @property
    def highest_severity(self) -> str:
        sev = max_severity(self.findings)
        return sev.value if sev else "none"


def injection_points(target: str) -> list[InjectionPoint]:
    """Candidate injection points derived from the target URL's query string.

    v0.2 tests the parameters present on the target URL itself. Crawling and
    form discovery to find more parameters land in a later version (consistent
    with the mapper, which does not yet crawl).
    """
    parts = urlsplit(target)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    base = parts._replace(query="").geturl()
    return [InjectionPoint(url=base, param=name, value=value) for name, value in pairs]


def idor_probes(target: str, accounts: list[Account]) -> list[IdorProbe]:
    """Attacker/victim object-reference probes derived from the target.

    For every query parameter on the target (a candidate object reference) and
    every ordered pair of accounts, build a probe where the attacker tries to
    reach each object the victim owns, using one of the attacker's own objects
    as the control. Needs at least two accounts, and each account must declare
    the object ids it owns. v0.3 probes the parameters already present on the
    target URL; broader object-reference discovery lands with the crawler.
    """
    if len(accounts) < 2:
        return []
    points = injection_points(target)
    probes: list[IdorProbe] = []
    for point in points:
        for attacker in accounts:
            if not attacker.owned_object_ids:
                continue
            attacker_value = attacker.owned_object_ids[0]
            for victim in accounts:
                if victim is attacker:
                    continue
                for victim_value in victim.owned_object_ids:
                    if victim_value == attacker_value:
                        continue
                    probes.append(
                        IdorProbe(
                            url=point.url,
                            param=point.param,
                            attacker=attacker,
                            victim=victim,
                            victim_value=victim_value,
                            attacker_value=attacker_value,
                        )
                    )
    return probes


class Coordinator:
    def __init__(
        self,
        roe: RulesOfEngagement,
        audit_path: str | Path,
        provider: LLMProvider | None = None,
        sandbox: Sandbox | None = None,
        http: HttpClient | None = None,
    ):
        self.roe = roe
        self.audit = AuditLog(audit_path)
        self.provider = provider or StubProvider()
        self.sandbox = sandbox or NoopSandbox()
        self.http = http or UrllibHttpClient(
            max_requests_per_second=roe.max_requests_per_second
        )

    def _model_routing(self) -> dict[str, str]:
        """A readable role -> model map for the audit log."""
        describe = getattr(self.provider, "describe", None)
        if callable(describe):
            return describe()
        return {"default": getattr(self.provider, "name", "unknown")}

    def scan(self, target: str) -> RunResult:
        self.audit.record(
            "run_start",
            target=target,
            authorized_by=self.roe.authorized_by,
            impact_level=self.roe.impact_level.value,
            models=self._model_routing(),
        )
        decision = self.roe.scope.authorize(target)
        if not decision.allowed:
            self.audit.record("run_refused", target=target, reason=decision.reason)
            return RunResult(target, False, decision.reason)

        ctx = AgentContext(
            roe=self.roe,
            provider=self.provider,
            sandbox=self.sandbox,
            audit=self.audit,
            http=self.http,
        )

        mapped = MapperAgent().run(ctx, target)

        findings: list[Finding] = []
        points = injection_points(target)
        for point in points:
            # Spawn a fresh worker per injection point: ephemeral, single
            # objective, no state carried from the previous one.
            worker = SqliAgent()
            self.audit.record(
                "worker_spawn",
                objective=SqliAgent.objective,
                role=worker.role,
                url=point.url,
                param=point.param,
            )
            found = worker.run_point(ctx, point)
            self.audit.record(
                "worker_done",
                url=point.url,
                param=point.param,
                findings=len(found),
            )
            findings.extend(found)

        # Authorization testing (IDOR) needs at least two authorized accounts
        # from the rules of engagement; with fewer, this stage is a no-op.
        probes = idor_probes(target, self.roe.accounts)
        for probe in probes:
            worker = IdorAgent()
            self.audit.record(
                "worker_spawn",
                objective=IdorAgent.objective,
                role=worker.role,
                url=probe.url,
                param=probe.param,
                attacker=probe.attacker.name,
                victim=probe.victim.name,
            )
            found = worker.run_probe(ctx, probe)
            self.audit.record(
                "worker_done",
                url=probe.url,
                param=probe.param,
                attacker=probe.attacker.name,
                victim=probe.victim.name,
                findings=len(found),
            )
            findings.extend(found)

        self.audit.record(
            "run_end",
            target=target,
            endpoints=len(mapped["endpoints"]),
            injection_points=len(points),
            idor_probes=len(probes),
            findings=len(findings),
        )
        return RunResult(
            target=target,
            authorized=True,
            reason=decision.reason,
            endpoints=mapped["endpoints"],
            findings=findings,
            injection_points_tested=len(points),
            idor_probes_tested=len(probes),
        )
