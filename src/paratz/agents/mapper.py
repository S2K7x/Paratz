from __future__ import annotations

from typing import ClassVar
from urllib.parse import urljoin, urlsplit

from ..llm.base import Role
from .base import Agent, AgentContext


class MapperAgent(Agent):
    """Builds a first map of the target: the in-scope base plus candidate paths.

    v0.1 does NOT crawl the network. It proposes a small set of conventional
    paths, keeps only the ones that are in authorized scope, and asks the LLM
    provider for any extra paths it suggests. With the StubProvider this is
    deterministic and offline. A later version replaces the canned list with a
    real crawler and the headless browser.
    """

    objective = "map the authorized target surface"
    role = Role.worker("recon")

    DEFAULT_PATHS: ClassVar[list[str]] = [
        "/",
        "/login",
        "/api",
        "/robots.txt",
        "/admin",
        "/health",
    ]

    def run(self, ctx: AgentContext, target: str) -> dict:
        # Map conventional paths from the host root, ignoring any path/query on
        # the target itself (e.g. an injection URL like /item?id=1).
        parts = urlsplit(target)
        base = f"{parts.scheme}://{parts.netloc}/"
        in_scope: list[str] = []
        out_of_scope: list[str] = []
        for path in self.DEFAULT_PATHS:
            url = urljoin(base, path.lstrip("/"))
            if ctx.authorize(url):
                in_scope.append(url)
            else:
                out_of_scope.append(url)
        ctx.audit.record(
            "map", target=target, in_scope=len(in_scope), out_of_scope=len(out_of_scope)
        )
        return {
            "target": target,
            "endpoints": in_scope,
            "skipped_out_of_scope": out_of_scope,
        }
