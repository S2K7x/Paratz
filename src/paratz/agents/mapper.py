from __future__ import annotations

from typing import ClassVar
from urllib.parse import urljoin, urlsplit

from ..llm.base import Message, Role
from .base import Agent, AgentContext


class MapperAgent(Agent):
    """Builds a first map of the target: the in-scope base plus candidate paths.

    It proposes a small set of conventional paths, then **asks the configured
    model** (via ``ctx.ask`` with the recon role) for extra likely paths, and
    keeps only the ones that are in authorized scope. The model only *suggests*:
    every suggestion is run through the deny-by-default scope check in code, so a
    model — however wrong, confused, or adversarial its output — can never pull
    the mapper outside the authorized target. With the offline ``StubProvider``
    (empty reply) this adds nothing and stays deterministic. A later version
    replaces the canned list and the model hint with a real crawler and the
    headless browser.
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

    # Safety caps on untrusted model output.
    MAX_SUGGESTIONS: ClassVar[int] = 25
    MAX_PATH_LEN: ClassVar[int] = 100

    _SYSTEM_PROMPT: ClassVar[str] = (
        "You are a web reconnaissance assistant for an AUTHORIZED penetration "
        "test. Given a target's base URL, suggest additional conventional or "
        "likely URL paths worth checking (config files, API routes, admin areas, "
        "common endpoints). Output ONLY paths, one per line, each starting with "
        "'/'. No prose, no explanations, no code fences."
    )

    def run(self, ctx: AgentContext, target: str) -> dict:
        # Map conventional paths from the host root, ignoring any path/query on
        # the target itself (e.g. an injection URL like /item?id=1).
        parts = urlsplit(target)
        base = f"{parts.scheme}://{parts.netloc}/"

        candidates = list(self.DEFAULT_PATHS)
        suggested = self._suggest_paths(ctx, base)
        for path in suggested:
            if path not in candidates:
                candidates.append(path)

        in_scope: list[str] = []
        out_of_scope: list[str] = []
        for path in candidates:
            url = urljoin(base, path.lstrip("/"))
            if ctx.authorize(url):
                in_scope.append(url)
            else:
                out_of_scope.append(url)

        ctx.audit.record(
            "map",
            target=target,
            in_scope=len(in_scope),
            out_of_scope=len(out_of_scope),
            model_suggested=len(suggested),
        )
        return {
            "target": target,
            "endpoints": in_scope,
            "skipped_out_of_scope": out_of_scope,
            "model_suggested_paths": suggested,
        }

    def _suggest_paths(self, ctx: AgentContext, base: str) -> list[str]:
        """Ask the routed model for extra paths; return sanitized candidates.

        Never raises into the scan: a provider error (e.g. a model misconfigured
        or offline) is audited and degrades to no suggestions, because mapping
        must still work on the deterministic default list.
        """
        messages = [
            Message("system", self._SYSTEM_PROMPT),
            Message(
                "user",
                f"Target base URL: {base}\n"
                f"Already checking: {', '.join(self.DEFAULT_PATHS)}\n"
                "List additional paths to check.",
            ),
        ]
        try:
            reply = ctx.ask(messages, role=self.role)
        except Exception as exc:  # noqa: BLE001 - never let a model fault stop mapping
            ctx.audit.record("map_suggest_error", error=type(exc).__name__)
            return []
        return self._parse_paths(reply)

    @classmethod
    def _parse_paths(cls, reply: str) -> list[str]:
        """Turn an untrusted model reply into a bounded list of clean paths.

        Treats the reply as data only: splits on lines/commas, strips list and
        markdown noise, reduces any full URL to its path (neutralizing attempts
        to point at another host), and keeps only simple, in-bounds path tokens.
        """
        if not reply:
            return []
        tokens: list[str] = []
        for line in reply.replace(",", "\n").splitlines():
            token = line.strip().strip("`'\"")
            # Drop common list prefixes: "- ", "* ", "1. ", "1) ".
            token = token.lstrip("-*• \t")
            while token[:2].rstrip().endswith((".", ")")) and token[:1].isdigit():
                token = token[2:].strip()
            if not token:
                continue
            if "://" in token:  # reduce a full URL to just its path
                token = urlsplit(token).path or "/"
            if not token.startswith("/"):
                token = "/" + token
            if cls._is_clean_path(token):
                tokens.append(token)

        # Dedupe preserving order, then cap.
        seen: set[str] = set()
        clean: list[str] = []
        for t in tokens:
            if t not in seen:
                seen.add(t)
                clean.append(t)
            if len(clean) >= cls.MAX_SUGGESTIONS:
                break
        return clean

    @classmethod
    def _is_clean_path(cls, token: str) -> bool:
        if len(token) > cls.MAX_PATH_LEN:
            return False
        if any(c.isspace() or ord(c) < 0x20 for c in token):
            return False
        # A path, optionally with a query; conservative allowed set.
        allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-~?=&%+")
        return all(c in allowed for c in token)
