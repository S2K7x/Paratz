"""Scope authorization: the guardrail that keeps Paratz on authorized targets.

Everything an agent wants to touch is checked here first. The rule is
deny-by-default: a target must match the allow list and must not match the
deny list. This is the machine-readable "rules of engagement" enforced in
code (not just in a prompt), as recommended for autonomous pentesting.

v0.1 enforces scope for HTTP(S) URLs by host and path. IP/CIDR ranges are
supported for later network phases. There is no network egress filtering yet
(that lands with the sandbox in a later version); this module is the
authoritative in-process check that agents must call.
"""

from __future__ import annotations

import fnmatch
import ipaddress
from dataclasses import dataclass, field
from urllib.parse import urlparse


@dataclass
class Scope:
    """What is in and out of bounds for a run."""

    allowed_hosts: list[str] = field(default_factory=list)  # fnmatch patterns
    denied_hosts: list[str] = field(default_factory=list)
    allowed_cidrs: list[str] = field(default_factory=list)
    denied_paths: list[str] = field(default_factory=list)  # fnmatch on URL path

    def _host_allowed(self, host: str) -> bool:
        if any(fnmatch.fnmatch(host, p) for p in self.denied_hosts):
            return False
        if self._ip_denied(host):
            return False
        if any(fnmatch.fnmatch(host, p) for p in self.allowed_hosts):
            return True
        return self._ip_allowed(host)

    def _as_ip(self, host: str) -> ipaddress._BaseAddress | None:
        try:
            return ipaddress.ip_address(host)
        except ValueError:
            return None

    def _ip_allowed(self, host: str) -> bool:
        ip = self._as_ip(host)
        if ip is None:
            return False
        for cidr in self.allowed_cidrs:
            try:
                if ip in ipaddress.ip_network(cidr, strict=False):
                    return True
            except ValueError:
                continue
        return False

    def _ip_denied(self, host: str) -> bool:
        # Reserved for a future denied_cidrs; kept explicit for clarity.
        return False

    def authorize(self, url: str) -> Decision:
        """Return an allow/deny Decision for a full URL."""
        parsed = urlparse(url)
        host = parsed.hostname
        if host is None:
            return Decision(False, f"no host could be parsed from {url!r}")
        if not self._host_allowed(host):
            return Decision(False, f"host {host!r} is not in authorized scope")
        path = parsed.path or "/"
        for pattern in self.denied_paths:
            if fnmatch.fnmatch(path, pattern):
                return Decision(False, f"path {path!r} matches denied pattern {pattern!r}")
        return Decision(True, f"{host}{path} is in scope")

    def is_authorized(self, url: str) -> bool:
        return self.authorize(url).allowed


@dataclass
class Decision:
    allowed: bool
    reason: str

    def __bool__(self) -> bool:
        return self.allowed
