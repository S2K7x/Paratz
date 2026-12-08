"""Scope authorization: the guardrail that keeps Paratz on authorized targets.

Everything an agent wants to touch is checked here first. The rule is
deny-by-default: a target must match the allow list and must not match the
deny list. This is the machine-readable "rules of engagement" enforced in
code (not just in a prompt), as recommended for autonomous pentesting.

Hardening rules (each one closes a way the check could be bypassed):

- Only ``http`` and ``https`` URLs are ever in scope.
- Allowed host patterns are strict: an exact host name, or ``*.domain`` which
  matches sub-domains of ``domain`` only. No other wildcard is accepted, so a
  pattern can never be broad enough to authorize the whole internet (``*``) or
  a look-alike domain (``example.com*`` -> ``example.com.evil.net``).
- The URL path is normalized before ``denied_paths`` is applied: percent
  encoding is decoded (repeatedly, so double encoding does not help),
  backslashes and repeated slashes are collapsed, and ``.``/``..`` segments are
  resolved, so ``//admin``, ``/./admin``, ``/x/../admin`` and ``/%61dmin`` all
  hit the same rule as ``/admin``.
- Path and host matching is case-insensitive and identical on every OS (it
  never depends on ``fnmatch``'s platform-specific case handling). Being
  case-insensitive on the deny side errs on the safe side for servers that
  treat paths case-insensitively.
- A ``denied_paths`` pattern ending in ``/*`` also denies the directory itself
  (``/admin/*`` denies ``/admin``).

IP/CIDR ranges are supported for later network phases. There is no network
egress filtering yet (that lands with the sandbox in a later version); this
module is the authoritative in-process check that agents must call.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import posixpath
from dataclasses import dataclass, field
from urllib.parse import unquote, urlparse

ALLOWED_SCHEMES = frozenset({"http", "https"})


def _match(name: str, pattern: str) -> bool:
    """Case-insensitive glob match that behaves the same on every OS."""
    return fnmatch.fnmatchcase(name.lower(), pattern.lower())


def validate_allowed_host_pattern(pattern: str) -> str | None:
    """Return an error message if ``pattern`` is not a safe allow-list entry."""
    if not isinstance(pattern, str) or not pattern.strip():
        return f"allowed host pattern {pattern!r} must be a non-empty string"
    body = pattern.removeprefix("*.")
    if any(ch in body for ch in "*?[]"):
        return (
            f"allowed host pattern {pattern!r} is too broad: use an exact host "
            "or '*.domain' (sub-domains only)"
        )
    if "." not in body and body.lower() != "localhost" and pattern.startswith("*."):
        return f"allowed host pattern {pattern!r} would match a whole top-level domain"
    return None


def normalize_path(raw_path: str) -> str:
    """Canonical form of a URL path, used for every ``denied_paths`` check."""
    path = raw_path or "/"
    # Decode until stable so double/triple encoding cannot hide a segment.
    for _ in range(5):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    path = path.replace("\\", "/")
    if not path.startswith("/"):
        path = "/" + path
    trailing = path.endswith("/") and path != "/"
    path = posixpath.normpath(path)
    # normpath keeps a leading '//' (POSIX allows it); collapse it.
    while path.startswith("//"):
        path = path[1:]
    if trailing and path != "/":
        path += "/"
    return path


@dataclass
class Scope:
    """What is in and out of bounds for a run."""

    allowed_hosts: list[str] = field(default_factory=list)  # exact host or "*.domain"
    denied_hosts: list[str] = field(default_factory=list)  # glob patterns
    allowed_cidrs: list[str] = field(default_factory=list)
    denied_paths: list[str] = field(default_factory=list)  # glob on the normalized path

    @staticmethod
    def _allowed_pattern_matches(host: str, pattern: str) -> bool:
        if validate_allowed_host_pattern(pattern) is not None:
            return False  # an unsafe pattern never authorizes anything
        pattern = pattern.lower()
        if pattern.startswith("*."):
            return host.endswith(pattern[1:]) and len(host) > len(pattern) - 1
        return host == pattern

    def _host_allowed(self, host: str) -> bool:
        host = host.lower()
        if any(_match(host, p) for p in self.denied_hosts):
            return False
        if self._ip_denied(host):
            return False
        if any(self._allowed_pattern_matches(host, p) for p in self.allowed_hosts):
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

    def _denied_path(self, path: str) -> str | None:
        for pattern in self.denied_paths:
            if _match(path, pattern):
                return pattern
            # '/admin/*' also covers '/admin' itself.
            if pattern.endswith("/*") and _match(path, pattern[:-2]):
                return pattern
        return None

    def authorize(self, url: str) -> Decision:
        """Return an allow/deny Decision for a full URL."""
        try:
            parsed = urlparse(url)
            host = parsed.hostname
            parsed.port  # noqa: B018 - raises ValueError on an invalid port
        except ValueError as exc:
            return Decision(False, f"could not parse {url!r}: {exc}")
        scheme = (parsed.scheme or "").lower()
        if scheme not in ALLOWED_SCHEMES:
            return Decision(False, f"scheme {scheme!r} is not allowed (only http/https)")
        if parsed.username is not None or parsed.password is not None:
            # They would be written to the audit log and the report. Sessions
            # belong in the RoE accounts' headers. (The URL is not echoed back.)
            return Decision(
                False,
                "credentials in the URL are not allowed (they would be logged); "
                "put session headers in the rules of engagement accounts instead",
            )
        if host is None:
            return Decision(False, f"no host could be parsed from {url!r}")
        if not self._host_allowed(host):
            return Decision(False, f"host {host!r} is not in authorized scope")
        path = normalize_path(parsed.path)
        pattern = self._denied_path(path)
        if pattern is not None:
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
