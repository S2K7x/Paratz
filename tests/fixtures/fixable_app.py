"""Turns a vulnerable fixture into its repaired version, or into something that only
looks repaired. Used by the re-test suite; a target, not part of Paratz.

``moved`` sends requests for a vulnerable path to its safe counterpart, as if the
code behind the same URL had been fixed. ``override`` answers instead of the
application when it returns a reply (a firewall, a maintenance page, ...).
"""

from __future__ import annotations


class FixableApp:
    def __init__(self, app) -> None:
        self.app = app
        self.moved: dict[str, str] = {}
        self.override = None
        self.seen: list[tuple[str, str]] = []

    def __call__(self, method, path, query, headers=None, body=None):
        self.seen.append((method, path))
        if self.override is not None:
            reply = self.override(method, path, query, headers or {}, body or {})
            if reply is not None:
                return reply
        for old, new in self.moved.items():
            if path.startswith(old):
                path = new + path[len(old) :]
                break
        return self.app(method, path, query, headers, body)
