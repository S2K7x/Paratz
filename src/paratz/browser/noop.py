from __future__ import annotations

from .base import BrowserProbe, BrowserResult


class NoopBrowserProbe(BrowserProbe):
    """A probe that never reports execution.

    The safe default: with no real browser configured, the XSS stage runs but
    can only ever come up negative, so it never errors and never reports an
    unproven finding. Live scans supply a real browser instead.
    """

    name = "noop"

    def execute(self, url, params, headers, marker) -> BrowserResult:
        return BrowserResult(executed=False, marker=marker, detail="no browser configured")

    def submit(self, url, fields, headers, marker) -> BrowserResult:
        return BrowserResult(executed=False, marker=marker, detail="no browser configured")
