"""Headless-browser probes for proving XSS by execution.

Default is the offline ``NoopBrowserProbe``; ``build_browser`` returns a real
``PlaywrightBrowserProbe`` when a browser is wanted (and available). The
``InProcessBrowserProbe`` is the deterministic stand-in used by the test suite.
"""

from __future__ import annotations

from .base import BrowserProbe, BrowserResult, CapturedRequest, PageCapture
from .inprocess import InProcessBrowserProbe
from .noop import NoopBrowserProbe
from .playwright_probe import PlaywrightBrowserProbe

__all__ = [
    "BrowserProbe",
    "BrowserResult",
    "CapturedRequest",
    "InProcessBrowserProbe",
    "NoopBrowserProbe",
    "PageCapture",
    "PlaywrightBrowserProbe",
    "build_browser",
]


def build_browser(enabled: bool = True) -> BrowserProbe:
    """Return the browser probe for a run.

    ``enabled`` (the default) returns a Playwright-backed probe that degrades to
    non-execution if no browser is available; ``enabled=False`` returns the
    offline no-op probe (XSS stage runs but proves nothing).
    """
    return PlaywrightBrowserProbe() if enabled else NoopBrowserProbe()
