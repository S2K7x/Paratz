"""Headless-browser probe interface.

XSS is proven by **execution, not reflection**: a payload appearing in the HTML
proves nothing (it may be escaped or inert); what proves a cross-site scripting
flaw is that an injected script actually *runs* in a browser. So the XSS
validator does not inspect HTML — it asks a ``BrowserProbe`` to load the page
with a payload that calls a unique marker, and reports whether that marker fired.

Implementations:

- ``PlaywrightBrowserProbe`` — a real headless Chromium (optional dependency),
  used for live scans. The ground truth.
- ``InProcessBrowserProbe`` — a deterministic, offline stand-in used by the test
  suite: it fetches the page and decides, by parsing the HTML, whether a browser
  *would* run the marker (script element / event handler / javascript: URI). It
  models execution faithfully enough to test the wiring with no browser, exactly
  as the in-process HTTP client stands in for the network.
- ``NoopBrowserProbe`` — never reports execution; the safe default when no
  browser is configured, so XSS testing simply finds nothing rather than erroring.
"""

from __future__ import annotations

import abc
from collections.abc import Callable
from dataclasses import dataclass, field

# A scope check: True when a full URL is inside the authorized target.
Authorize = Callable[[str], bool]


@dataclass
class BrowserResult:
    """The outcome of loading one payload in the browser."""

    executed: bool  # did our injected marker actually run?
    marker: str
    context: str = ""  # which injection context produced it
    detail: str = ""
    # The page was loaded and checked. Without this, "not executed" may only
    # mean that there was no browser or no page.
    loaded: bool = False


@dataclass
class CapturedRequest:
    """One XHR/fetch call a page's script made (or tried to make) while rendering.

    ``sent`` is False for a request the probe held back instead of sending: the
    crawl is read-only, so any non-``GET`` call a page script fires on load is
    recorded (its URL, content type and body become discovered inputs) but never
    reaches the target.
    """

    method: str
    url: str
    content_type: str = ""
    body: str = ""
    sent: bool = True


@dataclass
class PageCapture:
    """What a page exposed once a browser rendered it (headless-browser crawl).

    ``links`` are the navigable URLs present after scripts ran (JS-built links
    and client-side routes a static HTML parse cannot see); ``requests`` are the
    XHR/fetch calls the page's script made — the API surface a single-page app
    talks to. ``blocked`` lists requests refused because they were out of scope.
    """

    links: list[str] = field(default_factory=list)
    requests: list[CapturedRequest] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)
    rendered: bool = False
    detail: str = ""


class BrowserProbe(abc.ABC):
    """Loads a URL with a payload and reports whether the marker executed.

    The payload is carried in ``params`` (already built by the validator); it
    always calls ``window.__paratz_mark('<marker>')`` and nothing else, so a
    fired marker is unambiguous proof that *our* injection ran, and the probe
    never executes attacker-controlled or destructive script.
    """

    name: str = "abstract"

    @abc.abstractmethod
    def execute(
        self,
        url: str,
        params: dict[str, str],
        headers: dict[str, str] | None,
        marker: str,
    ) -> BrowserResult:
        raise NotImplementedError

    def submit(
        self,
        url: str,
        fields: dict[str, str],
        headers: dict[str, str] | None,
        marker: str,
    ) -> BrowserResult:
        """Submit a form-encoded POST to ``url`` and report whether the marker ran.

        This is how a browser reaches a value carried in a **POST form body**
        (v0.4): a navigation is a GET and cannot carry a body, so the probe
        submits ``fields`` (the tested field plus the form's other fields) the
        way a user submitting the form would, then watches the response page
        for the marker exactly as :meth:`execute` does.

        Concrete, not abstract, so probes that predate it keep working: the
        default reports non-execution with a note, which can only make the XSS
        stage come up negative — never produce an unproven finding.
        """
        return BrowserResult(
            executed=False,
            marker=marker,
            detail=f"{self.name} probe cannot submit a form body",
        )

    def render(
        self,
        url: str,
        headers: dict[str, str] | None,
        authorize: Authorize,
    ) -> PageCapture:
        """Render ``url`` and report the links and XHR/fetch calls it produced.

        This is the headless-browser crawl (v0.4): the HTML crawler parses
        markup only, so routes a script builds and API calls a script makes are
        invisible to it. A probe that can run the page reports them here.
        Every request the page makes must pass ``authorize`` (others are
        refused and listed in ``blocked``), and only ``GET``/``HEAD`` requests
        may actually be sent — the crawl stays read-only.

        Concrete, not abstract: the default renders nothing, so a probe without
        a JavaScript engine simply adds no discovered inputs.
        """
        return PageCapture(detail=f"{self.name} probe cannot render pages")

    def close(self) -> None:
        """Release any resources (a real browser). No-op by default."""
