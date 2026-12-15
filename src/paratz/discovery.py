"""Discovery: crawl an authorized target to find more inputs to test.

Through v0.3, exploitation only ran against the parameters already present on
the target URL the user passed. On a real application that reaches almost none
of the surface — and a deterministic validator can only prove what discovery
first finds. v0.4 closes that gap. This module crawls the authorized target,
following in-scope links and reading forms, so the application's own pages
become the injection points the exploitation workers test.

Everything here is **read-only and deterministic**:

- it sends only ``GET`` requests, through the scoped :class:`HttpClient`, so the
  traffic is tagged, rate-limited and written to the audit log like any other;
- it parses the returned HTML with the standard library (``html.parser``) —
  this is **not** a JavaScript engine. JavaScript-built routes and captured
  XHR/fetch calls are a later v0.4 slice that drives the real headless browser,
  exactly as a real browser is the ground truth for XSS while an in-process
  stand-in models it for the offline suite;
- every candidate URL is run through the **deny-by-default scope check** before
  it is fetched, so the crawler can never step outside the authorized target,
  and a target cannot use a link to bounce Paratz onto another host.

The crawl is bounded (pages, depth, links and forms) so it always terminates
and never floods a target. Both ``GET`` forms (fields become query injection
points, via :meth:`CrawlResult.input_points`) and ``POST`` forms (fields become
form-body injection points, via :meth:`CrawlResult.body_input_points`) feed the
exploitation workers, and a ``POST`` form that declares
``enctype="application/json"`` (the declarative hint a single-page app's form
gives its script, from the W3C HTML JSON form-submission draft) yields
JSON-body injection points instead, via :meth:`CrawlResult.json_input_points`; the crawl itself still sends only ``GET`` — a POST is sent
only later, by a validator, against a field this crawl discovered.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urldefrag, urlencode, urljoin, urlsplit

from .audit import AuditLog
from .http import HttpClient, TransportError

# A scope check: True when a full URL is inside the authorized target.
Authorize = Callable[[str], bool]
# True when the run has been asked to stop (UI "Stop" / kill switch).
ShouldStop = Callable[[], bool]

JSON_ENCTYPE = "application/json"

# A hex/UUID-shaped identifier: hex digits and dashes, long enough not to be a
# short routing word. Matches an object id like ``00a1b2c3`` or a UUID.
_HEX_ID = re.compile(r"^[0-9a-fA-F][0-9a-fA-F-]{7,}$")


def _looks_like_id(segment: str) -> bool:
    """True when a URL path segment looks like a resource identifier.

    Only identifier-shaped segments are turned into injection points: a segment
    that is all digits (``/product/5``) or a hex/UUID-shaped token
    (``/order/00a1b2c3``). Static route words (``product``, ``api``, ``v1``) are
    deliberately skipped — a boolean-differential probe against a fixed route
    name proves nothing and only spends requests, and this keeps the crawl from
    testing every path component of every link. A pure-hex word such as ``abc``
    is too short to match, so common words never slip through.
    """
    if not segment:
        return False
    if segment.isdigit():
        return True
    return bool(_HEX_ID.match(segment)) and any(c.isdigit() for c in segment)


@dataclass
class DiscoveredForm:
    """One HTML form found on a page.

    ``action`` is already resolved to an absolute URL and ``method`` upper-cased
    (defaulting to ``GET`` as a browser would). ``fields`` maps each named
    control to its default value, so a GET form's fields become query injection
    points and a POST form's fields become form-body injection points, each with
    a realistic baseline request (the form's other fields carried alongside).
    """

    action: str
    method: str
    fields: dict[str, str] = field(default_factory=dict)
    # The declared encoding, lower-cased: ``application/x-www-form-urlencoded``
    # (the browser default) or ``application/json`` for an API-backed form.
    enctype: str = "application/x-www-form-urlencoded"

    @property
    def is_json(self) -> bool:
        return self.method == "POST" and self.enctype == JSON_ENCTYPE


@dataclass
class CrawlResult:
    pages: list[str] = field(default_factory=list)  # URLs actually fetched (2xx-or-not)
    links: list[str] = field(default_factory=list)  # distinct in-scope links found
    forms: list[DiscoveredForm] = field(default_factory=list)
    skipped_out_of_scope: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)  # fetches that failed (network)
    requests: int = 0

    def input_points(self) -> list[tuple[str, str, str]]:
        """``(url, param, baseline_value)`` triples this crawl turned up.

        Each query parameter on a discovered link, and each field of a discovered
        **GET** form, becomes one triple. The ``url`` always carries the point's
        *sibling* parameters while leaving the tested one out (the HTTP client
        merges the tested value back in), so the baseline request stays realistic
        — exactly the convention the coordinator uses for the target URL. Results
        are de-duplicated by ``(url, param)``. POST-form bodies are excluded here;
        they are returned by :meth:`body_input_points` instead, because they are
        sent as a request body rather than a query string.
        """
        seen: set[tuple[str, str]] = set()
        points: list[tuple[str, str, str]] = []

        def add(url: str, param: str, value: str) -> None:
            key = (url, param)
            if key not in seen:
                seen.add(key)
                points.append((url, param, value))

        for link in self.links:
            parts = urlsplit(link)
            pairs = parse_qsl(parts.query, keep_blank_values=True)
            for name, value in pairs:
                others = [(n, v) for n, v in pairs if n != name]
                url = parts._replace(query=urlencode(others), fragment="").geturl()
                add(url, name, value)

        for form in self.forms:
            if form.method != "GET":
                continue
            names = list(form.fields)
            for name in names:
                parts = urlsplit(form.action)
                base = dict(parse_qsl(parts.query, keep_blank_values=True))
                base.update({n: v for n, v in form.fields.items() if n != name})
                url = parts._replace(query=urlencode(base), fragment="").geturl()
                add(url, name, form.fields.get(name, ""))

        return points

    def body_input_points(self) -> list[tuple[str, str, str, dict[str, str]]]:
        """``(action, param, baseline_value, siblings)`` tuples from POST forms.

        Each field of a discovered **POST** form becomes a request-body injection
        point: the field is the one tested, and ``siblings`` carries the form's
        other fields so the baseline request is the real submission (the same
        realistic-baseline convention as :meth:`input_points`, moved into the
        body). The crawler never sends a POST itself — a validator sends one only
        to prove or refute a flaw in a field discovered here. De-duplicated by
        ``(action, param)``. Forms declaring a JSON encoding are excluded; see
        :meth:`json_input_points`.
        """
        return self._post_points(json=False)

    def json_input_points(self) -> list[tuple[str, str, str, dict[str, str]]]:
        """``(action, param, baseline_value, siblings)`` tuples from JSON forms.

        Each field of a discovered **POST** form declaring
        ``enctype="application/json"`` becomes a JSON-body injection point: the
        validator sends the form's fields as one JSON object with the tested
        field replaced, which is what the API behind it actually accepts (a
        form-encoded body would never reach it). Same shape and de-duplication
        as :meth:`body_input_points`, which excludes these forms.
        """
        return self._post_points(json=True)

    def _post_points(self, *, json: bool) -> list[tuple[str, str, str, dict[str, str]]]:
        seen: set[tuple[str, str]] = set()
        points: list[tuple[str, str, str, dict[str, str]]] = []
        for form in self.forms:
            if form.method != "POST" or form.is_json != json:
                continue
            for name in form.fields:
                key = (form.action, name)
                if key in seen:
                    continue
                seen.add(key)
                siblings = {n: v for n, v in form.fields.items() if n != name}
                points.append((form.action, name, form.fields.get(name, ""), siblings))
        return points

    def path_input_points(self) -> list[tuple[str, str, str, int]]:
        """``(url, param, baseline_value, segment_index)`` tuples from path ids.

        Every identifier-shaped path segment of a page the crawl fetched or a
        link it found (see :func:`_looks_like_id`) becomes a path injection
        point: a probe replaces that one segment while the rest of the URL is
        kept, so REST-style identifiers (``/product/5``, ``/order/00a1b2c3``)
        that never appear as a named parameter are reachable. The crawl itself
        sends only ``GET``; here it just enumerates candidates — a validator
        later substitutes probe values. De-duplicated by endpoint *shape* (the
        path with the tested segment blanked, plus its index), so ``/item/1`` and
        ``/item/2`` yield one point, not two.
        """
        seen: set[tuple[str, str, str, int]] = set()
        points: list[tuple[str, str, str, int]] = []
        for url in [*self.pages, *self.links]:
            parts = urlsplit(url)
            segments = parts.path.split("/")
            for i, seg in enumerate(segments):
                if not _looks_like_id(seg):
                    continue
                shape = segments.copy()
                shape[i] = "{}"
                key = (parts.scheme.lower(), parts.netloc.lower(), "/".join(shape), i)
                if key in seen:
                    continue
                seen.add(key)
                points.append((url, f"path[{i}]", seg, i))
        return points


class _PageParser(HTMLParser):
    """Pulls navigable links and forms out of one page's HTML.

    Treats the document as data only: it collects ``href`` targets from anchors
    and ``<area>``, and each ``<form>`` with the named controls nested inside it.
    Nothing is executed; a malformed document simply yields fewer results.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []
        self.forms: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("a", "area"):
            href = a.get("href", "").strip()
            if href:
                self.hrefs.append(href)
        elif tag == "form":
            method = (a.get("method") or "GET").strip().upper()
            self._form = {
                "action": a.get("action", "").strip(),
                "method": "POST" if method == "POST" else "GET",
                "enctype": (a.get("enctype") or "").strip().lower(),
                "fields": {},
            }
        elif tag in ("input", "select", "textarea", "button") and self._form is not None:
            # A submit/button/image control is not an input the user controls.
            if tag == "input" and a.get("type", "").lower() in (
                "submit",
                "button",
                "image",
                "reset",
            ):
                return
            name = a.get("name", "").strip()
            if name:
                self._form["fields"].setdefault(name, a.get("value", ""))

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


class Crawler:
    """Bounded, read-only, scope-checked HTML crawler.

    Starting from one or more seed URLs it fetches in-scope pages, extracts the
    links and forms, and follows links breadth-first until a bound is hit. It
    never leaves the authorized scope and never sends anything but ``GET``.
    """

    MAX_PAGES = 40  # total fetches
    MAX_DEPTH = 3  # link hops from a seed
    MAX_LINKS = 500  # distinct links recorded (bounds memory)
    MAX_FORMS = 200
    MAX_BODY = 2_000_000  # chars of HTML parsed per page

    def __init__(
        self,
        http: HttpClient,
        authorize: Authorize,
        audit: AuditLog,
        *,
        headers: dict[str, str] | None = None,
        should_stop: ShouldStop | None = None,
        max_pages: int | None = None,
        max_depth: int | None = None,
    ):
        self.http = http
        self.authorize = authorize
        self.audit = audit
        self.headers = headers
        self.should_stop = should_stop or (lambda: False)
        self.max_pages = self.MAX_PAGES if max_pages is None else max_pages
        self.max_depth = self.MAX_DEPTH if max_depth is None else max_depth

    @staticmethod
    def _visit_key(url: str) -> tuple:
        """Collapse URLs that are the same endpoint shape to fetch each once.

        Keyed on scheme/host/path plus the *set of query parameter names* (not
        their values), so ``/item?id=1`` and ``/item?id=2`` are fetched once
        while ``/item?id=1`` and ``/item?sort=asc`` are both reached. This stops
        a value-varying link set from exploding the crawl.
        """
        parts = urlsplit(url)
        names = tuple(sorted({n for n, _ in parse_qsl(parts.query, keep_blank_values=True)}))
        return (parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", names)

    def crawl(self, seeds: list[str]) -> CrawlResult:
        result = CrawlResult()
        queue: deque[tuple[str, int]] = deque()
        visited: set[tuple] = set()
        recorded_links: set[str] = set()
        seen_forms: set[tuple] = set()

        for seed in seeds:
            url = urldefrag(seed)[0]
            if url and self._visit_key(url) not in visited:
                queue.append((url, 0))
                visited.add(self._visit_key(url))

        while queue:
            if self.should_stop() or result.requests >= self.max_pages:
                break
            url, depth = queue.popleft()

            if not self.authorize(url):
                result.skipped_out_of_scope.append(url)
                continue

            try:
                resp = self.http.get(url, None, self.headers)
            except TransportError as exc:
                self.audit.record("crawl_error", url=url, error=str(exc))
                result.errors.append(f"{url}: {exc}")
                continue

            result.requests += 1
            result.pages.append(url)

            parser = _PageParser()
            parser.feed(resp.body[: self.MAX_BODY])

            for href in parser.hrefs:
                target = urldefrag(urljoin(url, href))[0]
                if not target:
                    continue
                parts = urlsplit(target)
                if parts.scheme.lower() not in ("http", "https"):
                    continue  # mailto:, tel:, javascript:, data:, ...
                if not self.authorize(target):
                    if target not in result.skipped_out_of_scope:
                        result.skipped_out_of_scope.append(target)
                    continue
                if target not in recorded_links and len(result.links) < self.MAX_LINKS:
                    recorded_links.add(target)
                    result.links.append(target)
                key = self._visit_key(target)
                if key not in visited and depth + 1 <= self.max_depth:
                    visited.add(key)
                    queue.append((target, depth + 1))

            for raw in parser.forms:
                action = urldefrag(urljoin(url, raw["action"] or url))[0]
                if not self.authorize(action):
                    if action not in result.skipped_out_of_scope:
                        result.skipped_out_of_scope.append(action)
                    continue
                enctype = (
                    JSON_ENCTYPE
                    if raw["enctype"] == JSON_ENCTYPE
                    else "application/x-www-form-urlencoded"
                )
                sig = (action, raw["method"], enctype, tuple(sorted(raw["fields"])))
                if sig in seen_forms or len(result.forms) >= self.MAX_FORMS:
                    continue
                seen_forms.add(sig)
                result.forms.append(
                    DiscoveredForm(
                        action=action,
                        method=raw["method"],
                        fields=dict(raw["fields"]),
                        enctype=enctype,
                    )
                )

        self.audit.record(
            "crawl_done",
            seeds=len(seeds),
            pages=len(result.pages),
            links=len(result.links),
            forms=len(result.forms),
            skipped_out_of_scope=len(result.skipped_out_of_scope),
            errors=len(result.errors),
        )
        return result
