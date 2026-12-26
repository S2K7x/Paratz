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

**Headless-browser crawl.** When the crawler is given a :class:`BrowserProbe`,
each fetched page that carries a script is also *rendered*
(:meth:`BrowserProbe.render`): the links present after scripts ran and the
XHR/fetch calls the page made become discovered inputs exactly like static ones
— a captured ``GET`` is a link (its query and path ids become points), a
captured ``POST`` with a JSON or form-encoded body becomes a discovered form of
that encoding. The probe sends only ``GET``/``HEAD`` while rendering and refuses
anything out of scope, so rendering keeps the crawl read-only: a ``POST`` a page
fires on load is recorded, never sent.
"""

from __future__ import annotations

import json
import re
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urldefrag, urlencode, urljoin, urlsplit

from .audit import AuditLog
from .browser.base import BrowserProbe, CapturedRequest
from .graphql import GraphqlSchema
from .http import HttpClient, TransportError

# Names that suggest a request changes something or ends the session. Tests that
# carry an account's session leave such discovered requests out.
STATE_CHANGING = re.compile(
    r"delete|remove|destroy|erase|purge|revoke|cancel|disable|deactivate|unsubscribe|reset"
    r"|log[-_ ]?(?:out|off)|sign[-_ ]?(?:out|off)",
    re.IGNORECASE,
)


def may_change_state(url: str, param: str, value: str, siblings: Mapping[str, Any]) -> bool:
    """Does the request's name suggest that it changes data or logs out?

    A form can carry the action in a value: ``action=delete``.
    """
    parts = urlsplit(url)
    others = [value, *(text for pair in siblings.items() for text in pair)]
    return any(
        STATE_CHANGING.search(unquote_plus(str(text)))
        for text in (parts.path, parts.query, param, *others)
    )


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
    # ``html`` for a <form> in the markup, ``browser`` for a request body a
    # page's script sent (captured by the headless-browser crawl).
    source: str = "html"

    @property
    def is_json(self) -> bool:
        return self.method == "POST" and self.enctype == JSON_ENCTYPE


@dataclass
class DeclaredPoint:
    """One input an API specification declares (see :mod:`paratz.openapi`), or
    one found only in the source code (see :mod:`paratz.whitebox`).

    Already concrete: ``url`` is absolute and in scope, ``value`` is the sample
    baseline, and ``siblings`` are the other body fields the operation needs,
    kept in their declared JSON types for a JSON body.
    """

    location: str  # "query" | "path" | "form" | "json"
    url: str
    param: str
    value: str
    siblings: dict[str, Any] = field(default_factory=dict)
    segment_index: int = 0  # for ``location="path"``


@dataclass
class SourcePage:
    """A ``GET`` route of the source code, as a concrete page (v0.7).

    An access rule decides whether a role is tested against it. ``checks`` and
    ``unapplied`` are what the source shows about its protection.
    """

    url: str
    where: str  # "shop/orders.py:12"
    checks: list[str] = field(default_factory=list)
    unapplied: list[str] = field(default_factory=list)
    held_back: str = ""  # why it is not requested with an account's session

    def protection(self) -> str:
        """What the source says, as a clause for the plan and the report."""
        seen = f"check seen: {', '.join(self.checks)}" if self.checks else "no check recognised"
        if self.unapplied:
            seen += f"; {', '.join(self.unapplied)} is above the route, so Flask does not apply it"
        return seen


@dataclass
class CrawlResult:
    pages: list[str] = field(default_factory=list)  # URLs actually fetched (2xx-or-not)
    links: list[str] = field(default_factory=list)  # distinct in-scope links found
    forms: list[DiscoveredForm] = field(default_factory=list)
    skipped_out_of_scope: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)  # fetches that failed (network)
    requests: int = 0
    # Headless-browser crawl: pages rendered, XHR/fetch calls captured, and of
    # those the non-GET calls held back (recorded, never sent).
    rendered_pages: list[str] = field(default_factory=list)
    captured_requests: int = 0
    held_back_requests: int = 0
    # Inputs declared by an imported API specification (v0.5). They join the
    # crawled ones in the ``*_input_points`` methods below, after them, so a
    # real value the crawl saw wins over a sample for the same input.
    declared: list[DeclaredPoint] = field(default_factory=list)
    # Every in-scope GET operation of a specification, as a concrete URL, with
    # or without inputs: the endpoints of the authorization matrix.
    declared_gets: list[str] = field(default_factory=list)
    spec_operations: int = 0
    spec_skipped: list[str] = field(default_factory=list)  # "GET /x: reason"
    # Source code (v0.7, see :mod:`paratz.whitebox`): operations read, the inputs
    # only it knew (part of ``declared``), and how it differs from the live side.
    source_operations: int = 0
    source_points: int = 0
    source_only: list[str] = field(default_factory=list)  # "GET /x (file:line)"
    source_skipped: list[str] = field(default_factory=list)
    live_only: list[str] = field(default_factory=list)  # paths no route explains
    source_pages: list[SourcePage] = field(default_factory=list)
    # GraphQL endpoints named in the RoE (v0.5), and those that could not be read.
    graphql: list[GraphqlSchema] = field(default_factory=list)
    graphql_notes: list[str] = field(default_factory=list)

    @property
    def spec_points(self) -> int:
        """Inputs an API specification declared."""
        return len(self.declared) - self.source_points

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

        for d in self.declared:
            if d.location == "query":
                add(d.url, d.param, d.value)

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
        for d in self.declared:
            if d.location != ("json" if json else "form") or (d.url, d.param) in seen:
                continue
            seen.add((d.url, d.param))
            points.append((d.url, d.param, d.value, dict(d.siblings)))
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

        def add(url: str, value: str, i: int) -> None:
            parts = urlsplit(url)
            shape = parts.path.split("/")
            shape[i] = "{}"
            key = (parts.scheme.lower(), parts.netloc.lower(), "/".join(shape), i)
            if key not in seen:
                seen.add(key)
                points.append((url, f"path[{i}]", value, i))

        for url in [*self.pages, *self.links]:
            for i, seg in enumerate(urlsplit(url).path.split("/")):
                if _looks_like_id(seg):
                    add(url, seg, i)
        # A specification names its path parameters, so no guess is needed.
        for d in self.declared:
            if d.location == "path":
                add(d.url, d.value, d.segment_index)
        return points


def _form_from_request(req: CapturedRequest) -> DiscoveredForm | None:
    """A discovered POST form from a captured script request with a usable body.

    A JSON body must be one flat object of scalar values; a form-encoded body
    is split into its fields. Anything else (other methods, nested JSON,
    binary or empty bodies) yields nothing — fewer inputs, never a guessed one.
    """
    if req.method != "POST" or not req.body:
        return None
    ctype = req.content_type.split(";")[0].strip().lower()
    fields: dict[str, str] = {}
    if ctype == JSON_ENCTYPE:
        try:
            data = json.loads(req.body)
        except ValueError:
            return None
        if not isinstance(data, dict) or not data:
            return None
        for key, value in data.items():
            if isinstance(value, bool):
                fields[str(key)] = "true" if value else "false"
            elif isinstance(value, (str, int, float)):
                fields[str(key)] = str(value)
            else:
                return None
        enctype = JSON_ENCTYPE
    elif ctype == "application/x-www-form-urlencoded":
        fields = dict(parse_qsl(req.body, keep_blank_values=True))
        if not fields:
            return None
        enctype = ctype
    else:
        return None
    return DiscoveredForm(
        action=urldefrag(req.url)[0],
        method="POST",
        fields=fields,
        enctype=enctype,
        source="browser",
    )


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
    MAX_RENDERS = 20  # pages rendered by the headless browser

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
        browser: BrowserProbe | None = None,
    ):
        self.http = http
        self.authorize = authorize
        self.audit = audit
        self.headers = headers
        self.should_stop = should_stop or (lambda: False)
        self.max_pages = self.MAX_PAGES if max_pages is None else max_pages
        self.max_depth = self.MAX_DEPTH if max_depth is None else max_depth
        # Optional headless browser for the JS-aware part of the crawl.
        self.browser = browser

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

            def follow(target: str, depth: int = depth) -> None:
                target = urldefrag(target)[0]
                if not target:
                    return
                parts = urlsplit(target)
                if parts.scheme.lower() not in ("http", "https"):
                    return  # mailto:, tel:, javascript:, data:, ...
                if not self.authorize(target):
                    if target not in result.skipped_out_of_scope:
                        result.skipped_out_of_scope.append(target)
                    return
                if target not in recorded_links and len(result.links) < self.MAX_LINKS:
                    recorded_links.add(target)
                    result.links.append(target)
                key = self._visit_key(target)
                if key not in visited and depth + 1 <= self.max_depth:
                    visited.add(key)
                    queue.append((target, depth + 1))

            def add_form(form: DiscoveredForm) -> None:
                if not self.authorize(form.action):
                    if form.action not in result.skipped_out_of_scope:
                        result.skipped_out_of_scope.append(form.action)
                    return
                sig = (form.action, form.method, form.enctype, tuple(sorted(form.fields)))
                if sig in seen_forms or len(result.forms) >= self.MAX_FORMS:
                    return
                seen_forms.add(sig)
                result.forms.append(form)

            for href in parser.hrefs:
                follow(urljoin(url, href))

            for raw in parser.forms:
                enctype = (
                    JSON_ENCTYPE
                    if raw["enctype"] == JSON_ENCTYPE
                    else "application/x-www-form-urlencoded"
                )
                add_form(
                    DiscoveredForm(
                        action=urldefrag(urljoin(url, raw["action"] or url))[0],
                        method=raw["method"],
                        fields=dict(raw["fields"]),
                        enctype=enctype,
                    )
                )

            # Headless-browser crawl: render pages that carry a script so the
            # links it builds and the XHR/fetch calls it makes are discovered.
            if (
                self.browser is not None
                and len(result.rendered_pages) < self.MAX_RENDERS
                and "<script" in resp.body[: self.MAX_BODY].lower()
                and not self.should_stop()
            ):
                try:
                    capture = self.browser.render(url, self.headers, self.authorize)
                except TransportError as exc:
                    self.audit.record("crawl_error", url=url, error=str(exc))
                    result.errors.append(f"{url} (render): {exc}")
                    capture = None
                if capture is not None and capture.rendered:
                    result.rendered_pages.append(url)
                    held = sum(1 for r in capture.requests if not r.sent)
                    result.captured_requests += len(capture.requests)
                    result.held_back_requests += held
                    for blocked in capture.blocked:
                        if blocked not in result.skipped_out_of_scope:
                            result.skipped_out_of_scope.append(blocked)
                    for link in capture.links:
                        follow(urljoin(url, link))
                    for req in capture.requests:
                        if req.method in ("GET", "HEAD"):
                            follow(req.url)
                            continue
                        form = _form_from_request(req)
                        if form is not None:
                            add_form(form)
                    # Counts and URLs only: a captured body may carry data.
                    self.audit.record(
                        "browser_render",
                        url=url,
                        links=len(capture.links),
                        requests=len(capture.requests),
                        held_back=held,
                        blocked=len(capture.blocked),
                    )

        self.audit.record(
            "crawl_done",
            seeds=len(seeds),
            pages=len(result.pages),
            links=len(result.links),
            forms=len(result.forms),
            skipped_out_of_scope=len(result.skipped_out_of_scope),
            errors=len(result.errors),
            rendered=len(result.rendered_pages),
            captured_requests=result.captured_requests,
            held_back=result.held_back_requests,
        )
        return result
