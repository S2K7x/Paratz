"""HTTP client abstraction: the one tool exploitation workers are given.

Workers never reach the network directly; they go through an ``HttpClient``.
That keeps traffic taggable, rate-limited and auditable, and it lets tests
drive a worker against an in-process application with no sockets at all (so the
whole suite runs offline and deterministically).

- ``UrllibHttpClient`` talks to a real target over HTTP(S) using the standard
  library only. It tags its traffic with a header (an XBOW idea) so a target's
  operators can tell Paratz apart from a real attacker, and it honours the rate
  limit from the rules of engagement. It never follows a redirect unless the
  scope check it was given authorizes the new location (with no check, it
  follows none): a target must not be able to bounce Paratz out of scope.
  Network failures are raised as ``TransportError`` so callers can handle them
  without a crash.
- ``InProcessHttpClient`` dispatches to a Python callable instead of a socket.
  It is what the test fixture uses.
"""

from __future__ import annotations

import abc
import http.client
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

# Header used to tag Paratz traffic so defenders can identify it.
TRAFFIC_TAG_HEADER = "X-Paratz-Scan"

# Returns True when a URL is inside the authorized scope.
ScopeCheck = Callable[[str], bool]


class TransportError(Exception):
    """The request could not be completed (refused, unreachable, timeout, ...)."""


class _ScopedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only when the new location is authorized."""

    def __init__(self, scope_check: ScopeCheck | None):
        super().__init__()
        self.scope_check = scope_check
        self.refused: list[str] = []
        # Set-Cookie lines seen on followed redirects: a login typically sets
        # the session on a 302, which the final response would not carry.
        self.redirect_cookies: list[str] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.redirect_cookies.extend(headers.get_all("Set-Cookie") or [])
        if self.scope_check is None or not self.scope_check(newurl):
            self.refused.append(newurl)
            return None  # urllib then surfaces the 3xx as an HTTPError
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@dataclass
class HttpResponse:
    status: int
    body: str
    headers: dict[str, str] = field(default_factory=dict)
    url: str = ""
    # Every Set-Cookie line of the exchange (several can arrive, which a plain
    # header dict would collapse), including those on followed redirects. A
    # scripted login reads its session from here.
    set_cookies: list[str] = field(default_factory=list)

    @property
    def normalized_body(self) -> str:
        """Body reduced to a form stable enough to compare two responses.

        Collapsing runs of whitespace keeps the comparison from tripping over
        cosmetic differences while still reacting to real content changes.
        """
        return " ".join(self.body.split())


class HttpClient(abc.ABC):
    """Minimal request interface shared by the real and in-process clients."""

    name: str = "abstract"

    @abc.abstractmethod
    def request(
        self,
        method: str,
        url: str,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> HttpResponse:
        """Send one request.

        ``params`` are merged into the URL query string. ``data``, when given, is
        a form-encoded request body (``application/x-www-form-urlencoded``) — the
        way a browser submits a POST form, and how v0.4 turns a discovered POST
        form's fields into injection points for the deterministic validators.
        ``json_body``, when given, is sent as an ``application/json`` request
        body instead — the shape a single-page app's API calls use. Callers pass
        it by keyword only, so clients that predate it keep working unchanged.
        """
        raise NotImplementedError

    def get(
        self,
        url: str,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        return self.request("GET", url, params, headers)

    def post(
        self,
        url: str,
        data: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        return self.request("POST", url, params, headers, data)


@dataclass(frozen=True)
class RequestSpec:
    """Where and how a probe for one injection point is sent.

    A validator proves a flaw by replaying a request with probe values in one
    parameter. v0.3 always placed that parameter in the query string of a GET.
    v0.4 also tests **request bodies** and **URL path segments**: a parameter
    discovered as a POST form field is injected into a form-encoded body, and a
    resource identifier that lives in the path (e.g. the ``1`` in ``/item/1``) is
    injected by substituting that one path segment. ``RequestSpec`` captures
    that difference once — the fixed request shape plus the *location* the tested
    parameter occupies — so every validator stays transport-agnostic and the same
    boolean-differential / execution proof holds wherever the value lives.

    - ``location="query"``: the tested value is merged into the URL query of a
      GET; ``url`` already carries the point's sibling parameters.
    - ``location="form"``: the tested value and the form's other fields
      (``siblings``) are sent together as a form-encoded POST body, so the
      baseline request is the real form submission.
    - ``location="json"``: like ``form``, but the tested value and siblings are
      sent as one JSON object (``application/json``), the body an API endpoint
      behind a single-page app expects. A form-encoded body never reaches such
      an endpoint, so this is a distinct transport, not a variant of ``form``.
    - ``location="path"``: the tested value replaces the path segment at
      ``segment_index`` of ``url`` (URL-encoded), leaving the rest of the path
      and any query string intact. This reaches REST-style identifiers
      (``/product/5``, ``/order/00a1b2``) that never appear as a named parameter.
    """

    method: str
    url: str
    param: str
    location: str = "query"
    siblings: dict[str, str] = field(default_factory=dict)
    # Which path segment the tested value occupies, for ``location="path"``.
    # Indexes ``urlsplit(url).path.split("/")``; ``None`` for other locations.
    segment_index: int | None = None

    @classmethod
    def query(cls, url: str, param: str) -> RequestSpec:
        """A GET with the tested parameter in the query string (the v0.3 shape)."""
        return cls(method="GET", url=url, param=param, location="query")

    @classmethod
    def form(cls, url: str, param: str, siblings: dict[str, str] | None = None) -> RequestSpec:
        """A POST with the tested parameter in a form-encoded body."""
        return cls(
            method="POST",
            url=url,
            param=param,
            location="form",
            siblings=dict(siblings or {}),
        )

    @classmethod
    def json(cls, url: str, param: str, siblings: dict[str, str] | None = None) -> RequestSpec:
        """A POST with the tested parameter in a JSON object body."""
        return cls(
            method="POST",
            url=url,
            param=param,
            location="json",
            siblings=dict(siblings or {}),
        )

    @classmethod
    def path(cls, url: str, segment_index: int, param: str) -> RequestSpec:
        """A GET with the tested value substituted into one URL path segment."""
        return cls(
            method="GET",
            url=url,
            param=param,
            location="path",
            segment_index=segment_index,
        )

    def _path_url(self, value: str) -> str:
        """``url`` with the ``segment_index`` path segment replaced by ``value``."""
        parts = urllib.parse.urlsplit(self.url)
        segments = parts.path.split("/")
        # ``quote`` with no safe chars so a probe's spaces/operators stay inside
        # the one segment and cannot spill into the path structure or the query.
        segments[self.segment_index] = urllib.parse.quote(value, safe="")
        return urllib.parse.urlunsplit(parts._replace(path="/".join(segments)))

    def send(
        self, http: HttpClient, value: str, headers: dict[str, str] | None = None
    ) -> HttpResponse:
        """Replay the request with ``value`` placed at this point's location."""
        if self.location == "form":
            return http.request(self.method, self.url, headers=headers, data=self.body(value))
        if self.location == "json":
            return http.request(self.method, self.url, headers=headers, json_body=self.body(value))
        if self.location == "path":
            return http.request(self.method, self._path_url(value), headers=headers)
        return http.request(self.method, self.url, params={self.param: value}, headers=headers)

    def body(self, value: str) -> dict[str, str]:
        """The full body fields (siblings plus the tested one set to ``value``)."""
        fields = dict(self.siblings)
        fields[self.param] = value
        return fields

    def browser_target(self, value: str) -> tuple[str, dict[str, str]]:
        """``(url, params)`` for loading ``value`` at this point in a browser.

        A headless browser proves XSS by navigating (a ``GET``) and watching for
        execution, so it needs the value placed into the URL itself rather than a
        posted body. ``query`` returns the base URL plus the tested parameter to
        merge; ``path`` returns the already-substituted URL with no params to
        merge. ``form`` and ``json`` (POST bodies) cannot be reached by a
        navigation, so they are rejected here: a ``form`` body reaches the
        browser oracle through a form submission instead
        (:meth:`BrowserProbe.submit` with :meth:`body`), and a ``json`` body is
        not something a browser renders as a page.
        """
        if self.location == "path":
            return self._path_url(value), {}
        if self.location == "query":
            return self.url, {self.param: value}
        raise ValueError(f"location {self.location!r} is not loadable in a browser")

    def describe(self, value: str) -> str:
        """A one-line, honest request description for evidence and reproduction."""
        if self.location == "form":
            return f"{self.method} {self.url} [body: {self.param}={value}]"
        if self.location == "json":
            shown = json.dumps({self.param: value})
            return f"{self.method} {self.url} [json body: {shown}]"
        if self.location == "path":
            return f"{self.method} {self._path_url(value)} [path segment {self.segment_index}]"
        return f"{self.method} {self.url} [{self.param}={value}]"


class UrllibHttpClient(HttpClient):
    """Live HTTP client built on the standard library.

    Not exercised by the offline test suite (which uses the in-process client),
    but kept correct and dependency-free so a real scan works without extras.
    """

    name = "urllib"

    def __init__(
        self,
        max_requests_per_second: float = 2.0,
        timeout: float = 15.0,
        scope_check: ScopeCheck | None = None,
    ):
        self.timeout = timeout
        self._redirects = _ScopedRedirectHandler(scope_check)
        self._opener = urllib.request.build_opener(self._redirects)
        self._min_interval = 1.0 / max_requests_per_second if max_requests_per_second > 0 else 0.0
        self._last_request = 0.0

    def _throttle(self) -> None:
        if self._min_interval <= 0:
            return
        elapsed = time.monotonic() - self._last_request
        if elapsed < self._min_interval:
            time.sleep(self._min_interval - elapsed)
        self._last_request = time.monotonic()

    def request(
        self,
        method: str,
        url: str,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> HttpResponse:
        if params:
            parts = urllib.parse.urlsplit(url)
            query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
            query.update(params)
            url = urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query)))
        self._throttle()
        # The traffic tag stays fixed so defenders can always identify Paratz;
        # caller headers (e.g. a session cookie for an authenticated account)
        # are merged on top but can never drop the tag.
        merged = {"User-Agent": "paratz"}
        if headers:
            merged.update(headers)
        merged[TRAFFIC_TAG_HEADER] = "1"
        body: bytes | None = None
        if json_body is not None:
            # A JSON object body, as a single-page app's fetch/XHR call sends.
            body = json.dumps(json_body).encode("utf-8")
            merged["Content-Type"] = "application/json"
        elif data is not None:
            # A form-encoded body, exactly as a browser submits a POST form.
            body = urllib.parse.urlencode(data).encode("utf-8")
            merged.setdefault("Content-Type", "application/x-www-form-urlencoded")
        req = urllib.request.Request(url, data=body, method=method, headers=merged)
        self._redirects.redirect_cookies = []
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                headers = {k: v for k, v in resp.headers.items()}
                cookies = self._redirects.redirect_cookies + (
                    resp.headers.get_all("Set-Cookie") or []
                )
                return HttpResponse(resp.status, body, headers, resp.geturl(), cookies)
        except urllib.error.HTTPError as exc:
            # Includes a 3xx whose redirect was refused as out of scope.
            with exc:
                body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
            cookies = list(self._redirects.redirect_cookies)
            if exc.headers is not None:
                cookies += exc.headers.get_all("Set-Cookie") or []
            return HttpResponse(exc.code, body, dict(exc.headers or {}), url, cookies)
        except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
            reason = getattr(exc, "reason", None) or exc
            raise TransportError(f"{method} {url}: {type(exc).__name__}: {reason}") from exc


# An in-process app: (method, path, query, headers, body) -> (status, body).
# Headers let a fixture model authentication (e.g. a per-account session), which
# is what the IDOR tests need to drive two accounts against the same endpoint;
# ``body`` is the decoded form-encoded request body (v0.4), so a fixture can be
# vulnerable through a POST field exactly as it is through a query parameter.
# A JSON body (v0.4) arrives as the decoded object in ``body`` with
# ``Content-Type: application/json`` set in ``headers``, so a fixture can accept
# only a JSON request on an API endpoint, exactly as a real one would.
# An app may also return ``(status, body, headers)``: a ``Set-Cookie`` value
# there (a string or a list of strings) is how a login fixture hands back a
# session, exactly as a real application does.
InProcessApp = Callable[
    [str, str, dict[str, str], dict[str, str], dict[str, str]],
    "tuple[int, str] | tuple[int, str, dict]",
]


class InProcessHttpClient(HttpClient):
    """Dispatches requests to a Python callable instead of a network socket.

    Lets a worker be driven end to end against a vulnerable fixture with no
    network, so tests are deterministic and offline.
    """

    name = "in-process"

    def __init__(self, app: InProcessApp):
        self.app = app
        self.request_count = 0

    def request(
        self,
        method: str,
        url: str,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> HttpResponse:
        parts = urllib.parse.urlsplit(url)
        query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
        if params:
            query.update(params)
        self.request_count += 1
        sent_headers = dict(headers or {})
        if json_body is not None:
            sent_headers["Content-Type"] = "application/json"
            payload = dict(json_body)
        else:
            payload = dict(data or {})
        reply = self.app(method, parts.path or "/", query, sent_headers, payload)
        status, body = reply[0], reply[1]
        headers: dict[str, str] = {}
        cookies: list[str] = []
        if len(reply) > 2 and reply[2]:
            for key, value in dict(reply[2]).items():
                values = value if isinstance(value, list) else [value]
                if key.lower() == "set-cookie":
                    cookies += [str(v) for v in values]
                headers[str(key)] = str(values[-1]) if values else ""
        return HttpResponse(status, body, headers, url, cookies)
