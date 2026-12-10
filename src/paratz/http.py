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
import inspect
import json as _json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field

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

    def redirect_request(self, req, fp, code, msg, headers, newurl):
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
        json_body: dict[str, str] | None = None,
    ) -> HttpResponse:
        """Issue one request.

        ``params`` are merged into the URL's query string. A request body is
        carried either as ``data`` (``application/x-www-form-urlencoded``) or as
        ``json_body`` (``application/json``); at most one of the two is given.
        A body is what v0.4 request-body injection uses to turn a discovered
        POST form into an injection point — ``params`` alone could only ever
        reach query parameters.
        """
        raise NotImplementedError

    def get(
        self,
        url: str,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        return self.request("GET", url, params, headers)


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
        json_body: dict[str, str] | None = None,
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
        # A request body (v0.4 request-body injection). json_body wins if both
        # are given; the content type is set so the target parses it as we mean.
        body_bytes: bytes | None = None
        if json_body is not None:
            body_bytes = _json.dumps(json_body).encode("utf-8")
            merged.setdefault("Content-Type", "application/json")
        elif data is not None:
            body_bytes = urllib.parse.urlencode(data).encode("utf-8")
            merged.setdefault("Content-Type", "application/x-www-form-urlencoded")
        req = urllib.request.Request(url, data=body_bytes, method=method, headers=merged)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                headers = {k: v for k, v in resp.headers.items()}
                return HttpResponse(resp.status, body, headers, resp.geturl())
        except urllib.error.HTTPError as exc:
            # Includes a 3xx whose redirect was refused as out of scope.
            with exc:
                body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
            return HttpResponse(exc.code, body, dict(exc.headers or {}), url)
        except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
            reason = getattr(exc, "reason", None) or exc
            raise TransportError(f"{method} {url}: {type(exc).__name__}: {reason}") from exc


# An in-process app: (method, path, query, headers) -> (status, body). Headers
# let a fixture model authentication (e.g. a per-account session), which is what
# the IDOR tests need to drive two accounts against the same endpoint. A fixture
# that models request-body endpoints (v0.4 form/JSON injection) may take an
# optional 5th argument, ``body`` (the decoded body fields as a dict, or None);
# the client passes it only when the callable accepts it, so existing four-arg
# fixtures keep working unchanged.
InProcessApp = Callable[..., "tuple[int, str]"]


class InProcessHttpClient(HttpClient):
    """Dispatches requests to a Python callable instead of a network socket.

    Lets a worker be driven end to end against a vulnerable fixture with no
    network, so tests are deterministic and offline.
    """

    name = "in-process"

    def __init__(self, app: InProcessApp):
        self.app = app
        self.request_count = 0
        self._accepts_body = self._arity_accepts_body(app)

    @staticmethod
    def _arity_accepts_body(app: InProcessApp) -> bool:
        """True when ``app`` can receive the optional 5th ``body`` argument.

        Decided once from the callable's signature so a four-arg fixture is
        never handed an argument it cannot take. A callable with ``*args`` is
        assumed to accept it.
        """
        try:
            params = list(inspect.signature(app).parameters.values())
        except (TypeError, ValueError):
            return False
        if any(p.kind is p.VAR_POSITIONAL for p in params):
            return True
        positional = [p for p in params if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
        return len(positional) >= 5

    def request(
        self,
        method: str,
        url: str,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
        json_body: dict[str, str] | None = None,
    ) -> HttpResponse:
        parts = urllib.parse.urlsplit(url)
        query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
        if params:
            query.update(params)
        body: dict[str, str] | None = None
        if json_body is not None:
            body = dict(json_body)
        elif data is not None:
            body = dict(data)
        self.request_count += 1
        path = parts.path or "/"
        if self._accepts_body:
            status, text = self.app(method, path, query, headers or {}, body)
        else:
            status, text = self.app(method, path, query, headers or {})
        return HttpResponse(status, text, {}, url)
