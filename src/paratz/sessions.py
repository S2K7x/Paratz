"""Scripted per-account login with session refresh (v0.4 discovery & sessions).

Through v0.3 an authorized account was a pasted session header. That works for
a short scan but breaks on a real application: the cookie expires mid-run and
every later IDOR probe silently runs logged out — so it proves nothing, and the
report cannot tell. This module lets an account carry its login instead
(:class:`paratz.roe.LoginSpec`):

- :class:`SessionManager` logs each account in by submitting its login form
  (form-encoded or JSON) to an **in-scope** URL, and keeps the session the
  application hands back: its ``Set-Cookie`` cookies (merged into a ``Cookie``
  header) or a token read from the JSON reply (sent as ``Authorization: Bearer
  ...`` by default). A login that fails — an error status, the configured
  ``failure_marker`` on the page, or no session in the reply — leaves that
  account out of authorization testing and is reported as an error, never
  ignored.
- :class:`SessionRefreshingHttpClient` wraps the scan's ``HttpClient``. It
  recognises which account a request belongs to from its session header, and
  when the reply shows that account logged out (401, the ``logged_out_marker``,
  or a redirect to the login page) it logs in again and retries the request
  once with the fresh session. A request still carrying a session that was
  already replaced is upgraded before it is sent. If the retry is still logged
  out, that reply is authorization, not expiry (e.g. an endpoint that answers
  401 to a cross-account read), so that request is not refreshed again; and an
  account is refreshed at most ``max_refreshes`` times per run.

Safety: the login URL goes through the same scope check as every other request
(a login outside scope is refused, not sent), credentials can be read from
environment variables instead of the RoE file, and neither credentials nor
session values ever reach the audit log or the report — only the account name,
the outcome and counts. The validators are unchanged: the wrapper only keeps
the accounts' sessions alive, it never decides a finding.
"""

from __future__ import annotations

import json
import os
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from .audit import AuditLog
from .http import HttpClient, HttpResponse, TransportError
from .roe import Account, LoginSpec


class LoginError(Exception):
    """The account could not be logged in; the message is safe to report."""


def _cookie_pairs(header: str) -> dict[str, str]:
    """Parse a ``Cookie`` request header (``a=1; b=2``) into a dict."""
    pairs: dict[str, str] = {}
    for part in header.split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name:
            pairs[name] = value
    return pairs


def parse_set_cookies(lines: list[str]) -> dict[str, str]:
    """``name -> value`` from ``Set-Cookie`` lines (attributes ignored).

    A cookie set to an empty value is a deletion and is dropped.
    """
    cookies: dict[str, str] = {}
    for line in lines:
        name, sep, value = line.split(";", 1)[0].strip().partition("=")
        name, value = name.strip(), value.strip()
        if not sep or not name:
            continue
        if value:
            cookies[name] = value
        else:
            cookies.pop(name, None)
    return cookies


def _json_path(body: str, path: str) -> str:
    """The string at dotted ``path`` of a JSON ``body``, or ``""``."""
    try:
        node: object = json.loads(body)
    except ValueError:
        return ""
    for key in path.split("."):
        if isinstance(node, dict) and key in node:
            node = node[key]
        elif isinstance(node, list) and key.isdigit() and int(key) < len(node):
            node = node[int(key)]
        else:
            return ""
    if isinstance(node, bool) or not isinstance(node, (str, int)):
        return ""
    return str(node)


def _lower_keys(headers: Mapping[str, str] | None) -> dict[str, str]:
    return {k.lower(): v for k, v in (headers or {}).items()}


@dataclass
class SessionState:
    """One logged-in account: the live :class:`Account` copy and its session."""

    account: Account
    login: LoginSpec
    base_headers: dict[str, str]
    session: dict[str, str] = field(default_factory=dict)
    # Session header sets issued earlier and since replaced by a refresh.
    stale: list[dict[str, str]] = field(default_factory=list)
    refreshes: int = 0
    # (method, url) whose logged-out-looking reply survived a fresh session:
    # authorization, not expiry, so never refreshed for again.
    not_expiry: set[tuple[str, str]] = field(default_factory=set)
    limit_reported: bool = False

    def carries(self, headers: Mapping[str, str] | None, session: dict[str, str]) -> bool:
        if not session:
            return False
        sent = _lower_keys(headers)
        return all(sent.get(k.lower()) == v for k, v in session.items())

    def upgrade(self, headers: Mapping[str, str] | None) -> dict[str, str]:
        """``headers`` with this account's session headers set to the current ones."""
        wanted = {k.lower() for k in self.session}
        out = {k: v for k, v in (headers or {}).items() if k.lower() not in wanted}
        out.update(self.session)
        return out


class SessionManager:
    """Logs accounts in and refreshes their sessions; never logs a secret."""

    def __init__(
        self,
        http: HttpClient,
        scope_check: Callable[[str], bool],
        audit: AuditLog,
        env: Mapping[str, str] | None = None,
    ):
        # The *unwrapped* client: a login must not itself trigger a refresh.
        self.http = http
        self.scope_check = scope_check
        self.audit = audit
        self.env = os.environ if env is None else env
        self.states: list[SessionState] = []
        self.logged_in = 0
        self.refreshes = 0
        # Problems found after the initial logins (a refresh that failed).
        self.errors: list[str] = []

    # -- logging in ---------------------------------------------------------

    def login_all(self, accounts: list[Account]) -> tuple[list[Account], list[str]]:
        """Log in every account that has a ``login``; return the usable accounts.

        Accounts without a ``login`` are passed through unchanged (their static
        headers are used, as before). An account whose login fails is left out,
        with a reportable error, so no probe ever runs with a session that was
        never obtained.
        """
        usable: list[Account] = []
        errors: list[str] = []
        for account in accounts:
            if account.login is None:
                usable.append(account)
                continue
            # A copy, so every other field (the role included) is kept.
            live = replace(
                account,
                headers=dict(account.headers),
                owned_object_ids=list(account.owned_object_ids),
            )
            state = SessionState(
                account=live, login=account.login, base_headers=dict(account.headers)
            )
            try:
                self._login(state)
            except (LoginError, TransportError) as exc:
                self.audit.record("login", account=account.name, ok=False, error=str(exc))
                errors.append(f"login {account.name}: {exc}")
                continue
            self.states.append(state)
            self.logged_in += 1
            usable.append(live)
        return usable, errors

    def _fields(self, login: LoginSpec) -> dict[str, str]:
        fields = dict(login.fields)
        for name, var in login.fields_from_env.items():
            value = self.env.get(var)
            if not value:
                raise LoginError(f"environment variable {var} (login field '{name}') is not set")
            fields[name] = value
        return fields

    def _login(self, state: SessionState) -> None:
        login = state.login
        if not self.scope_check(login.url):
            raise LoginError(f"login URL {login.url} is outside the authorized scope; not sent")
        fields = self._fields(login)
        # The static headers (e.g. an API key) go along, but not a stale session.
        headers = {k: v for k, v in state.base_headers.items()}
        if login.mode == "bearer":
            headers.pop(login.token_header, None)
        if login.encoding == "json":
            resp = self.http.request("POST", login.url, headers=headers, json_body=fields)
        else:
            resp = self.http.request("POST", login.url, headers=headers, data=fields)
        if resp.status >= 400:
            raise LoginError(f"login rejected (HTTP {resp.status})")
        if login.failure_marker and login.failure_marker in resp.body:
            raise LoginError("login rejected (the failure marker is on the reply page)")
        session = self._session_from(state, resp)
        if not session:
            what = (
                f"no '{login.token_json_field}' token in the JSON reply"
                if login.mode == "bearer"
                else "no session cookie in the reply"
            )
            raise LoginError(f"login returned {what}")
        if state.session and state.session != session:
            state.stale.append(state.session)
        state.session = session
        state.account.headers = state.upgrade(state.account.headers)
        self.audit.record(
            "login",
            account=state.account.name,
            ok=True,
            status=resp.status,
            mode=login.mode,
            refresh=state.refreshes,
        )

    def _session_from(self, state: SessionState, resp: HttpResponse) -> dict[str, str]:
        login = state.login
        if login.mode == "bearer":
            token = _json_path(resp.body, login.token_json_field)
            return {login.token_header: f"{login.token_prefix}{token}"} if token else {}
        cookies = parse_set_cookies(resp.set_cookies)
        if not cookies:
            return {}
        base_cookie = next((v for k, v in state.base_headers.items() if k.lower() == "cookie"), "")
        merged = _cookie_pairs(base_cookie)
        merged.update(cookies)
        return {"Cookie": "; ".join(f"{k}={v}" for k, v in merged.items())}

    # -- keeping sessions alive ---------------------------------------------

    def owner_of(self, headers: Mapping[str, str] | None) -> tuple[SessionState | None, bool]:
        """The account a request belongs to, and whether its session is stale."""
        for state in self.states:
            if state.carries(headers, state.session):
                return state, False
        for state in self.states:
            if any(state.carries(headers, old) for old in state.stale):
                return state, True
        return None, False

    def looks_logged_out(self, state: SessionState, url: str, resp: HttpResponse) -> bool:
        if resp.status == 401:
            return True
        marker = state.login.logged_out_marker
        if marker and marker in resp.body:
            return True
        # Redirected (in scope) to the login page by a request for another page.
        login_path = urllib.parse.urlsplit(state.login.url).path
        final_path = urllib.parse.urlsplit(resp.url).path if resp.url else ""
        asked_path = urllib.parse.urlsplit(url).path
        return bool(final_path) and final_path == login_path and asked_path != login_path

    def refresh(self, state: SessionState, reason: str) -> bool:
        """Log ``state``'s account in again; ``False`` when not possible."""
        if state.refreshes >= state.login.max_refreshes:
            self.audit.record(
                "session_refresh",
                account=state.account.name,
                ok=False,
                reason=reason,
                error="refresh limit reached",
            )
            if not state.limit_reported:
                state.limit_reported = True
                self.errors.append(
                    f"session refresh {state.account.name}: the session expired again after "
                    f"{state.login.max_refreshes} refresh(es); later requests ran logged out"
                )
            return False
        state.refreshes += 1
        self.refreshes += 1
        try:
            self._login(state)
        except (LoginError, TransportError) as exc:
            self.audit.record(
                "session_refresh",
                account=state.account.name,
                ok=False,
                reason=reason,
                error=str(exc),
            )
            self.errors.append(f"session refresh {state.account.name}: {exc}")
            return False
        self.audit.record("session_refresh", account=state.account.name, ok=True, reason=reason)
        return True


def open_sessions(
    accounts: list[Account],
    http: HttpClient,
    scope_check: Callable[[str], bool],
    audit: AuditLog,
) -> tuple[list[Account], HttpClient, SessionManager | None, list[str]]:
    """Log in the accounts that need it.

    Returns the usable accounts, the client to use for them, the sessions
    (``None`` when no account has a ``login``) and the errors.
    """
    scripted = sum(1 for a in accounts if a.login is not None)
    if not scripted:
        return accounts, http, None, []
    sessions = SessionManager(http, scope_check, audit)
    usable, errors = sessions.login_all(accounts)
    audit.record(
        "sessions",
        scripted=scripted,
        logged_in=sessions.logged_in,
        failed=len(errors),
        usable_accounts=len(usable),
    )
    return usable, SessionRefreshingHttpClient(http, sessions), sessions, errors


class SessionRefreshingHttpClient(HttpClient):
    """An ``HttpClient`` that keeps the logged-in accounts' sessions alive."""

    def __init__(self, inner: HttpClient, sessions: SessionManager):
        self.inner = inner
        self.sessions = sessions
        self.name = f"sessions({inner.name})"

    def request(
        self,
        method: str,
        url: str,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> HttpResponse:
        state, stale = self.sessions.owner_of(headers)
        if state is not None and stale:
            headers = state.upgrade(headers)
        resp = self._send(method, url, params, headers, data, json_body)
        if state is None or (method, url) in state.not_expiry:
            return resp
        if not self.sessions.looks_logged_out(state, url, resp):
            return resp
        if not self.sessions.refresh(state, reason=f"logged out on {method} {url}"):
            return resp
        retry = self._send(method, url, params, state.upgrade(headers), data, json_body)
        if self.sessions.looks_logged_out(state, url, retry):
            # Still "logged out" with a session that was just issued: this
            # endpoint denies the account, it did not expire the session.
            state.not_expiry.add((method, url))
        return retry

    def _send(self, method, url, params, headers, data, json_body) -> HttpResponse:
        if json_body is not None:
            return self.inner.request(method, url, params, headers, data, json_body=json_body)
        return self.inner.request(method, url, params, headers, data)
