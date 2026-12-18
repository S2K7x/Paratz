"""An in-process app that hands out *expiring* sessions through a login form.

It wraps the IDOR fixture (:mod:`tests.fixtures.idor_app`) so the same
VULNERABLE ``/profile`` and SAFE ``/account`` endpoints exist, but there is no
long-lived session to paste: an account has to log in.

- ``POST /login`` (form: ``username``, ``password``): on success sets a fresh
  ``sid`` cookie (``Set-Cookie``) and answers 302; on a wrong password answers
  200 with "Invalid credentials" and no cookie — the page a real app shows,
  which only a ``failure_marker`` can tell apart from success.
- ``POST /api/login`` (JSON: ``username``, ``password``): on success answers
  ``{"data": {"token": "..."}}``, a bearer token for ``Authorization: Bearer``.

Every issued session is valid for only ``ttl`` authenticated requests; after
that the app answers **401 "Session expired"**, exactly the mid-scan expiry a
pasted cookie cannot survive. A valid session is translated into the inner
fixture's ``X-Session`` header, so the IDOR flaw behind it is unchanged.

``logins`` counts successful logins (so a test can see a refresh happened).
It is a target to test Paratz against, not part of Paratz.
"""

from __future__ import annotations

import itertools
import json

from .idor_app import make_app as make_idor_app

USERS = {
    "alice": ("alice-pw", "alice-sid"),  # owns record 1
    "bob": ("bob-pw", "bob-sid"),  # owns record 2
}


def make_app(ttl: int = 1000):
    inner = make_idor_app()
    counter = itertools.count(1)
    # issued token -> [inner session id, remaining authenticated requests]
    tokens: dict[str, list] = {}

    def issue(user: str) -> str:
        token = f"t{next(counter)}-{user}"
        tokens[token] = [USERS[user][1], ttl]
        app.logins += 1
        return token

    def check(username: str, password: str) -> bool:
        return username in USERS and USERS[username][0] == password

    def session_of(headers: dict[str, str]) -> tuple[str | None, bool]:
        """(inner session id, expired?) for the request's cookie or bearer token."""
        lower = {k.lower(): v for k, v in headers.items()}
        token = ""
        auth = lower.get("authorization", "")
        if auth.startswith("Bearer "):
            token = auth[len("Bearer ") :]
        for part in lower.get("cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == "sid":
                token = value
        if not token:
            return None, False
        entry = tokens.get(token)
        if entry is None:
            return None, False
        if entry[1] <= 0:
            return None, True
        entry[1] -= 1
        return entry[0], False

    def app(
        method: str,
        path: str,
        query: dict[str, str],
        headers: dict[str, str] | None = None,
        body: dict[str, str] | None = None,
    ):
        headers = dict(headers or {})
        body = dict(body or {})
        if path == "/login":
            if method != "POST":
                return 200, "<html><body><form method=post>login</form></body></html>"
            if not check(body.get("username", ""), body.get("password", "")):
                return 200, "<html><body>Invalid credentials.</body></html>"
            token = issue(body["username"])
            return 302, "", {"Set-Cookie": [f"sid={token}; Path=/; HttpOnly", "theme=dark"]}
        if path == "/api/login":
            ctype = {k.lower(): v for k, v in headers.items()}.get("content-type", "")
            if method != "POST" or not ctype.startswith("application/json"):
                return 415, '{"error": "expected an application/json POST body"}'
            if not check(str(body.get("username", "")), str(body.get("password", ""))):
                return 401, '{"error": "invalid credentials"}'
            return 200, json.dumps({"data": {"token": issue(body["username"])}})

        sid, expired = session_of(headers)
        if expired:
            return 401, "<html><body>Session expired. Please log in.</body></html>"
        inner_headers = {k: v for k, v in headers.items() if k.lower() != "x-session"}
        if sid is not None:
            inner_headers["X-Session"] = sid
        return inner(method, path, query, inner_headers, body)

    app.logins = 0
    return app
