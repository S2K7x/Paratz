"""An in-process app that *links* to REST-style object endpoints.

It wraps the IDOR fixture (:mod:`tests.fixtures.idor_app`) and adds an index
page whose only way to the private records is a link to ``/api/profile/1`` — a
REST-style identifier carried in a **URL path segment**, never a query
parameter. A scan that starts at ``/`` therefore reaches the path-IDOR flaw only
by crawling (following the link) and then substituting account-owned ids into
that segment: the headline property of the v0.4 path-IDOR slice.

The index is served to anyone (the crawl is unauthenticated); the records behind
``/api/profile/<id>`` still require a session, so only the IDOR validator — which
carries each account's headers — can read them. Matches the ``InProcessApp``
contract and is a target to test Paratz against, not part of Paratz.
"""

from __future__ import annotations

from .idor_app import make_app as make_idor_app

_INDEX = """<!doctype html>
<html><body>
  <h1>Members</h1>
  <ul>
    <li><a href="/api/profile/1">My profile</a></li>
    <li><a href="/api/account/1">My account (safe)</a></li>
    <li><a href="/about">About</a></li>
  </ul>
</body></html>"""

_ABOUT = """<!doctype html>
<html><body><p>About.</p><a href="/api/profile/2">Another profile</a></body></html>"""


def make_app():
    inner = make_idor_app()

    def app(
        method: str,
        path: str,
        query: dict[str, str],
        headers: dict[str, str] | None = None,
        body: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        if path == "/":
            return 200, _INDEX
        if path == "/about":
            return 200, _ABOUT
        return inner(method, path, query, headers, body)

    return app
