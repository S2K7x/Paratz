"""An in-process app whose only object lookups are POST forms.

It wraps the IDOR fixture (:mod:`tests.fixtures.idor_app`) and adds an index page
whose way to the private records is a **POST form** — the object reference is a
request-body field (``record``), never a query parameter or a path segment. A
scan that starts at ``/`` reaches the body-IDOR flaw only by crawling (reading
the form), then having the cross-account oracle submit each account's owned id in
that body field: the headline property of the v0.4 body-IDOR slice.

Two forms are offered: one posts to the VULNERABLE ``/api/profile-lookup`` and
one to the SAFE ``/api/account-lookup``, so a test can confirm the oracle flags
the first and clears the second. The index is served to anyone (the crawl is
unauthenticated); the records behind the lookups still require a session, so only
the IDOR validator — which carries each account's headers — can read them.
Matches the ``InProcessApp`` contract and is a target to test Paratz against, not
part of Paratz.
"""

from __future__ import annotations

from .idor_app import make_app as make_idor_app

_INDEX = """<!doctype html>
<html><body>
  <h1>Members</h1>
  <form method="post" action="/api/profile-lookup">
    <input type="text" name="record" value="1">
    <input type="submit" value="View profile">
  </form>
  <form method="post" action="/api/account-lookup">
    <input type="text" name="record" value="1">
    <input type="submit" value="View account (safe)">
  </form>
</body></html>"""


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
        return inner(method, path, query, headers, body)

    return app
