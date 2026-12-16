"""An in-process app whose only object lookups are JSON-encoded POST forms.

It wraps the IDOR fixture (:mod:`tests.fixtures.idor_app`) and adds an index page
whose way to the private records is a **POST form declaring
``enctype="application/json"``** — the object reference is a field (``record``)
of a JSON request body, never a query parameter, a path segment or a
form-encoded field (the endpoints answer 415 to anything but a JSON POST). A scan
that starts at ``/`` reaches the JSON-IDOR flaw only by crawling (reading the
form), then having the cross-account oracle send each account's owned id in that
JSON field: the headline property of the v0.4 JSON-IDOR slice.

Two forms are offered: one posts to the VULNERABLE ``/api/profile-fetch`` and one
to the SAFE ``/api/account-fetch``, so a test can confirm the oracle flags the
first and clears the second. The index is served to anyone (the crawl is
unauthenticated); the records still require a session. Matches the
``InProcessApp`` contract and is a target to test Paratz against, not part of
Paratz.
"""

from __future__ import annotations

from .idor_app import make_app as make_idor_app

_INDEX = """<!doctype html>
<html><body>
  <h1>Members (API)</h1>
  <form method="post" action="/api/profile-fetch" enctype="application/json">
    <input type="text" name="record" value="1">
    <input type="submit" value="Fetch profile">
  </form>
  <form method="post" action="/api/account-fetch" enctype="application/json">
    <input type="text" name="record" value="1">
    <input type="submit" value="Fetch account (safe)">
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
