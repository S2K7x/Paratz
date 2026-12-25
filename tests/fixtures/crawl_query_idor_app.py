"""An in-process app whose links carry query parameters of every kind.

The index is public; everything it links to needs a session. It wraps the IDOR
fixture (:mod:`tests.fixtures.idor_app`), so record 1 is alice's and 2 is bob's:

- ``/profile?id=``  : VULNERABLE (CWE-639). Serves any record.
- ``/account?id=``  : SAFE. Enforces ownership.
- ``/news?page=``   : SAFE. Shared by every logged-in user, different per page.
- ``/members?page=``: SAFE. A shared list naming bob on both of its pages.
- ``/search?q=``    : SAFE. Echoes the value to any logged-in user.
- ``/profile/delete?id=`` and ``/logout?next=`` : must never be requested with
  an account's session by a test.

A target to test Paratz against; not part of Paratz.
"""

from __future__ import annotations

from .idor_app import make_app as make_idor_app

LINKS = (
    "/profile?id=1",
    "/account?id=1",
    "/news?page=1",
    "/members?page=1",
    "/search?q=x",
    "/profile/delete?id=1",
    "/logout?next=1",
)


def make_app(seen: list[tuple[str, dict, str]] | None = None):
    inner = make_idor_app()

    def app(method, path, query, headers=None, body=None):
        session = (headers or {}).get("X-Session", "")
        if seen is not None:
            seen.append((path, dict(query), session))
        if path == "/":
            return 200, "".join(f'<a href="{link}">x</a>' for link in LINKS)
        if path in ("/profile", "/account"):
            return inner(method, path, query, headers, body)
        if session not in ("alice-sid", "bob-sid"):
            return 401, "Login required"
        if path == "/news":
            return 200, f"News, page {query.get('page', '1')}"
        if path == "/members":
            return 200, f"Members, page {query.get('page', '1')}: bob@corp.test"
        if path == "/search":
            return 200, f"No results for {query.get('q', '')}"
        if path in ("/profile/delete", "/logout"):
            return 200, "Done"
        return 404, "Not found"

    return app
