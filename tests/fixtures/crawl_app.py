"""An in-process web app with links and forms, used to test discovery.

It wraps the SQL-injection fixture (:mod:`tests.fixtures.vulnerable_app`) so the
vulnerable ``/item`` and ``/search`` endpoints behave exactly as there, and adds
HTML pages that *link* to them. The point: a scan that starts at ``/`` (which
carries no parameters of its own) can only reach the vulnerable ``id`` parameter
by **crawling** — following the link on the index page. That is what the v0.4
crawler must do.

Pages:

- ``/``       : index. Links to ``/item?id=1``, ``/product/1`` (a REST-style
                path id, VULNERABLE through the path segment) and ``/about``;
                a GET form to
                ``/search`` (field ``name``); a POST form to ``/comment``
                (field ``body``); an out-of-scope link to ``http://evil.test/x``
                and a link to ``/admin`` (both must be refused by scope, never
                fetched).
- ``/about``  : links back to ``/item?id=2`` (same endpoint shape as ``id=1``,
                so it is recorded once, not re-crawled).
- ``/comment``: delegated to the SQL-injection fixture, where it is VULNERABLE
                through the POST body field ``body`` — so a scan from ``/`` must
                crawl to the form and prove body injection behind it (the v0.4
                request-body slice's headline property).
- everything else is delegated to the SQL-injection fixture.

Like the other fixtures it matches the ``InProcessApp`` contract
``(method, path, query, headers, body) -> (status, body)`` and is a target to
test Paratz against, not part of Paratz.
"""

from __future__ import annotations

from .vulnerable_app import make_app as make_sqli_app

_INDEX = """<!doctype html>
<html><body>
  <h1>Shop</h1>
  <ul>
    <li><a href="/item?id=1">Widget</a></li>
    <li><a href="/product/1">Product 1</a></li>
    <li><a href="about">About</a></li>
    <li><a href="/admin">Admin</a></li>
    <li><a href="http://evil.test/x">Partner</a></li>
    <li><a href="mailto:hi@shop.test">Contact</a></li>
  </ul>
  <form action="/search" method="get">
    <input type="text" name="name" value="widget">
    <input type="submit" value="Search">
  </form>
  <form action="/comment" method="post">
    <input type="text" name="body" value="widget">
    <button type="submit">Post</button>
  </form>
</body></html>"""

_ABOUT = """<!doctype html>
<html><body>
  <p>About us.</p>
  <a href="/item?id=2">Another item</a>
</body></html>"""


def make_app():
    inner = make_sqli_app()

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
