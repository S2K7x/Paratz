"""An in-process web app with a linked surface, used to test the crawler.

It models the things a crawler must get right, with no sockets:

- a home page that links to several in-scope pages, some carrying query
  parameters (ready-made injection points);
- pages reachable only by following links two hops deep (depth);
- a link to another host (out of scope) and a link back to the home page
  (a loop) — neither must pull the crawler off-target or make it loop forever;
- a GET search form and a POST login form (field discovery);
- relative, root-relative and fragment-only links (URL resolution).

It returns (status, body) for (method, path, query, headers), matching the
``InProcessApp`` contract. It is a target to test Paratz against; it is not part
of Paratz.
"""

from __future__ import annotations


def make_app():
    pages = {
        "/": """
            <html><body>
              <h1>Home</h1>
              <a href="/item?id=1">An item</a>
              <a href="search.html">Search</a>
              <a href="/section">Section</a>
              <a href="https://evil.test/collect">Off-site</a>
              <a href="#top">Anchor only</a>
              <a href="mailto:owner@example.test">Mail</a>
              <form method="get" action="/search">
                <input type="text" name="q" value="">
                <input type="hidden" name="lang" value="en">
                <input type="submit" value="Go">
              </form>
            </body></html>
        """,
        "/search.html": '<html><body><a href="/profile?user=7">Profile</a></body></html>',
        "/section": '<html><body><a href="/deep">Deeper</a></body></html>',
        "/deep": "<html><body>Two hops from home.</body></html>",
        "/item": "<html><body>Item page.</body></html>",
        "/profile": "<html><body>Profile page.</body></html>",
        "/search": "<html><body>Results.</body></html>",
        "/login": """
            <html><body>
              <form method="POST" action="/session">
                <input type="text" name="username">
                <input type="password" name="password">
                <button type="submit">Sign in</button>
              </form>
            </body></html>
        """,
    }

    def app(
        method: str,
        path: str,
        query: dict[str, str],
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        body = pages.get(path)
        if body is None:
            return 404, "<html><body>Not found.</body></html>"
        return 200, body

    return app
