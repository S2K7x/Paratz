"""An in-process web app with links to reflected-XSS endpoints, for discovery.

It wraps the XSS fixture (:mod:`tests.fixtures.xss_app`) and adds an index page
that *links* to a query-reflecting endpoint (``/echo?q=...``) and to a
REST-style path-reflecting one (``/page/1``). A scan that starts at ``/`` (which
carries no parameters of its own) can only reach either flaw by **crawling** and
turning the discovered inputs — a query parameter and a path segment — into XSS
probes. This is the v0.4 path-segment-XSS slice's headline property: discovery
reaches a cross-site scripting flaw that lives in a REST-style path id, which
never appears as a named parameter.

Pages:

- ``/``       : index. Links to ``/echo?q=hi`` (query-reflected, VULNERABLE) and
                ``/page/1`` (path-segment-reflected, VULNERABLE), plus
                ``/safepage/1`` (SAFE) and an out-of-scope link that scope must
                refuse.
- everything else is delegated to the XSS fixture.

Like the other fixtures it matches the ``InProcessApp`` contract
``(method, path, query, headers, body) -> (status, body)`` and is a target to
test Paratz against, not part of Paratz.
"""

from __future__ import annotations

from .xss_app import make_app as make_xss_app

_INDEX = """<!doctype html>
<html><body>
  <h1>Catalog</h1>
  <ul>
    <li><a href="/echo?q=hi">Search results</a></li>
    <li><a href="/page/1">Page one</a></li>
    <li><a href="/safepage/1">Safe page one</a></li>
    <li><a href="http://evil.test/x">Partner</a></li>
  </ul>
</body></html>"""


def make_app():
    inner = make_xss_app()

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
