"""An in-process web app with reflected-XSS behaviour, used only by the suite.

It reflects a ``q`` parameter in several ways so the XSS validator can be driven
against both vulnerable and safe handling with no browser and no network:

- ``/echo``  : VULNERABLE. Reflects ``q`` raw into the HTML body (a script or
               event-handler payload lands as live markup).
- ``/attr``  : VULNERABLE. Reflects ``q`` raw inside a double-quoted attribute
               value (an ``">`` breakout payload escapes into markup).
- ``/safe``  : SAFE. HTML-escapes ``q`` before reflecting it.
- ``/static``: SAFE. Ignores input entirely.
- ``/page/<id>``: VULNERABLE. Reflects the trailing **path segment** raw into
                  the HTML body, modelling a REST-style route that echoes its id
                  (the surface the crawler reaches via path injection points).
- ``/safepage/<id>``: SAFE. HTML-escapes the trailing path segment.
- ``/comment``: VULNERABLE, **POST only**. Reflects the form-body field
                ``text`` raw into the rendered page — but only for a real form
                submission that also carries the form's ``thread`` field; a GET
                (any query) gets 405, so no navigation can reach it.
- ``/safecomment``: SAFE, POST only. HTML-escapes ``text``.

It returns (status, body) for (method, path, query, headers, body), matching the
``InProcessApp`` contract. It is a target to test Paratz against; not part of it.
"""

from __future__ import annotations

import html
from urllib.parse import unquote


def make_app():
    def app(
        method: str,
        path: str,
        query: dict[str, str],
        headers: dict[str, str] | None = None,
        body: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        q = query.get("q", "")

        if path == "/echo":
            # VULNERABLE: raw reflection into the HTML body.
            return 200, f"<html><body><h1>Results for {q}</h1></body></html>"

        if path == "/attr":
            # VULNERABLE: raw reflection inside a double-quoted attribute.
            return 200, f'<html><body><input type="text" value="{q}"></body></html>'

        if path == "/safe":
            # SAFE: contextually escaped before reflection.
            return 200, f"<html><body><h1>Results for {html.escape(q)}</h1></body></html>"

        if path == "/static":
            return 200, "<html><body>Always the same.</body></html>"

        if path.startswith("/page/"):
            # VULNERABLE: raw reflection of the path segment into the HTML body.
            # A real server decodes the path segment, so the payload the browser
            # sent URL-encoded is reflected as live markup — unquote to model that.
            seg = unquote(path[len("/page/") :])
            return 200, f"<html><body><h1>Page {seg}</h1></body></html>"

        if path.startswith("/safepage/"):
            # SAFE: the path segment is escaped before reflection.
            seg = unquote(path[len("/safepage/") :])
            return 200, f"<html><body><h1>Page {html.escape(seg)}</h1></body></html>"

        if path in ("/comment", "/safecomment"):
            if method != "POST":
                return 405, "<html><body>Method not allowed.</body></html>"
            form = body or {}
            if "thread" not in form:
                return 400, "<html><body>Missing thread.</body></html>"
            text = form.get("text", "")
            if path == "/safecomment":
                text = html.escape(text)
            return 200, f"<html><body><p>Thanks! You wrote: {text}</p></body></html>"

        return 404, "<html><body>Not found.</body></html>"

    return app
