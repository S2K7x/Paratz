"""An in-process web app with reflected-XSS behaviour, used only by the suite.

It reflects a ``q`` parameter in several ways so the XSS validator can be driven
against both vulnerable and safe handling with no browser and no network:

- ``/echo``  : VULNERABLE. Reflects ``q`` raw into the HTML body (a script or
               event-handler payload lands as live markup).
- ``/attr``  : VULNERABLE. Reflects ``q`` raw inside a double-quoted attribute
               value (an ``">`` breakout payload escapes into markup).
- ``/safe``  : SAFE. HTML-escapes ``q`` before reflecting it.
- ``/static``: SAFE. Ignores input entirely.

It returns (status, body) for (method, path, query, headers, body), matching the
``InProcessApp`` contract. It is a target to test Paratz against; not part of it.
"""

from __future__ import annotations

import html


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

        return 404, "<html><body>Not found.</body></html>"

    return app
