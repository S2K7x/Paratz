"""An in-process single-page app whose API is reachable only through its script.

The index page has **no links and no forms** — just a ``<script src>``. Its
script (``/static/app.js``) is the only place the API surface appears, the way a
JavaScript front end talks to its backend:

- ``fetch('/item?id=1')``: VULNERABLE (numeric SQLi in the query ``id``);
- ``fetch('/safe?id=1')``: SAFE (parameterized) — must stay negative;
- a JSON ``POST`` to ``/api/search``: VULNERABLE (SQLi in the JSON ``name``);
- a JSON ``POST`` to ``/api/lookup``: SAFE (parameterized) — must stay negative;
- ``history.pushState({}, '', '/product/1')``: a client-side route to
  ``/product/<id>``, VULNERABLE through the path segment;
- a ``POST`` beacon to an **out-of-scope** host, which must be refused;
- a ``fetch`` whose URL is a template substitution, which a literal model
  cannot follow (so it is not invented).

An HTML-only crawl of ``/`` therefore finds nothing to test; only rendering the
page (the headless-browser crawl) reaches the API. Every request the app
receives is appended to ``seen`` so a test can check that crawling sent only
``GET``. The endpoints are delegated to :mod:`tests.fixtures.vulnerable_app`.
A target to test Paratz against; not part of Paratz.
"""

from __future__ import annotations

from .vulnerable_app import make_app as make_sqli_app

INDEX = """<!doctype html>
<html><head><title>Shop</title></head>
<body><div id="app">Loading…</div>
<script src="/static/app.js"></script>
</body></html>"""

APP_JS = """
// Front end of the shop. Nothing below is in the HTML markup.
const api = { search: '/api/search' };
fetch('/item?id=1').then(r => r.text());
fetch("/safe?id=1");
fetch('/api/search', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ name: 'widget' }),
});
fetch('/api/lookup', { method: "post", body: JSON.stringify({ "name": "gadget" }) });
history.pushState({}, '', '/product/1');
fetch('https://tracker.example.net/beacon', { method: 'POST', body: JSON.stringify({ ev: 'load' }) });
const section = 'admin';
fetch(`/api/${section}/users`);
"""


def make_app(seen: list[tuple[str, str]] | None = None):
    inner = make_sqli_app()

    def app(method, path, query, headers=None, body=None):
        if seen is not None:
            seen.append((method, path))
        if path == "/":
            return 200, INDEX
        if path == "/static/app.js":
            return 200, APP_JS
        return inner(method, path, query, headers, body)

    return app
