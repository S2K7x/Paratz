"""An in-process app whose only route to its API is a JSON-encoded form.

The index page carries no parameters and no links to the vulnerable API. Its
only route there is two POST forms declaring ``enctype="application/json"`` —
the declarative hint a single-page app's form gives the script that submits it
as a JSON ``fetch``. So a scan from ``/`` can reach the API's ``name`` field
only by **crawling** to those forms and sending a JSON body:

- ``/api/search``: VULNERABLE (SQL injection through the JSON ``name`` field);
- ``/api/lookup``: SAFE (parameterized) — must stay negative.

Both endpoints are delegated to :mod:`tests.fixtures.vulnerable_app`, which
rejects anything but an ``application/json`` POST with 415. A target to test
Paratz against; not part of Paratz.
"""

from __future__ import annotations

from .vulnerable_app import make_app as make_sqli_app

_INDEX = """<!doctype html>
<html><body>
  <h1>Catalogue</h1>
  <form action="/api/search" method="post" enctype="application/json">
    <input type="text" name="name" value="widget">
    <button type="submit">Search</button>
  </form>
  <form action="/api/lookup" method="post" enctype="Application/JSON">
    <input type="text" name="name" value="gadget">
    <button type="submit">Look up</button>
  </form>
</body></html>"""


def make_app():
    inner = make_sqli_app()

    def app(method, path, query, headers=None, body=None):
        if path == "/":
            return 200, _INDEX
        return inner(method, path, query, headers, body)

    return app
