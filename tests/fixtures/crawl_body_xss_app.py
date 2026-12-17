"""An in-process web app whose only reflected-XSS flaw sits behind a POST form.

It wraps the XSS fixture (:mod:`tests.fixtures.xss_app`) and adds an index page
with two **POST** forms — to ``/comment`` (VULNERABLE: reflects the ``text``
body field raw) and ``/safecomment`` (SAFE: escapes it) — each carrying a
hidden ``thread`` sibling the endpoint requires. The index has no links and no
parameters, and both endpoints answer 405 to a GET, so a scan that starts at
``/`` can only prove the flaw by **crawling** to the form and having the browser
**submit** it with a payload in ``text`` (the v0.4 body-XSS slice's headline
property).

Like the other fixtures it matches the ``InProcessApp`` contract
``(method, path, query, headers, body) -> (status, body)`` and is a target to
test Paratz against, not part of Paratz.
"""

from __future__ import annotations

from .xss_app import make_app as make_xss_app

_INDEX = """<!doctype html>
<html><body>
  <h1>Guestbook</h1>
  <form action="/comment" method="post">
    <input type="hidden" name="thread" value="7">
    <input type="text" name="text" value="hello">
    <button type="submit">Post</button>
  </form>
  <form action="/safecomment" method="post">
    <input type="hidden" name="thread" value="7">
    <input type="text" name="text" value="hello">
    <button type="submit">Post</button>
  </form>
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
