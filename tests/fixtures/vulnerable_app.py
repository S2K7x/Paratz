"""An in-process web app used only by the test suite.

It backs onto an in-memory SQLite database and exposes:

- ``/item``   : VULNERABLE. Builds SQL by string formatting (numeric context).
- ``/search`` : VULNERABLE. Builds SQL by string formatting (single-quoted
                string context).
- ``/comment``: VULNERABLE via a POST **request body** (field ``body``, a
                single-quoted string context). Models a form submission, so the
                v0.4 body-injection path is proven against a field reached only
                through a POST body.
- ``/product/<id>``: VULNERABLE via a **URL path segment** (numeric context).
                The id is read straight from the path and concatenated into SQL,
                modelling a REST route, so the v0.4 path-injection slice is
                proven against an identifier that is never a named parameter.
- ``/api/search``: VULNERABLE via a **JSON request body** (field ``name``, a
                single-quoted string context). Accepts only
                ``Content-Type: application/json`` (else 415), like a real API
                behind a single-page app, so neither a query parameter nor a
                form-encoded body reaches it — only the v0.4 JSON-body path.
- ``/api/lookup``: SAFE JSON counterpart; parameterized query.
- ``/safe``   : SAFE. Uses a parameterized query.
- ``/static`` : SAFE. Returns the same body regardless of input.

The app takes (method, path, query, headers, body) and returns (status, body),
matching the ``InProcessApp`` contract so ``InProcessHttpClient`` can drive it
with no sockets. It is a target to test Paratz against; not part of Paratz.
"""

from __future__ import annotations

import json
import sqlite3
from urllib.parse import unquote


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("CREATE TABLE users (name TEXT, email TEXT)")
    conn.executemany(
        "INSERT INTO items (id, name) VALUES (?, ?)",
        [(1, "widget"), (2, "gadget"), (3, "gizmo")],
    )
    conn.executemany(
        "INSERT INTO users (name, email) VALUES (?, ?)",
        [("alice", "alice@example.test"), ("bob", "bob@example.test")],
    )
    conn.commit()
    return conn


def _render(rows: list) -> str:
    if not rows:
        return "<html><body>No results.</body></html>"
    items = "".join(f"<li>{r}</li>" for r in rows)
    return f"<html><body><ul>{items}</ul></body></html>"


def make_app():
    conn = _db()

    def app(
        method: str,
        path: str,
        query: dict[str, str],
        headers: dict[str, str] | None = None,
        body: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        body = body or {}
        if path == "/comment":
            # VULNERABLE: a POST form field concatenated into SQL (string
            # context). Only reachable through the request body, so it proves
            # the v0.4 body-injection path end to end. A GET returns the form.
            if method != "POST":
                form = (
                    '<html><body><form action="/comment" method="post">'
                    '<input type="text" name="body" value="widget"></form></body></html>'
                )
                return 200, form
            raw = body.get("body", "")
            sql = f"SELECT name FROM items WHERE name = '{raw}'"
            try:
                rows = conn.execute(sql).fetchall()
            except sqlite3.Error as exc:
                return 500, f"<html><body>SQL syntax error: {exc}</body></html>"
            return 200, _render([r[0] for r in rows])

        if path in ("/api/search", "/api/lookup"):
            # A JSON API: only a POST with an application/json body is accepted.
            ctype = {k.lower(): v for k, v in (headers or {}).items()}.get("content-type", "")
            if method != "POST" or not ctype.startswith("application/json"):
                return 415, '{"error": "expected an application/json POST body"}'
            raw = str(body.get("name", ""))
            if path == "/api/lookup":
                # SAFE: parameterized.
                rows = conn.execute("SELECT name FROM items WHERE name = ?", (raw,)).fetchall()
                return 200, json.dumps({"results": [r[0] for r in rows]})
            # VULNERABLE: a JSON field concatenated into SQL (string context).
            sql = f"SELECT name FROM items WHERE name = '{raw}'"
            try:
                rows = conn.execute(sql).fetchall()
            except sqlite3.Error as exc:
                return 500, json.dumps({"error": f"SQL syntax error: {exc}"})
            return 200, json.dumps({"results": [r[0] for r in rows]})

        if path.startswith("/product/"):
            # VULNERABLE: a REST-style id taken from the URL path and
            # concatenated into SQL. A real server decodes the path segment, so
            # the fixture does too (``%20`` -> space), exactly as it would see a
            # browser's request. Only reachable by substituting the path segment.
            raw = unquote(path[len("/product/") :])
            sql = f"SELECT name FROM items WHERE id = {raw}"
            try:
                rows = conn.execute(sql).fetchall()
            except sqlite3.Error as exc:
                return 500, f"<html><body>SQL syntax error: {exc}</body></html>"
            return 200, _render([r[0] for r in rows])

        if path == "/item":
            raw = query.get("id", "1")
            # VULNERABLE: value concatenated straight into the SQL text.
            sql = f"SELECT name FROM items WHERE id = {raw}"
            try:
                rows = conn.execute(sql).fetchall()
            except sqlite3.Error as exc:
                return 500, f"<html><body>SQL syntax error: {exc}</body></html>"
            return 200, _render([r[0] for r in rows])

        if path == "/search":
            raw = query.get("name", "")
            # VULNERABLE: string context, value placed inside single quotes.
            sql = f"SELECT name FROM items WHERE name = '{raw}'"
            try:
                rows = conn.execute(sql).fetchall()
            except sqlite3.Error as exc:
                return 500, f"<html><body>SQL syntax error: {exc}</body></html>"
            return 200, _render([r[0] for r in rows])

        if path == "/safe":
            raw = query.get("id", "1")
            # SAFE: parameterized. The value is data, never code.
            rows = conn.execute("SELECT name FROM items WHERE id = ?", (raw,)).fetchall()
            return 200, _render([r[0] for r in rows])

        if path == "/static":
            # SAFE: input ignored entirely.
            return 200, "<html><body>Always the same.</body></html>"

        return 404, "<html><body>Not found.</body></html>"

    return app
