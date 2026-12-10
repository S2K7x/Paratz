"""An in-process web app used only by the test suite.

It backs onto an in-memory SQLite database and exposes:

- ``/item``   : VULNERABLE. Builds SQL by string formatting (numeric context).
- ``/search`` : VULNERABLE. Builds SQL by string formatting (single-quoted
                string context), value from the query string.
- ``/comment``: VULNERABLE. Same string-context flaw, but the tainted value
                arrives in the **request body** (a POST form field) — the input
                v0.4 request-body injection reaches.
- ``/safe``   : SAFE. Uses a parameterized query.
- ``/static`` : SAFE. Returns the same body regardless of input.

The app takes (method, path, query, headers) and optionally a 5th ``body`` dict
(the decoded POST body), returning (status, body) to match the ``InProcessApp``
contract so ``InProcessHttpClient`` can drive it with no sockets. It is a target
to test Paratz against; it is not part of Paratz.
"""

from __future__ import annotations

import sqlite3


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
        if path == "/comment":
            # VULNERABLE: the value comes from the POST body, not the query, and
            # is concatenated into a single-quoted string context. Only a scan
            # that sends a body (request-body injection) can reach this flaw.
            raw = (body or {}).get("author", "")
            sql = f"SELECT name FROM items WHERE name = '{raw}'"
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
