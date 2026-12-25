"""The live side of ``fixtures/flask_src/shop``: what that source would serve.

The home page links to ``/item`` and to ``/help``, which another application
answers and no route in the source explains. Everything else is reachable only
by someone who has read the source. ``seen`` records every request.
"""

from __future__ import annotations

import sqlite3

from .idor_app import make_app as make_idor_app

_IDOR = {"/api/v1/customers/": "/api/profile/", "/api/v1/invoices/": "/api/account/"}


def make_app(seen: list[tuple[str, str]] | None = None):
    idor = make_idor_app()
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE t (text TEXT)")
    conn.executemany("INSERT INTO t VALUES (?)", [("sales",), ("gift",)])

    def rows(sql: str, *args: str) -> tuple[int, str]:
        try:
            return 200, str(conn.execute(sql, args).fetchall())
        except sqlite3.Error:
            return 500, "server error"

    def app(method, path, query, headers=None, body=None):
        if seen is not None:
            seen.append((method, path))
        if path == "/":
            return 200, '<a href="/item?id=7">item</a> <a href="/help">help</a>'
        if path in ("/item", "/help", "/admin/export"):
            return 200, "a fixed page"
        if path in ("/internal/reports/search", "/internal/reports/find"):
            if "year" not in query:
                return 400, "bad request"
            text = query.get("q", "sales")
            if path.endswith("/find"):
                return rows("SELECT text FROM t WHERE text = ?", text)
            return rows(f"SELECT text FROM t WHERE text = '{text}'")
        if path == "/api/v1/orders/lookup" and method == "POST":
            data = body or {}
            if type(data.get("quantity")) is not int:
                return 400, "bad request"
            return rows(f"SELECT text FROM t WHERE text = '{data.get('note', 'gift')}'")
        for prefix, real in _IDOR.items():
            if path.startswith(prefix):
                return idor(method, real + path[len(prefix) :], query, headers, body)
        return 404, "not found"

    return app
