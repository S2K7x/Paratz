"""An in-process API with no pages: only its specification describes it.

``/`` answers a bare JSON banner (no links, forms or scripts), so a crawl finds
nothing to test. The operations live under ``/v1`` and are delegated to the
SQLi and IDOR fixtures, plus ``/v1/orders``: a strictly typed JSON endpoint
that answers 422 unless ``quantity`` is an integer and ``tags`` a list, and is
VULNERABLE (SQLi) through ``note``.

``spec()`` is the matching OpenAPI document. Its ``servers`` entry names a
production host that is out of scope, as real specifications do. A target to
test Paratz against; not part of Paratz.
"""

from __future__ import annotations

import sqlite3

from .idor_app import make_app as make_idor_app
from .vulnerable_app import make_app as make_sqli_app

PRODUCTION = "api.production.example"


def make_app(seen: list[tuple[str, str]] | None = None):
    sqli, idor = make_sqli_app(), make_idor_app()
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE notes (body TEXT)")
    conn.execute("INSERT INTO notes VALUES ('gift')")

    def app(method, path, query, headers=None, body=None):
        if seen is not None:
            seen.append((method, path))
        if path == "/":
            return 200, '{"service": "shop"}'
        if not path.startswith("/v1/"):
            return 404, '{"error": "not found"}'
        path = path[len("/v1") :]
        if path == "/orders" and method == "POST":
            body = body or {}
            if type(body.get("quantity")) is not int or not isinstance(body.get("tags"), list):
                return 422, '{"error": "quantity must be an integer, tags a list"}'
            try:
                sql = f"SELECT body FROM notes WHERE body = '{body.get('note', '')}'"
                return 200, str(conn.execute(sql).fetchall())
            except sqlite3.Error:
                return 500, '{"error": "server error"}'
        if path.startswith(("/api/profile/", "/api/account/")):
            return idor(method, path, query, headers, body)
        return sqli(method, path, query, headers, body)

    return app


def _param(name: str, where: str, **schema) -> dict:
    return {"name": name, "in": where, "required": where == "path", "schema": schema}


def spec() -> dict:
    name_body = {
        "requestBody": {
            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Name"}}}
        }
    }
    user = [_param("userId", "path", type="integer")]
    return {
        "openapi": "3.0.3",
        "info": {"title": "Shop", "version": "1"},
        "servers": [{"url": f"https://{PRODUCTION}/v1"}],
        "paths": {
            "/item": {"get": {"parameters": [_param("id", "query", type="integer")]}},
            "/safe": {"get": {"parameters": [_param("id", "query", type="integer")]}},
            "/product/{productId}": {
                "parameters": [_param("productId", "path", type="integer")],
                "get": {},
                "delete": {},
            },
            "/api/search": {"post": name_body},
            "/api/lookup": {"post": name_body},
            "/api/profile/{userId}": {"get": {"parameters": user}},
            "/api/account/{userId}": {"get": {"parameters": user}},
            "/admin/{id}": {"get": {"parameters": [_param("id", "path", type="integer")]}},
            "/orders": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["quantity", "tags", "note"],
                                    "properties": {
                                        "id": {"type": "integer", "readOnly": True},
                                        "quantity": {"type": "integer"},
                                        "tags": {"type": "array", "items": {"type": "string"}},
                                        "note": {"type": "string", "example": "gift"},
                                    },
                                }
                            }
                        }
                    }
                }
            },
        },
        "components": {
            "schemas": {
                "Name": {
                    "type": "object",
                    "required": ["name"],
                    "properties": {"name": {"type": "string", "example": "widget"}},
                }
            }
        },
    }
