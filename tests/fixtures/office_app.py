"""The live side of ``fixtures/flask_src/office``: what that source would serve.

Sessions (``X-Session``): ``admin-sid`` and ``user-sid``. ``seen`` records every
request as (method, path, session).
"""

from __future__ import annotations

ROLES = {"admin-sid": "admin", "user-sid": "user"}


def make_app(seen: list[tuple[str, str, str]] | None = None):
    def app(method, path, query, headers=None, body=None):
        session = (headers or {}).get("X-Session", "")
        role = ROLES.get(session)
        if seen is not None:
            seen.append((method, path, session))
        if path == "/":
            return 200, "office"
        if path == "/status":
            return 200, "up"
        if path == "/admin/orders":
            return 200, '{"orders": ["alice;1200"]}'
        if path == "/admin/salaries":
            return (200, '{"salaries": [1200, 900]}') if role else (302, "")
        if path in ("/admin/audit", "/admin/settings", "/admin/totals", "/admin/users/1"):
            return (200, f'{{"page": "{path}"}}') if role == "admin" else (403, "No")
        return 404, "not found"

    return app
