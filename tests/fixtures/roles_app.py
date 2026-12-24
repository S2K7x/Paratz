"""An in-process web app with roles, used only by the test suite.

Sessions (``X-Session``): ``admin-sid``, ``support-sid``, ``user-sid`` and
``user2-sid``. Everything under ``/admin/`` is meant for administrators:

- ``/admin/users``    : VULNERABLE (CWE-862). Any logged-in user gets it.
- ``/admin/users/<id>``: VULNERABLE, same flaw, one record.
- ``/admin/invoices`` : partly VULNERABLE: support gets it, a user does not.
- ``/admin/audit``    : SAFE. 403 unless administrator.
- ``/admin/polite``   : SAFE, but refuses with HTTP 200 and a message.
- ``/admin/motd``     : public notice, the same for everyone.
- ``/admin/queue``    : every session gets its own, empty, list.
- ``/admin/once``     : a user gets the page the first time only.
- ``/admin/gone``     : 404 for everybody.
- ``/admin/ui/...``   : one single-page-app shell for any logged-in user.
- ``/admin/export``   : VULNERABLE (CWE-306). No login needed at all.
- ``/admin/payroll``  : SAFE. Anyone but an administrator gets a login form, with
  HTTP 200 at the same address.
- ``/admin/news``     : open to all, with a greeting that differs per reader.
- ``/shell/...``      : one shell for everybody, logged in or not.

``/news/<id>`` is meant for every logged-in user, whoever wrote it;
``/records/<id>`` is VULNERABLE (CWE-639): no ownership check.
"""

from __future__ import annotations

ROLES = {"admin-sid": "admin", "support-sid": "support", "user-sid": "user", "user2-sid": "user"}
LOGIN_FORM = "<form><input name=u><input type='password' name=p></form>"


def make_app(seen: list[tuple[str, str, str]] | None = None):
    served_once: set[str] = set()

    def app(method, path, query, headers=None, body=None):
        session = (headers or {}).get("X-Session", "")
        role = ROLES.get(session)
        if seen is not None:
            seen.append((method, path, session))
        if path == "/admin/motd":
            return 200, "Maintenance on Sunday"
        if path == "/":
            return 200, "<html><body>Welcome</body></html>"
        if path == "/admin/export":
            return 200, '{"export": ["alice;1200", "bob;900"]}'
        if path == "/admin/payroll":
            return 200, "Payroll: 100" if role == "admin" else LOGIN_FORM
        if path == "/admin/news":
            return 200, f"Hello {role}. Internal news"
        if path.startswith("/shell/"):
            return 200, "<html><body>Back office</body></html>"
        if role is None:
            return 401, "Login required"
        if path == "/admin/users":
            return 200, '{"users": ["root", "alice", "bob"]}'
        if path.startswith("/admin/users/") and path.rpartition("/")[2].isdigit():
            return 200, '{"user": "root", "key": "k-1"}'
        if path == "/admin/invoices":
            return (200, '{"total": 1200}') if role in ("admin", "support") else (403, "No")
        if path == "/admin/audit":
            return (200, '{"log": ["login root"]}') if role == "admin" else (403, "No")
        if path == "/admin/polite":
            return 200, "Payroll: 100" if role == "admin" else "You may not see this"
        if path == "/admin/queue":
            return 200, '{"items": [], "total": 0}'
        if path == "/admin/once":
            first = session not in served_once
            served_once.add(session)
            return (200, "Keys: abc") if role == "admin" or first else (403, "No")
        if path.startswith("/admin/ui/"):
            return 200, "<html><body><div id=app></div></body></html>"
        if path in ("/news/1", "/news/2", "/news/9", "/records/1", "/records/2", "/records/9"):
            return 200, f"content of {path}"
        return 404, "Not found"

    return app
