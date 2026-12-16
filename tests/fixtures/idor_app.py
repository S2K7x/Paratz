"""An in-process web app with user accounts, used only by the test suite.

It models horizontal access control so Paratz's IDOR validator can be driven
against it with no network. Two accounts exist, each owning one private record:

    alice (session "alice-sid") owns record id=1
    bob   (session "bob-sid")   owns record id=2

The session is carried in an ``X-Session`` request header, which the
``InProcessHttpClient`` forwards from the caller's headers. Endpoints:

- ``/profile`` : VULNERABLE (CWE-639). Serves whatever ``id`` is requested to
                 any logged-in user, with no ownership check — classic IDOR.
- ``/account`` : SAFE. Enforces that ``id`` belongs to the logged-in user;
                 otherwise 403.
- ``/public``  : SAFE. Returns the same body for everyone (a public page); the
                 validator must NOT flag this as an IDOR.
- ``/api/profile/<id>`` : VULNERABLE (CWE-639), but the object reference lives in
                 a **URL path segment** (the ``<id>``), not a query parameter —
                 the REST-style shape the v0.4 path-IDOR slice reaches. Same
                 no-ownership-check flaw as ``/profile``.
- ``/api/account/<id>`` : SAFE. The path-segment counterpart of ``/account``:
                 a user may only read their own record, otherwise 403.
- ``/api/profile-lookup`` : VULNERABLE (CWE-639), but the object reference is a
                 **POST request-body field** (``record``), not a query parameter
                 or path segment — the shape the v0.4 body-IDOR slice reaches.
                 Same no-ownership-check flaw as ``/profile``.
- ``/api/account-lookup`` : SAFE. The body-field counterpart of ``/account``:
                 a user may only read their own record, otherwise 403.
- ``/api/profile-fetch`` : VULNERABLE (CWE-639), the object reference is a field
                 (``record``) of an **application/json request body**. Accepts
                 only a JSON POST (else 415), like an API behind a single-page
                 app — the shape the v0.4 JSON-IDOR slice reaches.
- ``/api/account-fetch`` : SAFE. The JSON counterpart of ``/account``: a user may
                 only read their own record, otherwise 403 (also 415 to non-JSON).

Like the SQLi fixture, it takes (method, path, query, headers, body) and returns
(status, body). It is a target to test Paratz against; it is not part of Paratz.
"""

from __future__ import annotations

# id -> the owner's private record. Distinct content per owner is what makes a
# cross-account read observable (and what a public page would lack).
_RECORDS = {
    "1": {"name": "alice", "email": "alice@corp.test", "ssn": "001-AA-ALICE"},
    "2": {"name": "bob", "email": "bob@corp.test", "ssn": "002-BB-BOB"},
}

# session token -> the record id that session legitimately owns.
_SESSIONS = {
    "alice-sid": "1",
    "bob-sid": "2",
}


def _render(record_id: str) -> str:
    r = _RECORDS[record_id]
    return (
        "<html><body>"
        f"<h1>Profile of {r['name']}</h1>"
        f"<p>Email: {r['email']}</p>"
        f"<p>SSN: {r['ssn']}</p>"
        "</body></html>"
    )


def make_app():
    def app(
        method: str,
        path: str,
        query: dict[str, str],
        headers: dict[str, str] | None = None,
        body: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        headers = headers or {}
        session = headers.get("X-Session", "")
        current = _SESSIONS.get(session)  # the logged-in user's record id, or None

        if path == "/profile":
            if current is None:
                return 401, "<html><body>Login required.</body></html>"
            requested = query.get("id", current)
            if requested not in _RECORDS:
                return 404, "<html><body>No such record.</body></html>"
            # VULNERABLE: returns the requested record regardless of ownership.
            return 200, _render(requested)

        if path == "/account":
            if current is None:
                return 401, "<html><body>Login required.</body></html>"
            requested = query.get("id", current)
            # SAFE: a user may only read their own record.
            if requested != current:
                return 403, "<html><body>Forbidden.</body></html>"
            return 200, _render(requested)

        if path == "/public":
            # SAFE: identical for everyone, carries no private data.
            return 200, "<html><body>Public notice, same for all visitors.</body></html>"

        # REST-style endpoints: the object id is the last path segment, so the
        # reference never appears as a named query parameter. These exercise the
        # v0.4 path-IDOR slice.
        if path.startswith("/api/profile/"):
            if current is None:
                return 401, "<html><body>Login required.</body></html>"
            requested = path[len("/api/profile/") :]
            if requested not in _RECORDS:
                return 404, "<html><body>No such record.</body></html>"
            # VULNERABLE: returns the requested record regardless of ownership.
            return 200, _render(requested)

        if path.startswith("/api/account/"):
            if current is None:
                return 401, "<html><body>Login required.</body></html>"
            requested = path[len("/api/account/") :]
            # SAFE: a user may only read their own record.
            if requested != current:
                return 403, "<html><body>Forbidden.</body></html>"
            if requested not in _RECORDS:
                return 404, "<html><body>No such record.</body></html>"
            return 200, _render(requested)

        # Request-body endpoints: the object id arrives as a POST form field
        # (``record``), so the reference lives neither in the query string nor in
        # a path segment. These exercise the v0.4 body-IDOR slice.
        if path == "/api/profile-lookup":
            if current is None:
                return 401, "<html><body>Login required.</body></html>"
            body = body or {}
            requested = body.get("record", current)
            if requested not in _RECORDS:
                return 404, "<html><body>No such record.</body></html>"
            # VULNERABLE: returns the requested record regardless of ownership.
            return 200, _render(requested)

        if path == "/api/account-lookup":
            if current is None:
                return 401, "<html><body>Login required.</body></html>"
            body = body or {}
            requested = body.get("record", current)
            # SAFE: a user may only read their own record.
            if requested != current:
                return 403, "<html><body>Forbidden.</body></html>"
            if requested not in _RECORDS:
                return 404, "<html><body>No such record.</body></html>"
            return 200, _render(requested)

        # JSON endpoints: the object id arrives as a field of an application/json
        # body, so neither a query parameter nor a form-encoded body reaches
        # them. These exercise the v0.4 JSON-IDOR slice.
        if path in ("/api/profile-fetch", "/api/account-fetch"):
            ctype = {k.lower(): v for k, v in headers.items()}.get("content-type", "")
            if method != "POST" or not ctype.startswith("application/json"):
                return 415, '{"error": "expected an application/json POST body"}'
            if current is None:
                return 401, '{"error": "login required"}'
            requested = str((body or {}).get("record", current))
            # SAFE variant: a user may only read their own record.
            if path == "/api/account-fetch" and requested != current:
                return 403, '{"error": "forbidden"}'
            if requested not in _RECORDS:
                return 404, '{"error": "no such record"}'
            # VULNERABLE variant (/api/profile-fetch): no ownership check.
            return 200, _render(requested)

        return 404, "<html><body>Not found.</body></html>"

    return app
