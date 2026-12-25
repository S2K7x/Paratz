"""An in-process JSON API whose profile updates handle extra fields differently.

alice (``X-Session: alice-sid``) owns user 1. Every endpoint keeps its own copy
of the record, and ``GET`` shows what is really stored:

- ``/api/users/1``     : VULNERABLE (CWE-915). Stores every field it is sent.
- ``/api/safe``        : SAFE. Stores ``name`` only.
- ``/api/echo``        : SAFE. Stores ``name`` only, but its reply to the PATCH
                         echoes what was sent.
- ``/api/strict``      : SAFE. Refuses unknown fields with a 403.
- ``/api/oneway``      : VULNERABLE, and ``role`` cannot be set back.
- ``/api/coerce``      : stores ``role`` as another value than the one sent.
- ``/api/ticking``     : its ``role`` changes on every read.
- ``/api/nested``      : VULNERABLE, the record is under ``data.user``.

A target to test Paratz against; not part of Paratz.
"""

from __future__ import annotations

import json


class MassAssignApp:
    def __init__(self) -> None:
        self.records: dict[str, dict] = {}
        self.writes: list[tuple[str, dict]] = []
        self.reads = 0

    def record(self, path: str) -> dict:
        return self.records.setdefault(
            path, {"id": 1, "name": "alice", "role": "user", "is_admin": False, "version": 1}
        )

    def __call__(self, method, path, query, headers=None, body=None):
        if path == "/":
            return 200, "<html>home</html>"
        if (headers or {}).get("X-Session") != "alice-sid":
            return 401, '{"error": "login required"}'
        if path not in {"/api/users/1"} | {
            f"/api/{n}" for n in ("safe", "echo", "strict", "oneway", "coerce", "ticking", "nested")
        }:
            return 404, '{"error": "not found"}'
        record = self.record(path)
        if method == "GET":
            self.reads += 1
            if path == "/api/ticking":
                return 200, json.dumps({**record, "role": f"r{self.reads}"})
            return 200, json.dumps({"data": {"user": record}} if path == "/api/nested" else record)
        if method != "PATCH":
            return 405, "{}"
        body = dict(body or {})
        self.writes.append((path, body))
        if path == "/api/strict" and set(body) - {"name"}:
            return 403, '{"error": "field not allowed"}'
        if path in ("/api/safe", "/api/echo"):
            record.update({k: v for k, v in body.items() if k == "name"})
            return 200, json.dumps({**record, **body} if path == "/api/echo" else record)
        if path == "/api/oneway" and record["role"] != "user":
            return 409, '{"error": "role is final"}'
        if path == "/api/coerce" and body.get("role") == "admin":
            body["role"] = "ADMIN"
        record.update(body)
        record["version"] += 1
        return 200, "{}"
