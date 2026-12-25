"""An in-process GraphQL API with sound and broken resolvers side by side.

Accounts (``X-Session``): alice (user 1) and bob (user 2) are plain users, root
(user 9) is an administrator. It parses and executes real query text, and reports
refusals the GraphQL way: HTTP 200 with ``errors``.

Operations that take an object id:
- ``user(id)``     : VULNERABLE (CWE-639). Any logged-in user reads any user.
- ``account(id)``  : VULNERABLE through ``email`` only. ``secret`` is guarded and
                     non-null, so asking for it empties the whole object.
- ``order(id)``    : SAFE. Enforces ownership.
- ``member(id)``   : SAFE. A directory every logged-in user may read.
- ``echo(id)``     : SAFE. Repeats the id.
- ``open(id)``     : answers everybody, also without logging in.
- ``search``, ``deleteUser`` : must never be sent.

Fields of ``User`` (the rules in the tests reserve them for administrators):
- ``salary``  : VULNERABLE. No role check.
- ``ssn``     : SAFE on every path but one: ``users { nodes { ssn } }`` leaks it.
- ``taxId``   : SAFE. Refused.
- ``badge``   : SAFE. Masked for other roles.
- ``plan``    : the same word for everybody.
- ``flag``    : false for everybody, which proves nothing.
``prices`` is open to anyone, ``auditLog`` is refused, ``feed`` differs per reader.

A target to test Paratz against; not part of Paratz.
"""

from __future__ import annotations

import json
import re

SESSIONS = {"alice-sid": "1", "bob-sid": "2", "root-sid": "9"}
USERS = {
    "1": {"id": "1", "name": "alice", "email": "alice@corp.test", "salary": "EUR-4100"},
    "2": {"id": "2", "name": "bob", "email": "bob@corp.test", "salary": "EUR-5200"},
    "9": {"id": "9", "name": "root", "email": "root@corp.test", "salary": "EUR-9900"},
}

# type -> field -> (type in SDL, {argument: type in SDL})
SCHEMA = {
    "Query": {
        "user": ("User", {"id": "ID!"}),
        "account": ("Account", {"id": "ID!"}),
        "order": ("Order", {"orderId": "Int!"}),
        "member": ("Member", {"id": "ID!"}),
        "echo": ("String", {"id": "ID!"}),
        "open": ("Member", {"id": "ID!"}),
        "search": ("User", {"id": "ID!", "text": "String!"}),
        "deleteUser": ("User", {"id": "ID!"}),
        "me": ("User", {}),
        "users": ("UserList!", {"first": "Int"}),
        "prices": ("[Price!]!", {}),
        "auditLog": ("[Price!]", {}),
        "feed": ("[Price!]", {}),
    },
    "Mutation": {"deleteEverything": ("Boolean", {}), "rename": ("User", {"name": "String!"})},
    "User": {
        "id": ("ID!", {}),
        "name": ("String", {}),
        "email": ("String", {}),
        "salary": ("String", {}),
        "ssn": ("String", {}),
        "taxId": ("String", {}),
        "badge": ("String", {}),
        "plan": ("String", {}),
        "flag": ("Boolean", {}),
        "friends": ("[User!]", {"first": "Int!"}),
    },
    "UserList": {"nodes": ("[User!]!", {})},
    "Account": {"id": ("ID!", {}), "email": ("String", {}), "secret": ("String!", {})},
    "Order": {"id": ("Int!", {}), "address": ("String", {})},
    "Member": {"id": ("ID!", {}), "name": ("String", {})},
    "Price": {"item": ("String", {}), "cost": ("Int", {})},
}


def _ref(sdl: str) -> dict:
    if sdl.endswith("!"):
        return {"kind": "NON_NULL", "name": None, "ofType": _ref(sdl[:-1])}
    if sdl.startswith("["):
        return {"kind": "LIST", "name": None, "ofType": _ref(sdl[1:-1])}
    return {"kind": "OBJECT" if sdl in SCHEMA else "SCALAR", "name": sdl, "ofType": None}


def introspection() -> dict:
    return {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation"},
            "types": [
                {
                    "kind": "OBJECT",
                    "name": name,
                    "fields": [
                        {
                            "name": f,
                            "type": _ref(sdl),
                            "args": [
                                {"name": a, "type": _ref(t), "defaultValue": None}
                                for a, t in args.items()
                            ],
                        }
                        for f, (sdl, args) in fields.items()
                    ],
                }
                for name, fields in SCHEMA.items()
            ]
            + [{"kind": "SCALAR", "name": n, "fields": None} for n in ("ID", "Int", "String")],
        }
    }


class Refused(Exception):
    def __init__(self, path: list) -> None:
        super().__init__("not authorized")
        self.path = path


class GraphqlApp:
    def __init__(self, allow_introspection: bool = True) -> None:
        self.allow_introspection = allow_introspection
        self.queries: list[tuple[str, dict, str]] = []  # (query, variables, session)
        self.paths: list[tuple[str, str]] = []

    def __call__(self, method, path, query, headers=None, body=None):
        self.paths.append((method, path))
        if path == "/":
            return 200, "<html>home</html>"
        if path != "/graphql" or method != "POST":
            return 404, "not found"
        text, variables = body["query"], body.get("variables", {})
        if "__schema" in text:
            if not self.allow_introspection:
                return 400, '{"errors": [{"message": "introspection is off"}]}'
            return 200, json.dumps({"data": introspection()})
        session = (headers or {}).get("X-Session", "")
        self.queries.append((text, variables, session))
        assert text.startswith("query"), f"not a query operation: {text}"
        tokens = re.findall(r"[{}():!$]|\w+", text)
        start = tokens.index("{")
        self.tokens, self.pos = tokens, start + 1
        (name, tree) = next(iter(self._selection().items()))
        if name not in SCHEMA["Query"]:
            return 400, json.dumps({"errors": [{"message": f"Cannot query field {name!r}"}]})
        errors: list[dict] = []
        try:
            value = self._resolve(name, variables.get("v"), SESSIONS.get(session))
            sdl = SCHEMA["Query"][name][0]
            value = self._complete(value, sdl, tree, [name], errors, session)
        except Refused as exc:
            errors.append({"message": str(exc), "path": exc.path})
            value = None
        reply = {"data": {name: value}, "extensions": {"n": len(self.queries)}}
        return 200, json.dumps({**reply, **({"errors": errors} if errors else {})})

    def _selection(self) -> dict:
        tree: dict = {}
        while self.tokens[self.pos] != "}":
            name = self.tokens[self.pos]
            self.pos += 1
            if self.tokens[self.pos] == "(":
                self.pos = self.tokens.index(")", self.pos) + 1
            if self.tokens[self.pos] == "{":
                self.pos += 1
                tree[name] = self._selection()
            else:
                tree[name] = None
        self.pos += 1
        return tree

    def _resolve(self, name: str, arg, me: str | None):
        if name == "prices":
            return [{"item": "bolt", "cost": 3}]
        if name == "open":
            return {"id": arg, "name": USERS[arg]["email"]} if arg in USERS else None
        if me is None or (name == "auditLog" and me != "9"):
            raise Refused([name])
        if name == "order" and str(arg) != me:
            raise Refused([name])
        if name in ("feed", "auditLog"):
            return [{"item": USERS[me]["name"], "cost": 1}]
        if name == "users":
            return {"nodes": [{**u, "leaky": True} for u in USERS.values()]}
        if name == "echo":
            return f"you asked for {arg}"
        user = USERS.get(me if name == "me" else str(arg))
        if user is not None and name == "order":
            return {"id": arg, "address": f"Ünter den Linden, {user['email']}"}
        return user

    def _complete(self, value, sdl, tree, path, errors, session):
        kind = sdl.strip("[]!")
        if value is None or tree is None:
            return value
        if isinstance(value, list):
            return [
                self._complete(v, kind, tree, [*path, i], errors, session)
                for i, v in enumerate(value)
            ]
        out = {}
        for name, sub in tree.items():
            here = [*path, name]
            field_sdl = SCHEMA[kind][name][0]
            try:
                child = self._field(kind, name, value, SESSIONS.get(session), here)
            except Refused as exc:
                if field_sdl.endswith("!"):
                    raise  # a non-null field empties its parent
                errors.append({"message": str(exc), "path": exc.path})
                child = None
            out[name] = self._complete(child, field_sdl, sub, here, errors, session)
        return out

    @staticmethod
    def _field(kind, name, obj, me, path):
        admin = me == "9"
        if kind == "Account" and name == "secret":
            raise Refused(path)
        if kind == "User":
            if (name == "ssn" and not admin and not obj.get("leaky")) or (
                name == "taxId" and not admin
            ):
                raise Refused(path)
            special = {
                "ssn": f"ssn-{obj['id']}",
                "taxId": f"tax-{obj['id']}",
                "badge": f"badge-{obj['id']}" if admin else "***",
                "plan": "free",
                "flag": False,
            }
            if name in special:
                return special[name]
        return obj.get(name)
