"""GraphQL: read a schema and build the queries that authorization tests send.

A GraphQL API is one URL, so neither the crawler nor a path-based access rule can
see its operations. The schema lists them. It comes from a saved introspection
result (sends nothing) or from one introspection query to an endpoint the rules
of engagement name.

- **Only ``query`` operations are ever built.** Mutations and subscriptions are
  counted, never sent.
- **The schema is untrusted input.** The target wrote it, and its names end up
  inside queries sent with an account's session. Anything that is not a plain
  GraphQL name is dropped, so a schema cannot smuggle a ``mutation`` in.
- Values travel as variables, never inside the query text.
"""

from __future__ import annotations

import json
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlsplit

from .audit import AuditLog
from .http import HttpClient, HttpResponse, RequestSpec, TransportError

if TYPE_CHECKING:
    from .discovery import Authorize, CrawlResult
    from .roe import RulesOfEngagement

MAX_SCHEMA_CHARS = 20_000_000
MAX_LEAVES = 60  # scalar fields asked for in one query
MAX_ROUTES = 4  # ways tried to reach one restricted field
MAX_ROUTE_DEPTH = 4

_NAME = re.compile(r"[_A-Za-z][_0-9A-Za-z]*\Z")
_ID_NAME = re.compile(
    r"(?:^|_)(?:id|uuid|guid)\Z|[a-z0-9](?:Id|ID|Uuid|UUID|Guid|GUID)\Z", re.ASCII
)
_LEAF_KINDS = ("SCALAR", "ENUM")
_OBJECT_KINDS = ("OBJECT", "INTERFACE")

# Four levels of wrapping cover ``[[X!]!]!`` minus the rarest nesting.
_TYPE = (
    "kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } }"
)
INTROSPECTION = (
    "query { __schema { queryType { name } mutationType { name } types { kind name "
    "fields(includeDeprecated: true) { name args { name defaultValue type { " + _TYPE + " } } "
    "type { " + _TYPE + " } } } } }"
)


class GraphqlError(ValueError):
    """The schema cannot be used."""


@dataclass(frozen=True)
class TypeRef:
    name: str
    kind: str
    required: bool = False
    is_list: bool = False


@dataclass(frozen=True)
class Arg:
    name: str
    type: TypeRef
    has_default: bool = False

    @property
    def needed(self) -> bool:
        return self.type.required and not self.has_default

    @property
    def is_object_id(self) -> bool:
        """An argument that may name an object: an ``ID``, or a scalar called ``orderId``."""
        if self.type.is_list or self.type.kind != "SCALAR":
            return False
        return self.type.name == "ID" or bool(_ID_NAME.search(self.name))

    def coerce(self, value: str) -> Any:
        """``value`` as the declared type; ``None`` when it cannot be one."""
        if self.type.name == "Int":
            return int(value) if re.fullmatch(r"-?[0-9]{1,18}", value) else None
        return value


@dataclass(frozen=True)
class FieldDef:
    name: str
    type: TypeRef
    args: tuple[Arg, ...] = ()

    @property
    def needed_args(self) -> list[Arg]:
        return [a for a in self.args if a.needed]


@dataclass
class GraphqlSchema:
    url: str
    query_type: str
    types: dict[str, dict[str, FieldDef]]
    mutations: int = 0
    # Copied from the RoE rule: "Type.field" -> the only roles meant to read it.
    restricted: dict[str, list[str]] = field(default_factory=dict)

    @property
    def queries(self) -> dict[str, FieldDef]:
        return self.types[self.query_type]


# ---- reading a schema ------------------------------------------------------


def _type_ref(raw: Any) -> TypeRef | None:
    required, is_list = False, False
    outermost = True
    while isinstance(raw, dict) and raw.get("kind") in ("NON_NULL", "LIST"):
        if raw["kind"] == "LIST":
            is_list = True
            outermost = False
        elif outermost:
            required = True
        raw = raw.get("ofType")
    if not isinstance(raw, dict) or not _is_name(raw.get("name")):
        return None
    return TypeRef(raw["name"], str(raw.get("kind")), required, is_list)


def _is_name(value: Any) -> bool:
    return isinstance(value, str) and _NAME.match(value) is not None


def _dicts(value: Any) -> list[dict]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _field_def(raw: dict) -> FieldDef | None:
    ref = _type_ref(raw.get("type"))
    if ref is None or not _is_name(raw.get("name")):
        return None
    args = []
    for a in _dicts(raw.get("args")):
        arg_ref = _type_ref(a.get("type"))
        # An unreadable argument may be a required one: leave the field out.
        if arg_ref is None or not _is_name(a.get("name")):
            return None
        args.append(Arg(a["name"], arg_ref, a.get("defaultValue") is not None))
    return FieldDef(raw["name"], ref, tuple(args))


def parse_schema(data: Any, url: str = "") -> GraphqlSchema:
    """Read an introspection result, with or without its ``data`` envelope."""
    if isinstance(data, dict) and isinstance(data.get("data"), dict):
        data = data["data"]
    raw = data.get("__schema") if isinstance(data, dict) else None
    if not isinstance(raw, dict):
        raise GraphqlError("no '__schema' in it: not an introspection result")

    def root(key: str) -> str:
        name = raw[key].get("name") if isinstance(raw.get(key), dict) else None
        return name if _is_name(name) else ""

    types: dict[str, dict[str, FieldDef]] = {}
    for t in _dicts(raw.get("types")):
        if t.get("kind") in _OBJECT_KINDS and _is_name(t.get("name")):
            found = [_field_def(f) for f in _dicts(t.get("fields"))]
            types[t["name"]] = {f.name: f for f in found if f is not None}
    query, mutation = root("queryType"), root("mutationType")
    if not types.get(query):
        raise GraphqlError("the schema declares no usable query type")
    return GraphqlSchema(url, query, types, mutations=len(types.get(mutation, {})))


def load_schema_file(path: str | Path) -> GraphqlSchema:
    """Read a saved introspection result (JSON). Sends nothing."""
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
        if len(text) > MAX_SCHEMA_CHARS:
            raise GraphqlError("the file is too large")
        return parse_schema(json.loads(text))
    except (OSError, ValueError, RecursionError) as exc:
        hint = "" if isinstance(exc, (OSError, GraphqlError)) else " (JSON is needed, not SDL)"
        raise GraphqlError(f"GraphQL schema {path} cannot be used: {exc}{hint}") from exc


def introspect(http: HttpClient, url: str) -> GraphqlSchema:
    """Ask the endpoint for its schema, without any account's credentials."""
    resp = http.request("POST", url, json_body={"query": INTROSPECTION})
    try:
        if len(resp.body) > MAX_SCHEMA_CHARS:
            raise GraphqlError("the reply is too large")
        return parse_schema(json.loads(resp.body), url)
    except (ValueError, RecursionError) as exc:
        raise GraphqlError(f"introspection was refused or unreadable (HTTP {resp.status})") from exc


def import_graphql(
    crawl: CrawlResult,
    roe: RulesOfEngagement,
    target: str,
    http: HttpClient,
    authorize: Authorize,
    audit: AuditLog,
) -> list[str]:
    """Add the schema of every declared endpoint to ``crawl``; return the errors.

    The endpoint is always on the target's own origin and must be in scope.
    """
    errors: list[str] = []
    parts = urlsplit(target)
    for rule in roe.graphql:
        url = f"{parts.scheme}://{parts.netloc}" + quote(rule.path, safe="/%:@!$&'()+,;=~")
        if not authorize(url):
            crawl.graphql_notes.append(f"{url}: out of the authorized scope")
            continue
        source = "file" if rule.schema else "introspection"
        try:
            schema = load_schema_file(rule.schema) if rule.schema else introspect(http, url)
        except (GraphqlError, TransportError) as exc:
            audit.record("graphql_error", url=url, source=source, error=str(exc))
            if rule.schema or isinstance(exc, TransportError):
                errors.append(f"graphql {url}: {exc}")
            else:
                crawl.graphql_notes.append(
                    f"{url}: {exc}; save the schema to a file and name it as 'schema'"
                )
            continue
        schema.url, schema.restricted = url, dict(rule.restricted_fields)
        crawl.graphql.append(schema)
        audit.record(
            "graphql_schema",
            url=url,
            source=source,
            queries=len(schema.queries),
            mutations=schema.mutations,
        )
    return errors


# ---- building queries ------------------------------------------------------

# A selection: field name -> its own selection, or ``None`` for a leaf. ``None``
# as a whole means the operation returns a scalar.
Tree = dict[str, Any]


def selection(schema: GraphqlSchema, type_name: str, depth: int = 2) -> Tree:
    """Every readable field of a type, ``depth`` levels down, without arguments."""
    return _select(schema, type_name, depth, [MAX_LEAVES])


def _select(schema: GraphqlSchema, type_name: str, depth: int, budget: list[int]) -> Tree:
    tree: Tree = {}
    fields = [f for f in schema.types.get(type_name, {}).values() if not f.needed_args]
    for f in fields:
        if f.type.kind in _LEAF_KINDS and budget[0] > 0:
            budget[0] -= 1
            tree[f.name] = None
    for f in fields:
        if f.type.kind in _OBJECT_KINDS and depth > 1 and budget[0] > 0:
            nested = _select(schema, f.type.name, depth - 1, budget)
            if nested:
                tree[f.name] = nested
    return tree


def subtree(schema: GraphqlSchema, ref: TypeRef) -> tuple[bool, Tree | None]:
    """``(usable, selection)`` for a field of type ``ref``."""
    if ref.kind in _LEAF_KINDS:
        return True, None
    tree = selection(schema, ref.name) if ref.kind in _OBJECT_KINDS else {}
    return bool(tree), tree


def path_tree(path: tuple[str, ...], end: Tree | None = None) -> Tree | None:
    for name in reversed(path):
        end = {name: end}
    return end


def without(tree: Tree, path: list[str]) -> Tree:
    """``tree`` minus the field at ``path`` (or its nearest selected parent)."""
    if not path or path[0] not in tree:
        return tree
    out = dict(tree)
    child = out.pop(path[0])
    if child and path[1:] and path[1] in child:
        rest = without(child, path[1:])
        if rest:
            out[path[0]] = rest
    return out


def _render(tree: Tree | None) -> str:
    if tree is None:
        return ""
    return " { " + " ".join(name + _render(sub) for name, sub in tree.items()) + " }"


def paths_with(value: Any, tree: Tree | None, text: str) -> list[tuple[str, ...]]:
    """The selected leaves of ``value`` that contain ``text``."""
    if isinstance(value, list) and tree is not None:
        return list(dict.fromkeys(p for v in value for p in paths_with(v, tree, text)))
    if tree is None:
        shown = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        return [()] if text in shown else []
    if not isinstance(value, dict):
        return []
    return [
        (name, *rest)
        for name, sub in tree.items()
        for rest in paths_with(value.get(name), sub, text)
    ]


@dataclass
class GraphqlReply:
    status: int
    # The value under the operation's name; ``None`` for a refusal of any shape.
    value: Any
    error_paths: list[list[str]] = field(default_factory=list)


@dataclass(frozen=True)
class GraphqlSpec(RequestSpec):
    """One query operation, with the tested value in one argument (or none).

    ``send`` returns the *data* of the reply only. A GraphQL refusal is usually an
    HTTP 200 with ``errors``, and servers add timings, so comparing raw bodies
    would compare the wrong thing.
    """

    root: str = ""
    arg: Arg | None = None
    tree: Tree | None = None

    @classmethod
    def build(cls, url: str, root: str, arg: Arg | None, tree: Tree | None) -> GraphqlSpec:
        param = f"{root}({arg.name})" if arg else root
        return cls("POST", url, param, "graphql", root=root, arg=arg, tree=tree)

    @property
    def query(self) -> str:
        if self.arg is None:
            return f"query {{ {self.root}{_render(self.tree)} }}"
        return (
            f"query($v: {self.arg.type.name}!) "
            f"{{ {self.root}({self.arg.name}: $v){_render(self.tree)} }}"
        )

    def body(self, value: str) -> dict[str, Any]:
        if self.arg is None:
            return {"query": self.query}
        return {"query": self.query, "variables": {"v": self.arg.coerce(value)}}

    def read(
        self, http: HttpClient, value: str, headers: dict[str, str] | None = None
    ) -> GraphqlReply:
        resp = http.request("POST", self.url, headers=headers, json_body=self.body(value))
        try:
            reply = json.loads(resp.body)
        except (ValueError, RecursionError):
            reply = None
        if not isinstance(reply, dict):
            return GraphqlReply(resp.status, None)
        data = reply.get("data")
        paths = [e["path"] for e in _dicts(reply.get("errors")) if isinstance(e.get("path"), list)]
        return GraphqlReply(
            resp.status,
            data.get(self.root) if isinstance(data, dict) else None,
            # List positions say nothing about the selection; the first is the root.
            [[p for p in path if isinstance(p, str)][1:] for path in paths],
        )

    def send(
        self, http: HttpClient, value: str, headers: dict[str, str] | None = None
    ) -> HttpResponse:
        reply = self.read(http, value, headers)
        return HttpResponse(reply.status, json.dumps(reply.value, ensure_ascii=False), url=self.url)

    def describe(self, value: str) -> str:
        return f"POST {self.url} [GraphQL: {json.dumps(self.body(value), ensure_ascii=False)}]"


# ---- ways to a restricted field ---------------------------------------------


@dataclass(frozen=True)
class Route:
    """One query that reads a restricted field.

    ``parent`` is the path from the operation to the object that carries
    ``leaf``; ``anchor`` is that object's own id field. Two replies are only
    compared object by object, so that ``me { plan }`` answering "free" to two
    accounts, about two different objects, is not taken for one reading the other's.
    """

    spec: GraphqlSpec
    parent: tuple[str, ...] = ()
    leaf: str = ""  # empty: the operation itself is the restricted field
    anchor: str = ""


def anchor_of(schema: GraphqlSchema, type_name: str) -> str:
    fields = [
        f
        for f in schema.types.get(type_name, {}).values()
        if f.type.kind == "SCALAR" and not f.type.is_list and not f.needed_args
    ]
    for wanted in (lambda f: f.name == "id", lambda f: f.name in ("uuid", "guid", "_id")):
        for f in filter(wanted, fields):
            return f.name
    return next((f.name for f in fields if f.type.name == "ID"), "")


def _entry_arg(op: FieldDef) -> tuple[bool, Arg | None]:
    """``(usable, argument)``: an operation needs no argument, or one object id."""
    needed = op.needed_args
    if not needed:
        return True, None
    if len(needed) == 1 and needed[0].is_object_id:
        return True, needed[0]
    return False, None


def routes(schema: GraphqlSchema, name: str, skip: re.Pattern[str]) -> list[Route]:
    """Up to ``MAX_ROUTES`` queries reading ``Type.field``, shortest first.

    Operations whose name matches ``skip`` are not used.
    """
    type_name, _, field_name = name.partition(".")
    target = schema.types.get(type_name, {}).get(field_name)
    if target is None:
        return []
    usable, end = subtree(schema, target.type)
    if not usable:
        return []
    entries = [
        (op, arg)
        for op in schema.queries.values()
        for ok, arg in [_entry_arg(op)]
        if ok and not skip.search(op.name)
    ]
    if type_name == schema.query_type:
        return [
            Route(GraphqlSpec.build(schema.url, op.name, arg, end))
            for op, arg in entries
            if op.name == field_name
        ]
    if target.needed_args:
        return []

    anchor = anchor_of(schema, type_name)
    leaves: Tree = {**({anchor: None} if anchor else {}), field_name: end}
    found: list[Route] = []
    # Operations that name one object first: they are the most direct read.
    entries.sort(key=lambda e: e[1] is None)
    queue = deque((op, arg, (), op.type, frozenset({op.type.name})) for op, arg in entries)
    while queue and len(found) < MAX_ROUTES:
        op, arg, path, ref, seen = queue.popleft()
        if ref.kind not in _OBJECT_KINDS:
            continue
        if ref.name == type_name:
            # Without an id in the reply, only "this one object" is unambiguous.
            if anchor or (arg is not None and not path and not ref.is_list):
                spec = GraphqlSpec.build(schema.url, op.name, arg, path_tree(path, leaves))
                found.append(Route(spec, path, field_name, anchor))
            continue
        if len(path) + 1 >= MAX_ROUTE_DEPTH:
            continue
        for f in schema.types.get(ref.name, {}).values():
            if not f.needed_args and f.type.name not in seen:
                queue.append((op, arg, (*path, f.name), f.type, seen | {f.type.name}))
    return found
