"""OpenAPI / Swagger import: an API's own specification as a source of inputs.

An API usually has no pages to crawl, so the crawler reaches little of it. Its
specification lists every operation, parameter and request body. This module
reads a **local** specification file (OpenAPI 3.x or Swagger 2.0) and turns the
declared inputs into :class:`~paratz.discovery.DeclaredPoint`s on the
:class:`~paratz.discovery.CrawlResult`, so they reach the unchanged validators
and the reviewed plan exactly like inputs the crawler found.

Trust and safety:

- Importing sends **no traffic**. The file is data; nothing in it is executed,
  and a remote ``$ref`` is never fetched.
- **The specification never chooses the host.** Every URL is built on the
  origin of the target the user named; only the path prefix of ``servers`` /
  ``basePath`` is used. A spec whose ``servers`` names production therefore
  cannot redirect a test of staging. Each URL then passes the deny-by-default
  scope check like any other.
- Only ``GET`` operations and ``POST`` bodies become tests, the same methods
  the validators already use. ``PUT``, ``PATCH`` and ``DELETE`` change or remove
  data, so they are listed as skipped, never sent.
- Whatever cannot be tested is recorded in ``CrawlResult.spec_skipped`` and
  shown in the report, so partial coverage is never mistaken for a clean API.

Sample values come from the spec (``example``, ``default``, ``enum``) or, if it
gives none, from the declared type. They only form the baseline request: a poor
sample can make a validator miss a flaw, never report one that is not there.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlencode, urlsplit

from .audit import AuditLog
from .discovery import JSON_ENCTYPE, CrawlResult, DeclaredPoint

Authorize = Callable[[str], bool]

MAX_SPEC_BYTES = 10_000_000
MAX_VALUES = 2_000_000  # values in a whole file, YAML aliases expanded
MAX_OPERATIONS = 500
MAX_POINTS = 500  # injection points taken from one specification
MAX_DEPTH = 6  # nesting followed inside one schema
MAX_NODES = 2_000  # schema nodes visited per operation

FORM_ENCTYPE = "application/x-www-form-urlencoded"
_METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "trace")
_UNSENT = ("header", "cookie")  # parameter locations no transport injects into
_PLACEHOLDER = re.compile(r"\{([^{}/]+)\}")

_FORMAT_SAMPLES = {
    "uuid": "00000000-0000-4000-8000-000000000001",
    "date": "2024-01-01",
    "date-time": "2024-01-01T00:00:00Z",
    "email": "user@example.com",
    "uri": "https://example.com/",
    "ipv4": "192.0.2.1",
}


class SpecError(ValueError):
    """The specification file cannot be read or is not one Paratz supports."""


def load_spec(path: str | Path) -> dict[str, Any]:
    """Read and check a specification file. JSON always; YAML with PyYAML."""
    path = Path(path)
    try:
        if path.stat().st_size > MAX_SPEC_BYTES:
            raise SpecError(f"API specification {path} is larger than {MAX_SPEC_BYTES} bytes")
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise SpecError(f"could not read API specification {path}: {exc}") from exc
    try:
        if path.suffix.lower() in (".yaml", ".yml"):
            data = _load_yaml(text, path)
        else:
            data = json.loads(text)
        data = _plain(data, [MAX_VALUES])
    except (ValueError, RecursionError) as exc:
        if isinstance(exc, SpecError):
            raise
        raise SpecError(f"API specification {path} could not be parsed: {exc}") from exc
    if not isinstance(data, dict):
        raise SpecError(f"API specification {path} is not an object")
    if not (str(data.get("openapi", "")).startswith("3.") or str(data.get("swagger", "")) == "2.0"):
        raise SpecError(f"{path} is not a supported API specification (OpenAPI 3.x or Swagger 2.0)")
    if not isinstance(data.get("paths"), dict):
        raise SpecError(f"API specification {path} declares no 'paths'")
    return data


def _load_yaml(text: str, path: Path) -> Any:
    try:
        import yaml
    except ImportError:
        raise SpecError(
            f"{path} is YAML, which needs PyYAML (pip install 'paratz[yaml]'); "
            "or convert it to JSON"
        ) from None
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise SpecError(f"API specification {path} could not be parsed: {exc}") from exc


def _plain(value: Any, budget: list[int]) -> Any:
    """``value`` as plain JSON data that can always be sent and logged.

    YAML allows what JSON does not: dates, non-string keys and aliases, which a
    hostile file can nest to expand without end (hence the budget). A JSON
    string can hold a lone surrogate, which no request can encode.
    """
    budget[0] -= 1
    if budget[0] < 0:
        raise SpecError("the API specification expands to too many values")
    if isinstance(value, dict):
        return {str(_plain(k, budget)): _plain(v, budget) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v, budget) for v in value]
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode("utf-8")
    if value is None or isinstance(value, (bool, int, float)):
        return value
    isoformat = getattr(value, "isoformat", None)  # an unquoted YAML date
    return isoformat() if callable(isoformat) else str(value)


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _text(value: Any) -> str | None:
    """A scalar as the text a request would carry; ``None`` for anything else."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    return None


class _Reader:
    """Resolves references and builds sample values from one specification."""

    def __init__(self, spec: dict[str, Any]):
        self.spec = spec
        self.nodes = 0

    def deref(self, node: Any) -> dict[str, Any]:
        """``node`` with a local ``$ref`` followed; ``{}`` if it leads nowhere.

        Only ``#/...`` pointers inside this file are followed. Chains are
        bounded, so a circular reference ends instead of looping.
        """
        for _ in range(20):
            if not isinstance(node, dict):
                return {}
            ref = node.get("$ref")
            if not isinstance(ref, str):
                return node
            if not ref.startswith("#/"):
                return {}
            target: Any = self.spec
            for part in unquote(ref[2:]).split("/"):
                part = part.replace("~1", "/").replace("~0", "~")
                target = target.get(part) if isinstance(target, dict) else None
            node = target
        return {}

    def schema(self, node: Any, depth: int = 0) -> dict[str, Any]:
        """A schema with its reference followed and its composition flattened.

        ``allOf`` parts are merged; for ``oneOf`` / ``anyOf`` the first variant
        is used (one valid shape is enough for a baseline request).
        """
        self.nodes += 1
        schema = self.deref(node)
        if depth > MAX_DEPTH or self.nodes > MAX_NODES:
            return {}
        parts = _list(schema.get("allOf"))
        for key in ("oneOf", "anyOf"):
            variants = [v for v in _list(schema.get(key)) if _dict(v).get("type") != "null"]
            parts = parts + variants[:1]
        if not parts:
            return schema
        merged = dict(schema)
        properties = dict(_dict(schema.get("properties")))
        required = list(_list(schema.get("required")))
        for part in parts:
            sub = self.schema(part, depth + 1)
            for key, value in sub.items():
                merged.setdefault(key, value)
            properties = {**_dict(sub.get("properties")), **properties}
            required += _list(sub.get("required"))
        if properties:
            merged["properties"] = properties
        merged["required"] = required
        return merged

    def sample(self, node: Any, name: str = "", depth: int = 0) -> Any:
        """A plausible value for a schema: what it documents, else by type."""
        schema = self.schema(node, depth)
        for key in ("example", "default", "const"):
            if schema.get(key) is not None:
                return schema[key]
        for key in ("examples", "enum"):
            values = [v for v in _list(schema.get(key)) if v is not None]
            if values:
                return values[0]
        kind = schema.get("type")
        if isinstance(kind, list):  # OpenAPI 3.1: ["string", "null"]
            kind = next((k for k in kind if k != "null"), None)
        if kind in ("integer", "number"):
            low = schema.get("minimum")
            usable = isinstance(low, (int, float)) and not isinstance(low, bool) and low > 1
            return low if usable else 1
        if kind == "boolean":
            return True
        if kind == "array":
            if depth >= MAX_DEPTH or self.nodes > MAX_NODES:
                return []
            return [self.sample(schema.get("items"), name, depth + 1)]
        if kind == "object" or "properties" in schema:
            if depth >= MAX_DEPTH or self.nodes > MAX_NODES:
                return {}
            properties = _dict(schema.get("properties"))
            wanted = [k for k in _list(schema.get("required")) if k in properties]
            return {k: self.sample(properties[k], k, depth + 1) for k in dict.fromkeys(wanted)}
        if schema.get("format") in _FORMAT_SAMPLES:
            return _FORMAT_SAMPLES[schema["format"]]
        # A string that names an identifier is most often a number in practice.
        return "1" if re.search(r"(^id|[_-]id|Id|ID)$", name) else "test"

    def documented(self, holder: dict[str, Any]) -> Any:
        """The ``example`` / first ``examples`` value of a parameter or media type."""
        if holder.get("example") is not None:
            return holder["example"]
        for entry in _dict(holder.get("examples")).values():
            value = self.deref(entry).get("value")
            if value is not None:
                return value
        return None

    def parameter(self, param: dict[str, Any]) -> str | None:
        """The sample text of one path/query/form parameter (``None``: not scalar)."""
        value = self.documented(param)
        if value is None:
            # OpenAPI 3 nests the type under ``schema``; Swagger 2 inlines it.
            value = self.sample(param.get("schema", param), str(param.get("name", "")))
        return _text(value)


def _base_path(spec: dict[str, Any], *holders: dict[str, Any]) -> str:
    """The path prefix the API is served under; any host it names is ignored."""
    if "swagger" in spec:
        raw = str(spec.get("basePath") or "")
    else:
        # The most specific ``servers`` wins: operation, then path, then root.
        servers = next((s for h in (*holders, spec) if (s := _list(h.get("servers")))), [])
        server = _dict(servers[0]) if servers else {}
        raw = str(server.get("url") or "")
        for name, variable in _dict(server.get("variables")).items():
            raw = raw.replace("{" + str(name) + "}", str(_dict(variable).get("default", "")))
    try:
        path = urlsplit(raw).path.strip("/")
    except ValueError:
        path = ""
    return f"/{path}" if path else ""


def _parameters(reader: _Reader, path_item: dict, operation: dict) -> list[dict[str, Any]]:
    """Path-level and operation-level parameters; the operation's win."""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for raw in _list(path_item.get("parameters")) + _list(operation.get("parameters")):
        param = reader.deref(raw)
        name, where = param.get("name"), param.get("in")
        if isinstance(where, str) and (isinstance(name, str) and name):
            merged[(where, name)] = param
    return list(merged.values())


def _body(
    reader: _Reader, spec: dict, operation: dict, params: list[dict[str, Any]]
) -> tuple[str, dict[str, Any], list[str]] | str | None:
    """``(enctype, fields, required names)`` of a request body.

    ``None`` when the operation takes no body; a string is the reason a body
    cannot be tested.
    """
    documented: Any = None
    if "swagger" in spec:
        form = [p for p in params if p["in"] == "formData"]
        if form:
            if any(p.get("type") == "file" for p in form):
                return "file upload bodies are not supported"
            values = {p["name"]: reader.parameter(p) for p in form}
            required = [p["name"] for p in form if p.get("required") is True]
            return FORM_ENCTYPE, {k: v for k, v in values.items() if v is not None}, required
        body = next((p for p in params if p["in"] == "body"), None)
        if body is None:
            return None
        consumes = _list(operation.get("consumes")) or _list(spec.get("consumes"))
        if consumes and not any(str(c).split(";")[0].strip() == JSON_ENCTYPE for c in consumes):
            return "the request body is neither JSON nor form-encoded"
        enctype, schema_node = JSON_ENCTYPE, body.get("schema")
    else:
        body = reader.deref(operation.get("requestBody"))
        if not body:
            return None
        content = {
            str(k).split(";")[0].strip().lower(): _dict(v)
            for k, v in _dict(body.get("content")).items()
        }
        enctype = next((e for e in (JSON_ENCTYPE, FORM_ENCTYPE) if e in content), "")
        if not enctype:
            return "the request body is neither JSON nor form-encoded"
        schema_node = content[enctype].get("schema")
        documented = reader.documented(content[enctype])

    schema = reader.schema(schema_node)
    if documented is None:
        documented = schema.get("example")
    example = _dict(documented)
    fields: dict[str, Any] = {}
    for name, node in _dict(schema.get("properties")).items():
        if reader.deref(node).get("readOnly") is True:
            continue  # the server sets it; it is not an input
        fields[str(name)] = example.get(name)
        if fields[str(name)] is None:
            fields[str(name)] = reader.sample(node, str(name), 1)
    for name, value in example.items():
        fields.setdefault(str(name), value)
    if not fields:
        return "the request body is not an object with declared fields"
    if enctype == FORM_ENCTYPE:
        fields = {k: t for k, v in fields.items() if (t := _text(v)) is not None}
    # Fields shown in the documented example belong to a realistic request.
    required = [str(r) for r in _list(schema.get("required"))] + [str(k) for k in example]
    return enctype, fields, required


def import_spec(
    crawl: CrawlResult,
    path: str | Path,
    target: str,
    authorize: Authorize,
    audit: AuditLog,
) -> None:
    """Add the inputs a specification declares to ``crawl``. Sends nothing.

    Raises :class:`SpecError` if the file is unusable. The audit record carries
    counts only: a spec's example values may be real data.
    """
    spec = load_spec(path)
    reader = _Reader(spec)
    parts = urlsplit(target)
    origin = f"{parts.scheme}://{parts.netloc}"
    points: list[DeclaredPoint] = []
    gets: list[str] = []
    skipped: list[str] = []
    operations = 0
    truncated = False

    for template, raw_item in spec["paths"].items():
        template = str(template)
        if not template.startswith("/"):
            continue  # an ``x-`` extension, not a path
        path_item = reader.deref(raw_item)
        for method in _METHODS:
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            name = f"{method.upper()} {template}"
            if operations >= MAX_OPERATIONS or len(points) >= MAX_POINTS:
                truncated = True
                break
            operations += 1
            if method not in ("get", "post"):
                skipped.append(f"{name}: {method.upper()} operations are not tested")
                continue
            reader.nodes = 0
            params = _parameters(reader, path_item, operation)
            base = _base_path(spec, operation, path_item)
            url, found, left_out = _operation_points(
                reader, spec, operation, method, origin, base + template, params
            )
            if (found or method == "get") and not authorize(url):
                skipped.append(f"{name}: out of the authorized scope")
                continue
            if method == "get":
                gets.append(url)
            points += found
            if left_out:
                skipped.append(f"{name}: not tested: {', '.join(left_out)}")
        if truncated:
            break

    if truncated or len(points) > MAX_POINTS:
        points = points[:MAX_POINTS]
        skipped.append(
            f"the rest of {Path(path).name}: import stops at {MAX_OPERATIONS} operations "
            f"or {MAX_POINTS} inputs"
        )
    crawl.declared += points
    crawl.declared_gets += gets
    crawl.spec_operations += operations
    crawl.spec_skipped += skipped
    audit.record(
        "openapi_import",
        file=Path(path).name,
        operations=operations,
        points=len(points),
        skipped=len(skipped),
    )


def _operation_points(
    reader: _Reader,
    spec: dict[str, Any],
    operation: dict[str, Any],
    method: str,
    origin: str,
    template: str,
    params: list[dict[str, Any]],
) -> tuple[str, list[DeclaredPoint], list[str]]:
    """The URL of one operation, its testable inputs, and the inputs left out."""
    declared = {p["name"]: p for p in params if p["in"] == "path"}

    def fill(match: re.Match[str]) -> str:
        name = match.group(1)
        value = reader.parameter(declared.get(name, {"name": name})) or ""
        # An empty or dot segment would address a different path.
        return quote("1" if value in ("", ".", "..") else value, safe="")

    # A literal '?' or '#' in a template would end the path early.
    segments = template.split("?")[0].split("#")[0].split("/")
    filled = [_PLACEHOLDER.sub(fill, s) for s in segments]
    # Literal text may hold spaces or non-ASCII letters; '%' is kept as written.
    url = origin + quote("/".join(filled), safe="/%:@!$&'()*+,;=~")

    # Optional parameters stay out of each other's requests: a made-up filter
    # value would empty the baseline and hide a real difference.
    query = {p["name"]: reader.parameter(p) for p in params if p["in"] == "query"}
    needed = {
        p["name"]: query[p["name"]] or ""
        for p in params
        if p["in"] == "query" and p.get("required") is True
    }

    def with_query(leave_out: str | None = None) -> str:
        pairs = {k: v for k, v in needed.items() if k != leave_out}
        return f"{url}?{urlencode(pairs)}" if pairs else url

    points: list[DeclaredPoint] = []
    left_out = [f"{p['in']} parameter {p['name']}" for p in params if p["in"] in _UNSENT]
    if method == "get":
        for name, value in query.items():
            if value is not None:
                points.append(DeclaredPoint("query", with_query(name), name, value))
            else:
                left_out.append(f"query parameter {name} (not a single value)")
        for index, segment in enumerate(segments):
            # Only a whole-segment placeholder: the path transport replaces one
            # full segment, so '/report-{id}' cannot be probed faithfully.
            if _PLACEHOLDER.fullmatch(segment):
                value = unquote(filled[index])
                points.append(
                    DeclaredPoint(
                        "path", with_query(), f"path[{index}]", value, segment_index=index
                    )
                )
            elif _PLACEHOLDER.search(segment):
                left_out.append(f"path parameter in '{segment}' (part of a segment)")
        return with_query(), points, left_out

    # The path and query transports are GET requests, so on a POST operation only
    # the body is tested.
    left_out += [f"{p['in']} parameter {p['name']}" for p in params if p["in"] in ("path", "query")]
    body = _body(reader, spec, operation, params)
    if body is None:
        return with_query(), points, left_out
    if isinstance(body, str):
        return with_query(), points, [*left_out, body]
    enctype, fields, required = body
    location = "json" if enctype == JSON_ENCTYPE else "form"
    for name, value in fields.items():
        text = _text(value)
        if text is None:
            # An object or array: sent as a sibling, not tested itself.
            left_out.append(f"body field {name} (not a single value)")
            continue
        siblings = {k: v for k, v in fields.items() if k != name and k in required}
        points.append(DeclaredPoint(location, with_query(), name, text, siblings=siblings))
    return with_query(), points, left_out
