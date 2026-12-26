"""White-box, step one: read the routes of a local source tree (Flask).

A crawl only finds what the application links to. Its source code lists every
route, with the parameters each handler reads. This module extracts that list;
:mod:`paratz.whitebox` compares it with the live application.

Trust and safety:

- The source is **parsed, never imported or run** (standard-library ``ast``).
  Symbolic links are not followed, so a planted link cannot lead out of the tree.
- Reading it sends nothing, and it never decides where requests go.
- **What cannot be read for certain is reported, not guessed**: a route path
  that is computed, a blueprint whose registration is not found, a class-based
  view. These end up in :attr:`SourceTree.notes`.

A route in the source is a hint about where to look, not evidence. Only a
validator can turn it into a finding, against the live application.
"""

from __future__ import annotations

import ast
import os
import re
import warnings
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .guards import GuardReader, check_in

MAX_FILES = 2_000
MAX_FILE_BYTES = 2_000_000
MAX_ROUTES = 1_000
MAX_DEPTH = 8  # imports, nested blueprints and joined strings followed
MAX_DEFAULT = 200  # characters of a default value used as a sample

_SKIP_DIRS = {
    "__pycache__",
    "build",
    "dist",
    "env",
    "node_modules",
    "site-packages",
    "test",
    "tests",
    "venv",
}
_SHORTCUTS = ("get", "post", "put", "patch", "delete")
_CONTAINERS = {"args": "query", "form": "form", "json": "json", "get_json": "json"}
_PLACEHOLDER = re.compile(r"<(?:([A-Za-z_]\w*)(?:\(([^<>()]*)\))?:)?([A-Za-z_]\w*)>")


class SourceError(ValueError):
    """The source tree cannot be read, or holds no routes Paratz understands."""


@dataclass
class SourceInput:
    """One request value a handler reads."""

    location: str  # "query" | "form" | "json" | "header" | "cookie"
    name: str
    required: bool = False  # read as ``args["x"]``, which fails when it is missing
    default: str | None = None
    integer: bool = False

    def schema(self) -> dict[str, Any]:
        out: dict[str, Any] = {"type": "integer" if self.integer else "string"}
        if self.default:
            whole = self.integer and self.default.isascii() and self.default.isdigit()
            out["default"] = int(self.default) if whole else self.default
        return out


@dataclass
class SourceRoute:
    template: str  # "/orders/{order_id}"
    methods: list[str]
    handler: str
    where: str  # "shop/orders.py:12"
    pattern: re.Pattern[str]
    path_schemas: dict[str, dict[str, Any]] = field(default_factory=dict)
    inputs: list[SourceInput] = field(default_factory=list)
    # What looks like a login or role check, a check Flask does not apply, and why
    # a GET may change data (see :mod:`paratz.guards`). Hints, not evidence.
    checks: list[str] = field(default_factory=list)
    unapplied: list[str] = field(default_factory=list)
    writes: str = ""

    @property
    def specificity(self) -> tuple[bool, ...]:
        """Sort key: a fixed segment wins over a variable one, as in Flask."""
        return tuple("{" in s for s in self.template.split("/"))


@dataclass
class SourceTree:
    root: str
    files: int = 0
    routes: list[SourceRoute] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # what could not be read, and why


# What a name in a module stands for. Names are tracked per module, not per
# function: application factories define everything inside one.
@dataclass(frozen=True)
class _App:
    pass


@dataclass(frozen=True)
class _Blueprint:
    where: str
    prefix: str | None = None
    unknown: bool = False  # has a prefix that is not a plain string, or a host


@dataclass(frozen=True)
class _Import:
    module: tuple[str, ...]
    name: str | None  # ``None``: the module itself
    relative: bool = False


@dataclass(frozen=True)
class _Text:
    value: str


@dataclass(frozen=True, eq=False)
class _Function:
    node: ast.FunctionDef | ast.AsyncFunctionDef
    module: _Module


class _Unclear:
    """A name with several meanings, or one that is not tracked."""


_UNCLEAR = _Unclear()


@dataclass(eq=False)
class _Module:
    parts: tuple[str, ...]  # dotted name below the root; ``()`` for its __init__
    is_package: bool
    path: str
    tree: ast.Module
    names: dict[str, Any] = field(default_factory=dict)

    def at(self, node: ast.AST) -> str:
        return f"{self.path}:{getattr(node, 'lineno', 0)}"


def _clean(text: str) -> str:
    """Text a request can carry: source literals may hold lone surrogates."""
    return text.encode("utf-8", "replace").decode("utf-8")


def _files(root: Path) -> Iterator[Path]:
    for folder, dirs, files in os.walk(root, followlinks=False):
        here = Path(folder)
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in _SKIP_DIRS
            and not d.startswith(".")
            and not (here / d / "pyvenv.cfg").exists()
        )
        for name in sorted(files):
            path = here / name
            is_test = name.startswith("test_") or name == "conftest.py"
            if name.endswith(".py") and not is_test and not path.is_symlink():
                yield path


class _Reader:
    def __init__(self, root: Path):
        self.root = root
        self.out = SourceTree(root=root.name)
        self.modules: dict[tuple[str, ...], _Module] = {}
        # blueprint -> (parent application or blueprint, prefix given there)
        self.registered: dict[_Blueprint, list[tuple[Any, str | None]]] = {}
        self.hooks: dict[Any, list[str]] = {}  # checks made before each request
        self.guards = GuardReader(self._function, self.text)

    def note(self, text: str) -> None:
        if text not in self.out.notes:
            self.out.notes.append(text)

    # -- loading -----------------------------------------------------------

    def load(self) -> None:
        for path in _files(self.root):
            if self.out.files >= MAX_FILES:
                self.note(f"reading stops at {MAX_FILES} files; the rest was not read")
                break
            shown = path.relative_to(self.root).as_posix()
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    self.note(f"{shown}: larger than {MAX_FILE_BYTES} bytes, not read")
                    continue
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    tree = ast.parse(path.read_bytes())
            except (OSError, SyntaxError, ValueError, RecursionError, MemoryError) as exc:
                self.note(f"{shown}: could not be parsed ({type(exc).__name__})")
                continue
            self.out.files += 1
            parts = path.relative_to(self.root).with_suffix("").parts
            is_package = parts[-1] == "__init__"
            if is_package:
                parts = parts[:-1]
            module = _Module(parts, is_package, shown, tree)
            self.modules[parts] = module
        for module in self.modules.values():
            self._bind_names(module)

    def _bind_names(self, module: _Module) -> None:
        def bind(name: str, value: Any) -> None:
            if name not in module.names:
                module.names[name] = value
                return
            old = module.names[name]
            if old == value:
                return
            # ``app = Flask(...)`` in a factory and ``app = create_app()`` below
            # it is still the application. A text with two values is unclear.
            for kind in (_App, _Blueprint, _Import):
                same = [v for v in (old, value) if isinstance(v, kind)]
                if len(same) == 1:
                    module.names[name] = same[0]
                    return
                if same:
                    break
            module.names[name] = _UNCLEAR

        nodes = list(ast.walk(module.tree))
        for node in nodes:  # imports first: they say what ``Flask`` means here
            if isinstance(node, ast.Import):
                for alias in node.names:
                    parts = tuple(alias.name.split("."))
                    if alias.asname:
                        bind(alias.asname, _Import(parts, None))
                    else:
                        bind(parts[0], _Import(parts[:1], None))
            elif isinstance(node, ast.ImportFrom):
                parts = tuple(node.module.split(".")) if node.module else ()
                if node.level:
                    package = module.parts if module.is_package else module.parts[:-1]
                    up = node.level - 1
                    if up > len(package):
                        continue
                    parts = package[: len(package) - up] + parts
                for alias in node.names:
                    bind(alias.asname or alias.name, _Import(parts, alias.name, node.level > 0))
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                bind(node.name, _Function(node, module))
            elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                value = self._value(node.value, module)
                for target in targets:
                    if isinstance(target, ast.Name):
                        bind(target.id, value)

    def _value(self, node: ast.expr, module: _Module) -> Any:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return _Text(node.value)
        if not isinstance(node, ast.Call):
            return _UNCLEAR
        called = self._called(node.func, module)
        if called == "Flask":
            return _App()
        if called == "Blueprint":
            prefix = _keyword(node, "url_prefix")
            text = self.text(prefix, module) if prefix is not None else None
            unknown = (prefix is not None and text is None) or _has_host(node)
            return _Blueprint(module.at(node), text, unknown)
        return _UNCLEAR

    @staticmethod
    def _called(func: ast.expr, module: _Module) -> str:
        """The original name of what is called, import aliases undone."""
        if isinstance(func, ast.Attribute):
            return func.attr
        if isinstance(func, ast.Name):
            binding = module.names.get(func.id)
            if isinstance(binding, _Import) and binding.name:
                return binding.name
            return func.id
        return ""

    # -- names -------------------------------------------------------------

    def _find(self, parts: tuple[str, ...], relative: bool) -> _Module | None:
        """The module a dotted name means, if exactly one fits."""
        if parts in self.modules:
            return self.modules[parts]
        if relative or not parts:
            return None
        # The root may itself be the package (``--source shop``) ...
        if parts[0] == self.root.name and parts[1:] in self.modules:
            return self.modules[parts[1:]]
        # ... or a folder above it (``src/shop``).
        fits = [m for p, m in self.modules.items() if p[-len(parts) :] == parts]
        return fits[0] if len(fits) == 1 else None

    def _member(self, imported: _Import, name: str, depth: int) -> Any:
        module = self._find(imported.module, imported.relative)
        if module is not None and name in module.names:
            value = module.names[name]
            # ``from . import api`` in a package names the submodule, not itself.
            itself = isinstance(value, _Import) and value.name == name
            if not (itself and self._find(value.module, value.relative) is module):
                return self._follow(value, depth + 1)
        return _Import((*imported.module, name), None, imported.relative)

    def _follow(self, value: Any, depth: int = 0) -> Any:
        if depth > MAX_DEPTH:
            return _UNCLEAR
        if isinstance(value, _Import) and value.name is not None:
            return self._member(value, value.name, depth)
        return value

    def resolve(self, node: ast.expr | None, module: _Module, depth: int = 0) -> Any:
        """What an expression stands for: application, blueprint, function, text."""
        if depth > MAX_DEPTH:
            return _UNCLEAR
        if isinstance(node, ast.Name):
            return self._follow(module.names.get(node.id, _UNCLEAR))
        if isinstance(node, ast.Attribute):
            base = self.resolve(node.value, module, depth + 1)
            if isinstance(base, _Import):
                return self._member(base, node.attr, depth)
        return _UNCLEAR

    def owner(self, node: ast.expr, module: _Module) -> Any:
        """The application or blueprint a route or blueprint is attached to."""
        found = self.resolve(node, module)
        if isinstance(found, (_App, _Blueprint)):
            return found
        # ``def register(app):`` and ``self.app`` cannot be traced, but the name
        # is a firm convention, and an application adds no prefix.
        name = node.id if isinstance(node, ast.Name) else getattr(node, "attr", "")
        if name in ("app", "application", "current_app"):
            return _App()
        return None

    def _function(self, node: ast.expr | None, module: _Module) -> _Function | None:
        found = self.resolve(node, module)
        return found if isinstance(found, _Function) else None

    def text(self, node: ast.expr | None, module: _Module, depth: int = 0) -> str | None:
        """A string known without running anything, else ``None``."""
        if depth > MAX_DEPTH:
            return None
        if isinstance(node, ast.Constant):
            return _clean(node.value) if isinstance(node.value, str) else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self.text(node.left, module, depth + 1)
            right = self.text(node.right, module, depth + 1)
            return left + right if left is not None and right is not None else None
        if isinstance(node, ast.JoinedStr):
            parts = [
                self.text(v.value, module, depth + 1)
                if isinstance(v, ast.FormattedValue) and v.conversion == -1 and not v.format_spec
                else self.text(v, module, depth + 1)
                for v in node.values
            ]
            return "".join(p for p in parts if p) if None not in parts else None
        found = self.resolve(node, module)
        return _clean(found.value) if isinstance(found, _Text) else None

    # -- routes ------------------------------------------------------------

    def read(self) -> SourceTree:
        self.load()
        for module in self.modules.values():
            for node in ast.walk(module.tree):
                if isinstance(node, ast.Call):
                    self._registration(node, module)
                    if node.args:
                        self._hook(node.func, node.args[0], module)
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for decorator in node.decorator_list:
                        self._hook(decorator, ast.Name(node.name), module)
        for module in self.modules.values():
            for node in ast.walk(module.tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    for decorator in node.decorator_list:
                        self._decorator(decorator, node, module)
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if node.func.attr == "add_url_rule":
                        self._url_rule(node, module)
                    elif node.func.attr == "add_resource":
                        self.note(f"{module.at(node)}: class-based resources are not read")
        return self.out

    def _registration(self, node: ast.Call, module: _Module) -> None:
        if not (isinstance(node.func, ast.Attribute) and node.func.attr == "register_blueprint"):
            return
        given = node.args[0] if node.args else _keyword(node, "blueprint")
        blueprint = self.resolve(given, module)
        if not isinstance(blueprint, _Blueprint):
            self.note(f"{module.at(node)}: the registered blueprint could not be identified")
            return
        parent = self.owner(node.func.value, module)
        prefix = _keyword(node, "url_prefix")
        text = self.text(prefix, module) if prefix is not None else None
        none = isinstance(prefix, ast.Constant) and prefix.value is None
        unread = (prefix is not None and text is None and not none) or _open_ended(node)
        if parent is None or unread or _has_host(node):
            self.note(f"{module.at(node)}: where this blueprint is mounted could not be read")
            return
        self.registered.setdefault(blueprint, []).append((parent, text))

    def _hook(self, target: ast.expr, function: ast.expr, module: _Module) -> None:
        """``@app.before_request`` or ``app.before_request(function)``."""
        if not isinstance(target, ast.Attribute):
            return
        if target.attr not in ("before_request", "before_app_request"):
            return
        # An owner that cannot be traced may be the application.
        everywhere = target.attr == "before_app_request"
        owner = _App() if everywhere else self.owner(target.value, module) or _App()
        if check := self.guards.hook(function, module):
            self.hooks.setdefault(owner, []).append(check)

    def _hook_checks(self, owner: Any, depth: int = 0) -> list[str]:
        """Checks that run before every request to an application or blueprint."""
        found = list(self.hooks.get(owner, []))
        if not isinstance(owner, _App) and depth <= MAX_DEPTH:
            for parent in dict.fromkeys(p for p, _ in self.registered.get(owner, [])):
                found += self._hook_checks(parent, depth + 1)
        return list(dict.fromkeys(found))

    def _prefixes(self, owner: Any, depth: int = 0) -> list[str | None]:
        """Every prefix the routes of an application or blueprint are served under."""
        if isinstance(owner, _App):
            return [None]
        if depth > MAX_DEPTH:
            return []
        found: list[str | None] = []
        for parent, given in self.registered.get(owner, []):
            if given is None and owner.unknown:
                continue
            own = owner.prefix if given is None else given
            for outer in self._prefixes(parent, depth + 1)[:MAX_DEPTH]:
                found.append(own if outer is None else outer if own is None else _join(outer, own))
        return list(dict.fromkeys(found))

    def _decorator(self, decorator: ast.expr, node: Any, module: _Module) -> None:
        if not (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)):
            return
        kind = decorator.func.attr
        if kind != "route" and kind not in _SHORTCUTS:
            return
        owner = self.owner(decorator.func.value, module)
        if owner is None:
            if kind == "route":
                self.note(f"{module.at(node)}: the application of this route is unknown")
            return
        if isinstance(node, ast.ClassDef):
            self.note(f"{module.at(node)}: class-based views are not read")
            return
        rule = decorator.args[0] if decorator.args else _keyword(decorator, "rule")
        methods = ["GET"] if kind == "route" else [kind.upper()]
        # Flask registers the function as it is at this line: decorators below the
        # route are applied to it, those above it are not.
        position = node.decorator_list.index(decorator)
        above, below = node.decorator_list[:position], node.decorator_list[position + 1 :]
        function = _Function(node, module)
        self._add(decorator, module, owner, rule, methods, function, below, above)

    def _url_rule(self, node: ast.Call, module: _Module) -> None:
        assert isinstance(node.func, ast.Attribute)
        owner = self.owner(node.func.value, module)
        if owner is None:
            self.note(f"{module.at(node)}: the application of this route is unknown")
            return
        view = node.args[2] if len(node.args) > 2 else _keyword(node, "view_func")
        function = self.resolve(view, module)
        if not isinstance(function, _Function):
            self.note(f"{module.at(node)}: the handler of this route could not be read")
            return
        rule = node.args[0] if node.args else _keyword(node, "rule")
        applied = function.node.decorator_list
        self._add(node, module, owner, rule, ["GET"], function, applied, [])

    def _add(
        self,
        call: ast.Call,
        module: _Module,
        owner: Any,
        rule_node: ast.expr | None,
        methods: list[str],
        function: _Function,
        applied: list[ast.expr],
        unapplied: list[ast.expr],
    ) -> None:
        where = module.at(call)
        rule = self.text(rule_node, module)
        given = _keyword(call, "methods")
        if given is not None:
            items = given.elts if isinstance(given, (ast.List, ast.Tuple, ast.Set)) else [None]
            names = [self.text(i, module) for i in items]
            methods = [n.upper() for n in names if n]
            if None in names:
                rule = None
        if rule is None or _open_ended(call) or _has_host(call):
            self.note(f"{where}: the path, host or methods of this route are not plain text")
            return
        prefixes = self._prefixes(owner)
        if not prefixes:
            known = owner in self.registered
            self.note(
                f"{where}: the prefix or host of its blueprint could not be read"
                if known
                else f"{where}: its blueprint is not registered anywhere Paratz can read"
            )
        # Its names mean what they mean where the handler is defined.
        home = function.module
        checks = [c for d in applied if (c := self.guards.decorator(d, home))]
        checks += self._hook_checks(owner)
        if own := check_in(function.node.body):
            checks.append(f"the handler {own}")
        lost = [c for d in unapplied if (c := self.guards.decorator(d, home))]
        writes = self.guards.writes(function)
        for prefix in prefixes:
            full = rule if prefix is None else _join(prefix, rule) if rule else prefix
            parsed = _parse_rule(full)
            if parsed is None:
                self.note(f"{where}: the route path is not one Paratz can fill in")
                continue
            if len(self.out.routes) >= MAX_ROUTES:
                self.note(f"reading stops at {MAX_ROUTES} routes; the rest was not read")
                return
            template, pattern, schemas = parsed
            wanted = [m for m in dict.fromkeys(methods) if m not in ("HEAD", "OPTIONS")]
            self.out.routes.append(
                SourceRoute(
                    template=template,
                    methods=wanted,
                    handler=function.node.name,
                    where=where,
                    pattern=pattern,
                    path_schemas=schemas,
                    inputs=_inputs(function),
                    checks=checks,
                    unapplied=lost,
                    writes=writes,
                )
            )


def _keyword(call: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _open_ended(call: ast.Call) -> bool:
    """``f(**options)`` or ``f(*args)``: what is passed cannot be read."""
    return any(k.arg is None for k in call.keywords) or any(
        isinstance(a, ast.Starred) for a in call.args
    )


def _has_host(call: ast.Call) -> bool:
    """Bound to another host than the target, which is never contacted for it."""
    return any(_keyword(call, name) is not None for name in ("host", "subdomain"))


def _join(prefix: str, rule: str) -> str:
    return f"{prefix.rstrip('/')}/{rule.lstrip('/')}"


def _parse_rule(
    rule: str,
) -> tuple[str, re.Pattern[str], dict[str, dict[str, Any]]] | None:
    """A Flask rule as (template, pattern that matches it, parameter schemas)."""
    if not rule.startswith("/") or "?" in rule or "#" in rule:
        return None
    template, pattern, schemas = "", "", {}
    position = 0
    paths = 0
    for match in _PLACEHOLDER.finditer(rule):
        converter, options, name = match.group(1) or "string", match.group(2), match.group(3)
        literal = rule[position : match.start()]
        # The pattern runs against URLs of the target. Two adjacent variables, or
        # several that cross '/', could make it take forever.
        paths += converter == "path"
        if "<" in literal or ">" in literal or paths > 1 or (position and not literal):
            return None
        schema: dict[str, Any] = {"type": "string"}
        piece = "[^/]+"
        if converter == "int":
            schema, piece = {"type": "integer"}, r"\d+"
        elif converter == "float":
            schema, piece = {"type": "number", "default": "1.0"}, r"\d+\.\d+"
        elif converter == "uuid":
            schema, piece = {"type": "string", "format": "uuid"}, r"[0-9A-Fa-f-]{36}"
        elif converter == "path":
            piece = ".+"
        elif converter == "any":
            values = [v.strip(" '\"") for v in (options or "").split(",")]
            schema = {"enum": values}
            piece = "(?:" + "|".join(re.escape(v) for v in values) + ")"
        elif converter != "string":
            return None  # the application's own converter: its format is unknown
        template += _literal(literal) + "{" + name + "}"
        pattern += re.escape(literal) + piece
        schemas[name] = schema
        position = match.end()
    rest = rule[position:]
    # A few variables per segment at most, for the same reason as above.
    if "<" in rest or ">" in rest or any(s.count("{") > 2 for s in template.split("/")):
        return None
    pattern = (pattern + re.escape(rest)).rstrip("/")
    return template + _literal(rest), re.compile(f"{pattern}/?", re.DOTALL), schemas


def _literal(text: str) -> str:
    return text.replace("{", "%7B").replace("}", "%7D")


def _inputs(function: _Function) -> list[SourceInput]:
    """The request values a handler reads by a literal name.

    Only the handler's own body is read. A value read in a helper it calls, or
    under a computed name, is missed.
    """
    names = function.module.names

    def is_request(node: ast.expr) -> bool:
        if isinstance(node, ast.Name):
            return names.get(node.id) == _Import(("flask",), "request")
        return (
            isinstance(node, ast.Attribute)
            and node.attr == "request"
            and isinstance(node.value, ast.Name)
            and names.get(node.value.id) == _Import(("flask",), None)
        )

    aliases: dict[str, str] = {}

    def container(node: ast.expr) -> str:
        """Where a value read from ``node`` comes from; empty if elsewhere."""
        if isinstance(node, ast.BoolOp):  # request.get_json() or {}
            node = node.values[0]
        if isinstance(node, ast.Name):
            return aliases.get(node.id, "")
        if isinstance(node, ast.Call):
            node = node.func
            if not (isinstance(node, ast.Attribute) and node.attr == "get_json"):
                return ""
        if isinstance(node, ast.Attribute) and is_request(node.value):
            fixed = {"headers": "header", "cookies": "cookie", "values": "values"}
            return _CONTAINERS.get(node.attr) or fixed.get(node.attr, "")
        return ""

    nodes = list(ast.walk(function.node))
    for node in nodes:
        if isinstance(node, (ast.Assign, ast.NamedExpr)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            where = container(node.value)
            if where:
                aliases.update({t.id: where for t in targets if isinstance(t, ast.Name)})
    numeric = {
        id(node.args[0])
        for node in nodes
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "int"
        and node.args
    }

    found: dict[tuple[str, str], SourceInput] = {}
    for node in nodes:
        default: ast.expr | None = None
        integer = id(node) in numeric
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
            where, key, required = container(node.value), node.slice, True
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("get", "getlist")
            and node.args
        ):
            where, key, required = container(node.func.value), node.args[0], False
            default = _keyword(node, "default")
            if default is None and node.func.attr == "get" and len(node.args) > 1:
                default = node.args[1]
            kind = _keyword(node, "type")
            integer = integer or (isinstance(kind, ast.Name) and kind.id == "int")
        else:
            continue
        if not (where and isinstance(key, ast.Constant) and isinstance(key.value, str)):
            continue
        name = _clean(key.value)
        text = None
        if isinstance(default, ast.Constant) and type(default.value) in (str, int, float):
            text = _clean(str(default.value))[:MAX_DEFAULT]
        for place in ("query", "form") if where == "values" else (where,):
            known = found.setdefault((place, name), SourceInput(place, name))
            known.required |= required and where != "values"
            known.integer |= integer
            known.default = known.default or text
    return list(found.values())


def load_source(path: str | Path) -> SourceTree:
    """Read the Flask routes of a source folder. Runs nothing, sends nothing."""
    root = Path(path)
    if not root.is_dir():
        raise SourceError(f"source folder {path} does not exist or is not a folder")
    # The folder's own name matters for absolute imports, also for ``--source .``.
    tree = _Reader(root.resolve()).read()
    if not tree.routes and not tree.notes:
        raise SourceError(
            f"no Flask routes found in {path} ({tree.files} Python files read); "
            "other frameworks are not supported yet"
        )
    return tree
