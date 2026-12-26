"""White-box, step two: which login or role check protects a Flask route?

Two questions about a handler, both answered from the parsed source alone:

- :meth:`GuardReader.checks`: what looks like an access check: a decorator, a
  ``before_request`` hook, or a test in the handler itself. A decorator written
  *above* the route decorator is a check that Flask never applies.
- :meth:`GuardReader.writes`: does a ``GET`` appear to change data? Such a page
  must not be requested with a privileged session.

Both are heuristics that work on names and are used as such. "No check seen" is a
reason to test a page, never a finding, and "a check seen" does not stop a test:
a check may be the wrong one. The role differential decides, against the live
application and the policy the operator declared.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterable, Iterator
from typing import Any

from .discovery import STATE_CHANGING

MAX_CALL_DEPTH = 4  # helpers called by helpers
MAX_FOLLOWED = 60  # functions followed for one handler

_GUARD = re.compile(
    r"auth(?!or(?!i))|login|logged|jwt|token|session|role|perm(?:ission|s?$|s?_)|admin|staff"
    r"|superuser|access|protect|restrict|current_user",
    re.IGNORECASE,
)
_NOT_A_GUARD = re.compile(
    r"csrf|exempt|optional|anonymous|public|guest|unauthenticated", re.IGNORECASE
)
_ENFORCES = re.compile(
    r"require|check|verify|ensure|assert|validate|enforce|authori[sz]e", re.IGNORECASE
)
_REFUSAL = re.compile(r"unauthori[sz]ed|forbidden", re.IGNORECASE)

_WRITE_CALL = re.compile(
    r"^(?:add|commit|create|drop|insert|merge|rename|replace_one|rotate|save|store|truncate"
    r"|unlink|update|upsert|write_text|write_bytes|bulk|rmtree|send|enqueue|delay|apply_async"
    r"|publish|post|put|patch|system|popen|run|check_call|check_output)(?:_|$)"
    r"|_(?:add|commit|create|drop|insert|save|store|truncate|update)$",
    re.IGNORECASE,
)
_READ_CALL = re.compile(r"^(?:send_file|send_from_directory|create_engine)$")
_WRITE_SQL = re.compile(
    r"\s*(?:insert|update|delete|drop|alter|truncate|replace|merge|create\s+table)\s", re.IGNORECASE
)


def dotted(node: ast.expr | None) -> str:
    """``auth.login_required`` for a name, an attribute, or a call of either."""
    if isinstance(node, ast.Call):
        node = node.func
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _only_on_post(test: ast.expr) -> bool:
    """``request.method == "POST"`` or ``form.validate_on_submit()``."""
    if isinstance(test, ast.Call):
        return dotted(test).endswith("validate_on_submit")
    return (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.Eq)
        and dotted(test.left).endswith("request.method")
        and isinstance(test.comparators[0], ast.Constant)
        and test.comparators[0].value in ("POST", "PUT", "PATCH", "DELETE")
    )


def _walk_get(body: Iterable[ast.AST]) -> Iterator[ast.AST]:
    """Every node of ``body`` that a ``GET`` can reach, docstrings left out."""
    stack = list(body)
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            continue
        yield node
        if isinstance(node, ast.If) and _only_on_post(node.test):
            stack += node.orelse
        else:
            stack += ast.iter_child_nodes(node)


def _guard_in(test: ast.expr) -> str:
    """The name in a condition that concerns who is asking, if there is one."""
    for node in ast.walk(test):
        name = ""
        if isinstance(node, ast.Name):
            name = node.id
        elif isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id == "g":
                return f"g.{node.attr}"
            name = "" if node.attr == "session" else node.attr  # db.session
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            name = node.value if node.value.isidentifier() else ""
        if name and _GUARD.search(name) and not _NOT_A_GUARD.search(name):
            return name
    return ""


def check_in(body: list[ast.stmt]) -> str:
    """How this code turns a visitor away, or an empty string."""
    for node in _walk_get(body):
        if isinstance(node, ast.Constant) and type(node.value) is int and node.value in (401, 403):
            return f"answers {node.value}"
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = node.id if isinstance(node, ast.Name) else node.attr
            if _REFUSAL.search(name):
                return f"uses {name}"
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            name = dotted(node.value).rpartition(".")[2]
            if _GUARD.search(name) and _ENFORCES.search(name) and not _NOT_A_GUARD.search(name):
                return f"calls {name}()"
        if isinstance(node, ast.If) and (name := _guard_in(node.test)):
            leaves = any(
                isinstance(n, (ast.Return, ast.Raise))
                or (isinstance(n, ast.Call) and dotted(n).rpartition(".")[2] == "abort")
                for branch in [*node.body, *node.orelse]
                for n in ast.walk(branch)
            )
            if leaves:
                return f"tests {name}"
    return ""


class GuardReader:
    """Reads checks and writes. ``function_of`` and ``text_of`` resolve names."""

    def __init__(
        self,
        function_of: Callable[[ast.expr, Any], Any],
        text_of: Callable[[ast.expr, Any], str | None],
    ):
        self._function_of = function_of
        self._text_of = text_of
        self._read: dict[int, tuple[str, list[Any]]] = {}

    def decorator(self, node: ast.expr, module: Any) -> str:
        """The check a decorator makes, as the report shows it, or nothing."""
        name = dotted(node)
        if not name:
            return ""
        optional = isinstance(node, ast.Call) and any(
            k.arg == "optional" and isinstance(k.value, ast.Constant) and k.value.value is True
            for k in node.keywords
        )
        if optional or _NOT_A_GUARD.search(name):
            return ""
        if _GUARD.search(name):
            return f"@{name}"
        target = node.func if isinstance(node, ast.Call) else node
        function = self._function_of(target, module)
        how = check_in(function.node.body) if function is not None else ""
        return f"@{name} ({how})" if how else ""

    def hook(self, node: ast.expr | None, module: Any) -> str:
        """The check a ``before_request`` function makes, or nothing."""
        function = self._function_of(node, module) if node is not None else None
        name = dotted(node) or "a function"
        if function is None:
            # It may well refuse visitors, so the route is not called unchecked.
            return f"before_request {name} (not readable)"
        how = check_in(function.node.body)
        return f"before_request {name} ({how})" if how else ""

    def writes(self, function: Any) -> str:
        """Why a ``GET`` to this handler may change data, or an empty string."""
        queue, seen = [(function, 0)], {id(function.node)}
        while queue:
            current, depth = queue.pop(0)
            why, callees = self._facts(current)
            if why:
                inside = "" if current is function else f" in {current.node.name}()"
                return f"{why}{inside}"
            for callee in callees:
                if id(callee.node) in seen:
                    continue
                if depth >= MAX_CALL_DEPTH or len(seen) >= MAX_FOLLOWED:
                    return "it calls more code than Paratz follows"
                seen.add(id(callee.node))
                queue.append((callee, depth + 1))
        return ""

    def _facts(self, function: Any) -> tuple[str, list[Any]]:
        key = id(function.node)
        if key not in self._read:
            self._read[key] = self._scan(function)
        return self._read[key]

    def _scan(self, function: Any) -> tuple[str, list[Any]]:
        callees: list[Any] = []
        for node in _walk_get(function.node.body):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if _WRITE_SQL.match(node.value):
                    return "a statement that changes data", []
            elif isinstance(node, ast.Call):
                name = dotted(node).rpartition(".")[2]
                if not name and isinstance(node.func, ast.Attribute):
                    name = node.func.attr
                if (_WRITE_CALL.search(name) and not _READ_CALL.match(name)) or (
                    STATE_CHANGING.search(name) or (name == "open" and _opens_to_write(node))
                ):
                    return f"a call of {name}()", []
                for argument in node.args:
                    if isinstance(argument, (ast.Name, ast.Attribute)) and _WRITE_SQL.match(
                        self._text_of(argument, function.module) or ""
                    ):
                        return "a statement that changes data", []
                called = self._function_of(node.func, function.module)
                if called is not None:
                    callees.append(called)
        return "", callees


def _opens_to_write(call: ast.Call) -> bool:
    given = next((k.value for k in call.keywords if k.arg == "mode"), None)
    if given is None and isinstance(call.func, ast.Attribute):
        given = call.args[0] if call.args else None  # path.open("w")
    elif given is None:
        given = call.args[1] if len(call.args) > 1 else None
    if given is None:
        return False
    return not isinstance(given, ast.Constant) or bool(set(str(given.value)) & set("wax+"))
