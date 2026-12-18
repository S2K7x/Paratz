"""A deterministic model of what a page's script would request, for offline tests.

The real headless-browser crawl (``PlaywrightBrowserProbe.render``) runs the
page and records the XHR/fetch calls and links its scripts produce. The offline
suite has no JavaScript engine, so ``InProcessBrowserProbe.render`` uses this
module instead: a small tokenizer that reads a script's text and recognises the
**literal** forms of the calls a single-page app makes:

- ``fetch('/api/x')`` and ``fetch('/api/x', {method: 'POST', body: ...})``
  where the body is ``JSON.stringify({...})`` (JSON) or
  ``new URLSearchParams({...})`` (form-encoded), with an object literal of
  string / number / boolean values;
- ``xhr.open('GET', '/api/x')``, with an optional later ``xhr.send(...)`` body
  of the same two shapes;
- client-side routes: ``history.pushState(state, title, '/route')`` (and
  ``replaceState``) and ``el.href = '/route'`` assignments.

It is a *model*, deliberately narrow: a URL or body built at run time
(concatenation, template substitutions, variables) is not followed, so it can
only find fewer inputs than a real browser — never invent one the script does
not literally contain. That is the same trade the in-process XSS probe makes.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlencode

_TOKEN = re.compile(
    r"""
    (?P<ws>\s+)
  | (?P<comment>//[^\n]*|/\*.*?\*/)
  | (?P<str>'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|`(?:\\.|[^`\\])*`)
  | (?P<num>\d+(?:\.\d+)?)
  | (?P<ident>[A-Za-z_$][A-Za-z0-9_$]*)
  | (?P<punct>[(){}\[\],.:;=])
  | (?P<other>.)
    """,
    re.VERBOSE | re.DOTALL,
)

MAX_SCRIPT = 500_000  # chars of script text tokenized per page


@dataclass
class ScriptCall:
    method: str
    url: str
    content_type: str = ""
    body: str = ""


@dataclass
class ScriptModel:
    calls: list[ScriptCall] = field(default_factory=list)
    routes: list[str] = field(default_factory=list)


@dataclass
class _Tok:
    kind: str
    value: str


def _unquote(raw: str) -> str | None:
    """The value of a string literal, or None if it is not a constant string."""
    quote, inner = raw[0], raw[1:-1]
    if quote == "`" and "${" in inner:
        return None  # a template substitution is a run-time value
    try:
        return json.loads('"' + inner.replace('"', '\\"').replace("\\'", "'") + '"')
    except ValueError:
        return None


def _tokens(text: str) -> list[_Tok]:
    out: list[_Tok] = []
    for m in _TOKEN.finditer(text[:MAX_SCRIPT]):
        kind = m.lastgroup or "other"
        if kind in ("ws", "comment"):
            continue
        out.append(_Tok(kind, m.group()))
    return out


class _Parser:
    def __init__(self, toks: list[_Tok]):
        self.t = toks

    def at(self, i: int, value: str) -> bool:
        return 0 <= i < len(self.t) and self.t[i].value == value

    def string(self, i: int) -> str | None:
        if 0 <= i < len(self.t) and self.t[i].kind == "str":
            return _unquote(self.t[i].value)
        return None

    def obj(self, i: int) -> tuple[dict[str, str] | None, int]:
        """Parse a flat object literal at ``i``; (values, index after) or (None, i)."""
        if not self.at(i, "{"):
            return None, i
        j, out = i + 1, {}
        while j < len(self.t) and not self.at(j, "}"):
            tok = self.t[j]
            if tok.kind == "ident" or tok.kind == "num":
                key = tok.value
            elif tok.kind == "str":
                key = _unquote(tok.value)
                if key is None:
                    return None, i
            else:
                return None, i
            if not self.at(j + 1, ":") or j + 2 >= len(self.t):
                return None, i
            val = self.t[j + 2]
            if val.kind == "str":
                text = _unquote(val.value)
                if text is None:
                    return None, i
                out[key] = text
            elif val.kind == "num" or val.value in ("true", "false"):
                out[key] = val.value
            else:
                return None, i  # nested object, variable, call: not a literal
            j += 3
            if self.at(j, ","):
                j += 1
        if not self.at(j, "}"):
            return None, i
        return out, j + 1

    def body(self, i: int) -> tuple[str, str] | None:
        """``JSON.stringify({...})`` or ``new URLSearchParams({...})`` at ``i``."""
        if (
            self.at(i, "JSON")
            and self.at(i + 1, ".")
            and self.at(i + 2, "stringify")
            and self.at(i + 3, "(")
        ):
            values, _ = self.obj(i + 4)
            if values is not None:
                return "application/json", json.dumps(values)
        if self.at(i, "new") and self.at(i + 1, "URLSearchParams") and self.at(i + 2, "("):
            values, _ = self.obj(i + 3)
            if values is not None:
                return "application/x-www-form-urlencoded", urlencode(values)
        return None

    def fetch_options(self, i: int) -> tuple[str, str, str]:
        """Method, content type and body from a fetch options object at ``i``."""
        method, ctype, body = "GET", "", ""
        if not self.at(i, "{"):
            return method, ctype, body
        depth, j = 0, i
        while j < len(self.t):
            v = self.t[j].value
            if v in ("{", "("):
                depth += 1
            elif v in ("}", ")"):
                depth -= 1
                if depth == 0:
                    break
            elif depth == 1 and self.at(j + 1, ":"):
                if v == "method" or self.string(j) == "method":
                    m = self.string(j + 2)
                    if m:
                        method = m.upper()
                elif v == "body" or self.string(j) == "body":
                    parsed = self.body(j + 2)
                    if parsed:
                        ctype, body = parsed
            j += 1
        return method, ctype, body


def model_script(text: str) -> ScriptModel:
    """The literal requests and routes a script's text would produce."""
    p = _Parser(_tokens(text))
    model = ScriptModel()
    pending_xhr: ScriptCall | None = None
    t = p.t
    for i, tok in enumerate(t):
        v = tok.value
        prev_dot = p.at(i - 1, ".")
        if v == "fetch" and not prev_dot and p.at(i + 1, "("):
            url = p.string(i + 2)
            if url is None:
                continue
            method, ctype, body = "GET", "", ""
            if p.at(i + 3, ","):
                method, ctype, body = p.fetch_options(i + 4)
            model.calls.append(ScriptCall(method, url, ctype, body))
        elif v == "open" and prev_dot and p.at(i + 1, "(") and p.at(i + 3, ","):
            method, url = p.string(i + 2), p.string(i + 4)
            if method and url:
                pending_xhr = ScriptCall(method.upper(), url)
                model.calls.append(pending_xhr)
        elif v == "send" and prev_dot and p.at(i + 1, "(") and pending_xhr is not None:
            parsed = p.body(i + 2)
            if parsed and not pending_xhr.body:
                pending_xhr.content_type, pending_xhr.body = parsed
            pending_xhr = None
        elif v in ("pushState", "replaceState") and prev_dot and p.at(i + 1, "("):
            # history.pushState(state, title, url): the third argument.
            depth, j, commas = 0, i + 1, 0
            while j < len(t):
                w = t[j].value
                if w in ("(", "{", "["):
                    depth += 1
                elif w in (")", "}", "]"):
                    depth -= 1
                    if depth == 0:
                        break
                elif w == "," and depth == 1:
                    commas += 1
                    if commas == 2:
                        route = p.string(j + 1)
                        if route:
                            model.routes.append(route)
                        break
                j += 1
        elif v == "href" and prev_dot and p.at(i + 1, "=") and not p.at(i + 2, "="):
            route = p.string(i + 2)
            if route:
                model.routes.append(route)
    return model
