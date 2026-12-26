"""Reconcile the routes of the source code with the live application.

The source says what exists; the crawl and an API specification say what is
already known. The difference has two sides, and both matter:

- **Only in the source**: the application never linked to it, so a black-box
  scan misses it. Its inputs become :class:`~paratz.discovery.DeclaredPoint`s and
  reach the unchanged validators and the reviewed plan like any other input.
- **Only live**: a page no route explains, so the source read is incomplete or
  another application answers there.

Requests stay as careful as elsewhere. URLs are built on the target the user
named and pass the scope check; only ``GET`` and ``POST`` are used. Because no
page or person offered these routes, a route whose path, handler or input name
suggests that it changes data or logs out is left out altogether.

``GET`` routes are also handed to the authorization matrix, as
:class:`~paratz.discovery.SourcePage`s. It tests the ones an access rule of the
operator covers, and does so with a privileged session. A route is therefore held
back if its handler, or a function that handler calls, appears to change data.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from urllib.parse import unquote, urldefrag, urlsplit

from .audit import AuditLog
from .discovery import (
    JSON_ENCTYPE,
    STATE_CHANGING,
    CrawlResult,
    DeclaredPoint,
    SourcePage,
    may_change_state,
)
from .openapi import FORM_ENCTYPE, MAX_POINTS, _operation_points, _Reader
from .source import SourceRoute, SourceTree

Authorize = Callable[[str], bool]

_OPENAPI = {"openapi": "3.0.0"}


def _route_of(routes: list[SourceRoute], method: str, url: str) -> SourceRoute | None:
    """The route that serves a live URL, the most specific one if several match."""
    path = unquote(urlsplit(url).path) or "/"
    fits = [
        r
        for r in routes
        if (not method or method in r.methods) and (r.pattern.fullmatch(path) is not None)
    ]
    return min(fits, key=lambda r: r.specificity, default=None)


def _operation(route: SourceRoute, method: str, body: str = "") -> tuple[dict, list[dict]]:
    """One method of a route in the terms of the API specification import."""
    params = [
        {"name": n, "in": "path", "required": True, "schema": s}
        for n, s in route.path_schemas.items()
    ]
    params += [
        {"name": i.name, "in": i.location, "required": i.required, "schema": i.schema()}
        for i in route.inputs
        if i.location in ("query", "header", "cookie")
    ]
    fields = [i for i in route.inputs if i.location == body]
    if method != "POST" or not fields:
        return {}, params
    schema = {
        "properties": {i.name: i.schema() for i in fields},
        "required": [i.name for i in fields if i.required],
    }
    enctype = JSON_ENCTYPE if body == "json" else FORM_ENCTYPE
    return {"requestBody": {"content": {enctype: {"schema": schema}}}}, params


def import_source(
    crawl: CrawlResult,
    trees: list[SourceTree],
    target: str,
    authorize: Authorize,
    audit: AuditLog,
) -> None:
    """Add to ``crawl`` what only the source knows. Sends nothing.

    Call it last, once the crawl and the specifications are in: an input they
    already have keeps its real value and is not tested twice.
    """
    if not trees:
        return
    routes = [r for t in trees for r in t.routes]
    parts = urlsplit(target)
    origin = f"{parts.scheme}://{parts.netloc}"

    # What is known already, by the route that serves it.
    gets = [*crawl.links, target]
    posts = [f.action for f in crawl.forms if f.method == "POST"]
    posts += [d.url for d in crawl.declared if d.location in ("form", "json")]
    form_gets = [f.action for f in crawl.forms if f.method == "GET"]
    reached: dict[tuple[str, int], str] = {}
    for method, urls in (
        ("GET", [*gets, *form_gets, *crawl.pages, *crawl.declared_gets]),
        ("POST", posts),
    ):
        for url in urls:
            if (route := _route_of(routes, method, url)) is not None:
                reached.setdefault((method, id(route)), url)

    known: set[tuple[str, int, str]] = set()

    def know(location: str, method: str, url: str, param: str) -> None:
        if (route := _route_of(routes, method, url)) is not None:
            known.add((location, id(route), param))

    for url, param, _value in crawl.input_points():
        know("query", "GET", url, param)
    for url, param, _value, _index in crawl.path_input_points():
        know("path", "GET", url, param)
    for url, param, _value, _siblings in crawl.body_input_points():
        know("form", "POST", url, param)
    for url, param, _value, _siblings in crawl.json_input_points():
        know("json", "POST", url, param)

    points: list[DeclaredPoint] = []
    skipped = [f"{t.root}: {n}" for t in trees for n in t.notes]
    only: list[str] = []
    operations = 0
    truncated = False
    for route in routes:
        for method in route.methods:
            operations += 1
            name = f"{method} {route.template}"
            shown = f"{name} ({route.where})"
            if method not in ("GET", "POST"):
                skipped.append(f"{shown}: {method} operations are not tested")
                continue
            live = reached.get((method, id(route)))
            if live is None:
                only.append(shown)
            if STATE_CHANGING.search(unquote(route.template)) or STATE_CHANGING.search(
                route.handler
            ):
                skipped.append(
                    f"{shown}: nothing added, because its name suggests that it changes "
                    "data or logs out"
                )
                continue
            bodies = [b for b in ("form", "json") if any(i.location == b for i in route.inputs)]
            found: list[DeclaredPoint] = []
            left_out: list[str] = []
            url = ""
            for body in bodies if method == "POST" and bodies else [""]:
                operation, params = _operation(route, method, body)
                url, new, left = _operation_points(
                    _Reader(_OPENAPI),
                    _OPENAPI,
                    operation,
                    method.lower(),
                    origin,
                    route.template,
                    params,
                )
                found += new
                left_out += left
            if not authorize(url):
                skipped.append(f"{shown}: out of the authorized scope")
                continue
            for point in found:
                if (point.location, id(route), point.param) in known:
                    continue
                if live is not None:
                    point = _with_live_path(point, live)
                if may_change_state(point.url, point.param, point.value, point.siblings):
                    left_out.append(f"{point.param} (its name suggests a change of data)")
                elif not authorize(point.url):
                    left_out.append(f"{point.param} (out of the authorized scope)")
                elif len(points) >= MAX_POINTS:
                    truncated = True
                else:
                    points.append(point)
            if left_out:
                skipped.append(f"{shown}: not tested: {', '.join(dict.fromkeys(left_out))}")
    if truncated:
        skipped.append(f"the import stops at {MAX_POINTS} inputs; the rest was left out")

    pages = _pages(routes, reached, crawl, target, authorize)

    unexplained = {
        urlsplit(url).path or "/": None
        for url in [*crawl.links, target, *(f.action for f in crawl.forms)]
        if urlsplit(url).netloc == parts.netloc
        and not urlsplit(url).path.startswith("/static/")  # Flask serves it by itself
        and _route_of(routes, "", url) is None
    }
    crawl.declared += points
    crawl.source_points += len(points)
    crawl.source_pages += pages
    crawl.source_operations += operations
    crawl.source_only += only
    crawl.source_skipped += skipped
    crawl.live_only += list(unexplained)
    # Counts only: paths and defaults in the source may be confidential.
    audit.record(
        "source_import",
        files=sum(t.files for t in trees),
        operations=operations,
        only_in_source=len(only),
        only_live=len(unexplained),
        points=len(points),
        pages=len(pages),
        unchecked=sum(1 for p in pages if not p.checks),
        skipped=len(skipped),
    )


def _pages(
    routes: list[SourceRoute],
    reached: dict[tuple[str, int], str],
    crawl: CrawlResult,
    target: str,
    authorize: Authorize,
) -> list[SourcePage]:
    """The ``GET`` routes as pages, for the authorization matrix."""
    parts = urlsplit(target)
    origin = f"{parts.scheme}://{parts.netloc}"
    # Pages the operator named keep their URL, so that none is tested twice.
    named: dict[int, str] = {}
    for url in [urldefrag(target)[0], *crawl.declared_gets]:
        if (route := _route_of(routes, "GET", url)) is not None:
            named.setdefault(id(route), url)
    pages: dict[str, SourcePage] = {}
    for route in routes:
        if "GET" not in route.methods:
            continue
        url = named.get(id(route), "")
        if not url:
            _, params = _operation(route, "GET")
            url, _, _ = _operation_points(
                _Reader(_OPENAPI), _OPENAPI, {}, "get", origin, route.template, params
            )
            # A real id makes a better page than a sample. Any other value from a
            # link is the target's choice, and must not steer a privileged session.
            ids = all(
                s.get("type") == "integer" or s.get("format") == "uuid"
                for s in route.path_schemas.values()
            )
            live = reached.get(("GET", id(route)))
            if live is not None and ids:
                url = urlsplit(url)._replace(path=urlsplit(live).path).geturl()
        if not authorize(url):
            continue  # listed as out of scope already
        # Another route may serve this very URL (two applications in the tree, or
        # '/jobs/test' next to '/jobs/<name>'), so all that match must be harmless.
        path = unquote(urlsplit(url).path)
        serving = [r for r in routes if "GET" in r.methods and r.pattern.fullmatch(path)]
        held_back = next(
            (f"its handler may change data ({r.writes})" for r in serving if r.writes), ""
        )
        if any(STATE_CHANGING.search(r.handler) for r in serving) or may_change_state(
            url, "", "", {}
        ):
            held_back = "its name suggests that it changes data or logs out"
        pages.setdefault(
            url, SourcePage(url, route.where, route.checks, route.unapplied, held_back)
        )
    return list(pages.values())


def _with_live_path(point: DeclaredPoint, live: str) -> DeclaredPoint:
    """``point`` on a real URL of its route: ``/user/alice``, not ``/user/test``."""
    path = urlsplit(live).path
    parts = urlsplit(point.url)
    segments = path.split("/")
    if len(segments) != len(parts.path.split("/")):
        return point
    moved = replace(point, url=parts._replace(path=path).geturl())
    if point.location == "path":
        moved.value = unquote(segments[point.segment_index])
    return moved
