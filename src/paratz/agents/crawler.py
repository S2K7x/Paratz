"""Crawler: discovers the reachable surface of an authorized target.

The mapper proposes a small, conventional set of paths; on a real application
most of the surface is linked from pages, hidden in forms, or reached only after
following links several hops deep. Validators cannot prove what discovery never
finds, so v0.4 adds a crawler that *walks* the site.

This is the first discovery slice: a **static** crawl built on the scoped,
rate-limited ``HttpClient``. Starting from seed URLs (the mapper's endpoints and
the target), it fetches each page, parses the HTML with the standard library,
and extracts:

- ``<a href>`` links -> more URLs to visit and to test (a link that carries a
  query string, e.g. ``/item?id=1``, is a ready-made injection point);
- ``<form>`` elements -> their method, action and named fields, so a GET form's
  fields become query parameters to test now, and POST/JSON bodies become test
  inputs in the next slice.

Safety is unchanged and central: every URL is run through the deny-by-default
scope check (``ctx.authorize``, which audits the decision) **before** it is
fetched or enqueued, so the crawler can never leave the authorized target,
however the pages try to link out. The walk is bounded (max pages, max depth,
max URLs, max body size) so a hostile or looping site cannot run it forever.

A later slice adds JS-rendered routes and captured XHR/fetch calls via the
headless browser, and scripted login so pages behind authentication are reached;
this slice crawls unauthenticated, exactly the surface an anonymous visitor
sees.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import ClassVar
from urllib.parse import urldefrag, urljoin, urlsplit

from ..http import TransportError
from ..llm.base import Role
from .base import Agent, AgentContext

# Input element types that never carry a user-supplied test value.
_NON_INPUT_TYPES = frozenset({"submit", "button", "reset", "image", "file"})


@dataclass
class DiscoveredForm:
    """A form found on a crawled page.

    ``fields`` maps each named input/textarea/select to its default value. The
    next discovery slice turns a POST form's fields into request-body test
    inputs; a GET form's fields already become query parameters here.
    """

    method: str  # "GET" or "POST"
    action: str  # absolute URL the form submits to (in authorized scope)
    fields: dict[str, str] = field(default_factory=dict)
    source: str = ""  # the page the form was found on


@dataclass
class CrawlResult:
    seeds: list[str]
    urls: list[str]  # in-scope URLs discovered (seeds that responded + linked)
    forms: list[DiscoveredForm]
    pages_fetched: int = 0
    skipped_out_of_scope: int = 0
    errors: int = 0


class _LinkFormParser(HTMLParser):
    """Collects anchor hrefs and forms from an HTML document.

    Treats the document as untrusted data: it only reads attributes, never runs
    anything, and tolerates malformed markup (an unclosed form is still
    captured). Relative URLs are left as-is here; the crawler resolves them
    against the page URL so it can scope-check absolute URLs.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: (v or "") for k, v in attrs}
        if tag == "a":
            href = a.get("href", "").strip()
            if href:
                self.links.append(href)
        elif tag == "form":
            # A nested or unclosed previous form: flush it before starting new.
            if self._form is not None:
                self.forms.append(self._form)
            self._form = {
                "method": (a.get("method") or "GET").strip().upper() or "GET",
                "action": a.get("action", "").strip(),
                "fields": {},
            }
        elif tag in ("input", "textarea", "select") and self._form is not None:
            name = a.get("name", "").strip()
            if name and a.get("type", "").strip().lower() not in _NON_INPUT_TYPES:
                self._form["fields"].setdefault(name, a.get("value", ""))

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None

    def finish(self) -> None:
        """Flush a form the document never closed."""
        if self._form is not None:
            self.forms.append(self._form)
            self._form = None


def _extract(html: str) -> tuple[list[str], list[dict]]:
    """Parse one document into (links, raw forms). Never raises into the scan."""
    parser = _LinkFormParser()
    try:
        parser.feed(html)
        parser.finish()
    except Exception:  # noqa: BLE001, S110 - malformed HTML must not stop the crawl
        pass
    return parser.links, parser.forms


def _resolve(base: str, ref: str) -> str | None:
    """Resolve ``ref`` against ``base`` into a normalized absolute http(s) URL.

    Drops the fragment and rejects non-navigable schemes (javascript:, mailto:,
    tel:, data:, ...), which are never targets to fetch.
    """
    ref = (ref or "").strip()
    if not ref:
        return None
    joined, _frag = urldefrag(urljoin(base, ref))
    scheme = urlsplit(joined).scheme.lower()
    if scheme not in ("http", "https"):
        return None
    return joined


class CrawlerAgent(Agent):
    """Walks the authorized surface from seed URLs, breadth-first and bounded."""

    objective = "discover the reachable surface of the authorized target"
    role = Role.worker("recon")

    # Hard caps so a looping or hostile site cannot run the crawl forever.
    MAX_PAGES: ClassVar[int] = 50
    MAX_DEPTH: ClassVar[int] = 3
    MAX_URLS: ClassVar[int] = 500
    MAX_BODY_CHARS: ClassVar[int] = 2_000_000

    def run(self, ctx: AgentContext, target: str) -> dict:
        result = self.crawl(ctx, [target])
        return {
            "target": target,
            "urls": result.urls,
            "forms": [vars(f) for f in result.forms],
        }

    def crawl(
        self,
        ctx: AgentContext,
        seeds: list[str],
        *,
        max_pages: int | None = None,
        max_depth: int | None = None,
    ) -> CrawlResult:
        if ctx.http is None:
            raise ValueError("CrawlerAgent requires an HTTP client in its context")
        max_pages = self.MAX_PAGES if max_pages is None else max(0, int(max_pages))
        max_depth = self.MAX_DEPTH if max_depth is None else max(0, int(max_depth))

        queue: deque[tuple[str, int]] = deque()
        discovered: set[str] = set()  # in-scope URLs seen (enqueued or visited)
        forms: list[DiscoveredForm] = []
        form_keys: set[tuple] = set()
        skipped = 0
        errors = 0

        def consider(url: str | None, depth: int) -> None:
            """Scope-check (audited) and enqueue a URL once, within caps."""
            nonlocal skipped
            if url is None or url in discovered:
                return
            if len(discovered) >= self.MAX_URLS:
                return
            if ctx.authorize(url):  # deny-by-default scope gate, audited
                discovered.add(url)
                queue.append((url, depth))
            else:
                skipped += 1

        for seed in seeds:
            consider(_resolve(seed, seed), 0)

        ctx.audit.record("crawl_start", seeds=len(seeds), max_pages=max_pages, max_depth=max_depth)

        pages = 0
        while queue and pages < max_pages:
            url, depth = queue.popleft()
            try:
                resp = ctx.http.get(url)
            except TransportError as exc:
                errors += 1
                ctx.audit.record("crawl_error", url=url, error=str(exc))
                continue
            pages += 1
            body = resp.body or ""
            if len(body) > self.MAX_BODY_CHARS:
                body = body[: self.MAX_BODY_CHARS]
            links, raw_forms = _extract(body)

            for raw in raw_forms:
                action = _resolve(url, raw["action"] or url)
                if action is None or not ctx.authorize(action):
                    if action is not None:
                        skipped += 1
                    continue
                method = "POST" if raw["method"] == "POST" else "GET"
                fields = dict(raw["fields"])
                key = (method, action, tuple(sorted(fields)))
                if key in form_keys:
                    continue
                form_keys.add(key)
                forms.append(
                    DiscoveredForm(method=method, action=action, fields=fields, source=url)
                )

            if depth < max_depth:
                for href in links:
                    consider(_resolve(url, href), depth + 1)

        urls = sorted(discovered)
        ctx.audit.record(
            "crawl_done",
            pages=pages,
            urls=len(urls),
            forms=len(forms),
            skipped_out_of_scope=skipped,
            errors=errors,
        )
        return CrawlResult(
            seeds=list(seeds),
            urls=urls,
            forms=forms,
            pages_fetched=pages,
            skipped_out_of_scope=skipped,
            errors=errors,
        )
