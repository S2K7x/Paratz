"""``paratz serve``: the local, read-only web UI.

Standard library only (no framework, no build step). The server is a viewer of
the scan output directories; it never writes and never starts a scan.

Safety defaults:

- Binds to ``127.0.0.1``. Any other address must be asked for explicitly, and
  the CLI warns, because scan results describe a target's vulnerabilities.
- Checks the ``Host`` header against the bound address, so a malicious web page
  cannot read the API through DNS rebinding.
- Serves only a fixed list of static files (no path is ever joined from the
  URL), only ``GET``/``HEAD``, with a strict Content-Security-Policy and no
  third-party resources (no CDN, no web fonts: nothing leaves the machine).
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .. import __version__, onboarding
from ..hostinfo import HostProfile, OllamaStatus, detect_host, probe_ollama
from ..llm.sizing import recommend
from .runs import dashboard_summary, discover_runs

STATIC_DIR = Path(__file__).parent / "static"
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/static/app.css": ("app.css", "text/css; charset=utf-8"),
    "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/static/favicon.svg": ("favicon.svg", "image/svg+xml"),
}
RUN_ID = re.compile(r"^/api/runs/([0-9a-f]{12})$")

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
}

OLLAMA_CACHE_SECONDS = 30.0

LOOPBACK_NAMES = {"127.0.0.1", "localhost", "::1"}
WILDCARD_BINDS = {"", "0.0.0.0", "::"}


def allowed_hosts(bind_host: str, port: int, extra: list[str] | None = None) -> set[str]:
    """Host header values accepted for a server bound to ``bind_host:port``.

    Loopback names are always accepted. A specific non-loopback bind address is
    accepted as itself. For a wildcard bind (``0.0.0.0``/``::``) the machine's
    other names cannot be guessed safely, so they must be listed in ``extra``.
    """
    names = set(LOOPBACK_NAMES) | set(extra or [])
    if bind_host not in WILDCARD_BINDS:
        names.add(bind_host)
    hosts = set()
    for name in names:
        if not name:
            continue
        shown = f"[{name}]" if ":" in name else name
        hosts.add(f"{shown}:{port}".lower())
        if port == 80:
            hosts.add(shown.lower())
    return hosts


class ParatzHandler(BaseHTTPRequestHandler):
    server_version = "paratz-ui"
    sys_version = ""

    # Set by make_server().
    runs_root: Path
    project_root: Path
    hosts: set[str]
    quiet: bool = False
    _host: HostProfile | None = None
    _ollama: tuple[float, OllamaStatus] | None = None
    _lock = threading.Lock()

    # ---- machine profile (cached: hardware does not change while serving) --
    @classmethod
    def _machine(cls) -> tuple[HostProfile, OllamaStatus]:
        with cls._lock:
            if cls._host is None:
                cls._host = detect_host()
            now = time.monotonic()
            if cls._ollama is None or now - cls._ollama[0] > OLLAMA_CACHE_SECONDS:
                cls._ollama = (now, probe_ollama())
            return cls._host, cls._ollama[1]

    def _onboarding(self) -> dict:
        host, ollama = self._machine()
        rec = recommend(host, ollama)
        runs = discover_runs(self.runs_root)
        env = dict(os.environ)
        source, models = onboarding.configured_models(self.project_root, env)
        return {
            "host": host.to_dict(),
            "ollama": ollama.to_dict(),
            "recommendation": rec.to_dict(),
            "models": {"source": source, "configured": models},
            "steps": onboarding.as_dicts(onboarding.checklist(self.project_root, runs, env, rec)),
            "tips": onboarding.as_dicts(
                onboarding.tips(self.project_root, runs, host, ollama, rec, env)
            ),
            "project_root": str(self.project_root),
        }

    # ---- plumbing -------------------------------------------------------
    def _send(self, status: int, body: bytes, content_type: str, cache: bool = False) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache" if cache else "no-store")
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _error(self, status: HTTPStatus, message: str) -> None:
        self._json(status, {"error": message})

    def _host_ok(self) -> bool:
        return (self.headers.get("Host") or "").strip().lower() in self.hosts

    def log_message(self, fmt: str, *args: Any) -> None:
        if not self.quiet:
            super().log_message(fmt, *args)

    # ---- methods --------------------------------------------------------
    def do_GET(self) -> None:
        if not self._host_ok():
            self._error(HTTPStatus.MISDIRECTED_REQUEST, "unexpected Host header")
            return
        path = urlsplit(self.path).path

        if path in STATIC_FILES:
            name, content_type = STATIC_FILES[path]
            try:
                body = (STATIC_DIR / name).read_bytes()
            except OSError:
                self._error(HTTPStatus.INTERNAL_SERVER_ERROR, "UI files are missing")
                return
            self._send(HTTPStatus.OK, body, content_type, cache=True)
            return

        if path == "/api/meta":
            self._json(HTTPStatus.OK, {"version": __version__, "runs_root": str(self.runs_root)})
            return

        if path == "/api/onboarding":
            self._json(HTTPStatus.OK, self._onboarding())
            return

        if path == "/api/runs":
            runs = discover_runs(self.runs_root)
            self._json(
                HTTPStatus.OK,
                {"summary": dashboard_summary(runs), "runs": [r.to_dict() for r in runs]},
            )
            return

        match = RUN_ID.match(path)
        if match:
            for run in discover_runs(self.runs_root):
                if run.id == match.group(1):
                    self._json(HTTPStatus.OK, run.to_dict(with_findings=True))
                    return
            self._error(HTTPStatus.NOT_FOUND, "no such run")
            return

        self._error(HTTPStatus.NOT_FOUND, "not found")

    def do_HEAD(self) -> None:
        self.do_GET()

    def _read_only(self) -> None:
        self._error(HTTPStatus.METHOD_NOT_ALLOWED, "the Paratz UI is read-only")

    do_POST = do_PUT = do_PATCH = do_DELETE = _read_only


def make_server(
    runs_root: str | Path,
    host: str = "127.0.0.1",
    port: int = 8787,
    quiet: bool = False,
    extra_hosts: list[str] | None = None,
    project_root: str | Path | None = None,
) -> ThreadingHTTPServer:
    """Build (but do not start) the UI server. ``port=0`` picks a free port."""
    handler = type("BoundParatzHandler", (ParatzHandler,), {})
    handler.runs_root = Path(runs_root)
    # Where paratz.roe.json / paratz.models.json live (read for onboarding only).
    handler.project_root = Path(project_root) if project_root else Path.cwd()
    handler._lock = threading.Lock()
    handler.quiet = quiet
    server_cls = ThreadingHTTPServer
    if ":" in host:
        import socket

        server_cls = type("ParatzServerV6", (ThreadingHTTPServer,), {})
        server_cls.address_family = socket.AF_INET6
    server = server_cls((host, port), handler)
    handler.hosts = allowed_hosts(host, server.server_address[1], extra_hosts)
    return server
