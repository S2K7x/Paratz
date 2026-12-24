"""``paratz serve``: the local web UI.

Standard library only (no framework, no build step). The server is a viewer of
the scan output directories, plus one write action: launching a scan
(``POST /api/scans``, see ``launch.py``). It never edits the rules of
engagement or any existing file. ``paratz serve --read-only`` turns launching
off, and it is always off unless the server is bound to loopback.

Safety defaults:

- Binds to ``127.0.0.1``. Any other address must be asked for explicitly, and
  the CLI warns, because scan results describe a target's vulnerabilities.
- Checks the ``Host`` header against the bound address, so a malicious web page
  cannot read the API through DNS rebinding.
- Serves only a fixed list of static files (no path is ever joined from the
  URL), with a strict Content-Security-Policy and no third-party resources (no
  CDN, no web fonts: nothing leaves the machine).
- A launch must come from this machine, carry the per-server secret token
  (only readable same-origin from ``/api/meta``), be a JSON body (which a
  cross-site form cannot send without a CORS preflight, never answered here),
  and carry a matching ``Origin`` when the browser sends one.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import re
import secrets
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .. import __version__, onboarding
from ..hostinfo import HostProfile, OllamaStatus, detect_host, probe_ollama
from ..llm.sizing import recommend
from .launch import LaunchError, ScanManager, plan_for, preview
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
# A launch carries every approved test id; an imported API can list thousands.
MAX_BODY_BYTES = 1024 * 1024
TOKEN_HEADER = "X-Paratz-Token"
# The only write actions: launch a scan, and stop the running one. Both carry
# the same guards (local client, token, Origin, JSON).
# Endpoints that send traffic or start/stop a scan: local client, token, Origin.
WRITE_PATHS = ("/api/scans", "/api/scans/active/stop", "/api/scan/discover")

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
    manager: ScanManager
    # A client that announces a body it never sends must not hold a thread
    # forever (socket timeout, applied by StreamRequestHandler.setup).
    timeout = 30
    token: str
    launch_enabled: bool = False
    launch_reason: str = ""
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
            meta = {
                "version": __version__,
                "runs_root": str(self.runs_root),
                "launch": {"enabled": self.launch_enabled, "reason": self.launch_reason},
            }
            if self.launch_enabled:
                # Same-origin only: no CORS headers, and the Host check stops
                # DNS rebinding, so another site cannot read this token.
                meta["token"] = self.token
            self._json(HTTPStatus.OK, meta)
            return

        if path == "/api/scan/preview":
            query = parse_qs(urlsplit(self.path).query)
            target = (query.get("target") or [""])[0]
            self._json(HTTPStatus.OK, preview(self.project_root, target or None))
            return

        if path == "/api/scan/plan":
            query = parse_qs(urlsplit(self.path).query)
            self._json(
                HTTPStatus.OK,
                plan_for(
                    self.project_root,
                    (query.get("target") or [""])[0] or None,
                    (query.get("impact") or [""])[0] or None,
                    (query.get("browser") or ["1"])[0] != "0",
                    manager=self.manager,
                ),
            )
            return

        if path == "/api/scans/active":
            self._json(HTTPStatus.OK, self.manager.status())
            return

        if path == "/api/onboarding":
            self._json(HTTPStatus.OK, self._onboarding())
            return

        if path == "/api/runs":
            runs = self._runs()
            self._json(
                HTTPStatus.OK,
                {"summary": dashboard_summary(runs), "runs": [r.to_dict() for r in runs]},
            )
            return

        match = RUN_ID.match(path)
        if match:
            for run in self._runs():
                if run.id == match.group(1):
                    self._json(HTTPStatus.OK, run.to_dict(with_findings=True))
                    return
            self._error(HTTPStatus.NOT_FOUND, "no such run")
            return

        self._error(HTTPStatus.NOT_FOUND, "not found")

    def _runs(self):
        """discover_runs, with the scan this server is running shown as running."""
        runs = discover_runs(self.runs_root)
        out_dir = self.manager.running_dir() if self.manager else None
        if out_dir is not None:
            for run in runs:
                if run.status == "interrupted" and Path(run.directory).resolve() == out_dir:
                    run.status = "running"
        return runs

    def do_HEAD(self) -> None:
        self.do_GET()

    def _read_only(self) -> None:
        self._error(HTTPStatus.METHOD_NOT_ALLOWED, "the Paratz UI is read-only")

    do_PUT = do_PATCH = do_DELETE = _read_only

    def _client_is_local(self) -> bool:
        try:
            ip = ipaddress.ip_address(self.client_address[0])
        except ValueError:
            return False
        mapped = getattr(ip, "ipv4_mapped", None)
        return ip.is_loopback or bool(mapped and mapped.is_loopback)

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is None:
            return True  # non-browser client; the token still applies
        parsed = urlsplit(origin)
        return parsed.scheme == "http" and parsed.netloc.lower() in self.hosts

    def do_POST(self) -> None:
        # Read the (bounded) body first: answering without reading it makes
        # some clients see a connection reset instead of the error.
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY_BYTES:
            self.close_connection = True
            self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request body too large")
            return
        raw = self.rfile.read(length) if length else b""

        if not self._host_ok():
            self._error(HTTPStatus.MISDIRECTED_REQUEST, "unexpected Host header")
            return
        path = urlsplit(self.path).path
        if path not in WRITE_PATHS:
            self._read_only()
            return
        if not self.launch_enabled:
            self._error(HTTPStatus.FORBIDDEN, self.launch_reason)
            return
        if not self._client_is_local():
            self._error(HTTPStatus.FORBIDDEN, "scans can only be launched from this machine")
            return
        token = self.headers.get(TOKEN_HEADER) or ""
        if not hmac.compare_digest(token.encode(), self.token.encode()) or not self._origin_ok():
            self._error(HTTPStatus.FORBIDDEN, "missing or wrong token; reload the page")
            return
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            self._error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "send JSON")
            return
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            body = None
        if not isinstance(body, dict):
            self._error(HTTPStatus.BAD_REQUEST, "the body must be a JSON object")
            return
        if path == "/api/scan/discover":
            # A read-only crawl for the plan: answers the updated plan.
            try:
                plan = self.manager.discover(body)
            except LaunchError as exc:
                self._error(HTTPStatus(exc.status), exc.message)
                return
            self._json(HTTPStatus.OK, plan)
            return
        try:
            job = self.manager.start(body) if path == "/api/scans" else self.manager.stop()
        except LaunchError as exc:
            self._error(HTTPStatus(exc.status), exc.message)
            return
        self._json(HTTPStatus.ACCEPTED, job.to_dict())


def make_server(
    runs_root: str | Path,
    host: str = "127.0.0.1",
    port: int = 8787,
    quiet: bool = False,
    extra_hosts: list[str] | None = None,
    project_root: str | Path | None = None,
    read_only: bool = False,
) -> ThreadingHTTPServer:
    """Build (but do not start) the UI server. ``port=0`` picks a free port."""
    handler = type("BoundParatzHandler", (ParatzHandler,), {})
    handler.runs_root = Path(runs_root)
    # Where paratz.roe.json / paratz.models.json live (read for onboarding only).
    handler.project_root = Path(project_root) if project_root else Path.cwd()
    handler._lock = threading.Lock()
    handler.manager = ScanManager(handler.project_root, handler.runs_root)
    handler.token = secrets.token_urlsafe(32)
    if read_only:
        handler.launch_enabled, handler.launch_reason = False, "started with --read-only"
    elif host not in LOOPBACK_NAMES:
        handler.launch_enabled = False
        handler.launch_reason = (
            "launching scans is only available when the UI listens on this machine only (127.0.0.1)"
        )
    else:
        handler.launch_enabled, handler.launch_reason = True, ""
    handler.quiet = quiet
    server_cls = ThreadingHTTPServer
    if ":" in host:
        import socket

        server_cls = type("ParatzServerV6", (ThreadingHTTPServer,), {})
        server_cls.address_family = socket.AF_INET6
    server = server_cls((host, port), handler)
    handler.hosts = allowed_hosts(host, server.server_address[1], extra_hosts)
    return server
