"""Serve the vulnerable fixture on 127.0.0.1, for CI's end-to-end run of the action.

    python tests/fixtures/serve.py 8099

It is vulnerable on purpose and binds to loopback only.
"""

from __future__ import annotations

import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fixtures.vulnerable_app import make_app


class Handler(BaseHTTPRequestHandler):
    app = staticmethod(make_app())

    def do_GET(self) -> None:
        parts = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
        status, body = self.app("GET", parts.path, query, dict(self.headers), {})
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *_args) -> None:
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
