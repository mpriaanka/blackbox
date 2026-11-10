"""Tiny read-only web UI for the expo: lists and serves generated reports.

Hardened on purpose: binds to 127.0.0.1 by default, serves only *.html/*.json/
*.txt files that live directly inside the reports directory (no traversal, no
directory listing of anything else), GET/HEAD only, and sends restrictive
security headers."""
from __future__ import annotations

import json
import re
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_NAME = re.compile(r"^incident-[0-9]{8}-[0-9]{6}(-[a-z]{2,8})?\.(html|json|txt)$")
_TYPES = {"html": "text/html; charset=utf-8", "json": "application/json", "txt": "text/plain; charset=utf-8"}


def make_handler(root: Path):
    root = root.resolve()

    class H(BaseHTTPRequestHandler):
        server_version = "BlackBox"
        sys_version = ""

        def _send(self, code, body: bytes, ctype: str, csp: str = "default-src 'none'; style-src 'unsafe-inline'"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", csp)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                rows = []
                for p in sorted(root.glob("incident-*.json"), reverse=True)[:200]:
                    if not _NAME.match(p.name):
                        continue
                    try:
                        inc = json.loads(p.read_text(encoding="utf-8"))
                        head = inc.get("headline", "")
                    except (OSError, ValueError):
                        continue
                    rows.append(f'<li><a href="/{escape(p.stem)}.html">{escape(p.stem)}</a> '
                                f'<span>{escape(head)}</span></li>')
                page = ("<!doctype html><meta charset=utf-8><title>BlackBox reports</title>"
                        "<style>body{font:15px system-ui;max-width:900px;margin:30px auto;padding:0 16px}"
                        "li{margin:8px 0}span{color:#667;display:block;font-size:13px}</style>"
                        f"<h1>BlackBox incident reports</h1><ul>{''.join(rows) or '<li>none yet</li>'}</ul>")
                return self._send(200, page.encode(), _TYPES["html"])
            name = path.lstrip("/")
            if not _NAME.match(name):
                return self._send(404, b"not found", "text/plain")
            f = (root / name).resolve()
            if f.parent != root or not f.is_file():
                return self._send(404, b"not found", "text/plain")
            self._send(200, f.read_bytes(), _TYPES[name.rsplit(".", 1)[1]])

        def do_POST(self):
            self._send(405, b"method not allowed", "text/plain")
        do_PUT = do_DELETE = do_PATCH = do_POST

        def log_message(self, fmt, *args):
            pass

    return H


def serve(reports: str, host: str = "127.0.0.1", port: int = 8470) -> None:
    root = Path(reports)
    root.mkdir(parents=True, exist_ok=True)
    srv = ThreadingHTTPServer((host, port), make_handler(root))
    print(f"[blackbox] reports at http://{host}:{port}/  (Ctrl-C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
