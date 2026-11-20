#!/usr/bin/env python3
"""Minimal stand-in for DVWA's security-level behaviour, to test check_dvwa_proxy.py.

    fake_dvwa.py <port> [--pinned]

Reads the level from the FIRST `security` cookie, as PHP does. With --pinned it
behaves like DVWA behind lab/dvwa-proxy.conf: security=medium is put first in every
Cookie header and POST /security.php gets 403.
"""
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

PINNED = "--pinned" in sys.argv


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _cookies(self):
        raw = self.headers.get("Cookie", "")
        if PINNED:
            raw = "security=medium; " + raw
        out = {}
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                out.setdefault(k, v)          # PHP keeps the first duplicate
        return out

    def _send(self, code, body, extra=()):
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        if self.path.startswith("/login.php"):
            self._send(200, "<input type='hidden' name='user_token' value='abcdef0123' />",
                       [("Set-Cookie", "PHPSESSID=s1; path=/")])
        elif "/view_" in self.path or "/help/" in self.path:
            self._send(404 if PINNED else 200, "help or source")
        elif self.path.startswith("/index.php"):
            lvl = self._cookies().get("security", "impossible")
            self._send(200, f"<em>Security Level:</em> {lvl}")
        else:
            self._send(404, "no")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        self.rfile.read(n)
        if self.path.startswith("/login.php"):
            self._send(200, "logged in")
        elif self.path.startswith("/security.php"):
            if PINNED:
                self._send(403, "fixed")
            else:
                self._send(200, "ok", [("Set-Cookie", "security=low; path=/")])
        else:
            self._send(404, "no")


HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
