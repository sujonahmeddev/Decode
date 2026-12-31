"""Local fixture server for self-testing.

Run standalone:
    python tests/fixture_server.py 8080

Or import and embed in tests:
    from fixture_server import make_server

Behaviour
---------
* 5 valid pairs return HTTP 200 + {"status": "success", "user": ...}
* Invalid pairs return HTTP 401 + {"status": "error", "message": "Invalid credentials"}
* "ambiguous" users return HTTP 200 + a generic HTML body with neither
  success nor failure signals, which must classify as UNKNOWN.
* A special "ratelimit" user returns 429 with Retry-After to exercise
  the throttling path.
"""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse

VALID_CREDENTIALS = {
    ("admin", "Password123"),
    ("test", "Test123!"),
    ("operator", "Op3rator!"),
    ("guest", "Guest@2024"),
    ("manager", "LetMeIn2024"),
}

AMBIGUOUS_USERS = {"ambiguous_user", "review_user"}

LOGIN_HTML = """<!doctype html><html><head><title>Login</title></head><body>
<form action="/login" method="post">
  <input name="username" type="text">
  <input name="password" type="password">
  <button type="submit">Sign in</button>
</form></body></html>"""

API_HTML = """<!doctype html><html><body>
<form action="/api/login" method="post">
  <input name="login_id" type="text">
  <input name="passcode" type="password">
</form>
<script>
fetch("/api/login", {method: "POST",
  body: JSON.stringify({login_id: u, passcode: p})});
</script></body></html>"""


def make_handler(state: Optional[Dict[str, int]] = None):
    """Build a request handler class with shared counters."""
    counters = state if state is not None else {"attempts": 0, "429s": 0}

    class Handler(BaseHTTPRequestHandler):
        server_version = "FixtureLogin/1.0"
        protocol_version = "HTTP/1.1"   # keep-alive: matches a real server
        # Headers and body are written as two small TCP segments. Without
        # TCP_NODELAY, Nagle + delayed-ACK stalls every keep-alive request
        # by ~5ms, throttling clients to ~180 req/s (a harness artifact).
        disable_nagle_algorithm = True

        def log_message(self, *args):  # silence test noise
            return

        def _send(self, code: int, body: bytes, ctype: str,
                  extra: Optional[Dict[str, str]] = None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = urlparse(self.path).path
            if path in ("/", "/login", "/m/home", "/home"):
                self._send(200, LOGIN_HTML.encode(), "text/html; charset=utf-8")
            elif path in ("/api", "/api/login"):
                self._send(200, API_HTML.encode(), "text/html; charset=utf-8")
            elif path == "/stats":
                self._send(200, json.dumps(counters).encode(), "application/json")
            else:
                self._send(404, b"not found", "text/plain")

        def do_POST(self):
            counters["attempts"] += 1
            path = urlparse(self.path).path
            if path not in ("/login", "/api/login"):
                self._send(404, b"not found", "text/plain")
                return
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            ctype = self.headers.get("Content-Type", "")
            if "json" in ctype:
                try:
                    data = json.loads(raw or "{}")
                except ValueError:
                    data = {}
            else:
                q = parse_qs(raw)
                data = {k: v[0] for k, v in q.items()}

            user = (data.get("username") or data.get("login_id")
                    or data.get("user") or data.get("email") or "")
            password = (data.get("password") or data.get("passcode")
                        or data.get("pass") or "")

            # Rate-limit path.
            if user == "ratelimit":
                counters["429s"] += 1
                self._send(429, json.dumps({"retry_after": 0.2}).encode(),
                           "application/json",
                           {"Retry-After": "1"})
                return

            # Ambiguous tier: HTTP 200 with a neutral body.
            if user in AMBIGUOUS_USERS:
                html = "<html><body><h1>Please wait</h1><p>Processing request...</p></body></html>"
                self._send(200, html.encode(), "text/html; charset=utf-8")
                return

            if (user, password) in VALID_CREDENTIALS:
                payload = {"status": "success", "user": user,
                           "token": "fixture-token-123"}
                self._send(200, json.dumps(payload).encode(),
                           "application/json")
            else:
                payload = {"status": "error",
                           "message": "Invalid credentials"}
                self._send(401, json.dumps(payload).encode(),
                           "application/json")

    return Handler


def make_server(port: int = 0, host: str = "127.0.0.1") -> Tuple[ThreadingHTTPServer, Dict[str, int]]:
    """Create (but don't start) a fixture server; port 0 picks a free port."""
    state = {"attempts": 0, "429s": 0}
    httpd = ThreadingHTTPServer((host, port), make_handler(state))
    return httpd, state


def start_server_in_thread(port: int = 0) -> Tuple[ThreadingHTTPServer, Dict[str, int], int]:
    httpd, state = make_server(port)
    actual_port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, state, actual_port


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    httpd, _ = make_server(port)
    print(f"fixture server on http://127.0.0.1:{port}/login")
    print("valid pairs:", sorted(VALID_CREDENTIALS))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
