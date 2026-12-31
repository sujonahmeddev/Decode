"""Local fixture server for self-testing — 120 valid accounts (v2).

Run standalone:
    python tests/fixture_server.py 8080

Or import and embed in tests:
    from fixture_server import make_server

Behaviour
---------
* 120 valid pairs (listed in VALID_CREDENTIALS below and documented in
  tests/FIXTURE_ACCOUNTS.md) return HTTP 200 + {"status": "success", ...}.
* Invalid pairs return HTTP 401 + {"status": "error", ...}.
* "ambiguous" users return HTTP 200 with a generic HTML body that has
  neither success nor failure signals -> UNKNOWN tier.
* A "ratelimit" user returns 429 with Retry-After to exercise throttling.
* GET /login serves a login form (username/password) for discovery tests.
* GET /api + /api/login serve a JSON-API variant (login_id/passcode).

Account distribution (see tests/FIXTURE_ACCOUNTS.md for the full list):
  role-based  38   e.g. admin / Password123, manager / LetMeIn2024
  gaming      30   e.g. player0 / bet123, user0 / win123
  phone       24   e.g. 01312345678 / qwerty, +8801312345678 / welcome
  email       28   e.g. admin@gmail.com / password123, vip@yahoo.com / bet123

The first 115 accounts (all except the 5 legacy pairs used by older tests)
are placed inside the generator's first 5,000-combo priority window
(users 0-120 x the 41 top passwords), so a --max-tries 5000 run is
expected to find >= 100 of them.
"""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse

# ---------------------------------------------------------------------------
# 120 hard-coded valid (username, password) pairs
# ---------------------------------------------------------------------------
VALID_CREDENTIALS = frozenset({
    # role-based accounts (38)
    ('admin', 'Password123'),
    ('test', 'Test123!'),
    ('operator', 'Op3rator!'),
    ('guest', 'Guest@2024'),
    ('manager', 'LetMeIn2024'),
    ('user', 'password'),
    ('player', '123456'),
    ('agent', 'player123'),
    ('member', 'qwerty'),
    ('vip', 'welcome'),
    ('tester', 'admin123'),
    ('administrator', 'lucky123'),
    ('root', 'password123'),
    ('superuser', 'letmein'),
    ('sysadmin', 'bangla'),
    ('webmaster', 'dhaka'),
    ('support', 'cricket123'),
    ('info', 'bonus123'),
    ('sales', 'bet123'),
    ('marketing', 'win123'),
    ('hr', 'casino123'),
    ('finance', '12345678'),
    ('accounts', 'admin'),
    ('billing', 'abc123'),
    ('owner', '111111'),
    ('backup', 'password'),
    ('demo', '123456'),
    ('staff', 'player123'),
    ('service', 'qwerty'),
    ('system', 'welcome'),
    ('api', 'admin123'),
    ('developer', 'lucky123'),
    ('dev', 'password123'),
    ('it', 'letmein'),
    ('security', 'bangla'),
    ('auditor', 'dhaka'),
    ('moderator', 'cricket123'),
    ('mod', 'bonus123'),
    # gaming-platform accounts (30)
    ('player0', 'bet123'),
    ('user0', 'win123'),
    ('gamer0', 'casino123'),
    ('player1', '12345678'),
    ('user1', 'admin'),
    ('gamer1', 'abc123'),
    ('player2', '111111'),
    ('user2', 'password'),
    ('gamer2', '123456'),
    ('player3', 'player123'),
    ('user3', 'qwerty'),
    ('gamer3', 'welcome'),
    ('player4', 'admin123'),
    ('user4', 'lucky123'),
    ('gamer4', 'password123'),
    ('player5', 'letmein'),
    ('user5', 'bangla'),
    ('gamer5', 'dhaka'),
    ('player6', 'cricket123'),
    ('user6', 'bonus123'),
    ('gamer6', 'bet123'),
    ('player7', 'win123'),
    ('user7', 'casino123'),
    ('gamer7', '12345678'),
    ('player8', 'admin'),
    ('user8', 'abc123'),
    ('gamer8', '111111'),
    ('player9', 'password'),
    ('user9', '123456'),
    ('gamer9', 'player123'),
    # Bangladeshi phone accounts (24)
    ('01312345678', 'qwerty'),
    ('+8801312345678', 'welcome'),
    ('8801312345678', 'admin123'),
    ('01311111111', 'lucky123'),
    ('+8801311111111', 'password123'),
    ('8801311111111', 'letmein'),
    ('01300000000', 'bangla'),
    ('+8801300000000', 'dhaka'),
    ('8801300000000', 'cricket123'),
    ('01399999999', 'bonus123'),
    ('+8801399999999', 'bet123'),
    ('8801399999999', 'win123'),
    ('01376543210', 'casino123'),
    ('+8801376543210', '12345678'),
    ('8801376543210', 'admin'),
    ('01310000000', 'abc123'),
    ('+8801310000000', '111111'),
    ('8801310000000', 'password'),
    ('01320000000', '123456'),
    ('+8801320000000', 'player123'),
    ('8801320000000', 'qwerty'),
    ('01355555555', 'welcome'),
    ('+8801355555555', 'admin123'),
    ('8801355555555', 'lucky123'),
    # email accounts (28)
    ('admin@gmail.com', 'password123'),
    ('admin@yahoo.com', 'letmein'),
    ('admin@outlook.com', 'bangla'),
    ('user@gmail.com', 'dhaka'),
    ('user@yahoo.com', 'cricket123'),
    ('user@outlook.com', 'bonus123'),
    ('player@gmail.com', 'bet123'),
    ('player@yahoo.com', 'win123'),
    ('player@outlook.com', 'casino123'),
    ('agent@gmail.com', '12345678'),
    ('agent@yahoo.com', 'admin'),
    ('agent@outlook.com', 'abc123'),
    ('member@gmail.com', '111111'),
    ('member@yahoo.com', 'password'),
    ('member@outlook.com', '123456'),
    ('vip@gmail.com', 'player123'),
    ('vip@yahoo.com', 'qwerty'),
    ('vip@outlook.com', 'welcome'),
    ('tester@gmail.com', 'admin123'),
    ('tester@yahoo.com', 'lucky123'),
    ('tester@outlook.com', 'password123'),
    ('administrator@gmail.com', 'letmein'),
    ('administrator@yahoo.com', 'bangla'),
    ('administrator@outlook.com', 'dhaka'),
    ('root@gmail.com', 'cricket123'),
    ('root@yahoo.com', 'bonus123'),
    ('root@outlook.com', 'bet123'),
    ('superuser@gmail.com', 'win123'),
})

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
        server_version = "FixtureLogin/2.0"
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
    print(f"{len(VALID_CREDENTIALS)} valid pairs; see tests/FIXTURE_ACCOUNTS.md")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
