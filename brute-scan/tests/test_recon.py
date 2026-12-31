"""Tests for --discover recon: field/endpoint extraction and --discover CLI."""

import json
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from brute_scan.recon import (  # noqa: E402
    Candidate, classify_probe, detect_fields, extract_candidates, run_recon,
)


HTML = """<html><body>
<form action="/api/auth/login" method="post">
  <input name="loginName" type="text">
  <input name="userPass" type="password">
</form>
<script>
  const api = "/api/v1/session";
  fetch("/api/login", {method: "POST", body: JSON.stringify({loginName: u, userPass: p})});
</script>
<script src="/static/app.js"></script>
</body></html>"""

JS = 'function doLogin(){ return post("/api/user/login", {username: user, password: pass}); }'


def test_detect_fields_from_inputs():
    u, p, ev = detect_fields(HTML)
    assert u == "loginName", u
    assert p == "userPass", p
    assert ev


def test_detect_fields_from_js_object_keys():
    js = "fetch('/x', {body: JSON.stringify({email: e, pwd: p})})"
    u, p, _ = detect_fields(js)
    assert u == "email"
    assert p == "pwd"


def test_detect_fields_defaults():
    u, p, ev = detect_fields("<html><body>hello</body></html>")
    assert (u, p) == ("username", "password")
    assert ev == []


def test_extract_candidates_ranks_form_and_js_paths():
    cands = extract_candidates("https://site.test/m/home", HTML, {"app.js": JS})
    urls = [c.url for c in cands]
    assert "https://site.test/api/auth/login" in urls
    assert "https://site.test/api/login" in urls
    assert "https://site.test/api/user/login" in urls
    # form action should be top-ranked
    assert cands[0].url == "https://site.test/api/auth/login"
    assert cands[0].source.startswith("form")


def test_extract_candidates_ignores_cross_origin():
    html = '<script>fetch("https://evil.example/api/login")</script>'
    cands = extract_candidates("https://site.test/", html, {})
    assert all(c.url.startswith("https://site.test") for c in cands)


def test_classify_probe_extracts_json_keys():
    out = classify_probe(401, '{"status":"error","message":"bad"}')
    assert out["status"] == 401
    assert out["json_keys"] == ["status", "message"]


def test_run_recon_against_local_page():
    """--discover must work on ANY URL, including a local page."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    html = HTML.encode()
    js = JS.encode()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): return
        def do_GET(self):
            body = js if self.path.endswith(".js") else html
            ctype = "application/javascript" if self.path.endswith(".js") else "text/html"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        rep = run_recon(f"http://127.0.0.1:{port}/m/home", timeout=5)
        assert rep.fetched is True
        assert rep.html_bytes == len(html)
        assert rep.endpoint == f"http://127.0.0.1:{port}/api/auth/login"
        assert rep.user_field == "loginName"
        assert rep.pass_field == "userPass"
        assert rep.mode == "json"
        assert any("/static/app.js" in b or "app.js" in b for b in rep.js_bundles)
        data = json.loads(rep.to_json())
        assert data["candidates"][0]["source"].startswith("form")
    finally:
        srv.shutdown()
        srv.server_close()


def test_cli_discover_emits_json():
    """`brute-scan --discover` prints valid JSON and writes recon.json."""
    import subprocess
    import os
    import tempfile
    root = Path(__file__).resolve().parents[1]
    tmp = Path(tempfile.mkdtemp())
    env = dict(os.environ, PYTHONPATH=str(root / "src"))
    p = subprocess.run(
        [sys.executable, "-m", "brute_scan", "--discover",
         "--url", "http://127.0.0.1:1/nope", "--timeout", "1",
         "--output-dir", str(tmp)],
        env=env, capture_output=True, text=True, timeout=60)
    assert p.returncode == 1  # fetch failed -> non-zero
    data = json.loads(p.stdout)
    assert data["fetched"] is False
    assert "Connection refused" in data["error"] or "error" in data
    assert (tmp / "recon.json").exists()
