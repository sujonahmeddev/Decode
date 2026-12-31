"""Optional tiny web dashboard on stdlib http.server (default :8765).

Serves one self-refreshing HTML page reading live stats from the same
``Stats`` object the engine updates. Runs in a daemon thread so it
never blocks shutdown.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

from .ui import Stats

_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>brute-scan dashboard</title>
<style>
body{background:#0f172a;color:#e2e8f0;font-family:ui-monospace,Menlo,monospace;
     margin:0;padding:24px}
h1{color:#38bdf8;font-size:20px;margin:0 0 18px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
.card{background:#1e293b;border-radius:12px;padding:16px}
.card .k{color:#94a3b8;font-size:12px;text-transform:uppercase}
.card .v{font-size:26px;margin-top:6px}
.ok{color:#4ade80}.fail{color:#f87171}.unk{color:#facc15}.err{color:#c084fc}
.bar{height:14px;background:#334155;border-radius:7px;overflow:hidden;margin-top:18px}
.bar>div{height:100%;background:linear-gradient(90deg,#38bdf8,#818cf8)}
</style></head><body>
<h1>brute-scan live dashboard</h1>
<div class="grid">
 <div class="card"><div class="k">Combos</div><div class="v" id="done">0</div></div>
 <div class="card"><div class="k">Tries/sec</div><div class="v" id="rate">0</div></div>
 <div class="card"><div class="k">ETA</div><div class="v" id="eta">--</div></div>
 <div class="card"><div class="k">Elapsed</div><div class="v" id="elapsed">0s</div></div>
 <div class="card"><div class="k">Success</div><div class="v ok" id="success">0</div></div>
 <div class="card"><div class="k">Fail</div><div class="v fail" id="fail">0</div></div>
 <div class="card"><div class="k">Unknown</div><div class="v unk" id="unknown">0</div></div>
 <div class="card"><div class="k">Errors</div><div class="v err" id="errors">0</div></div>
</div>
<div class="bar"><div id="bar" style="width:0%"></div></div>
<script>
function fmt(s){if(s==null)return "--";s=Math.floor(s);var h=Math.floor(s/3600),
m=Math.floor(s%3600/60),x=s%60;return h?h+"h"+String(m).padStart(2,"0")+"m"
:String(m).padStart(2,"0")+"m"+String(x).padStart(2,"0")+"s";}
async function tick(){
 try{const r=await fetch("/api/stats");const s=await r.json();
 document.getElementById("done").textContent=s.done.toLocaleString()+" / "+s.total.toLocaleString();
 document.getElementById("rate").textContent=s.rate.toFixed(1);
 document.getElementById("eta").textContent=fmt(s.eta);
 document.getElementById("elapsed").textContent=fmt(s.elapsed);
 document.getElementById("success").textContent=s.success.toLocaleString();
 document.getElementById("fail").textContent=s.fail.toLocaleString();
 document.getElementById("unknown").textContent=s.unknown.toLocaleString();
 document.getElementById("errors").textContent=s.errors.toLocaleString();
 document.getElementById("bar").style.width=(s.total?100*s.done/s.total:0)+"%";
 }catch(e){}
}
setInterval(tick,1000);tick();
</script></body></html>"""


class WebDashboard:
    """Background HTTP server exposing ``/`` and ``/api/stats``."""

    def __init__(self, stats: Stats, port: int = 8765, host: str = "0.0.0.0"):
        self.stats = stats
        self.port = port
        self.host = host
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> str:
        stats = self.stats

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # keep the terminal clean
                return

            def do_GET(self):
                if self.path.startswith("/api/stats"):
                    payload = {
                        "total": stats.total, "done": stats.done,
                        "success": stats.success, "fail": stats.fail,
                        "unknown": stats.unknown, "errors": stats.errors,
                        "rate": stats.rate, "eta": stats.eta,
                        "elapsed": stats.elapsed,
                    }
                    body = json.dumps(payload).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    body = _PAGE.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

        self._server = ThreadingHTTPServer((self.host, self.port), Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True, name="web-dashboard"
        )
        self._thread.start()
        return f"http://127.0.0.1:{self.port}/"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
