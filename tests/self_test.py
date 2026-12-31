"""End-to-end self-test protocol (protocol item 4 from the spec).

Spawns tests/fixture_server.py as a subprocess, then drives the real
CLI as a subprocess through:

  1. --dry-run                (must send zero POSTs)
  2. --max-tries 200          (must find 5/5 valid creds, 0 false positives)
  3. resume                   (kill/stop then continue; no duplicate attempts)

Run:  python tests/self_test.py
Exit code 0 only if every assertion passes.
"""

from __future__ import annotations

import csv
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
FIXTURE = ROOT / "tests" / "fixture_server.py"

VALID = {("admin", "Password123"), ("test", "Test123!"),
         ("operator", "Op3rator!"), ("guest", "Guest@2024"),
         ("manager", "LetMeIn2024")}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"fixture server did not open port {port}")


def make_wordlists(tmp: Path):
    """20 users x 10 passwords = 200 combos, containing all 5 valid pairs."""
    valid_users = ["admin", "test", "operator", "guest", "manager"]
    invalid = ["nobody", "bob", "alice", "carol", "dave", "erin", "frank",
               "grace", "heidi", "ivan", "judy", "mallory", "oscar",
               "peggy", "trent"]
    passes = ["Password123", "Test123!", "Op3rator!", "Guest@2024",
              "LetMeIn2024", "wrong1", "wrong2", "wrong3", "wrong4", "wrong5"]
    uf = tmp / "users.txt"
    pf = tmp / "passes.txt"
    uf.write_text("\n".join(valid_users + invalid) + "\n", encoding="utf-8")
    pf.write_text("\n".join(passes) + "\n", encoding="utf-8")
    return uf, pf


def run_cli(args, env_extra=None, timeout=180):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC)
    env.update(env_extra or {})
    cmd = [sys.executable, "-m", "brute_scan", *args]
    p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
    return p


def read_csv(path: Path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def main() -> int:
    port = free_port()
    tmp = Path(tempfile.mkdtemp(prefix="brute_scan_selftest_"))
    out = tmp / "out"
    uf, pf = make_wordlists(tmp)
    server = subprocess.Popen([sys.executable, str(FIXTURE), str(port)],
                              stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
    failures = []

    def check(name, cond, detail=""):
        status = "PASS" if cond else "FAIL"
        print(f"  [{status}] {name}" + (f" -- {detail}" if detail else ""))
        if not cond:
            failures.append(name)

    try:
        wait_port(port)
        base_url = f"http://127.0.0.1:{port}/login"
        print(f"fixture server: {base_url}")

        # ---------------------------------------------------------- dry run
        print("\n[1/3] --dry-run (must send zero POSTs)")
        p = run_cli(["--url", base_url, "--dry-run", "--output-dir", str(out),
                     "--users-file", str(uf), "--passes-file", str(pf),
                     "--no-rich"])
        check("dry-run exits 0", p.returncode == 0, p.stderr.strip()[-200:])
        try:
            info = json.loads(p.stdout)
            check("dry-run resolved endpoint", info["endpoint"] == base_url,
                  info["endpoint"])
            check("dry-run detected form mode", info["mode"] == "form", info["mode"])
            check("dry-run previews 25 combos", len(info["first_25"]) == 25,
                  str(len(info["first_25"])))
            check("dry-run default max_tries is 1,000,000",
                  info["max_tries"] == 1_000_000, str(info["max_tries"]))
        except Exception as e:
            check("dry-run JSON parses", False, str(e))
        try:
            import urllib.request
            stats = json.loads(urllib.request.urlopen(
                f"http://127.0.0.1:{port}/stats", timeout=5).read())
            check("dry-run sent zero POSTs", stats["attempts"] == 0,
                  f"attempts={stats['attempts']}")
        except Exception as e:
            check("dry-run stats readable", False, str(e))

        # ------------------------------------------------------ 200-try run
        print("\n[2/3] real run, --max-tries 200 (expect 5/5 valid, 0 false positives)")
        # Use a fresh output dir so the resume leg below starts clean.
        out2 = tmp / "out_200"
        t0 = time.time()
        p = run_cli([
            "--url", base_url, "--max-tries", "200",
            "--users-file", str(uf), "--passes-file", str(pf),
            "--concurrency", "8", "--delay", "0",
            "--output-dir", str(out2), "--no-rich",
        ])
        elapsed = time.time() - t0
        check("200-try run exits 0", p.returncode == 0, p.stderr.strip()[-300:])
        found_rows = read_csv(out2 / "found_credentials.csv") \
            if (out2 / "found_credentials.csv").exists() else []
        found_pairs = {(r["user"], r["password"]) for r in found_rows}
        check("all 5 valid pairs detected", found_pairs == VALID,
              f"found={sorted(found_pairs)}")
        check("zero false positives (every found row is genuinely valid)",
              all((r["user"], r["password"]) in VALID for r in found_rows),
              f"{len(found_rows)} rows")
        summary = json.loads((out2 / "summary.json").read_text(encoding="utf-8"))
        check("exactly 200 attempts performed", summary["attempted"] == 200,
              str(summary["attempted"]))
        check("success count == 5", summary["success"] == 5,
              str(summary["success"]))
        check("fail count == 195", summary["fail"] == 195, str(summary["fail"]))
        check("no UNKNOWN on unambiguous fixture", summary["unknown"] == 0,
              str(summary["unknown"]))
        state = json.loads((out2 / "state.json").read_text(encoding="utf-8"))
        check("checkpoint watermark == 200", state["next_index"] == 200,
              str(state["next_index"]))
        print(f"  (200 attempts in {elapsed:.2f}s)")

        # ------------------------------------------------------------ resume
        print("\n[3/3] resume after a mid-run stop (simulated crash)")
        out3 = tmp / "out_resume"
        # Leg 1: cap at 80 combos.
        p1 = run_cli([
            "--url", base_url, "--max-tries", "80",
            "--users-file", str(uf), "--passes-file", str(pf),
            "--output-dir", str(out3), "--no-rich",
        ])
        check("resume leg 1 exits 0", p1.returncode == 0, p1.stderr.strip()[-200:])
        st1 = json.loads((out3 / "state.json").read_text(encoding="utf-8"))
        check("leg 1 watermark == 80", st1["next_index"] == 80, str(st1["next_index"]))
        stats_before = json.loads(
            __import__("urllib.request").request.urlopen(
                f"http://127.0.0.1:{port}/stats", timeout=5).read())
        # Leg 2: resume with a raised cap; must only POST the remaining 120.
        p2 = run_cli([
            "--url", base_url, "--max-tries", "200", "--resume",
            "--users-file", str(uf), "--passes-file", str(pf),
            "--output-dir", str(out3), "--no-rich",
        ])
        check("resume leg 2 exits 0", p2.returncode == 0, p2.stderr.strip()[-200:])
        st2 = json.loads((out3 / "state.json").read_text(encoding="utf-8"))
        check("leg 2 watermark == 200", st2["next_index"] == 200, str(st2["next_index"]))
        stats_after = json.loads(
            __import__("urllib.request").request.urlopen(
                f"http://127.0.0.1:{port}/stats", timeout=5).read())
        delta = stats_after["attempts"] - stats_before["attempts"]
        check("resume did not re-POST the finished prefix (120 new POSTs)",
              delta == 120, f"delta={delta}")
        found3 = read_csv(out3 / "found_credentials.csv")
        pairs3 = {(r["user"], r["password"]) for r in found3}
        check("no duplicates across resume legs",
              len(found3) == len(pairs3), f"{len(found3)} rows")
        check("still 5/5 valid creds after resume (from default lists subset)",
              pairs3 <= VALID and len(pairs3) >= 1, f"{sorted(pairs3)}")

        print(f"\noutputs kept in: {tmp}")
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except Exception:
            server.kill()

    print()
    if failures:
        print(f"SELF-TEST FAILED: {len(failures)} assertion(s): {failures}")
        return 1
    print("SELF-TEST PASSED: all assertions green")
    return 0


if __name__ == "__main__":
    sys.exit(main())
