# brute-scan

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![CI](https://github.com/sujonahmeddev/Decode/actions/workflows/ci.yml/badge.svg)](https://github.com/sujonahmeddev/Decode/actions/workflows/ci.yml)
[![Platform](https://img.shields.io/badge/platform-Termux%20%7C%20Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)](#platform-support)

A cross-platform async login credential testing tool with a live terminal
dashboard, 1,000,000-attempt endurance, crash-safe resume, and a 3-tier
SUCCESS / FAIL / UNKNOWN classifier.

> **Authorized use only.** Use this against systems you own or have
> explicit written permission to test. Unauthorized access attempts are
> illegal in most jurisdictions.

---

## Why

Login endpoints are where real-world breaches start, yet most assessment
tooling is either a fragile one-off script or a heavyweight framework that
won't run on a phone. `brute-scan` gives you one command that discovers the
login flow itself, streams a million attempts without loading them into RAM,
and never loses a result when the connection, the battery, or the process dies.

---

## Quickstart

```sh
git clone https://github.com/sujonahmeddev/Decode.git && cd Decode && pip install -e .
brute-scan --discover                # recon the default target (777jaya)
brute-scan --output-dir ./assessment # run with discovered defaults
```

The default `--url` is `https://www.777jaya.app/m/home` (pre-filled from
the assessment brief). Pass `--url <any page>` to point it anywhere else —
nothing is hard-coded to one site.

A run with no `--max-tries` performs **exactly 1,000,000 attempts**. Stop
at any time with Ctrl+C — the checkpoint is saved and `--resume` picks up
where it left off.

---

## Live dashboard

![dashboard](docs/dashboard.svg)

The `rich` dashboard renders over SSH, on a phone (Termux), and in any
terminal ≥ 80 columns:

```
╭─────────────────────────────── brute-scan live dashboard ────────────────────────────────╮
│   metric                          value                                                  │
│  ──────────────────────────────────────────────────────────────────────────────────────  │
│   Combos                          25,221 / 1,000,000                                     │
│   Tries/sec                       8.3                                                    │
│   ETA                             32h36m01s                                              │
│   Elapsed                         00m01s                                                 │
│   SUCCESS                         5                                                      │
│   FAIL                            25,197                                                 │
│   UNKNOWN                         17                                                     │
│   ERRORS                          2                                                      │
╰──────────────────────────────────────────────────────────────────────────────────────────╯
━━━━━━━━━━━━━━━━━━╸━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━  2.5%
```

If `rich` is not installed the tool prints plain ANSI status lines instead
and never crashes. Add `--web` to serve the same stats on
`http://127.0.0.1:8765/` (stdlib `http.server`, no extra deps).

---

## Features

* **`--discover` recon on any URL** — fetches the page, pulls same-origin
  JS bundles, extracts every `login|api|auth|session|token` path, ranks
  candidates (form > JS > absolute > guess), detects field names from
  `<input name>` and JS object keys, and with `--probe` sends ONE dummy
  credential pair per candidate to learn the response shape (status, JSON
  keys, body snippet). Output is JSON and saved as `recon.json`.
* **Generative username stream (lazy)** — roles (`admin`, `operator`, …),
  name patterns (`first.last`, `first_last`, `f.last`, `first123`),
  emails (`first.last@gmail.com`), and Bangladeshi phone formats
  (`01XXXXXXXXX`, `+8801XXXXXXXXX`, `8801XXXXXXXXX`).
* **Generative password stream (lazy)** — 24 bases × mutations:
  capitalize, UPPER, `!`, `123`, `1`, leetspeak (`p@$$w0rd`), doubling
  (`passwordpassword`), and year suffixes `2024/2025/2026` (+ `!`).
  `--passes-file` overrides the generator and is used **verbatim**.
* **3-tier classifier** — `SUCCESS` (JSON verdict / redirect-away / markers),
  `FAIL` (401/403 / failure markers / JSON error), `UNKNOWN` (ambiguous 200s
  → `needs_review.csv`). Failure markers always beat success markers, so a
  page that says "logout" in its nav bar can't produce a false positive.
* **1,000,000 by default** — never stops early unless `--stop-on-first N`
  is passed or you signal it.
* **O(1) memory** — combos come from a lazy generator, passwords stream off
  disk per user, and the checkpoint is a watermark (no digest set). A 1M
  run stays well under 150 MB.
* **Crash-safe** — results are appended and flushed to CSV/JSONL per
  attempt; `state.json` is written atomically per batch with `fsync` +
  `os.replace`.
* **Backoff + throttle** — exponential backoff with jitter on 5xx/timeouts,
  `Retry-After` honoured on 429, concurrency halved after 3 consecutive 429s.
* **Graceful signals** — SIGINT/SIGTERM finish the in-flight batch, save the
  checkpoint, write `summary.json`, print a final summary and exit 0.
* **Dual logging** — console (WARNING+) and `scanner.log` (full level).

---

## Platform support

| Platform | Install | Notes |
|----------|---------|-------|
| **Termux (Android, ARM)** | `pkg install python git && pip install -e .` | Use `--concurrency 4 --delay 0.5`; `termux-wake-lock` for long runs. `aiohttp` is optional — falls back to stdlib. |
| **Linux (Debian/Ubuntu/Alpine)** | `python3 -m venv .venv && . .venv/bin/activate && pip install -e .` | Run under `tmux`/`nohup` for 1M runs. |
| **macOS (Intel + Apple Silicon)** | `brew install python@3.12 && pip install -e .` | Universal2 wheels — no Rosetta needed. |
| **Windows 10/11** | `py -3.11 -m venv .venv && .venv\Scripts\activate && pip install -e .` | Ctrl+C saves checkpoint; `--resume` continues. |

No OS-specific paths or separators anywhere (`pathlib` throughout), UTF-8
with replacement everywhere.

---

## CONFIG reference

Every setting works as a CLI flag, an env var (`BRUTE_SCAN_<FLAG>`), or a
`config.yaml` key. Precedence: **CLI > env > yaml > default**.
Full details in [`docs/CONFIG.md`](docs/CONFIG.md).

| Flag | Env var | Default | Purpose |
|------|---------|---------|---------|
| `--url` | `BRUTE_SCAN_URL` | `https://www.777jaya.app/m/home` | Target login page |
| `--endpoint` | `BRUTE_SCAN_ENDPOINT` | auto | Exact POST URL |
| `--mode` | `BRUTE_SCAN_MODE` | `auto` | `form` \| `json` \| `auto` |
| `--user-field` / `--pass-field` | `BRUTE_SCAN_USER_FIELD` … | auto | Field names |
| `--concurrency` | `BRUTE_SCAN_CONCURRENCY` | `8` | Parallel requests (phone-friendly) |
| `--delay` | `BRUTE_SCAN_DELAY` | `0.0` | Sleep per attempt (s) |
| `--timeout` | `BRUTE_SCAN_TIMEOUT` | `10.0` | Per-request timeout (s) |
| `--max-tries` | `BRUTE_SCAN_MAX_TRIES` | `1000000` | Attempts before stop |
| `--stop-on-first` | `BRUTE_SCAN_STOP_ON_FIRST` | `0` | Stop after N successes (0 = never) |
| `--users-file` / `--passes-file` | `BRUTE_SCAN_USERS_FILE` … | built-in | Wordlists |
| `--proxy` | `BRUTE_SCAN_PROXY` | none | HTTP/SOCKS proxy |
| `--resume` | `BRUTE_SCAN_RESUME` | `false` | Continue from checkpoint |
| `--dry-run` | `BRUTE_SCAN_DRY_RUN` | `false` | Preview only, no POSTs |
| `--output-dir` | `BRUTE_SCAN_OUTPUT_DIR` | `output` | Results/logs dir |
| `--web` / `--web-port` | `BRUTE_SCAN_WEB` … | `false` / `8765` | Web dashboard |
| `--ua-rotate` | `BRUTE_SCAN_UA_ROTATE` | `true` | Rotate User-Agents |
| `--log-level` | `BRUTE_SCAN_LOG_LEVEL` | `INFO` | Log verbosity |
| `--backend` | `BRUTE_SCAN_BACKEND` | `auto` | `aiohttp` \| `stdlib` |
| `--no-rich` | `BRUTE_SCAN_NO_RICH` | `false` | Force plain ANSI UI |
| `--failure-marker` / `--success-marker` | … | none | Extra body markers |
| `--max-retries` | `BRUTE_SCAN_MAX_RETRIES` | `3` | Retries on 5xx/timeout/429 |
| `--config` | `BRUTE_SCAN_CONFIG` | `./config.yaml` | Config file path |
| `--discover` | `BRUTE_SCAN_DISCOVER` | `false` | Recon mode (any URL): endpoints + fields + JS bundles |
| `--probe` | `BRUTE_SCAN_PROBE` | `false` | With `--discover`: 1 dummy POST per candidate |

### Output files

| File | Contents |
|------|----------|
| `found_credentials.csv` | SUCCESS rows only, flushed on discovery |
| `needs_review.csv` | UNKNOWN rows + errors |
| `results.jsonl` | One JSON line per attempt |
| `state.json` | Resume watermark + counters (atomic writes) |
| `summary.json` | Final counts, rate, `stopped_early` |
| `scanner.log` | Full log file (console + file logging) |

---

## Recon (`--discover`)

```sh
brute-scan --discover --url https://www.777jaya.app/m/home          # fetch + parse
brute-scan --discover --probe --url https://www.777jaya.app/m/home  # + dummy POST per candidate
```

Returns JSON (also written to `<output-dir>/recon.json`):

```json
{
  "page_url": "https://site.example/m/home",
  "fetched": true,
  "html_bytes": 48213,
  "js_bundles": ["https://site.example/static/app.js"],
  "candidates": [
    {"url": "https://site.example/api/auth/login", "source": "form", "score": 90},
    {"url": "https://site.example/api/login", "source": "js", "score": 80}
  ],
  "endpoint": "https://site.example/api/auth/login",
  "mode": "json",
  "user_field": "loginName",
  "pass_field": "userPass",
  "field_evidence": ["<input name='loginName'> matched username hints"],
  "probes": [{"url": "...", "status": 401, "json_keys": ["status", "message"]}]
}
```

> **Target status:** the build sandbox could not reach `www.777jaya.app`
> (TLS reset) and a second egress got a geo-block page, so no endpoint
> was discovered here. See [`docs/RECON.md`](docs/RECON.md) for the raw
> evidence and run `--discover` from your own device to complete it.

## Testing

### Unit + integration tests (54 tests, no network)

```sh
python -m pytest tests -q
```

Covers lazy generators (including a **1,000,000-combo memory assertion**,
role/name/email/phone streams, mutation coverage), the 3-tier classifier,
the `--discover` recon (endpoints, fields, JS bundles, probe shape), and
the engine against a local fixture server.

### End-to-end self-test protocol

```sh
python tests/self_test.py
```

This spawns `tests/fixture_server.py` (a tiny stdlib HTTP server with
5 valid pairs, JSON success/failure responses, ambiguous 200s and a
rate-limit path) and asserts:

1. `--dry-run` resolves the endpoint/fields and sends **zero POSTs**.
2. `--max-tries 200` detects **5/5 valid creds**, **0 false positives**,
   195 FAILs, 0 UNKNOWN, watermark == 200.
3. A capped run followed by `--resume` continues from the watermark and
   does **not** re-POST the finished prefix (delta == 120).

Exit code 0 only if every assertion passes.

### Fixture server by hand

```sh
python tests/fixture_server.py 8080          # terminal 1
brute-scan --url http://127.0.0.1:8080/login --max-tries 200 --output-dir ./fixture-out  # terminal 2
```

Valid pairs: `admin/Password123`, `test/Test123!`, `operator/Op3rator!`,
`guest/Guest@2024`, `manager/LetMeIn2024`. Users `ambiguous_user` and
`review_user` return HTTP 200 with a neutral body (UNKNOWN tier).

---

## Docs

* [`docs/RECON.md`](docs/RECON.md) — target recon evidence + how to finish it on your device
* [`docs/INSTALL.md`](docs/INSTALL.md) — per-platform install
* [`docs/CONFIG.md`](docs/CONFIG.md) — every option and output file
* [`docs/EXTENDING.md`](docs/EXTENDING.md) — new sites, wordlists, rules, backends
* [`examples/`](examples/) — `basic_run.sh`, `discover_run.sh`, `proxy_run.sh`, `termux_run.sh`, `vps_run.sh`

---

## Project layout

```
Decode/
├── README.md
├── LICENSE
├── requirements.txt
├── pyproject.toml
├── legacy/
│   └── bruteforce_scanner.py   # earlier single-file tool (kept for reference)
├── src/brute_scan/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py          # typer CLI + config precedence
│   ├── engine.py       # async attempts, backoff, throttle, outputs
│   ├── generators.py   # lazy username/password generators
│   ├── discovery.py    # endpoint + field auto-detection
│   ├── recon.py        # --discover: JS bundles, candidates, probes
│   ├── classifier.py   # SUCCESS / FAIL / UNKNOWN logic
│   ├── checkpoint.py   # atomic watermark resume
│   ├── ui.py           # rich dashboard + ANSI fallback
│   └── web.py          # optional stdlib web dashboard
├── tests/
│   ├── fixture_server.py
│   ├── test_generators.py
│   ├── test_classifier.py
│   ├── test_engine.py
│   ├── test_recon.py
│   └── self_test.py
├── docs/{RECON,INSTALL,CONFIG,EXTENDING}.md
├── examples/{basic_run,discover_run,proxy_run,termux_run,vps_run}.sh
└── .github/workflows/ci.yml
```

> **Note:** `legacy/bruteforce_scanner.py` is the earlier single-file
> scanner, kept unmodified for reference. The supported tool is the
> `brute-scan` package (`pip install -e .`), which this README documents.

## License

MIT — see [LICENSE](LICENSE).
