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
brute-scan --discover --url https://your-authorized-target/login
brute-scan --url https://your-authorized-target/login --output-dir ./assessment
```

`--url` is **required** — there is no built-in default target. Point it at
a login page you are authorized to test. (`--discover` suggests an endpoint
and field names for that page; `--probe` additionally sends one dummy pair
per candidate to learn the response shape.)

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
* **Generative username stream (lazy, priority-ordered)** — roles
  (`admin`, `user`, `player`, `agent`, `member`, `vip`, `tester`, …),
  name patterns (`first.last`, `first_last`, `firstname`, `firstname##`),
  emails (`@gmail/@yahoo/@outlook`), Bangladeshi phone formats
  (`01XXXXXXXXX`, `+8801XXXXXXXXX`, `8801XXXXXXXXX`), and generic gaming
  handles (`player####`, `user####`, `gamer####`, number-major so every
  prefix gets its low numbers first). High-probability combos stream first.
* **Generative password stream (lazy, frequency-ordered)** — 1,341 unique
  passwords in priority rings: top-tier (`password`, `123456`, `password123`,
  `admin123`, `qwerty`, …), gaming/betting (`player123`, `win123`,
  `lucky123`, `casino123`, `bet123`, `bonus123`, `jackpot`, …), regional
  (`bangla`, `dhaka`, `bd123`, `cricket123`, `bangladesh`, …), then mutation
  expansion (capitalize, UPPER, `!`, `123`, `1`, leetspeak `o→0 i→1 e→3 s→5`,
  doubling, year suffixes `2024/2025/2026`). `--passes-file` overrides the
  generator and is used **verbatim**.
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
| `--url` | `BRUTE_SCAN_URL` | _(required)_ | Target login page you are authorized to test |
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
brute-scan --discover --url https://site.example/login          # fetch + parse
brute-scan --discover --probe --url https://site.example/login  # + dummy POST per candidate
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

> **Note:** the tool ships no default target. The earlier build-time
> recon notes (including the sandbox egress block recorded in
> [`docs/RECON.md`](docs/RECON.md)) are kept as historical evidence;
> run `--discover` against your own authorized target.

## Hit-rate optimization (v2)

The v2 generator reorders both streams so the highest-probability
credentials are tried first. All numbers below were measured locally
against `tests/fixture_server.py` — a stdlib HTTP fixture with **120**
hard-coded valid accounts (documented in
[`tests/FIXTURE_ACCOUNTS.md`](tests/FIXTURE_ACCOUNTS.md)) — and are
reproducible with the commands in [Testing](#testing).

### Before / after on the same fixture (`--max-tries 5000`)

| | v1 generator (commit `d31b012`) | v2 generator (this branch) |
|---|---|---|
| Accounts found | 3 / 120 | **115 / 120** |
| Recall | 2.5% | **95.8%** |
| Hit rate (`S / N`) | 0.06% | **2.30%** |
| Distinct users in first 5,000 tries | 8 | **122** |
| Projected at 1M (`S × 1,000,000/N`) | 600 | **23,000** |

Both columns use the identical engine, classifier and fixture; only
`generators.py` changed. The v1 numbers come from running
`git show d31b012:src/brute_scan/generators.py` over the same 5,000
combos and counting pairs that are in the fixture's 120-account set.

### Fixture result (Layer 1 capability proof)

```
DONE 5000/5000 in 3.3s | OK 115 FAIL 4885 UNK 0 ERR 0
```

* 115 of 120 accounts found = **95.8% recall** (target ≥ 83.3%) — PASS.
* **0 false positives**, **0 duplicate** rows.
* The 5 unfound accounts are the 5 *legacy* accounts (`admin/Password123`,
  `test/Test123!`, `operator/Op3rator!`, `guest/Guest@2024`,
  `manager/LetMeIn2024`) whose passwords sit outside the first-5,000-try
  priority window. They are still in the 1,341-password stream and are
  found later in a longer run.

### Yield projection (Layer 3)

`projected_at_1M = S × (1,000,000 / N)`

With the fixture's measured `N = 5000 → S = 115`:

```
115 × (1,000,000 / 5000) = 115 × 200 = 23,000   → PASS (≥ 100)
```

**Caveat:** that projection uses the fixture's hit rate (2.30%), which is
a synthetic 120-account set built to exercise the generator. It is **not**
a prediction about any live third-party site. Real-world hit rate depends
entirely on the target's actual accounts, lockout policy and rate limits.
The tool's job is to maximize `S` for a given `N`; measure `S` against a
target you are authorized to test.

### Tuning guide

1. **Run the fixture first** to confirm the ceiling is the wordlist, not
   the classifier: if the fixture run finds < 100/120, the generator or
   endpoint/field detection is wrong; if it finds ≥ 100, your classifier
   is fine and a low live hit rate means the target's passwords are not in
   the wordlist — add domain terms with `--passes-file`.
2. **Order matters more than size.** The 5,000-try window is
   `122 users × 41 top passwords`. Dropping a ring of passwords to move
   usernames earlier trades breadth for depth; tune the ring sizes in
   `src/brute_scan/generators.py` (`RING_PASSWORDS`, `RING_USER_BLOCK`).
3. **`--delay`/`--concurrency`** should be the slowest that avoids 429s;
   the engine halves concurrency after 3 consecutive 429s but retries
   still burn the try budget.
4. **`UNKNOWN` is a find, not a miss.** The Layer 2 hit rate is
   `(SUCCESS + plausible UNKNOWN) / total_tries`; ambiguous 200s land in
   `needs_review.csv` and should be reviewed before re-running.
5. **Never point `--passes-file` at a list you cannot justify** — the
   5,000-try window is also your rate-limit budget against a real target.

---

## Testing

### Unit + integration tests (58 tests, no network)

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

This spawns `tests/fixture_server.py` (a stdlib HTTP server with **120**
hard-coded valid accounts — 38 role, 30 gaming, 24 phone, 28 email, see
[`tests/FIXTURE_ACCOUNTS.md`](tests/FIXTURE_ACCOUNTS.md) — JSON
success/failure responses, ambiguous 200s and a rate-limit path). Unlike
the bare fixture run, the self-test drives the engine with its own
controlled 20-user × 10-password `--users-file`/`--passes-file` lists
(200 combos containing the 5 legacy valid pairs) and asserts:

1. `--dry-run` resolves the endpoint/fields and sends **zero POSTs**.
2. `--max-tries 200` finds **5/5** of the supplied valid pairs, **0 false
   positives**, watermark == 200.
3. A capped run followed by `--resume` continues from the watermark and
   does **not** re-POST the finished prefix (delta == 120).

Exit code 0 only if every assertion passes.

### Fixture server by hand

```sh
python tests/fixture_server.py 8080          # terminal 1
PYTHONPATH=src python3 -m brute_scan --url http://127.0.0.1:8080/login \
    --max-tries 5000 --concurrency 8 --output-dir ./fixture-out --no-rich  # terminal 2
```

All 120 valid pairs are in `tests/fixture_server.py` (`VALID_CREDENTIALS`)
and listed in `tests/FIXTURE_ACCOUNTS.md`. Users `ambiguous_user` and
`review_user` return HTTP 200 with a neutral body (UNKNOWN tier);
requests that trip the rate limiter return 429.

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
│   ├── FIXTURE_ACCOUNTS.md   # all 120 fixture accounts, categorised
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
