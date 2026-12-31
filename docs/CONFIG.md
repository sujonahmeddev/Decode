# Configuration Reference

Every setting can be supplied three ways, in this precedence order
(highest wins):

1. **CLI flag** — `--max-tries 500`
2. **Environment variable** — `BRUTE_SCAN_MAX_TRIES=500`
3. **`config.yaml`** — `max_tries: 500`
4. **Built-in default**

Env vars are the flag name uppercased with dashes replaced by
underscores, prefixed with `BRUTE_SCAN_`:

| Flag | Env var | `config.yaml` key |
|------|---------|-------------------|
| `--url` | `BRUTE_SCAN_URL` | `url` |
| `--max-tries` | `BRUTE_SCAN_MAX_TRIES` | `max_tries` |
| `--stop-on-first` | `BRUTE_SCAN_STOP_ON_FIRST` | `stop_on_first` |
| `--concurrency` | `BRUTE_SCAN_CONCURRENCY` | `concurrency` |

## Full option table

| Flag | Default | Type | Meaning |
|------|---------|------|---------|
| `--url` | _(required)_ | str | Target login page URL. No built-in default — pass a page you are authorized to test (or set `BRUTE_SCAN_URL` / `url:` in `config.yaml`). |
| `--endpoint` | auto | str | Exact POST URL. Auto-discovered from the page's `<form action>` or JS `fetch()` calls when omitted. |
| `--mode` | `auto` | `form`\|`json`\|`auto` | Payload encoding. `auto` picks `json` when the page's JS mentions `JSON.stringify`/`application/json`, else `form`. |
| `--user-field` | auto | str | Username field name (e.g. `username`, `login_id`, `email`). |
| `--pass-field` | auto | str | Password field name (e.g. `password`, `passcode`). |
| `--concurrency` | `8` | int | Parallel in-flight requests (phone-friendly). Auto-halves after 3 consecutive HTTP 429s. |
| `--delay` | `0.0` | float | Seconds to sleep before each attempt, per worker. |
| `--timeout` | `10.0` | float | Per-request timeout in seconds. |
| `--max-tries` | `1000000` | int | Attempts to run before stopping. The 1,000,000 rule. |
| `--stop-on-first` | `0` | int | Stop after N SUCCESSes. `0` means never stop early (default). |
| `--users-file` | built-in | path | Username wordlist (one per line, `#` comments allowed). |
| `--passes-file` | built-in | path | Password wordlist. Re-opened per user so RAM stays flat. |
| `--proxy` | *(none)* | URL | HTTP/SOCKS proxy, e.g. `http://127.0.0.1:8080`. |
| `--resume` / `--no-resume` | `False` | bool | Continue from the checkpoint watermark in `state.json`. |
| `--dry-run` / `--no-dry-run` | `False` | bool | Print resolved endpoint/fields + first 25 combos; send no requests. |
| `--output-dir` | `output` | path | Where CSV/JSONL/state/log files are written. |
| `--web` / `--no-web` | `False` | bool | Serve the live web dashboard. |
| `--web-port` | `8765` | int | Web dashboard port. |
| `--ua-rotate` / `--no-ua-rotate` | `True` | bool | Rotate 5 mobile/desktop User-Agents per attempt. |
| `--log-level` | `INFO` | str | `DEBUG`\|`INFO`\|`WARNING`\|`ERROR`. File log always gets this level. |
| `--backend` | `auto` | `auto`\|`aiohttp`\|`stdlib` | HTTP engine. `auto` uses aiohttp if importable else stdlib. |
| `--no-rich` / `--rich` | `False` | bool | Force the plain ANSI reporter. |
| `--failure-marker` | *(none)* | str | Extra body substring meaning FAIL (tier 2). |
| `--success-marker` | *(none)* | str | Extra body substring meaning SUCCESS (tier 2). |
| `--max-retries` | `3` | int | Retries per attempt on 5xx / timeout / 429. |
| `--config` | ./config.yaml | path | Explicit config file path. |
| `--discover` | `false` | bool | Recon mode on any URL: fetch page + JS, list login endpoint candidates, detect fields, emit JSON (+ `recon.json`). Sends no credential payloads. |
| `--probe` | `false` | bool | With `--discover`: POST one disposable `testprobe/testprobe123` pair to each candidate and record status/JSON keys/body snippet. |

## Example `config.yaml`

```yaml
# Only flat key: value pairs are supported (stdlib parser).
url: https://target.example/login
mode: auto
concurrency: 8
delay: 0.25
timeout: 15
max_tries: 1000000
stop_on_first: 0
output_dir: ./assessment
log_level: INFO
ua_rotate: true
```

Flags still override this file, and env vars override it too. For example:

```sh
BRUTE_SCAN_CONCURRENCY=4 brute-scan --max-tries 500
```
overrides yaml's `concurrency` (env) and `max_tries` (CLI).

## Output files

| File | Contents |
|------|----------|
| `found_credentials.csv` | `timestamp,user,password,verdict,status,final_url,note` — SUCCESS rows only, flushed as discovered. |
| `needs_review.csv` | UNKNOWN rows + errors (ambiguous 200s, rate-limited, timeouts). |
| `results.jsonl` | One compact JSON object per attempt (`i,u,p,v,s,e`), appended and flushed immediately. |
| `state.json` | Checkpoint: watermark `next_index`, counters, metadata. Written atomically every batch. |
| `summary.json` | Final counts + rate + `stopped_early` at exit. |
| `scanner.log` | Full log (same content as console, at the chosen `--log-level`). |
| `recon.json` | Written by `--discover`: the full recon report. |

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Completed, or stopped gracefully via Ctrl+C / SIGTERM (checkpoint saved). |
| `2` | Invalid arguments (missing `--url`, bad mode, missing wordlist file). |
