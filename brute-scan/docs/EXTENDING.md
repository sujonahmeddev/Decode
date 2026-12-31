# Extending brute-scan

## 1. Adapt to a new site (no code edits)

1. **Dry-run to see what was discovered:**
   ```sh
   brute-scan --url https://site.example/login --dry-run
   ```
   This prints the resolved `endpoint`, `mode`, `user_field`,
   `pass_field`, and the first 25 combos. It sends no POSTs.

2. **Send a tiny 1-attempt probe** and inspect `results.jsonl` +
   `needs_review.csv`:
   ```sh
   brute-scan --url https://site.example/login --max-tries 1 --output-dir ./probe
   ```
   If the verdict looks wrong (e.g. a valid login returned FAIL or an
   invalid one returned UNKNOWN), read the response body and add a marker:
   ```sh
   brute-scan --url https://site.example/login --max-tries 1 \
     --failure-marker "Invalid email or password" \
     --success-marker "Signed in as"
   ```

3. **Pin fields explicitly** if discovery guessed wrong:
   ```sh
   brute-scan --url https://site.example/login \
     --endpoint https://site.example/api/v2/session --mode json \
     --user-field email --pass-field pass
   ```

## 2. Add a wordlist

Wordlists are plain text, one entry per line, `#` starts a comment:

```sh
brute-scan --url https://site.example/login \
  --users-file lists/users.txt --passes-file lists/top10000.txt
```

Ordering is **users outer, passwords inner**. The password file is
re-opened for each user; nothing is loaded into RAM, so an 8 MB wordlist
costs ~0 memory in the process.

To use your own list as the default, point `users_file` / `passes_file`
in `config.yaml`, or replace the built-in tuples in
`src/brute_scan/generators.py` (`DEFAULT_USERNAMES`, `DEFAULT_PASSWORDS`).

## 3. Add a new classifier rule

Tier 1 (JSON verdict fields) lives in `_json_verdict()` in
`src/brute_scan/classifier.py`:

```python
_SUCCESS_WORDS = {"success", "ok", "true", ...}
_FAIL_WORDS    = {"error", "failed", "invalid", ...}
```

Add a key to check in `_json_verdict`:

```python
for key in ("Status", "resultCode", "auth_state"):
    ...
```

Tier 2 (body markers) is configurable at runtime with
`--success-marker` / `--failure-marker`, or edit the module-level
`SUCCESS_MARKERS` / `FAIL_MARKERS` tuples. Failure markers always win
over success markers, so a page that mentions "logout" in its nav bar
cannot produce a false positive.

## 4. Add a discovery pattern

`src/brute_scan/discovery.py` holds regexes for:
* `FORM_RE` / `ACTION_RE` — `<form action="...">`
* `USER_FIELD_RE` / `PASS_FIELD_RE` — input field names
* `FETCH_URL_RE` — `fetch("...")` / `axios.post("...")` / `xhr.open("...")`
* `JSONISH_RE` — `JSON.stringify` / `application/json` (selects json mode)

Discovery is pure (`discover(base_url, html, scripts)`) and unit-testable
with copied HTML — no network needed.

## 5. Add a new HTTP backend

Implement `Backend` in `src/brute_scan/engine.py`:

```python
class MyBackend(Backend):
    async def request(self, method, url, body, ctype, headers, timeout):
        # return (status:int, body_text:str, final_url:str)
    async def close(self): ...
```

Register it in `make_backend(cfg)` next to `AiohttpBackend` and
`StdlibBackend`.

## 6. Change the checkpoint strategy

`src/brute_scan/checkpoint.py` stores a *watermark*: the number of
leading combos fully completed. The engine resumes with
`itertools.islice(iter_combos(...), skip, None)`, which is O(1) memory
and O(skip) time. If you need out-of-order resume, replace
`Checkpoint` with a digest set — but expect ~12 MB per million combos.

## 7. Tune for a slow or rate-limited target

```sh
brute-scan --url https://site.example/login \
  --concurrency 2 --delay 2.0 --timeout 30 --max-retries 5 \
  --output-dir ./slow --resume
```

The engine already halves concurrency and doubles `delay` after 3
consecutive 429s, and honours `Retry-After` when the body provides
`retry_after` / `wait`.
