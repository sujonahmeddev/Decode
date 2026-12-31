"""Full recon (`--discover`) for any login page.

Pipeline (mirrors the assessment protocol):

    1. GET the page  -> HTML + inline scripts + linked JS bundles
    2. Extract API paths matching login|api|auth from HTML and JS
    3. Detect field names from <input name=...> and JS object keys
    4. Optionally PROBE each candidate with a dummy credential pair
       (GET-safe POSTs with a disposable testprobe/testprobe123) to
       learn the response shape (JSON keys, status codes)
    5. Rank candidates by likelihood and return a structured report

The module is deliberately pure-function driven so tests can feed it
captured HTML/JS without a network.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from .discovery import discover as basic_discover

API_PATH_RE = re.compile(
    r"""["'`](/?[A-Za-z0-9_./-]*(?:login|signin|sign_in|auth|session|token)[A-Za-z0-9_./-]*)["'`]""",
    re.IGNORECASE,
)
ABS_URL_RE = re.compile(
    r"""["'`](https?://[^"'`\s]*(?:login|api|auth)[^"'`\s]*)["'`]""",
    re.IGNORECASE,
)
SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.IGNORECASE)
INLINE_SCRIPT_RE = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>",
                              re.IGNORECASE | re.DOTALL)
INPUT_NAME_RE = re.compile(r"""<input[^>]+name=["']([^"']+)["']""", re.IGNORECASE)
JS_KEY_RE = re.compile(r"""(?:[{,]\s*|\b)([A-Za-z_][A-Za-z0-9_]*)\s*:""")

USER_HINTS = ("user", "login", "email", "account", "phone", "mobile", "name", "id")
PASS_HINTS = ("pass", "pwd", "secret", "pin")
UNAMBIGUOUS_USER = ("username", "user_name", "loginname", "login_name", "loginid",
                    "login_id", "userid", "user_id", "account", "email", "phone",
                    "mobile")
UNAMBIGUOUS_PASS = ("password", "passwd", "pwd", "passcode", "userpass",
                    "loginpwd", "pass")


@dataclass
class Candidate:
    """One possible login endpoint."""

    url: str
    source: str                 # form | js | inline | absolute | guess
    score: int = 0

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class ProbeResult:
    """Response observed when POSTing a dummy credential pair."""

    url: str
    mode: str
    status: int = 0
    final_url: str = ""
    body_snippet: str = ""
    json_keys: List[str] = field(default_factory=list)
    error: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class ReconReport:
    """Everything --discover found."""

    page_url: str
    fetched: bool = False
    html_bytes: int = 0
    js_bundles: List[str] = field(default_factory=list)
    candidates: List[Candidate] = field(default_factory=list)
    endpoint: str = ""
    mode: str = "form"
    user_field: str = "username"
    pass_field: str = "password"
    field_evidence: List[str] = field(default_factory=list)
    probes: List[ProbeResult] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    error: str = ""

    def as_dict(self) -> dict:
        d = asdict(self)
        d["candidates"] = [c.as_dict() if isinstance(c, Candidate) else c
                           for c in self.candidates]
        d["probes"] = [p.as_dict() if isinstance(p, ProbeResult) else p
                       for p in self.probes]
        return d

    def to_json(self) -> str:
        return json.dumps(self.as_dict(), indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------
# Pure analysis (unit-testable without network)
# --------------------------------------------------------------------------
def _is_generic_key(key: str) -> bool:
    return key.lower() in {"id", "name", "type", "value", "key", "code", "text"}


def detect_fields(text: str) -> Tuple[str, str, List[str]]:
    """Detect (user_field, pass_field, evidence) from HTML and JS text.

    Priority: explicit <input name=...> tags first, then JS object keys
    like ``{username: ..., password: ...}``.
    """
    evidence: List[str] = []
    names = INPUT_NAME_RE.findall(text)
    user_f = ""
    pass_f = ""
    for n in names:
        low = n.lower()
        if not user_f and any(h in low for h in UNAMBIGUOUS_USER
                              if h not in ("id", "name")):
            user_f = n
            evidence.append(f"<input name={n!r}> matched username hints")
        elif not pass_f and any(h in low for h in UNAMBIGUOUS_PASS):
            pass_f = n
            evidence.append(f"<input name={n!r}> matched password hints")

    if not user_f or not pass_f:
        keys = JS_KEY_RE.findall(text)
        for k in keys:
            low = k.lower()
            if not user_f and any(h == low or low.endswith(h) for h in
                                  ("username", "user", "loginname", "email",
                                   "phone", "mobile", "account", "loginid")):
                if not _is_generic_key(k):
                    user_f = k
                    evidence.append(f"JS key {k!r} matched username hints")
            elif not pass_f and any(h in low for h in PASS_HINTS):
                pass_f = k
                evidence.append(f"JS key {k!r} matched password hints")
    return (user_f or "username", pass_f or "password", evidence)


def extract_candidates(page_url: str, html: str,
                       scripts: Dict[str, str]) -> List[Candidate]:
    """Find and rank candidate login endpoints from HTML + JS bundles."""
    base = page_url
    seen: Dict[str, Candidate] = {}

    def add(path: str, source: str, score: int) -> None:
        if not path or path.startswith(("data:", "javascript:", "mailto:", "#")):
            return
        url = urljoin(base, path)
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return
        # Only same-origin candidates are useful for a login flow.
        if parsed.netloc != urlparse(base).netloc:
            return
        if url in seen:
            seen[url].score = max(seen[url].score, score)
            if source not in seen[url].source:
                seen[url].source += f"+{source}"
            return
        seen[url] = Candidate(url=url, source=source, score=score)

    # 1. <form action="..."> with a password input nearby.
    form_m = basic_discover(page_url, html, list(scripts.values()))
    if form_m.endpoint:
        add(form_m.endpoint, "form", 90)

    # 2. API-looking paths inside inline scripts and JS bundles.
    blobs = [("inline", m) for m in INLINE_SCRIPT_RE.findall(html)]
    blobs += [(name, text) for name, text in scripts.items()]
    for name, text in blobs:
        for m in API_PATH_RE.finditer(text):
            p = m.group(1)
            low = p.lower()
            if "login" in low or "signin" in low or "sign_in" in low:
                add(p, "js" if name != "inline" else "inline", 80)
            elif "auth" in low or "session" in low or "token" in low:
                add(p, "js" if name != "inline" else "inline", 55)
        for m in ABS_URL_RE.finditer(text):
            add(m.group(1), "absolute", 70)

    # 3. Common guesses against the same origin.
    for g in ("/api/login", "/api/auth/login", "/api/v1/login", "/login",
              "/m/login", "/member/login", "/mobile/login", "/api/user/login"):
        add(g, "guess", 30)

    ranked = sorted(seen.values(), key=lambda c: (-c.score, len(c.url), c.url))
    return ranked


def classify_probe(status: int, body: str) -> Dict[str, object]:
    """Extract response shape clues from a probe response."""
    keys: List[str] = []
    try:
        data = json.loads(body)
        if isinstance(data, dict):
            keys = list(data.keys())[:20]
    except (ValueError, TypeError):
        pass
    snippet = body[:300].replace("\n", " ").strip()
    return {"json_keys": keys, "snippet": snippet, "status": status}


# --------------------------------------------------------------------------
# Network-backed recon
# --------------------------------------------------------------------------
def _get(url: str, timeout: float, proxy: str = "") -> Tuple[int, str, str]:
    """GET with redirects; returns (status, body, final_url)."""
    import urllib.request
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (Linux; Android 14; Pixel 8) "
                      "AppleWebKit/537.36 (KHTML, like Gecko) "
                      "Chrome/126.0 Mobile Safari/537.36",
        "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
    })
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(2_000_000)
        return resp.status, raw.decode("utf-8", errors="replace"), resp.geturl()


def _post_probe(url: str, mode: str, user_field: str, pass_field: str,
                timeout: float, proxy: str = "") -> ProbeResult:
    """Send one dummy credential pair and capture the response shape."""
    import urllib.error
    import urllib.request
    payload = {user_field: "testprobe", pass_field: "testprobe123"}
    if mode == "json":
        body = json.dumps(payload).encode("utf-8")
        ctype = "application/json"
    else:
        from urllib.parse import urlencode
        body = urlencode(payload).encode("utf-8")
        ctype = "application/x-www-form-urlencoded"
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "User-Agent": "Mozilla/5.0 (Linux; Android 14; Pixel 8) "
                      "AppleWebKit/537.36 (KHTML, like Gecko) "
                      "Chrome/126.0 Mobile Safari/537.36",
        "Content-Type": ctype,
        "Accept": "application/json, text/html;q=0.9,*/*;q=0.8",
        "X-Requested-With": "XMLHttpRequest",
    })
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(200_000).decode("utf-8", errors="replace")
            return ProbeResult(url=url, mode=mode, status=resp.status,
                               final_url=resp.geturl(), body_snippet=raw[:300])
    except urllib.error.HTTPError as e:
        raw = e.read(200_000).decode("utf-8", errors="replace")
        return ProbeResult(url=url, mode=mode, status=e.code,
                           final_url=str(e.geturl()), body_snippet=raw[:300])
    except Exception as e:
        return ProbeResult(url=url, mode=mode, error=f"{type(e).__name__}: {e}")


def run_recon(page_url: str, timeout: float = 10.0, proxy: str = "",
              probe: bool = False, max_candidates: int = 5) -> ReconReport:
    """Execute the full recon pipeline against any URL."""
    report = ReconReport(page_url=page_url)
    try:
        status, html, final_url = _get(page_url, timeout, proxy)
    except Exception as e:
        report.error = f"{type(e).__name__}: {e}"
        return report
    report.fetched = True
    report.html_bytes = len(html)
    report.notes.append(f"GET {page_url} -> HTTP {status} ({len(html)} bytes)")

    # Linked same-origin JS bundles (cap at 5 to stay phone-friendly).
    scripts: Dict[str, str] = {}
    host = urlparse(final_url).netloc
    for src in SCRIPT_SRC_RE.findall(html)[:8]:
        js_url = urljoin(final_url, src)
        if urlparse(js_url).netloc != host:
            continue
        report.js_bundles.append(js_url)
        if len(scripts) >= 5:
            continue
        try:
            _s, js, _f = _get(js_url, timeout, proxy)
            scripts[js_url] = js
        except Exception as e:
            report.notes.append(f"JS fetch failed {js_url}: {e}")

    candidates = extract_candidates(final_url, html, scripts)
    report.candidates = candidates[:max_candidates]

    user_f, pass_f, evidence = detect_fields(html + "\n" + "\n".join(scripts.values()))
    report.user_field = user_f
    report.pass_field = pass_f
    report.field_evidence = evidence

    if report.candidates:
        report.endpoint = report.candidates[0].url
    else:
        report.endpoint = final_url
        report.notes.append("no login endpoint candidates found; using page URL")

    blob = html + "\n" + "\n".join(scripts.values())
    report.mode = "json" if re.search(r"JSON\.stringify|application/json", blob, re.I) else "form"

    if probe:
        for c in report.candidates[:max_candidates]:
            r = _post_probe(c.url, report.mode, user_f, pass_f, timeout, proxy)
            shape = classify_probe(r.status, r.body_snippet)
            r.json_keys = shape["json_keys"]  # type: ignore[assignment]
            report.probes.append(r)
            if r.error:
                report.notes.append(f"probe {c.url}: {r.error}")
            else:
                report.notes.append(
                    f"probe {c.url}: HTTP {r.status} keys={r.json_keys}")
    return report
