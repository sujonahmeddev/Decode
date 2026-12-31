"""Auto-discovery of login endpoint, HTTP mode and field names.

Fetches the target page (and any linked JavaScript bundles), then
looks for ``<form>`` actions/inputs and ``fetch``/``XMLHttpRequest``
call patterns to work out where credentials should be POSTed and as
which fields. Every guess can be overridden via CLI flags.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional
from urllib.parse import urljoin, urlparse

USER_FIELD_RE = re.compile(
    r"""name=["']([^"']*(?:user|login|email|account|phone|id)[^"']*)["']""",
    re.IGNORECASE,
)
PASS_FIELD_RE = re.compile(
    r"""name=["']([^"']*(?:pass|pwd|secret)[^"']*)["']""",
    re.IGNORECASE,
)
FORM_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE)
ACTION_RE = re.compile(r"""action=["']([^"']+)["']""", re.IGNORECASE)
SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.IGNORECASE)
FETCH_URL_RE = re.compile(
    r"""(?:fetch|axios\.[a-z]+|open)\s*\(\s*["']([^"']+)["']""", re.IGNORECASE
)
JSONISH_RE = re.compile(r"(?:JSON\.stringify|application/json)", re.IGNORECASE)


@dataclass
class Discovered:
    """Result of endpoint/field discovery."""

    endpoint: str
    mode: str = "form"
    user_field: str = "username"
    pass_field: str = "password"
    notes: List[str] = field(default_factory=list)


def _find_login_form(html: str) -> Optional[str]:
    """Return the action attribute of the form most likely to be login."""
    forms = list(FORM_RE.finditer(html))
    best: Optional[str] = None
    for m in forms:
        tag = m.group(0)
        window = html[m.start(): m.start() + 4000]
        if re.search(r'type=["\']password["\']|pass', window, re.I):
            act = ACTION_RE.search(tag)
            best = act.group(1) if act else ""
            break
    return best


def discover(
    base_url: str,
    html: str,
    scripts: Optional[List[str]] = None,
) -> Discovered:
    """Pure discovery over already-fetched HTML + JS (easy to unit test)."""
    notes: List[str] = []
    scripts = scripts or []

    action = _find_login_form(html)
    if action:
        notes.append(f"form action: {action!r}")
        endpoint = urljoin(base_url, action)
    else:
        endpoint = base_url
        notes.append("no login form found; defaulting to page URL")

    blob = html + "\n" + "\n".join(scripts)
    if JSONISH_RE.search(blob):
        mode = "json"
        notes.append("JSON.stringify/application/json seen -> json mode")
    else:
        mode = "form"

    um = USER_FIELD_RE.search(blob)
    pm = PASS_FIELD_RE.search(blob)
    if not pm:
        # JS objects often use bare keys: { username: ..., password: ... }
        pm = re.search(r"""["']?(pass(?:word)?|pwd)["']?\s*:""", blob, re.I)
        if pm:
            pm = re.match(r"['\"]?([A-Za-z0-9_]+)", pm.group(0))
    user_field = um.group(1) if um else "username"
    pass_field = pm.group(1) if pm else "password"
    notes.append(f"fields: {user_field}/{pass_field}")

    if not action:
        # Prefer an explicit API URL found in scripts over the page URL.
        for s in scripts:
            fm = FETCH_URL_RE.search(s)
            if fm and ("login" in fm.group(1).lower() or "auth" in fm.group(1).lower()):
                endpoint = urljoin(base_url, fm.group(1))
                notes.append(f"script fetch URL: {fm.group(1)!r}")
                break

    return Discovered(endpoint, mode, user_field, pass_field, notes)


def _fetch(url: str, timeout: float = 10.0, proxy: str = "") -> str:
    """Synchronous GET used by discovery; any error raises."""
    import urllib.request
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (compatible; brute-scan/1.0)",
        "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
    })
    with opener.open(req, timeout=timeout) as resp:
        return resp.read(2_000_000).decode("utf-8", errors="replace")


async def discover_remote(url: str, timeout: float = 10.0,
                          proxy: str = "") -> Discovered:
    """Fetch the page (and same-origin JS) in a thread, then run discovery."""
    import asyncio
    from urllib.parse import urlparse

    html = await asyncio.to_thread(_fetch, url, timeout, proxy)
    scripts: List[str] = []
    base_host = urlparse(url).netloc
    for src in SCRIPT_SRC_RE.findall(html)[:3]:  # cap to keep RAM/IO tiny
        js_url = urljoin(url, src)
        if urlparse(js_url).netloc != base_host:
            continue
        try:
            scripts.append(await asyncio.to_thread(_fetch, js_url, timeout, proxy))
        except Exception:
            continue
    return discover(url, html, scripts)


def normalize_endpoint(base: str, endpoint: str) -> str:
    """Resolve an endpoint against the base URL and validate the scheme."""
    url = urljoin(base, endpoint) if endpoint else base
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"invalid endpoint: {url!r}")
    return url
