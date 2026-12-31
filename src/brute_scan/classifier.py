"""3-tier response classification: SUCCESS / FAIL / UNKNOWN.

Tier 1 — JSON verdict: ``status`` / ``success`` / ``code`` fields.
Tier 2 — Body markers: known failure/success phrases (failure wins,
         so a page that merely mentions "dashboard" in nav chrome
         cannot produce a false positive).
Tier 3 — Status code + redirect: 401/403 is FAIL; a 200 that lands on
         a URL different from both the login page and the endpoint is
         SUCCESS; anything else (generic 200, 5xx, timeouts) is UNKNOWN
         and lands in ``needs_review.csv`` for a human to check.
"""

from __future__ import annotations

import json
from enum import Enum
from typing import Iterable, Optional


class Verdict(Enum):
    SUCCESS = "SUCCESS"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"


FAIL_MARKERS = (
    "invalid credentials", "invalid username", "invalid password",
    "incorrect password", "wrong password", "login failed",
    "authentication failed", "access denied", "unauthorized",
    "account not found", "user not found", "no such user",
    "bad credentials", "sign in failed", "login incorrect",
    "could not log in", "unable to log in",
)

SUCCESS_MARKERS = (
    "welcome back", "login successful", "successfully logged in",
    "authentication successful", "session created", "my account",
    "sign out", "logout",
)

_SUCCESS_WORDS = {
    "success", "successful", "ok", "true", "yes", "valid",
    "authenticated", "logged_in", "login_success", "authorized",
}
_FAIL_WORDS = {
    "error", "fail", "failed", "failure", "false", "no", "invalid",
    "denied", "unauthorized", "unauthenticated", "pending",
}


def _parse_json(body: str) -> Optional[dict]:
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _word_verdict(value) -> Optional[Verdict]:
    if value is True:
        return Verdict.SUCCESS
    if value is False:
        return Verdict.FAIL
    if isinstance(value, str):
        v = value.strip().lower()
        if v in _SUCCESS_WORDS:
            return Verdict.SUCCESS
        if v in _FAIL_WORDS:
            return Verdict.FAIL
    return None


def _json_verdict(data: dict) -> Optional[Verdict]:
    """Extract a verdict from common JSON API response shapes."""
    for key in ("status", "result", "state"):
        if key in data:
            v = _word_verdict(data[key])
            if v is not None:
                return v
    for key in ("success", "ok", "valid", "authenticated"):
        if key in data:
            v = _word_verdict(data[key])
            if v is not None:
                return v
    code = data.get("code")
    if isinstance(code, int):
        if 200 <= code < 300:
            return Verdict.SUCCESS
        if code in (401, 403):
            return Verdict.FAIL
    return None


def classify(
    status: int,
    body: str,
    final_url: Optional[str] = None,
    login_url: Optional[str] = None,
    endpoint: Optional[str] = None,
    success_markers: Iterable[str] = (),
    failure_markers: Iterable[str] = (),
) -> Verdict:
    """Classify one login attempt response into SUCCESS / FAIL / UNKNOWN."""
    text = body or ""

    # Tier 1: JSON verdict fields.
    data = _parse_json(text)
    if data is not None:
        v = _json_verdict(data)
        if v is not None:
            return v

    # Tier 2: markers (user-supplied first, then built-ins; failure wins).
    low = text.lower()
    for marker in list(failure_markers) + list(FAIL_MARKERS):
        if marker and marker.lower() in low:
            return Verdict.FAIL
    for marker in list(success_markers) + list(SUCCESS_MARKERS):
        if marker and marker.lower() in low:
            return Verdict.SUCCESS

    # Tier 3: status code + redirect-away heuristic.
    if status in (401, 403):
        return Verdict.FAIL
    if status == 200 and final_url and login_url and endpoint:
        if final_url != login_url and final_url != endpoint:
            return Verdict.SUCCESS
    return Verdict.UNKNOWN
