"""Tests for the 3-tier SUCCESS/FAIL/UNKNOWN classifier."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from brute_scan.classifier import Verdict, classify  # noqa: E402

URL = "https://example.test/login"
EP = "https://example.test/api/login"


def test_json_success_status():
    body = '{"status": "success", "token": "abc"}'
    assert classify(200, body, URL, URL, EP) is Verdict.SUCCESS


def test_json_error_status_is_fail():
    body = '{"status": "error", "message": "Invalid credentials"}'
    assert classify(401, body, URL, URL, EP) is Verdict.FAIL


def test_json_boolean_success_and_ok():
    assert classify(200, '{"success": true}', URL, URL, EP) is Verdict.SUCCESS
    assert classify(200, '{"ok": false}', URL, URL, EP) is Verdict.FAIL


def test_json_code_field():
    assert classify(200, '{"code": 200, "data": {}}', URL, URL, EP) is Verdict.SUCCESS
    assert classify(200, '{"code": 401}', URL, URL, EP) is Verdict.FAIL


def test_unrecognized_json_is_not_false_success():
    """Regression: a 200 JSON body with no verdict fields is UNKNOWN."""
    assert classify(200, '{"message": "processing"}', URL, URL, EP) is Verdict.UNKNOWN


def test_marker_failure_wins_over_success():
    body = "<html><body>Welcome back! But your password is invalid credentials</body></html>"
    assert classify(200, body, URL, URL, EP) is Verdict.FAIL


def test_success_marker():
    body = "<html><body>Welcome back, admin! <a href='/logout'>Sign out</a></body></html>"
    assert classify(200, body, URL, URL, EP) is Verdict.SUCCESS


def test_custom_markers_take_precedence():
    body = "ACME PORTAL: BAD LOGIN"
    assert classify(200, body, URL, URL, EP, failure_markers=["BAD LOGIN"]) is Verdict.FAIL
    assert classify(200, body, URL, URL, EP, success_markers=["ACME PORTAL"]) is Verdict.SUCCESS


def test_status_401_403_fail():
    assert classify(401, "nope", URL, URL, EP) is Verdict.FAIL
    assert classify(403, "nope", URL, URL, EP) is Verdict.FAIL


def test_redirect_away_from_login_is_success():
    final = "https://example.test/dashboard"
    assert classify(200, "<html>hi</html>", final, URL, EP) is Verdict.SUCCESS


def test_redirect_to_login_page_is_not_success():
    assert classify(200, "<html>hi</html>", URL, URL, EP) is Verdict.UNKNOWN


def test_generic_200_html_is_unknown():
    body = "<html><body><h1>Please wait</h1><p>Processing request...</p></body></html>"
    assert classify(200, body, URL, URL, EP) is Verdict.UNKNOWN


def test_500_is_unknown_for_review():
    assert classify(500, "server error", URL, URL, EP) is Verdict.UNKNOWN
