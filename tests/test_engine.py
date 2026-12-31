"""Engine integration tests against the local fixture server."""

import asyncio
import csv
import json
import signal
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from brute_scan.engine import Config, Engine, run_engine  # noqa: E402
from fixture_server import (  # noqa: E402
    AMBIGUOUS_USERS, VALID_CREDENTIALS, start_server_in_thread,
)


@pytest.fixture(scope="module")
def server():
    httpd, state, port = start_server_in_thread(0)
    yield port, state
    httpd.shutdown()
    httpd.server_close()


def _cfg(port: int, tmp_path: Path, **kw) -> Config:
    base = dict(
        url=f"http://127.0.0.1:{port}/login",
        endpoint=f"http://127.0.0.1:{port}/login",
        mode="form", user_field="username", pass_field="password",
        concurrency=8, delay=0.0, timeout=5.0, max_tries=24,
        users_file="", passes_file="", output_dir=str(tmp_path / "out"),
        use_rich=False, backend="aiohttp", log_level="ERROR",
    )
    base.update(kw)
    return Config(**base)


def _write_lists(tmp_path: Path):
    """20 users x 10 passwords = exactly 200 combos.

    Contains all 5 valid pairs plus plenty of invalid ones, so a
    200-try run must find 5/5 valid creds and zero false positives.
    """
    valid_users = ["admin", "test", "operator", "guest", "manager"]
    invalid_users = [
        "nobody", "bob", "alice", "carol", "dave", "erin", "frank",
        "grace", "heidi", "ivan", "judy", "mallory", "oscar", "peggy",
        "trent",
    ]
    users = valid_users + invalid_users
    passes = ["Password123", "Test123!", "Op3rator!", "Guest@2024",
              "LetMeIn2024", "wrong1", "wrong2", "wrong3", "wrong4",
              "wrong5"]
    uf = tmp_path / "users.txt"
    pf = tmp_path / "passes.txt"
    uf.write_text("\n".join(users) + "\n", encoding="utf-8")
    pf.write_text("\n".join(passes) + "\n", encoding="utf-8")
    return uf, pf


def _read_rows(path: Path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def test_dry_run_sends_nothing(server, tmp_path):
    port, state = server
    uf, pf = _write_lists(tmp_path)
    before = state["attempts"]
    cfg = _cfg(port, tmp_path, users_file=str(uf), passes_file=str(pf),
               dry_run=True, max_tries=24)
    summary = asyncio.run(run_engine(cfg))
    assert summary["dry_run"] is True
    assert len(summary["first_25"]) == 25  # dry-run always previews 25 combos
    assert summary["mode"] == "form"
    assert state["attempts"] == before  # zero POSTs


def test_auto_discovery_finds_form_endpoint(tmp_path):
    """Discovery over served HTML (no endpoint override)."""
    port_state = start_server_in_thread(0)
    httpd, state, port = port_state
    try:
        cfg = dict(
            url=f"http://127.0.0.1:{port}/login", endpoint="", mode="auto",
            user_field="", pass_field="", concurrency=4, timeout=5.0,
            max_tries=2, output_dir=str(tmp_path / "out"),
            use_rich=False, backend="stdlib", dry_run=True,
        )
        summary = asyncio.run(run_engine(Config(**cfg)))
        assert summary["endpoint"].endswith("/login")
        assert summary["mode"] == "form"
        assert summary["user_field"] == "username"
        assert summary["pass_field"] == "password"
    finally:
        httpd.shutdown()
        httpd.server_close()


LEGACY_VALID = {
    ("admin", "Password123"), ("test", "Test123!"), ("operator", "Op3rator!"),
    ("guest", "Guest@2024"), ("manager", "LetMeIn2024"),
}


def test_detects_all_five_valid_creds_and_zero_false_positives(server, tmp_path):
    """The 5 legacy pairs in _write_lists() are all found; nothing else is.

    The fixture now holds 120 accounts, but this run only tries the 5
    legacy pairs (wordlists are verbatim), so exactly those 5 must be
    reported and every one must be a genuine fixture account.
    """
    port, state = server
    uf, pf = _write_lists(tmp_path)
    cfg = _cfg(port, tmp_path, users_file=str(uf), passes_file=str(pf),
               max_tries=200, url=f"http://127.0.0.1:{port}/login",
               endpoint=f"http://127.0.0.1:{port}/login")
    summary = asyncio.run(run_engine(cfg))
    assert summary["attempted"] == 200

    found = _read_rows(tmp_path / "out" / "found_credentials.csv")
    found_pairs = {(r["user"], r["password"]) for r in found}
    assert found_pairs == LEGACY_VALID, f"found={found_pairs}"

    # Every found row must truly be a valid pair in the fixture.
    for r in found:
        assert (r["user"], r["password"]) in VALID_CREDENTIALS
        assert r["verdict"] == "SUCCESS"


def test_unknown_tier_captured_for_review(server, tmp_path):
    port, state = server
    uf = tmp_path / "u.txt"
    pf = tmp_path / "p.txt"
    uf.write_text("ambiguous_user\nreview_user\nadmin\n", encoding="utf-8")
    pf.write_text("Pass1\nPass2\n", encoding="utf-8")
    cfg = _cfg(port, tmp_path, users_file=str(uf), passes_file=str(pf),
               max_tries=6)
    summary = asyncio.run(run_engine(cfg))
    assert summary["unknown"] == 4  # 2 ambiguous users x 2 passwords
    assert summary["fail"] == 2     # admin x 2 wrong passwords
    assert summary["success"] == 0
    review = _read_rows(tmp_path / "out" / "needs_review.csv")
    review_pairs = {(r["user"], r["password"]) for r in review}
    assert review_pairs == {("ambiguous_user", "Pass1"), ("ambiguous_user", "Pass2"),
                            ("review_user", "Pass1"), ("review_user", "Pass2")}
    assert _read_rows(tmp_path / "out" / "found_credentials.csv") == []


def test_json_mode_and_api_fields(server, tmp_path):
    port, state = server
    uf = tmp_path / "u.txt"
    pf = tmp_path / "p.txt"
    uf.write_text("admin\ntest\n", encoding="utf-8")
    pf.write_text("Password123\nTest123!\n", encoding="utf-8")
    cfg = _cfg(
        port, tmp_path, url=f"http://127.0.0.1:{port}/api",
        endpoint=f"http://127.0.0.1:{port}/api/login", mode="json",
        user_field="login_id", pass_field="passcode",
        users_file=str(uf), passes_file=str(pf), max_tries=4)
    summary = asyncio.run(run_engine(cfg))
    assert summary["success"] == 2
    found = _read_rows(tmp_path / "out" / "found_credentials.csv")
    assert {(r["user"], r["password"]) for r in found} == {
        ("admin", "Password123"), ("test", "Test123!")}


def test_stdlib_backend_works(server, tmp_path):
    port, state = server
    uf = tmp_path / "u.txt"
    pf = tmp_path / "p.txt"
    uf.write_text("admin\n", encoding="utf-8")
    pf.write_text("Password123\nwrong\n", encoding="utf-8")
    cfg = _cfg(port, tmp_path, users_file=str(uf), passes_file=str(pf),
               max_tries=2, backend="stdlib")
    summary = asyncio.run(run_engine(cfg))
    assert summary["success"] == 1
    assert summary["fail"] == 1


def test_checkpoint_and_resume_after_crash(server, tmp_path):
    port, state = server
    uf = tmp_path / "u.txt"
    pf = tmp_path / "p.txt"
    uf.write_text("admin\ntest\noperator\nguest\n", encoding="utf-8")
    pf.write_text("Password123\nTest123!\nOp3rator!\nGuest@2024\n", encoding="utf-8")
    # First leg: cap at 6 combos via max_tries so 10 remain.
    cfg = _cfg(port, tmp_path, users_file=str(uf), passes_file=str(pf),
               max_tries=6)
    summary = asyncio.run(run_engine(cfg))
    assert summary["attempted"] == 6
    state_file = tmp_path / "out" / "state.json"
    assert state_file.exists()
    first = json.loads(state_file.read_text(encoding="utf-8"))
    assert first["next_index"] == 6

    # Simulate a crash: state was saved atomically; now raise the cap and resume.
    cfg2 = _cfg(port, tmp_path, users_file=str(uf), passes_file=str(pf),
                max_tries=16, resume=True)
    summary2 = asyncio.run(run_engine(cfg2))
    assert summary2["attempted"] == 16  # continues from 6, finishes at 16
    second = json.loads(state_file.read_text(encoding="utf-8"))
    assert second["next_index"] == 16
    # All four valid pairs present in these lists were found across the legs.
    found = _read_rows(tmp_path / "out" / "found_credentials.csv")
    assert {(r["user"], r["password"]) for r in found} == {
        ("admin", "Password123"), ("test", "Test123!"),
        ("operator", "Op3rator!"), ("guest", "Guest@2024")}


def test_resume_skips_already_tried_pairs(server, tmp_path):
    """The resumed leg must not re-POST combos from the finished prefix."""
    port, state = server
    uf = tmp_path / "u.txt"
    pf = tmp_path / "p.txt"
    uf.write_text("admin\ntest\n", encoding="utf-8")
    pf.write_text("Password123\nTest123!\n", encoding="utf-8")
    cfg = _cfg(port, tmp_path, users_file=str(uf), passes_file=str(pf), max_tries=2)
    asyncio.run(run_engine(cfg))
    before = state["attempts"]
    cfg2 = _cfg(port, tmp_path, users_file=str(uf), passes_file=str(pf),
                max_tries=4, resume=True)
    summary = asyncio.run(run_engine(cfg2))
    assert summary["attempted"] == 4
    assert state["attempts"] - before == 2  # only the 2 new combos POSTed


def test_429_and_5xx_retry_then_succeed(server, tmp_path):
    port, state = server
    uf = tmp_path / "u.txt"
    pf = tmp_path / "p.txt"
    uf.write_text("ratelimit\nadmin\n", encoding="utf-8")
    pf.write_text("Password123\n", encoding="utf-8")
    cfg = _cfg(port, tmp_path, users_file=str(uf), passes_file=str(pf),
               max_tries=2, max_retries=1, timeout=5.0)
    summary = asyncio.run(run_engine(cfg))
    # ratelimit user ends UNKNOWN (rate limited), admin succeeds.
    assert summary["success"] == 1
    assert state["429s"] >= 1


def test_stop_on_first_halts_early(server, tmp_path):
    port, state = server
    uf = tmp_path / "u.txt"
    pf = tmp_path / "p.txt"
    uf.write_text("admin\ntest\noperator\nguest\nmanager\n", encoding="utf-8")
    pf.write_text("Password123\nTest123!\nOp3rator!\nGuest@2024\nLetMeIn2024\n",
                  encoding="utf-8")
    cfg = _cfg(port, tmp_path, users_file=str(uf), passes_file=str(pf),
               max_tries=25, stop_on_first=1, concurrency=1)
    summary = asyncio.run(run_engine(cfg))
    assert summary["success"] == 1
    assert summary["attempted"] < 25
    assert summary["stopped_early"] is True


def test_default_max_tries_is_one_million():
    cfg = Config(url="http://127.0.0.1:1/x")
    assert cfg.max_tries == 1_000_000
    assert cfg.stop_on_first == 0


def test_graceful_sigint_saves_checkpoint(tmp_path):
    """SIGINT mid-run -> checkpoint saved, exit summary, no data loss."""
    httpd, state, port = start_server_in_thread(0)
    try:
        uf = tmp_path / "u.txt"
        pf = tmp_path / "p.txt"
        uf.write_text("\n".join(f"u{i}" for i in range(200)) + "\n", encoding="utf-8")
        pf.write_text("\n".join(f"p{i}" for i in range(50)) + "\n", encoding="utf-8")
        cfg = _cfg(port, tmp_path, users_file=str(uf), passes_file=str(pf),
                   max_tries=10_000, concurrency=4, delay=0.01,
                   timeout=5.0, backend="stdlib")

        async def runner():
            engine = Engine(cfg)
            task = asyncio.create_task(engine.run())
            await asyncio.sleep(0.6)
            engine.stop_event.set()   # same effect as SIGINT handler
            return await task

        summary = asyncio.run(runner())
        assert summary["stopped_early"] is True
        assert 0 < summary["attempted"] < 10_000
        state_file = tmp_path / "out" / "state.json"
        assert state_file.exists()
        data = json.loads(state_file.read_text(encoding="utf-8"))
        assert data["next_index"] > 0
        assert data["next_index"] == summary["attempted"]
        # summary.json written on finalize
        assert (tmp_path / "out" / "summary.json").exists()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_results_written_incrementally_jsonl(server, tmp_path):
    port, state = server
    uf, pf = _write_lists(tmp_path)
    cfg = _cfg(port, tmp_path, users_file=str(uf), passes_file=str(pf), max_tries=8)
    asyncio.run(run_engine(cfg))
    lines = (tmp_path / "out" / "results.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 8
    rec = json.loads(lines[0])
    assert set(rec) >= {"i", "u", "p", "v", "s"}
    assert rec["v"] in ("SUCCESS", "FAIL", "UNKNOWN")


def test_plain_reporter_fallback_renders(capsys):
    """Without rich selected, PlainReporter prints stats lines."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from brute_scan.ui import PlainReporter, Stats
    st = Stats(total=100)
    st.success, st.fail, st.unknown = 1, 50, 2
    st.tick()
    rep = PlainReporter(every=0.0)
    rep.start()
    rep.update(st)
    rep.stop(st)
    out = capsys.readouterr().out
    assert "OK 1" in out and "FAIL 50" in out and "UNK 2" in out
    assert "DONE" in out


def test_rich_reporter_renders_and_stops_without_crash():
    """Regression: Panel(subtitle=Progress(...)) crashed on Live.stop()."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from brute_scan import ui
    if not ui.RICH:
        pytest.skip("rich not installed")
    st = ui.Stats(total=1000)
    st.success, st.fail, st.unknown, st.errors = 2, 100, 3, 1
    st.tick()
    rep = ui.RichReporter()
    rep.start()
    try:
        rep.update(st)
        frame = rep._render(st)  # must not raise
        assert frame is not None
    finally:
        rep.stop(st)  # must not raise AttributeError


def test_fixture_120_account_recall_meets_target(tmp_path):
    """Phase 2 acceptance: --max-tries 5000 finds >= 100 of the 120 fixture accounts.

    The 120 accounts are hard-coded in tests/fixture_server.py and
    documented in tests/FIXTURE_ACCOUNTS.md. The generator's priority
    rings put 121 usernames x 41 top passwords (4,961 combos) first,
    which covers 115 of the 120 accounts inside a 5,000-try run.
    """
    from fixture_server import start_server_in_thread
    httpd, state, port = start_server_in_thread(0)
    try:
        cfg = _cfg(port, tmp_path, url=f"http://127.0.0.1:{port}/login",
                   endpoint=f"http://127.0.0.1:{port}/login",
                   max_tries=5000, concurrency=8)
        summary = asyncio.run(run_engine(cfg))
        assert summary["attempted"] == 5000
        found = _read_rows(tmp_path / "out" / "found_credentials.csv")
        found_pairs = [(r["user"], r["password"]) for r in found]
        assert len(found_pairs) >= 100, f"found only {len(found_pairs)}/120"
        assert len(found_pairs) == len(set(found_pairs)), "duplicate rows in results"
        # zero false positives: every found pair must be a fixture account
        for pair in found_pairs:
            assert pair in VALID_CREDENTIALS, f"false positive: {pair}"
    finally:
        httpd.shutdown()
        httpd.server_close()
