"""Tests for the v2 lazy generators (priority order, dedupe, mutations)."""

import itertools
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from brute_scan.generators import (  # noqa: E402
    GAMING_PASSWORDS, PASSWORD_BASES, REGIONAL_PASSWORDS, ROLE_NAMES,
    TOP_TIER_PASSWORDS, count_lines, iter_combos, iter_emails,
    iter_gaming_handles, iter_generated_usernames, iter_lines, iter_names,
    iter_passwords, iter_phones, iter_roles, iter_usernames, mutations,
    to_leet,
)


def test_iter_lines_skips_blanks_and_comments(tmp_path):
    p = tmp_path / "w.txt"
    p.write_text("alpha\n\n# comment\nbeta\r\ngamma\n", encoding="utf-8")
    assert list(iter_lines(p)) == ["alpha", "beta", "gamma"]


def test_defaults_are_non_empty_and_role_list_matches_spec():
    assert len(ROLE_NAMES) >= 20
    assert len(PASSWORD_BASES) >= 40
    for role in ("admin", "user", "player", "agent", "member", "vip", "tester"):
        assert role in ROLE_NAMES


def test_combos_order_users_outer_passwords_inner(tmp_path):
    u = tmp_path / "u.txt"
    p = tmp_path / "p.txt"
    u.write_text("u1\nu2\n", encoding="utf-8")
    p.write_text("p1\np2\np3\n", encoding="utf-8")
    combos = list(iter_combos(u, p))
    assert combos == [("u1", "p1"), ("u1", "p2"), ("u1", "p3"),
                      ("u2", "p1"), ("u2", "p2"), ("u2", "p3")]


def test_combos_is_lazy_not_materialized(tmp_path):
    """50k combos must stream in O(1) memory."""
    u = tmp_path / "u.txt"
    p = tmp_path / "p.txt"
    u.write_text("\n".join(f"user{i}" for i in range(200)) + "\n", encoding="utf-8")
    p.write_text("\n".join(f"pass{i}" for i in range(250)) + "\n", encoding="utf-8")

    tracemalloc.start()
    it = iter_combos(u, p)
    first = next(it)
    count = 1
    for _ in it:
        count += 1
    current = tracemalloc.get_traced_memory()[0]
    tracemalloc.stop()

    assert first == ("user0", "pass0")
    assert count == 50_000
    assert current < 2_000_000, f"memory grew to {current} bytes"


def test_count_lines(tmp_path):
    p = tmp_path / "w.txt"
    p.write_text("a\n\n# c\nb\n", encoding="utf-8")
    assert count_lines(p) == 2


def test_islice_skips_prefix_for_resume(tmp_path):
    u = tmp_path / "u.txt"
    p = tmp_path / "p.txt"
    u.write_text("u1\nu2\n", encoding="utf-8")
    p.write_text("p1\np2\n", encoding="utf-8")
    full = list(iter_combos(u, p))
    remaining = list(itertools.islice(iter_combos(u, p), 3, None))
    assert remaining == full[3:]


def test_one_million_combos_stream_without_blowing_memory(tmp_path):
    """The 1M rule: iterating 1,000,000 combos stays far under 150MB."""
    u = tmp_path / "u.txt"
    p = tmp_path / "p.txt"
    u.write_text("\n".join(f"u{i}" for i in range(1000)) + "\n", encoding="utf-8")
    p.write_text("\n".join(f"p{i}" for i in range(1000)) + "\n", encoding="utf-8")

    tracemalloc.start()
    n = 0
    for _ in itertools.islice(iter_combos(u, p), 1_000_000):
        n += 1
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()

    assert n == 1_000_000
    assert peak < 20 * 1024 * 1024, f"peak {peak} bytes exceeds 20MB"


# ---------------------------------------------------------------------------
# Username streams (roles, gaming, names, emails, Bangladeshi phones)
# ---------------------------------------------------------------------------
def test_role_usernames():
    roles = list(iter_roles())
    assert roles[0] == "admin"
    for role in ("user", "player", "agent", "member", "vip", "tester"):
        assert role in roles


def test_gaming_handles_count_up_from_zero():
    handles = list(itertools.islice(iter_gaming_handles(), 12))
    # number-major order: player0, user0, gamer0, player1, user1, gamer1, ...
    assert handles[:6] == ["player0", "user0", "gamer0",
                           "player1", "user1", "gamer1"]


def test_name_patterns():
    names = list(itertools.islice(iter_names(), 30))
    assert any("." in n for n in names)
    assert any("_" in n for n in names)
    assert any(n.endswith("123") for n in names)


def test_bangladeshi_phone_formats():
    phones = list(itertools.islice(iter_phones(), 60))
    # 11-digit local: 01XXXXXXXXX
    assert any(len(p) == 11 and p.startswith("01") and p.isdigit() for p in phones)
    # +8801XXXXXXXXX
    assert any(p.startswith("+8801") and p[1:].isdigit() for p in phones)
    # 8801XXXXXXXXX
    assert any(p.startswith("8801") and p.isdigit() and not p.startswith("+") for p in phones)


def test_email_patterns():
    emails = list(itertools.islice(iter_emails(), 200))
    assert any(e.endswith("@gmail.com") for e in emails)
    assert any(e.endswith("@yahoo.com") for e in emails)
    assert any(e.endswith("@outlook.com") for e in emails)


def test_generated_usernames_priority_order_and_zero_dupes():
    """Roles → gaming → names → emails, with no duplicate ever emitted."""
    stream = list(itertools.islice(iter_generated_usernames(), 20_000))
    assert len(stream) == len(set(stream)), "username stream has duplicates"
    assert stream[0] == "admin"
    # gaming handles must appear before any email
    gamer_idx = stream.index("gamer0")
    assert gamer_idx == 40  # 38 roles, then player0, user0, gamer0
    first_email = next(i for i, u in enumerate(stream) if "@" in u)
    assert gamer_idx < first_email


def test_generated_usernames_lazy_memory():
    tracemalloc.start()
    n = sum(1 for _ in itertools.islice(iter_generated_usernames(), 20_000))
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert n == 20_000
    assert peak < 10 * 1024 * 1024


def test_usernames_from_file_overrides_generator(tmp_path):
    u = tmp_path / "u.txt"
    u.write_text("alice\nbob\nalice\n", encoding="utf-8")
    assert list(iter_usernames(u)) == ["alice", "bob"]


# ---------------------------------------------------------------------------
# Password stream: priority tiers, dedupe, mutations
# ---------------------------------------------------------------------------
def test_top_tier_literals_come_first_in_frequency_order():
    pw = list(itertools.islice(iter_passwords(), 30))
    for expected in ("password", "123456", "password123", "admin123", "qwerty"):
        assert expected in pw[:10], f"{expected!r} not in first 10: {pw[:10]}"
    # gaming and regional literals follow the classics, still early
    for expected in ("player123", "win123", "lucky123", "casino123",
                     "bet123", "bonus123"):
        assert expected in pw[:30], f"{expected!r} missing from tier 2"
    pw80 = list(itertools.islice(iter_passwords(), 80))
    for expected in ("bangla", "dhaka", "bd123", "cricket123"):
        assert expected in pw80, f"{expected!r} missing from regional tier"


def test_password_stream_has_zero_duplicates():
    pw = list(itertools.islice(iter_passwords(), 5000))
    assert len(pw) == len(set(pw)), "password stream contains duplicates"


def test_password_mutations_cover_required_shapes():
    m = list(mutations("password"))
    assert "password" in m              # identity
    assert "Password" in m              # capitalize
    assert "PASSWORD" in m              # upper
    assert "password!" in m             # ! suffix
    assert "password123" in m           # 123 suffix
    assert "password2024" in m          # year suffix
    assert "password2025" in m
    assert "password2026" in m
    assert "password2026!" in m         # Word+Year+!
    assert "p@55w0rd" in m              # leetspeak o→0 i→1 e→3 s→5
    assert "passwordpassword" in m      # Word+Word doubling


def test_leetspeak_map():
    # spec: o→0, i→1, e→3, s→5 (plus a→@ for the classic p@ssw0rd shape)
    assert to_leet("password") == "p@55w0rd"
    assert to_leet("admin") == "@dm1n"
    assert to_leet("secret") == "53cr3t"


def test_password_file_overrides_generator_verbatim(tmp_path):
    """External wordlist overrides the generator and is used as-is."""
    p = tmp_path / "p.txt"
    p.write_text("hunter\n# comment\nalpha123\nhunter\n", encoding="utf-8")
    out = list(iter_passwords(p))
    assert out == ["hunter", "alpha123"]
    assert "password" not in out


def test_priority_order_constants():
    assert TOP_TIER_PASSWORDS[:5] == ("password", "123456", "password123",
                                      "admin123", "qwerty")
    assert GAMING_PASSWORDS[:6] == ("player123", "win123", "lucky123",
                                    "casino123", "bet123", "bonus123")
    assert REGIONAL_PASSWORDS[:4] == ("bangla", "dhaka", "bd123", "cricket123")
