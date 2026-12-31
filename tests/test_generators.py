"""Tests for lazy generators (memory + ordering + new pattern streams)."""

import itertools
import itertools as it_mod
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from brute_scan.generators import (  # noqa: E402
    DEFAULT_PASSWORD_BASES, ROLE_NAMES, count_lines, iter_combos, iter_emails,
    iter_generated_usernames, iter_lines, iter_names, iter_passwords,
    iter_phones, iter_roles, iter_usernames, mutations, to_leet,
)


def test_iter_lines_skips_blanks_and_comments(tmp_path):
    p = tmp_path / "w.txt"
    p.write_text("alpha\n\n# comment\nbeta\r\ngamma\n", encoding="utf-8")
    assert list(iter_lines(p)) == ["alpha", "beta", "gamma"]


def test_defaults_are_non_empty():
    assert len(ROLE_NAMES) >= 20
    assert len(DEFAULT_PASSWORD_BASES) >= 20
    assert "admin" in ROLE_NAMES


def test_combos_order_users_outer_passwords_inner(tmp_path):
    u = tmp_path / "u.txt"
    p = tmp_path / "p.txt"
    u.write_text("u1\nu2\n", encoding="utf-8")
    p.write_text("p1\np2\np3\n", encoding="utf-8")
    # wordlist files are used verbatim (no mutations applied to files)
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
    assert count == 50_000  # 200 users x 250 passwords, verbatim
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
    skip = 5
    remaining = list(itertools.islice(iter_combos(u, p), skip, None))
    assert remaining == full[skip:]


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
# New username streams (role / name / email / Bangladeshi phone)
# ---------------------------------------------------------------------------
def test_role_usernames():
    roles = list(iter_roles())
    assert "admin" in roles and "operator" in roles and "support" in roles


def test_name_patterns():
    names = list(itertools.islice(iter_names(), 30))
    assert any("." in n for n in names)
    assert any("_" in n for n in names)
    assert any(n.endswith("123") for n in names)


def test_bangladeshi_phone_formats():
    phones = list(itertools.islice(iter_phones(), 60))
    # 01XXXXXXXXX (11 digits starting 01)
    assert any(len(p) == 11 and p.startswith("01") and p.isdigit() for p in phones)
    # +8801XXXXXXXXX
    assert any(p.startswith("+8801") and p[1:].isdigit() for p in phones)
    # 8801XXXXXXXXX without plus
    assert any(p.startswith("8801") and p.isdigit() for p in phones)


def test_email_patterns():
    emails = list(itertools.islice(iter_emails(), 40))
    assert any("@" in e and e.endswith("@gmail.com") for e in emails)


def test_generated_usernames_combine_all_streams():
    stream = iter_generated_usernames()
    head = list(itertools.islice(stream, 5000))
    assert "admin" in head
    assert any("@" in u for u in head) or len(head) < 5000


def test_generated_usernames_lazy_memory():
    """Streaming 20k generated usernames stays flat (bounded dedupe)."""
    tracemalloc.start()
    n = 0
    for _ in itertools.islice(iter_generated_usernames(), 20_000):
        n += 1
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert n == 20_000
    assert peak < 10 * 1024 * 1024


def test_usernames_from_file_overrides_generator(tmp_path):
    u = tmp_path / "u.txt"
    u.write_text("alice\nbob\n", encoding="utf-8")
    assert list(iter_usernames(u)) == ["alice", "bob"]


# ---------------------------------------------------------------------------
# Password mutations
# ---------------------------------------------------------------------------
def test_password_mutations_cover_required_shapes():
    m = list(mutations("password"))
    assert "password" in m              # identity
    assert "Password" in m              # capitalized
    assert "PASSWORD" in m              # upper
    assert "password!" in m             # ! suffix
    assert "password123" in m           # 123 suffix
    assert "password2024" in m          # year suffix
    assert "password2025" in m
    assert "password2026" in m
    assert "p@$$w0rd" in m              # leetspeak (lowercase mapped)
    assert "passwordpassword" in m      # doubling
    assert "password2026!" in m         # year + !


def test_leetspeak_map():
    assert to_leet("password") == "p@$$w0rd"
    assert to_leet("admin") == "@dm1n"
    assert to_leet("secret") == "$3cr3t"


def test_passwords_stream_is_lazy():
    it = iter_passwords()
    first = next(it)
    assert isinstance(first, str) and first
    # Can pull many without materializing everything
    many = list(itertools.islice(it, 500))
    assert len(many) == 500


def test_password_file_overrides_generator_verbatim(tmp_path):
    """External wordlist overrides the generator and is used as-is."""
    p = tmp_path / "p.txt"
    p.write_text("hunter\n# comment\nalpha123\n", encoding="utf-8")
    out = list(iter_passwords(p))
    assert out == ["hunter", "alpha123"]
    assert "password" not in out
