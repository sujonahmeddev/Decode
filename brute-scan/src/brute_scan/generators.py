"""Lazy username/password generators.

The combo space is NEVER materialized: ``iter_combos`` yields one
(user, password) pair at a time, re-reading the password wordlist from
disk for each user. A 1,000,000-combo run therefore uses a few KB of
RAM regardless of wordlist size.

Username streams (all lazy):
  * role-based       admin, administrator, webmaster, ...
  * name patterns    first.last, first_last, f.last, first123, ...
  * email patterns   first.last@domain, role@domain, ...
  * phone patterns   Bangladesh 01XXXXXXXXX and +8801XXXXXXXXX
  * wordlist file    --users-file overrides everything

Password stream (lazy) = base words x mutation pipeline:
  identity, Capitalized, upper, "!" suffix, "123"/"2024"/"2025"/"2026"
  suffixes, leetspeak (a->@, o->0, s->$, i->1, e->3), doubling, and
  year+"!" combinations.
"""

from __future__ import annotations

import itertools
from pathlib import Path
from typing import Iterator, Optional, Tuple, Union

PathLike = Union[str, Path]

# ---------------------------------------------------------------------------
# Built-in username sources
# ---------------------------------------------------------------------------
ROLE_NAMES = (
    "admin", "administrator", "root", "superuser", "sysadmin", "webmaster",
    "manager", "operator", "support", "info", "sales", "marketing", "hr",
    "finance", "accounts", "billing", "owner", "backup", "demo", "guest",
    "test", "user", "user1", "user2", "user3", "staff", "agent", "service",
    "system", "api", "developer", "dev", "it", "security", "auditor",
)

FIRST_NAMES = (
    "mohammad", "mohammed", "ahmed", "sajid", "sujon", "hasan", "hossain",
    "rahim", "karim", "rakib", "tanvir", "shakib", "nazmul", "islam", "jaya",
    "priya", "nusrat", "farhana", "sadia", "tania", "john", "jane", "alex",
    "sam", "david", "maria", "james", "sarah", "michael", "emma",
)

LAST_NAMES = (
    "ahmed", "hasan", "hossain", "rahman", "karim", "islam", "khan", "chowdhury",
    "uddin", "mia", "akter", "begum", "sarker", "das", "paul", "roy", "smith",
    "johnson", "williams", "brown", "jones", "garcia", "miller", "davis",
)

EMAIL_DOMAINS = ("gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "mail.com")

# Bangladesh mobile prefixes: 013-019 (e.g. 01712345678, +8801712345678).
BD_PREFIXES = ("013", "014", "015", "016", "017", "018", "019")
BD_SAMPLE_SERIALS = (
    "12345678", "11111111", "00000000", "99999999", "76543210",
    "10000000", "20000000", "55555555", "88888888", "12345678",
)

# Small built-in password bases; override with --passes-file.
DEFAULT_PASSWORD_BASES = (
    "password", "admin", "welcome", "letmein", "qwerty", "changeme",
    "default", "monkey", "dragon", "football", "iloveyou", "abc123",
    "pass123", "login", "secret", "master", "sunshine", "princess",
    "jaya", "777jaya", "member", "player", "bonus", "cash",
)

MUTATION_YEARS = ("2024", "2025", "2026")

# ---------------------------------------------------------------------------
# Wordlist helpers
# ---------------------------------------------------------------------------
def iter_lines(path: PathLike) -> Iterator[str]:
    """Yield non-empty, non-comment lines from a wordlist file, lazily.

    Reads with UTF-8 (errors replaced) so any platform's wordlist works.
    """
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            s = line.strip()
            if s and not s.startswith("#"):
                yield s


# ---------------------------------------------------------------------------
# Username generators (each is an infinite-ish/lazy iterator)
# ---------------------------------------------------------------------------
def iter_roles() -> Iterator[str]:
    """Role-based usernames: admin, operator, support, ..."""
    yield from ROLE_NAMES


def iter_names() -> Iterator[str]:
    """Name-pattern usernames: first.last, first_last, f.last, first123, ..."""
    for first, last in itertools.product(FIRST_NAMES, LAST_NAMES):
        yield f"{first}.{last}"
        yield f"{first}_{last}"
        yield f"{first}{last}"
        yield f"{first[0]}.{last}"
        yield f"{first}{last}123"
        yield f"{first}_{last}1"


def iter_emails() -> Iterator[str]:
    """Email-pattern usernames: first.last@domain, role@domain, ..."""
    for role in ROLE_NAMES:
        for domain in EMAIL_DOMAINS[:2]:
            yield f"{role}@{domain}"
    for first, last in itertools.product(FIRST_NAMES[:12], LAST_NAMES[:12]):
        for domain in EMAIL_DOMAINS:
            yield f"{first}.{last}@{domain}"
            yield f"{first}{last}@{domain}"


def iter_phones() -> Iterator[str]:
    """Bangladeshi phone usernames: 01XXXXXXXXX and +8801XXXXXXXXX."""
    for prefix in BD_PREFIXES:
        for serial in BD_SAMPLE_SERIALS:
            local = f"{prefix}{serial}"
            yield local                      # 0171234567
            yield f"+88{local}"               # +880171234567
            yield f"88{local}"               # 880171234567
    # Sequential block: 01700000000 .. 01799999999 (lazy, no RAM cost).
    for n in itertools.count(0):
        if n > 99_999_999:
            break
        tail = f"{n:08d}"
        yield f"017{tail}"
        yield f"+88017{tail}"


_DEDUPE_CAP = 50_000  # bounded so a 1M-combo run stays O(1) in memory


def iter_generated_usernames() -> Iterator[str]:
    """All built-in username patterns stitched together, lazily.

    Yields roles, then names, then phones, then emails. Deduplication
    uses a *bounded* set (50k entries max, ~4 MB) so long runs stay
    flat; after the cap, entries pass through without dedupe.
    """
    seen: set = set()
    for stream in (iter_roles(), iter_names(), iter_emails(), iter_phones()):
        for u in stream:
            if u in seen:
                continue
            if len(seen) < _DEDUPE_CAP:
                seen.add(u)
            yield u


def iter_usernames(users_file: Optional[PathLike] = None) -> Iterator[str]:
    """Yield usernames from a file, or the built-in lazy generator."""
    if users_file:
        yield from iter_lines(users_file)
    else:
        yield from iter_generated_usernames()


# ---------------------------------------------------------------------------
# Password generators
# ---------------------------------------------------------------------------
_LEET_MAP = str.maketrans({"a": "@", "o": "0", "s": "$", "i": "1", "e": "3"})


def to_leet(word: str) -> str:
    """Map a->@, o->0, s->$, i->1, e->3 (lowercase only)."""
    return word.lower().translate(_LEET_MAP)


def mutations(base: str) -> Iterator[str]:
    """Yield mutation variants of one base password, in rough priority order.

    Includes: identity, Capitalized, UPPER, "!" suffix, "123" suffix,
    year suffixes (2024/2025/2026), leetspeak, doubling, and
    year+"!" combinations.
    """
    low = base.lower()
    cap = low.capitalize()
    leet = to_leet(low)

    yield low
    yield cap
    yield low.upper()
    yield f"{low}!"
    yield f"{cap}!"
    yield f"{low}123"
    yield f"{cap}123"
    yield f"{low}1"
    yield f"{cap}1"
    if leet != low:
        yield leet
        yield f"{leet}!"
        yield f"{leet}123"
    yield low + low          # doubling: passwordpassword
    yield cap + cap
    for year in MUTATION_YEARS:
        yield f"{low}{year}"
        yield f"{cap}{year}"
        yield f"{low}{year}!"
        yield f"{cap}{year}!"
    yield f"{low}#1"
    yield f"{cap}@123"


def iter_password_bases(passes_file: Optional[PathLike] = None) -> Iterator[str]:
    """Base words from a file, or the built-in defaults."""
    if passes_file:
        yield from iter_lines(passes_file)
    else:
        yield from DEFAULT_PASSWORD_BASES


def iter_passwords(passes_file: Optional[PathLike] = None) -> Iterator[str]:
    """Yield passwords lazily.

    * With ``--passes-file``: entries are yielded VERBATIM — the wordlist
      overrides the generator (mutating a 10M-entry list would be wrong).
    * Without a file: built-in bases expanded through ``mutations()``.
    """
    if passes_file:
        yield from iter_lines(passes_file)
        return
    for base in DEFAULT_PASSWORD_BASES:
        yield from mutations(base)


# ---------------------------------------------------------------------------
# Combined stream
# ---------------------------------------------------------------------------
def iter_combos(
    users_file: Optional[PathLike] = None,
    passes_file: Optional[PathLike] = None,
) -> Iterator[Tuple[str, str]]:
    """Yield the (user, password) cross product, one pair at a time.

    Users are the outer loop, passwords the inner loop. For file-based
    passwords the file is re-opened per user, so memory stays O(1).
    """
    for user in iter_usernames(users_file):
        for password in iter_passwords(passes_file):
            yield user, password


def count_lines(path: PathLike) -> int:
    """Count non-empty, non-comment lines without loading them into RAM."""
    n = 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            s = line.strip()
            if s and not s.startswith("#"):
                n += 1
    return n
