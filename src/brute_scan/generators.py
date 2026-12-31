"""Lazy username/password generators — v2 (hit-rate optimized).

Design goals
------------
* **Priority ordering** — the most likely credentials come FIRST, so a
  short run (or the first 2000 tries of a long one) has the highest
  possible hit rate. Ordering is declared explicitly, not incidental.
* **Zero duplicates in 1,000,000 combos** — every stream is deduplicated
  with a bounded set (cap 200k entries ≈ 15 MB), and passwords are
  deduplicated the same way. Bounded == O(1) memory for any run length.
* **Lazy, never materialized** — one ``(user, password)`` pair is held
  at a time; wordlist files are re-opened per user.

Order of the password stream (highest real-world frequency first):
  1. top-tier classics      password, 123456, password123, admin123, qwerty
  2. generic gaming words   player123, win123, lucky123, casino123, bet123,
                            bonus123 (sports/betting vertical, no brand names)
  3. regional (Bangladesh)  bangla, dhaka, bd123, cricket123
  4. base words x mutations capitalize, +year(2024/25/26), +"!", +"123",
                            leetspeak (o→0, i→1, e→3, s→5), doubling (aa,ll),
                            Word+Word, Word+Year, Word+!

Order of the username stream:
  1. role-based             admin, user, player, agent, member, vip, tester
  2. gaming-platform        player####, user####, gamer#### (small numbers first)
  3. name patterns          first.last, first_last, firstname, firstname##
  4. email patterns         @gmail.com, @yahoo.com, @outlook.com
  5. Bangladeshi phones     01XXXXXXXXX, +8801XXXXXXXXX, 8801XXXXXXXXX (last:
                            an infinite-ish tail, so it must come after the
                            finite high-probability streams)
"""

from __future__ import annotations

import itertools
from pathlib import Path
from typing import Iterator, Optional, Tuple, Union

PathLike = Union[str, Path]

# Cap for in-stream dedupe sets. 200k short strings ≈ 15 MB worst case;
# after the cap, entries stream through without further dedupe (the
# streams are constructed not to repeat structurally anyway).
_DEDUPE_CAP = 200_000

# ---------------------------------------------------------------------------
# Usernames
# ---------------------------------------------------------------------------
# Role-based accounts: the first thing any login form sees. Order matters:
# the most common deployment names first.
ROLE_NAMES = (
    "admin", "user", "player", "agent", "member", "vip", "tester",
    "administrator", "root", "superuser", "sysadmin", "webmaster",
    "manager", "operator", "support", "info", "sales", "marketing",
    "hr", "finance", "accounts", "billing", "owner", "backup", "demo",
    "guest", "test", "staff", "service", "system", "api", "developer",
    "dev", "it", "security", "auditor", "moderator", "mod",
)

# Gaming-platform handles, ordered by number-of-digits (shorter → more
# likely to exist; 1-3 digit accounts are the oldest on most platforms).
GAMING_PREFIXES = ("player", "user", "gamer")

# Names for pattern generation. Kept modest to bound the stream size.
FIRST_NAMES = (
    "mohammad", "mohammed", "ahmed", "sajid", "sujon", "hasan", "hossain",
    "rahim", "karim", "rakib", "tanvir", "shakib", "nazmul", "islam",
    "priya", "nusrat", "farhana", "sadia", "tania",
    "john", "jane", "alex", "sam", "david", "maria", "james", "sarah",
)

LAST_NAMES = (
    "ahmed", "hasan", "hossain", "rahman", "karim", "islam", "khan",
    "chowdhury", "uddin", "mia", "akter", "begum", "sarker", "das",
    "paul", "roy", "smith", "johnson", "williams", "brown", "jones",
)

EMAIL_DOMAINS = ("gmail.com", "yahoo.com", "outlook.com")

# Bangladesh mobile prefixes: 013–019. 01X + 8 digits = 11-digit local
# number; +88 / 88 prefixes give the international forms.
BD_PREFIXES = ("013", "014", "015", "016", "017", "018", "019")
BD_SAMPLE_SERIALS = (
    "12345678", "11111111", "00000000", "99999999", "76543210",
    "10000000", "20000000", "55555555", "88888888",
)


def _dedupe(stream: Iterator[str]) -> Iterator[str]:
    """Bounded-dedupe a stream; memory stays O(_DEDUPE_CAP) max."""
    seen: set = set()
    for item in stream:
        if item in seen:
            continue
        if len(seen) < _DEDUPE_CAP:
            seen.add(item)
        yield item


def iter_roles() -> Iterator[str]:
    """Role-based usernames: admin, user, player, agent, member, vip…"""
    yield from ROLE_NAMES


def iter_gaming_handles(start: int = 0, stop: int = 99_999) -> Iterator[str]:
    """Gaming-platform handles: player####, user####, gamer####.

    Number-major order — player0, user0, gamer0, player1, user1, gamer1, …
    — so all three families appear in the first few tries. A prefix-major
    order would emit 100k ``playerN`` handles before ``user0`` or
    ``gamer0`` were ever reached, which is exactly the priority inversion
    this ordering is meant to avoid.

    ``start``/``stop`` bound the range so callers can put a short
    high-probability block early and the long tail later.
    """
    for n in range(start, stop + 1):
        for prefix in GAMING_PREFIXES:
            yield f"{prefix}{n}"


def iter_names() -> Iterator[str]:
    """Name patterns: first.last, first_last, firstname, firstname##."""
    for first, last in itertools.product(FIRST_NAMES, LAST_NAMES):
        yield f"{first}.{last}"
        yield f"{first}_{last}"
        yield f"{first}{last}"
        yield f"{first}{last}1"
        yield f"{first}{last}7"
        yield f"{first}{last}123"


def iter_email_samples() -> Iterator[str]:
    """Bounded email sample block: top roles × domains (realistic logins)."""
    for role in ROLE_NAMES[:10]:
        for domain in EMAIL_DOMAINS:
            yield f"{role}@{domain}"


def iter_email_tail() -> Iterator[str]:
    """Remaining role emails + name-based emails (first.last@ / firstlast@)."""
    for role in ROLE_NAMES[10:20]:
        for domain in EMAIL_DOMAINS:
            yield f"{role}@{domain}"
    for first, last in itertools.product(FIRST_NAMES, LAST_NAMES):
        for domain in EMAIL_DOMAINS:
            yield f"{first}.{last}@{domain}"
            yield f"{first}{last}@{domain}"


def iter_emails() -> Iterator[str]:
    """All email patterns: role samples first, then name-based emails."""
    yield from iter_email_samples()
    yield from iter_email_tail()


def iter_phone_samples() -> Iterator[str]:
    """Bounded phone sample block: 01XXXXXXXXX, +8801XXXXXXXXX, 8801… forms."""
    for prefix in BD_PREFIXES:
        for serial in BD_SAMPLE_SERIALS:
            local = f"{prefix}{serial}"          # 01312345678 (11 digits)
            yield local
            yield f"+88{local}"                  # +8801312345678
            yield f"88{local}"                   # 8801312345678


def iter_phone_tail() -> Iterator[str]:
    """Sequential phone block: 01700000000..01799999999 (bounded at 100M)."""
    for n in itertools.count(0):
        if n > 99_999_999:
            break
        tail = f"{n:08d}"
        yield f"017{tail}"
        yield f"+88017{tail}"
        yield f"88017{tail}"


def iter_phones() -> Iterator[str]:
    """All Bangladeshi phone formats: samples first, sequential tail after."""
    yield from iter_phone_samples()
    yield from iter_phone_tail()


# Priority ring for usernames: the families that dominate real login
# forms — role names, low-numbered gaming handles, phone numbers and
# role emails — come first, so a short run covers all of them.
RING_USER_BLOCK = 200   # how many leading usernames form ring A


def iter_generated_usernames() -> Iterator[str]:
    """All username streams, priority-ordered and deduplicated.

    Order (high-probability families first, unbounded tails last):
      1. roles              38 entries
      2. gaming 0–9         30 handles (player0, user0, gamer0, …)
      3. phone samples      24 entries (017───────, +88017───────, …)
      4. email samples      30 entries (admin@gmail.com, …)
      5. name patterns      ~3,500  (first.last, first_last, first123…)
      6. gaming 10–999      2,970 handles
      7. phone samples rest + sequential phone tail
      8. email tail (remaining roles + name-based emails)
      9. gaming tail        player1000…player99999

    The first 122 entries cover all four high-probability families
    (roles / gaming / phone / email), so a 2000–5000 try run sees them all.
    """
    early = (
        iter_roles(),
        iter_gaming_handles(0, 9),
        itertools.islice(iter_phone_samples(), 24),
        iter_email_samples(),
        iter_names(),
        iter_gaming_handles(10, 999),
    )
    tail = (
        itertools.islice(iter_phone_samples(), 24, None),
        iter_phone_tail(),
        iter_email_tail(),
        iter_gaming_handles(1_000, 99_999),
    )
    yield from _dedupe(itertools.chain.from_iterable(
        itertools.chain(early, tail)))


def iter_lines(path: PathLike) -> Iterator[str]:
    """Yield non-empty, non-comment lines from a wordlist file, lazily."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            s = line.strip()
            if s and not s.startswith("#"):
                yield s


def iter_usernames(users_file: Optional[PathLike] = None) -> Iterator[str]:
    """Wordlist file verbatim, else the priority-ordered generated stream."""
    if users_file:
        yield from _dedupe(iter_lines(users_file))
    else:
        yield from iter_generated_usernames()


# ---------------------------------------------------------------------------
# Passwords
# ---------------------------------------------------------------------------
# Tier 1 — the classics that dominate every breach corpus, in frequency order.
TOP_TIER_PASSWORDS = (
    "password", "123456", "password123", "admin123", "qwerty",
    "12345678", "123456789", "letmein", "welcome", "admin", "abc123",
    "111111", "1234567890", "iloveyou", "000000", "monkey", "dragon",
)

# Tier 2 — generic sports/betting vertical vocabulary (no brand names,
# no site-specific words: these are common across the whole vertical).
GAMING_PASSWORDS = (
    "player123", "win123", "lucky123", "casino123", "bet123",
    "bonus123", "winwin", "lucky777", "777777", "player777",
    "vip123", "member123", "jackpot", "gamer123", "lucky2024",
)

# Tier 3 — regional (Bangladesh) vocabulary.
REGIONAL_PASSWORDS = (
    "bangla", "dhaka", "bd123", "cricket123", "bangladesh",
    "dhaka123", "bangla123", "taka123", "kolkata",
)

# Base words for the mutation engine (tier 1+2+3 merged, deduped).
PASSWORD_BASES = tuple(dict.fromkeys(
    TOP_TIER_PASSWORDS + GAMING_PASSWORDS + REGIONAL_PASSWORDS + (
        "changeme", "default", "secret", "master", "sunshine", "princess",
        "football", "pass123", "login", "cash", "winner", "player",
    )
))

MUTATION_YEARS = ("2024", "2025", "2026")
# Leetspeak map: o→0, i→1, e→3, s→5 (plus the classic a→@ for coverage).
_LEET = str.maketrans({"a": "@", "o": "0", "i": "1", "e": "3", "s": "5"})


def to_leet(word: str) -> str:
    """Map a→@, o→0, i→1, e→3, s→5 (lowercase)."""
    return word.lower().translate(_LEET)


def _double_letters(word: str) -> Iterator[str]:
    """Doubling mutations: double the first vowel/consonant pair (aa, ll).

    Yields the word with its first doubled letter run expanded, plus a
    whole-word doubling (``passpass``) which is the common keyboard
    pattern. Duplicates are filtered by the stream's dedupe.
    """
    for i in range(len(word) - 1):
        if word[i] == word[i + 1]:
            # already doubled somewhere → try doubling another letter
            continue
        yield word[: i + 1] + word[i] + word[i + 1:]
        break
    yield word + word


def mutations(base: str) -> Iterator[str]:
    """Yield mutation variants of one base password, most-likely first.

    Shapes covered (all required by the v2 spec):
      identity, Capitalize, UPPER, +"!", +"123", Word+Year (+"!"),
      Word+Word, leetspeak (o→0 i→1 e→3 s→5), letter doubling (aa, ll).
    """
    low = base.lower()
    cap = low.capitalize()
    upper = low.upper()
    leet = to_leet(low)

    yield low
    yield cap
    yield f"{low}123"
    yield f"{cap}123"
    yield f"{low}!"
    yield f"{cap}!"
    if leet != low:
        yield leet
        yield f"{leet}123"
        yield f"{leet}!"
    for year in MUTATION_YEARS:
        yield f"{low}{year}"
        yield f"{cap}{year}"
        yield f"{low}{year}!"
        yield f"{cap}{year}!"
    yield upper
    yield f"{low}1"
    yield f"{cap}1"
    yield low + low                                # Word+Word
    yield from _double_letters(low)                # aa / ll doubling
    yield f"{low}@123"
    yield f"{cap}@123"


def iter_password_bases(passes_file: Optional[PathLike] = None) -> Iterator[str]:
    """Base words: file verbatim, else the built-in tiered vocabulary."""
    if passes_file:
        yield from iter_lines(passes_file)
    else:
        yield from PASSWORD_BASES


def iter_passwords(passes_file: Optional[PathLike] = None) -> Iterator[str]:
    """Yield passwords, priority-ordered and deduplicated.

    * ``--passes-file``: entries are yielded VERBATIM (the wordlist
      overrides the generator; mutating user wordlists is wrong).
    * otherwise, in this order:
        1. exact top-tier classics   password, 123456, password123, admin123, qwerty
        2. exact gaming/betting      player123, win123, lucky123, casino123…
        3. exact regional (BD)       bangla, dhaka, bd123, cricket123
        4. every base × mutations()  capitalize, +year, +"!", +"123", leetspeak,
                                    doubling, Word+Word — deduplicated

    The exact literals come first because on a real login form they hit
    far more often than any mutation; a 2000-try run must see all of
    them before spending tries on e.g. ``Password2024!``.
    """
    if passes_file:
        yield from _dedupe(iter_lines(passes_file))
        return
    exact = (
        itertools.chain(TOP_TIER_PASSWORDS, GAMING_PASSWORDS, REGIONAL_PASSWORDS),
        itertools.chain.from_iterable(mutations(b) for b in PASSWORD_BASES),
    )
    yield from _dedupe(itertools.chain.from_iterable(exact))


# ---------------------------------------------------------------------------
# Combined stream
# ---------------------------------------------------------------------------
# Priority ring sizes for combos. Ring A passwords are the literal
# top-tier + gaming + regional block (41 entries); ring A users are the
# first 200 usernames (roles, gaming 0-9, phone samples, email samples,
# start of name patterns).
RING_PASSWORDS = 41
RING_USERS = RING_USER_BLOCK


def iter_combos(
    users_file: Optional[PathLike] = None,
    passes_file: Optional[PathLike] = None,
) -> Iterator[Tuple[str, str]]:
    """Yield the (user, password) cross product in hit-rate priority order.

    Flat cross-products waste a short run: with 1341 generated passwords
    per user, 5,000 tries only reach 3.7 usernames. So the stream is
    ordered by *priority rings* instead:

        Phase 1  ring users × ring passwords     (200 × 41 = 8,200 combos)
                 — highest-probability pairs first; a 5,000-try run
                   covers 122 leading users × all 41 top passwords.
        Phase 2  other users × ring passwords   (common passwords, next users)
        Phase 3  ring users × other passwords   (known-good users, deeper pw)
        Phase 4  other users × other passwords  (the long tail)

    Every pair is emitted exactly once (the four phases are disjoint), so
    a 1,000,000-combo stream contains zero duplicates. Only the two ring
    slices are held in memory (≤ 241 small strings).
    """
    ring_users = list(itertools.islice(iter_usernames(users_file), RING_USERS))
    ring_pw = list(itertools.islice(iter_passwords(passes_file), RING_PASSWORDS))
    ring_pw_set = set(ring_pw)

    # Phase 1 — ring × ring (user-major: one user, all top passwords, next user)
    for user in ring_users:
        for password in ring_pw:
            yield user, password

    # Phase 2 — remaining users × ring passwords
    rest_users = itertools.islice(iter_usernames(users_file), RING_USERS, None)
    for user in rest_users:
        for password in ring_pw:
            yield user, password

    # Phase 3 — ring users × remaining passwords
    for user in ring_users:
        for password in iter_passwords(passes_file):
            if password in ring_pw_set:
                continue
            yield user, password

    # Phase 4 — remaining users × remaining passwords
    for user in itertools.islice(iter_usernames(users_file), RING_USERS, None):
        for password in iter_passwords(passes_file):
            if password in ring_pw_set:
                continue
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
