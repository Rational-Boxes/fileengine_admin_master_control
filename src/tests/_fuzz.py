# Copyright (C) 2026 James Hickman
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Seeded, bounded random inputs for the fuzz suites. No dependencies.

    FUZZ_ITERATIONS   cases per target (default 200)
    FUZZ_SEED         PRNG seed (default 20261230)

Every failure message carries the seed and the case index, so
`FUZZ_SEED=<seed> pytest src/tests/test_fuzz.py -k <target>` reproduces it.

The generators deliberately mix OUT-OF-RANGE values into ordinary ones: empty and
100k-character strings, NUL bytes, lone surrogates, path traversal (plain and
percent-encoded), unicode homoglyphs, huge and negative integers, NaN/Infinity,
wrong types and deeply nested JSON.
"""
from __future__ import annotations

import math
import os
import random

DEFAULT_SEED = 20261230


def iterations(default: int = 200) -> int:
    try:
        n = int(os.environ.get("FUZZ_ITERATIONS", default))
    except ValueError:
        n = default
    return max(1, n)


def seed() -> int:
    try:
        return int(os.environ.get("FUZZ_SEED", DEFAULT_SEED))
    except ValueError:
        return DEFAULT_SEED


def rng(target: str) -> random.Random:
    """One PRNG per target, so adding a target does not shift the others' cases."""
    return random.Random(f"{seed()}:{target}")


def where(target: str, i: int, value) -> str:
    shown = repr(value)
    if len(shown) > 300:
        shown = shown[:300] + f"... ({len(shown)} chars)"
    return f"[{target} FUZZ_SEED={seed()} case={i}] input={shown}"


#: Strings no boundary should mistake for ordinary input.
NASTY_STRINGS = [
    "",
    " ",
    "\n",
    "\t\r\n",
    "\x00",
    "a\x00b",
    "\ud800",                 # lone surrogate: not encodable as UTF-8
    "\udfff\ud800",
    "x" * 100_000,
    "../../etc/passwd",
    "/etc/passwd",
    "..%2f..%2fetc",
    "%2e%2e%2f",
    "acme\n",                 # `$` in a Python regex matches before a trailing \n
    "acme\r",
    "ACME",
    "аcme",                   # Cyrillic а (U+0430), a homoglyph of `acme`
    "ａｃｍｅ",                 # fullwidth
    "acme​",             # zero-width space
    "acme-drive",
    "*",
    ")(uid=*",
    "${jndi:ldap://x}",
    "'; DROP TABLE tenants; --",
    "<script>alert(1)</script>",
    "‮emca",             # right-to-left override
    "🙂",
]

NASTY_NUMBERS = [0, -1, 1, 2**31, 2**63, 2**64, -(2**63), 10**100,
                 math.nan, math.inf, -math.inf, -0.0, 1e308]


def nested(depth: int):
    v: object = "leaf"
    for _ in range(depth):
        v = {"k": [v]}
    return v


WRONG_TYPES = [None, [], ["acme"], {}, {"a": 1}, True, False, 0, 3.5, nested(64)]


def text(r: random.Random, alphabet: str, lo: int = 0, hi: int = 40) -> str:
    return "".join(r.choice(alphabet) for _ in range(r.randint(lo, hi)))


def any_string(r: random.Random) -> str:
    """Mostly short mixed text; one case in three a deliberately nasty one."""
    roll = r.random()
    if roll < 0.33:
        return r.choice(NASTY_STRINGS)
    if roll < 0.66:
        return text(r, "abcdefghijklmnopqrstuvwxyz0123456789", 0, 40)
    return text(r, "abcXYZ019-_.@ /\\\x00\n\t%*()éа\ud800🙂", 0, 40)


def json_safe_number(r: random.Random):
    """A number JSON can carry (NaN/Infinity are not JSON)."""
    v = r.choice(NASTY_NUMBERS)
    return 0 if isinstance(v, float) and (math.isnan(v) or math.isinf(v)) else v


def any_json_value(r: random.Random):
    roll = r.random()
    if roll < 0.5:
        return any_string(r)
    if roll < 0.75:
        return r.choice(WRONG_TYPES)
    return json_safe_number(r)
