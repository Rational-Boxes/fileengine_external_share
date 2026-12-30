# Copyright (C) 2026 James Hickman
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""Seeded, bounded random-input helpers for the fuzz tests (no dependencies).

``FUZZ_ITERATIONS`` overrides each target's iteration count; ``FUZZ_SEED`` the
seed (default fixed). Every failure message carries the seed and the case
index so it reproduces with ``FUZZ_SEED=<seed>``.
"""
from __future__ import annotations

import os
import random

DEFAULT_SEED = 20261230


def seed() -> int:
    return int(os.environ.get("FUZZ_SEED", DEFAULT_SEED))


def iterations(default: int = 200) -> int:
    return max(1, int(os.environ.get("FUZZ_ITERATIONS", default)))


def rng(salt: str) -> random.Random:
    """One independent stream per target, so adding a target does not shift
    the cases another target sees for the same seed."""
    return random.Random(f"{seed()}:{salt}")


def where(i: int, case) -> str:
    text = repr(case)
    if len(text) > 300:
        text = text[:300] + f"... ({len(text)} chars)"
    return f"FUZZ_SEED={seed()} case #{i}: {text}"


# --- deliberately out-of-range values -------------------------------------

HUGE_INTS = [2**31 - 1, 2**31, 2**63 - 1, 2**63, 2**64, -(2**63), -(2**64), 10**30]
EDGE_INTS = [-1, 0, 1, -2, 99, 100, 101] + HUGE_INTS
BAD_FLOATS = [float("nan"), float("inf"), float("-inf"), -0.0, 1.5, 1e308]
LONG = "a" * 100_000

HOSTILE_STRINGS = [
    "", " ", "\t\n", "\x00", "a\x00b", LONG, "\ud800", "x\udfffy", "﻿",
    "../../etc/passwd", "/etc/passwd", "%2e%2e%2f%2e%2e", "..%2f..%2f", "..\\..\\",
    "аdmin",           # Cyrillic a: a homoglyph of "admin"
    "‮gnp.exe",        # right-to-left override
    "*", ")(uid=*", "'; DROP TABLE share_links; --", "${jndi:ldap://x}",
    "javascript:alert(1)", "data:text/html,<script>1</script>",
    "é́", "\U0001f600" * 50,
]


def nested(depth: int):
    v = "leaf"
    for _ in range(depth):
        v = {"n": [v]}
    return v


def hostile_json(r: random.Random):
    """A value of the wrong shape: anything JSON can carry."""
    return r.choice([
        None, True, False, 0, -1, 2**63, 2**64, 1.5, "", LONG[: r.randint(0, 5000)],
        [], [None], [[[]]], {}, {"a": None}, nested(r.randint(1, 40)),
        r.choice(HOSTILE_STRINGS), r.choice(EDGE_INTS),
    ])


def hostile_string(r: random.Random) -> str:
    if r.random() < 0.5:
        return r.choice(HOSTILE_STRINGS)
    n = r.choice([0, 1, 2, 8, 64, 300, 3000])
    alphabet = "abcAZ09.-_/@:%?#&= \x00\x7féа\U0001f600\ud800"
    return "".join(r.choice(alphabet) for _ in range(n))


def hostile_int(r: random.Random) -> int:
    if r.random() < 0.6:
        return r.choice(EDGE_INTS)
    return r.randint(-(2**40), 2**40)
