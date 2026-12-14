"""Case count per check (stage 3, M-1) — a module of its own, so that `hygiene` and `manifest` do not import each other.

This file is copied here by `repokit sync` — do not edit by hand.

WHY (kit 0.92.0): `manifest` took `mit_fallzahl`/`zaehle_fall` from `hygiene`, and `hygiene` loaded `manifest` (since 0.90.0)
inside a function — an import cycle that CodeQL reports as "Cyclic import". The counter depends on nothing; both
modules import it from here, and there is no cycle any more (`tests/test_importzyklen.py` checks it on the kit itself).
The counter is defined here and offered again in `hygiene` under the same names (the same object, not a copy).
"""
from __future__ import annotations

import functools

GESEHEN: dict[str, list[int]] = {}       # check → case count per call, in this process
LEER_IST_AUSSAGE: set[str] = set()       # checks for which "zero cases" is a TRUE statement
_LAUFEND: list[list] = []                # stack [name, counter] of the checks currently running


def zaehle_fall(n: int = 1) -> None:
    """Credit `n` examined cases to the running check (outside a check: nothing)."""
    if _LAUFEND:
        _LAUFEND[-1][1] += n


def mit_fallzahl(name: str, fn):
    """Wrapper around a check: stores the case count in `GESEHEN` per call.

    The return value stays unchanged, so the check stays usable in `assert not …` as in
    `r.check(…)`. Nested checks count each for themselves.
    """
    @functools.wraps(fn)
    def huelle(*args, **kwargs):
        _LAUFEND.append([name, 0])
        try:
            return fn(*args, **kwargs)
        finally:
            _, n = _LAUFEND.pop()
            GESEHEN.setdefault(name, []).append(n)
    huelle.__fallzahl__ = name
    return huelle
