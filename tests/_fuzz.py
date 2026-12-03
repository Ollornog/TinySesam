"""The shared harness of the fuzz suites (T-121): budget, corpus, mutations, the run of one target.

Hypothesis, not Atheris (the decision and its reasons: backlog/T-121): a pure-Python engine with wheels for every
Python the CI runs (3.13 to the prerelease), no clang, no special image — and with shrinking, so a finding arrives as
the smallest input that still breaks the rule.

Two ways to run a target:

* **Short** (the normal suite, no variable set): every corpus seed, then `SHORT_EXAMPLES` generated inputs with
  `derandomize=True`. The same inputs on every run, so the suite stays repeatable (`nightly-repeat`); a few seconds.
* **Long** (`TINYSESAM_FUZZ_SECONDS=<seconds per target>`, the `fuzz` job of the nightly workflow): rounds of
  `LONG_ROUND` inputs with a fresh random seed each until the budget is spent. A finding prints Hypothesis' falsifying
  example and the seed; the example becomes a regression test (a seed in `tests/fuzz_corpus/` or a plain assert).

`TINYSESAM_FUZZ_TARGETS=name,name` runs only those targets (for a long run of one target while debugging).

A target is a property, not "does not crash": each one states what must hold for every input (only the documented
errors, an accepted token is one TinySesam signed, a redirect stays on a registered address, …). A target that
cannot fail proves nothing — the self-probes of each suite feed it a broken stand-in and require the failure.
"""

from __future__ import annotations

import atexit
import contextlib
import io
import json
import os
import random
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CORPUS = os.path.join(HERE, "fuzz_corpus")
VECTORS = os.path.join(ROOT, "spec", "vectors")

BUDGET_VARIABLE = "TINYSESAM_FUZZ_SECONDS"
TARGETS_VARIABLE = "TINYSESAM_FUZZ_TARGETS"
#: Generated inputs per target in the short run, after the corpus seeds (a suite may name its own count).
SHORT_EXAMPLES = 60
#: Inputs per round of a long run; each round starts from a fresh random seed.
LONG_ROUND = 400

# Hypothesis keeps caches (constants, Unicode tables) in `.hypothesis/` of the working directory even without an
# example database — inside the tree that is residue (scripts/_residue_check.sh counts ignored files too). A throwaway
# directory instead (under the suite's own TMPDIR when run_all starts it), removed at exit.
if not os.environ.get("HYPOTHESIS_STORAGE_DIRECTORY"):  # a directory the caller named stays theirs
    os.environ["HYPOTHESIS_STORAGE_DIRECTORY"] = tempfile.mkdtemp(prefix="tinysesam-hypothesis-")
    atexit.register(shutil.rmtree, os.environ["HYPOTHESIS_STORAGE_DIRECTORY"], ignore_errors=True)

from _markers import MARKERS  # noqa: E402
from hypothesis import HealthCheck, Phase, given, seed, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

_COMMON = dict(
    deadline=None,
    database=None,
    print_blob=True,
    suppress_health_check=[
        HealthCheck.too_slow,
        HealthCheck.data_too_large,
        HealthCheck.filter_too_much,
        HealthCheck.large_base_example,
    ],
)
#: Shrinking in the short run too: a red short run should name the smallest input, not the first one.
_PHASES = (Phase.explicit, Phase.generate, Phase.target, Phase.shrink)


def budget() -> float:
    """Seconds per target of a long run; 0 = short run. A value that is no number is an error, not a short run."""
    raw = (os.environ.get(BUDGET_VARIABLE) or "").strip()
    if not raw:
        return 0.0
    value = float(raw)
    if value <= 0:
        raise ValueError(f"{BUDGET_VARIABLE}={raw!r}: seconds greater than 0")
    return value


def selected(name: str) -> bool:
    wanted = {w.strip() for w in (os.environ.get(TARGETS_VARIABLE) or "").split(",") if w.strip()}
    return not wanted or name in wanted


def corpus(name: str) -> list:
    """The seeds of one target: `tests/fuzz_corpus/<name>.json`, a JSON list. Missing file = no seeds."""
    path = os.path.join(CORPUS, f"{name}.json")
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        seeds = json.load(f)
    assert isinstance(seeds, list) and seeds, f"{path}: a non-empty JSON list"
    return seeds


def vectors(kind: str) -> dict:
    with open(os.path.join(VECTORS, f"{kind}.json"), encoding="utf-8") as f:
        return json.load(f)


def run(name: str, strategy, check, seeds=(), examples: int = SHORT_EXAMPLES) -> int:
    """Run `check(value)` for every seed, then for generated values (short or long, see the module text).
    Returns how many generated inputs ran. `check` raises AssertionError (or anything else) on a broken rule."""
    if not selected(name):
        print(f"  - {name}: not selected ({TARGETS_VARIABLE})")
        return 0
    for value in seeds:
        try:
            check(value)
        except Exception:
            print(f"fuzz target {name}: corpus seed fails: {value!r}"[:2000], file=sys.stderr)
            raise
    count = [0]

    def counted(value):
        count[0] += 1
        check(value)

    seconds = budget()
    if not seconds:
        test = settings(max_examples=examples, derandomize=True, phases=_PHASES, **_COMMON)(given(strategy)(counted))
        test()
        print(f"  ✓ fuzz {name}: {len(seeds)} seeds, {count[0]} generated inputs (short run)")
        return count[0]
    end = time.monotonic() + seconds
    rounds = 0
    while time.monotonic() < end:
        round_seed = random.SystemRandom().getrandbits(64)
        test = seed(round_seed)(settings(max_examples=LONG_ROUND, phases=_PHASES, **_COMMON)(given(strategy)(counted)))
        try:
            test()
        except BaseException:
            print(
                f"fuzz target {name}: finding in round {rounds + 1}, seed {round_seed} "
                f"(repeat: TINYSESAM_FUZZ_TARGETS={name} and @seed({round_seed}))",
                file=sys.stderr,
            )
            raise
        rounds += 1
    print(f"  ✓ fuzz {name}: {len(seeds)} seeds, {count[0]} generated inputs in {rounds} rounds ({seconds:.0f} s)")
    return count[0]


def must_fail(name: str, strategy, check, seeds=(), examples: int = SHORT_EXAMPLES) -> None:
    """Self-probe: the target with a broken stand-in must go red within the short run."""
    saved = os.environ.pop(BUDGET_VARIABLE, None), os.environ.pop(TARGETS_VARIABLE, None)
    try:
        try:
            with _quiet():
                run(name + " (self-probe)", strategy, check, seeds, examples)
        except (AssertionError, BaseExceptionGroup) as e:
            # Hypothesis reports several distinct failures as a group; each must be a broken rule, not a crash.
            found = e.exceptions if isinstance(e, BaseExceptionGroup) else (e,)
            if all(isinstance(x, AssertionError) for x in found):
                print(f"  ✓ self-probe {name}: the broken stand-in is caught")
                return
            raise
        raise AssertionError(f"self-probe {name}: the broken stand-in passed — the target checks nothing")
    finally:
        for var, value in zip((BUDGET_VARIABLE, TARGETS_VARIABLE), saved, strict=True):
            if value is not None:
                os.environ[var] = value


def planted(obj, name: str, value, check):
    """`check` with `obj.name` replaced by `value` for each input — the planted error of a self-probe, put back after
    every input (never through git: the module stays the one on disk)."""

    def probe(drawn):
        saved = getattr(obj, name)
        setattr(obj, name, value)
        try:
            check(drawn)
        finally:
            setattr(obj, name, saved)

    return probe


@contextlib.contextmanager
def _quiet():
    """The expected failure of a self-probe prints Hypothesis' report to stderr — kept out of the suite's log."""
    saved = sys.stderr
    sys.stderr = io.StringIO()
    try:
        yield
    finally:
        sys.stderr = saved


# ---------- mutations ----------

#: Characters that break parsers: separators of the formats under test, quotes, escapes, controls, odd Unicode.
NASTY = (
    "",
    ".",
    "..",
    "=",
    "==",
    "/",
    "//",
    "\\",
    "%",
    "%00",
    "%2e",
    "%2f",
    "%5c",
    "@",
    ":",
    ";",
    ",",
    "?",
    "#",
    "&",
    "+",
    " ",
    "\t",
    "\r\n",
    "\n",
    "\x00",
    "\x7f",
    "\x85",
    "\u2028",
    "\ufeff",
    "\u202e",
    "\ud800",
    "é",
    "\U0001f600",
    '"',
    "'",
    "<",
    ">",
    "</script>",
    "{",
    "}",
    "[",
    "]",
    "null",
    "-1",
    "0",
    "1e999",
    "9007199254740993",
    "A" * 64,
    "=" * 8,
)
#: Markers of the escaping targets — in `_markers.py`, which the browser suite imports without Hypothesis (T-216).
NASTY = NASTY + MARKERS
_ALPHABET = st.characters(codec="utf-8") | st.sampled_from(["\ud800", "\udfff"])


def text(max_size: int = 40):
    """Short text that favours the troublesome pieces."""
    piece = st.sampled_from(NASTY) | st.text(_ALPHABET, max_size=8) | st.text("abcxyz019-_.~", min_size=1, max_size=6)
    return st.lists(piece, max_size=max(1, max_size // 4)).map("".join).map(lambda s: s[: max_size * 4])


def marked(max_size: int = 8):
    """Short text around one marker — a value a page shows must never become markup."""
    return st.builds(lambda a, m, b: a + m + b, text(max_size), st.sampled_from(MARKERS), text(max_size))


def _mutate(value: str, edits) -> str:
    s = value
    for kind, where, piece in edits:
        if not s and kind in ("delete", "replace", "dup", "swap", "cut"):
            kind = "insert"
        at = where % (len(s) + 1)
        if kind == "insert":
            s = s[:at] + piece + s[at:]
        elif kind == "delete":
            s = s[:at] + s[at + 1 + len(piece) :]
        elif kind == "replace":
            s = s[:at] + piece + s[at + max(1, len(piece)) :]
        elif kind == "dup":
            s = s[:at] + s[at : at + 1 + len(piece) * 3] + s[at:]
        elif kind == "cut":
            s = s[:at]
        elif kind == "flip":
            if s:
                i = where % len(s)
                s = s[:i] + chr(ord(s[i]) ^ (1 << (len(piece) % 7))) + s[i + 1 :]
        elif kind == "swap":
            parts = s.split(".")
            if len(parts) > 1:
                i, j = where % len(parts), (where // 7) % len(parts)
                parts[i], parts[j] = parts[j], parts[i]
                s = ".".join(parts)
    return s


_EDIT = st.tuples(
    st.sampled_from(("insert", "delete", "replace", "dup", "cut", "flip", "swap")),
    st.integers(0, 1 << 16),
    st.sampled_from(NASTY) | st.text(_ALPHABET, max_size=3),
)


def mutated(seeds, max_edits: int = 3):
    """A seed with up to `max_edits` byte-level edits — mostly the near misses a parser has to refuse."""
    seeds = list(seeds)
    return st.builds(_mutate, st.sampled_from(seeds), st.lists(_EDIT, min_size=1, max_size=max_edits))


def json_values(max_leaves: int = 6):
    """Any JSON value, with the numbers and strings a type check gets wrong."""
    scalar = (
        st.none()
        | st.booleans()
        | st.integers(-(2**64), 2**64)
        | st.sampled_from([0, 1, -1, 2**53 - 1, 2**53, 2**63, 1767225600, 1767225900])
        | st.floats(allow_nan=False, allow_infinity=False)
        | text()
    )
    return st.recursive(
        scalar,
        lambda inner: st.lists(inner, max_size=3) | st.dictionaries(text(12), inner, max_size=3),
        max_leaves=max_leaves,
    )


def tweak_object(base: dict, keys=(), max_changes: int = 3, min_changes: int = 0):
    """`base` with a few members removed, replaced by any JSON value, or added — structure-aware fuzzing of a JSON
    object whose valid form is known."""
    names = sorted(set(base) | set(keys))
    change = st.one_of(
        st.tuples(st.just("drop"), st.sampled_from(names), st.none()),
        st.tuples(st.just("set"), st.sampled_from(names) | text(12), json_values()),
        # Most members are strings: a known member set to troublesome text (controls, markers, separators) — measured
        # 2026-12-02, without this branch 3000 inputs held no display name with a control character.
        st.tuples(st.just("set"), st.sampled_from(names), text(30) | marked()),
    )

    def apply(changes):
        out = dict(base)
        for kind, key, value in changes:
            if kind == "drop":
                out.pop(key, None)
            else:
                out[key] = value
        return out

    return st.lists(change, min_size=min_changes, max_size=max_changes).map(apply)
