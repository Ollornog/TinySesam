#!/usr/bin/env python3
"""Test runner for TinySesam — runs all (or selected) tests/test_*.py.

    python tests/run_all.py                # all suites
    python tests/run_all.py test_core.py   # only specific ones
    python tests/run_all.py --shard 2/3    # leg 2 of 3: every third suite (CI job `minimal`, T-247)

Exit code 0 = all green, 1 = at least one failure. No pytest needed (suites are
standalone assert scripts).

A suite that lacks an optional dependency ends ITSELF with exit 77
(`tests/_kit/voraussetzung.py`) — then it counts as skipped. Every other
failure is a failure. This distinction matters more than it looks:
previously the runner guessed from stderr and could not tell "the test needs an extra" from
"the library crashes without an extra" — which kept the second case
invisible for months.

Each suite runs in its OWN throwaway directory (TMPDIR/HOME/XDG_* point
there, afterwards it is deleted). That way no state from one run can influence the next
and no suite can disturb another — the tests are repeatable.
Proof: `ci-local --full` runs the suite twice in the same tree.

PARALLEL: The suites run concurrently, `CI_TEST_JOBS` (integer ≥ 1) sets how
many; without it `CI_KERNE` (set by the CI runner), without both 2. The output of each suite is
buffered and printed in the fixed order of the file names — the log reads like
a serial run and, for the same result, is identical line by line. `CI_TEST_JOBS=1`
is the serial run of old: one suite after the other, in that order.
Prerequisite: no suite writes to fixed paths in the tree or shares anything with
another (port, file, database) — each has its own throwaway directory (see above).

Each suite is started via `tests/_starter.py`: it lowers the hash parameters in the test process
(it explains why and for which suites not). The package itself has no switch for this.
"""

import sys
import os
import glob
import shutil
import signal
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
# Exit code with which a suite says ITSELF: "a prerequisite is missing, do not count me".
# 77 is the automake convention. Why a code and not a text search in stderr:
#
# Until 2026-09-21 the runner guessed from `ModuleNotFoundError` + a list of names whether a
# failure was "only" a missing optional dependency. That cannot tell apart two cases
# that are completely different:
#   (a) The SUITE needs an extra that is not there  -> skipping is right.
#   (b) The LIBRARY crashes because it needs an extra it should not have needed
#       -> that is a bug, and a serious one.
# Case (b) really happened: `pip install tinysesam` + default configuration ended with
# `ModuleNotFoundError: webauthn` (passkey_enabled was True), and the runner booked
# that as "skipped". The suite was green because it did not measure.
#
# Now "skipped" is a PLEDGE of the suite, not a guessing game over foreign stderr.
SKIP_EXIT = 77

#: Starts each suite (lowers the hash parameters in the test process, see there).
STARTER = os.path.join(HERE, "_starter.py")
JOBS_VARIABLE = "CI_TEST_JOBS"
#: The worker count the CI runner prescribes. Applies when `CI_TEST_JOBS` is missing.
CORES_VARIABLE = "CI_KERNE"
#: Without both variables: two jobs — a safe default, not a detection (see `jobs_determine`).
JOBS_DEFAULT = 2

#: The suites that drive Chrome — left out by `--no-browser` (the CI job `browser` runs each on its own).
BROWSER_SUITES = (
    "test_browser.py",
    "test_shell_browser.py",
    "test_hybrid_browser.py",
    "test_hoster_panel_browser.py",
    "test_tenant_sign_in_browser.py",
    "test_trusted_pages_browser.py",
    "test_escaping_browser.py",
    "test_related_origins_browser.py",
    "test_stepup_browser.py",
)

#: These suites start FIRST in a parallel run — the slowest, measured 2026-09-27 (0.22.0).
#: The list only determines WHEN a suite starts; result and order of the output stay
#: the same. Without it `test_browser.py` (~80 s, almost only waiting for Chrome) and
#: `test_prebooking_pending.py` (10 s, deliberate wait) started last and fixed the end of the
#: whole run. With one job it does not apply — that is the serial run of old. A
#: stale entry costs time, never a result; that every entry is still a suite is checked by
#: `tests/test_runner.py`.
#: Since T-247 the list also spreads the long suites over the legs of `--shard` (dealt out in this order); the entries
#: after the browser suites measured in the core install of the CI job `minimal` (2026-12-04), longest first.
LONG_FIRST = (
    "test_browser.py",
    "test_shell_browser.py",
    "test_hybrid_browser.py",
    "test_english_code.py",
    "test_api_surface.py",
    "test_repo.py",
    "test_tenant_housekeeping.py",
    "test_runner.py",
    "test_gate_client.py",
    "test_tenant_acceptance.py",
    "test_admin_account.py",
    "test_fuzz_admin.py",
    "test_audit_round2.py",
    "test_tenant_lock_concurrent.py",
    "test_t13_decisions.py",
    "test_ldap.py",
    "test_prebooking_pending.py",
    "test_session_pepper.py",
    "test_hardening2.py",
    "test_security_findings.py",
)


#: This much of the end of a red suite's output goes into the log — the context.
FAIL_END = 2000


def _fail_output(from_: str) -> str:
    """What goes under `FAIL <suite>`: every failed check (`FEHL …`) in full, then the end
    of the output from a line boundary.

    Until 2026-09-28 only the end (2000 characters) was shown here. A suite prints its checks in the
    order in which they run — if an early one failed, its `FEHL` line was before the excerpt
    and missing from the log. Seen in the CI job `repeat`: `FAIL test_prebooking_pending.py`, below it
    "ufschub" and 42 ok lines, but not WHAT was red. A flaky test that cannot be reproduced
    locally cannot be explained without this line.
    """
    end = from_[-FAIL_END:]
    if len(from_) > FAIL_END and "\n" in end:
        end = end.split("\n", 1)[1]  # do not start in the middle of a word
    before = [z for z in from_[: len(from_) - len(end)].splitlines() if z.lstrip().startswith("FEHL ")]
    head = (
        ("  ── failed checks above the excerpt ──\n" + "\n".join(before) + "\n  ── end of output ──\n")
        if before
        else ""
    )
    return head + end


#: A Python crash report or traceback in stderr starts with one of these lines.
CRASH_MARKERS = ("Fatal Python error:", "Traceback (most recent call last):")
#: Upper bound for the stderr excerpt when it starts at a crash marker (all threads of a faulthandler dump).
CRASH_END = 8000


def _exit_text(code: int) -> str:
    """How a red suite ended: `exit 1`, or the signal that killed it (`killed by signal SIGSEGV`).

    Until 2026-11-20 the log said only `FAIL <suite>`. A suite that died from a signal left nothing
    else: its stdout went into a pipe, was block-buffered and lost with the process — seen three times
    at `test_values_english.py` in CI, a segmentation fault that nobody could see as one."""
    if code < 0:
        try:
            name = signal.Signals(-code).name
        except ValueError:
            name = str(-code)
        return f"killed by signal {name}"
    return f"exit {code}"


def _error_output(err: str) -> str:
    """What of a red suite's stderr goes into the log: the end (2000 characters) — or, if a crash
    report or traceback starts before that, everything from the last one on (at most `CRASH_END`).

    A faulthandler dump lists every thread; the thread that crashed comes first, so the plain end
    would cut off exactly the line that matters."""
    start = max(err.rfind(m) for m in CRASH_MARKERS)
    if 0 <= start < len(err) - FAIL_END:
        return err[start:][:CRASH_END]
    return err[-FAIL_END:]


def environment(sandbox: str) -> dict:
    """The environment of a suite: own throwaway directory, package on the path."""
    return {
        **os.environ,
        "PYTHONPATH": ROOT,
        "TMPDIR": sandbox,
        "TMP": sandbox,
        "TEMP": sandbox,
        "HOME": sandbox,
        "XDG_CACHE_HOME": os.path.join(sandbox, ".cache"),
        "XDG_CONFIG_HOME": os.path.join(sandbox, ".config"),
        "XDG_DATA_HOME": os.path.join(sandbox, ".local", "share"),
        # A suite that dies from a signal (segfault, abort) leaves its trail: stdout is written at
        # once instead of being lost in the pipe buffer, and faulthandler prints the Python stack of
        # every thread. Without both a crash looked like a FAIL without any reason (2026-11-20).
        "PYTHONUNBUFFERED": "1",
        "PYTHONFAULTHANDLER": "1",
    }


def jobs_determine(raw=None, cores=None) -> int:
    """How many suites run concurrently: `CI_TEST_JOBS`, else `CI_KERNE`, else 2.

    No detection of the cores: until 2026-10-01 this had `os.cpu_count() // 2`. In a container
    `os.cpu_count()` sees all cores of the host, not the CPU quota of the container — a runner with a
    two-core quota on a host with twelve started six jobs, and several runners on one machine
    crushed each other. The number therefore comes from the one who knows the quota: the runner
    (`CI_KERNE`). `CI_TEST_JOBS` remains the manual switch, e.g. `1` for the serial run.

    A set value that is not an integer ≥ 1 is an error (`ValueError`) — not silently
    the default: whoever sets `CI_TEST_JOBS=1` for a serial run and makes a typo should
    learn about it, instead of taking a parallel run for a serial one.
    """
    raw = os.environ.get(JOBS_VARIABLE, "") if raw is None else raw
    cores = os.environ.get(CORES_VARIABLE, "") if cores is None else cores
    for variable, value in ((JOBS_VARIABLE, raw), (CORES_VARIABLE, cores)):
        if not value.strip():
            continue
        try:
            jobs = int(value.strip())
        except ValueError:
            jobs = 0
        if jobs < 1:
            raise ValueError(f"{variable}={value!r} — expected an integer ≥ 1")
        return jobs
    return JOBS_DEFAULT


def start_order(files, jobs) -> list:
    """The indices of `files` in the order in which the suites start.

    One job: exactly the order of the list (the serial run). Several: first `LONG_FIRST`,
    then the rest in list order."""
    if jobs <= 1:
        return list(range(len(files)))
    return _long_first(files)


def _long_first(files) -> list:
    """The indices of `files`: first those in `LONG_FIRST` (in its order), then the rest in list order."""
    rank = {name: i for i, name in enumerate(LONG_FIRST)}
    return sorted(range(len(files)), key=lambda i: (rank.get(os.path.basename(files[i]), len(rank)), i))


def shard_parse(value: str) -> tuple:
    """`K/N` of `--shard` → `(K, N)` with 1 ≤ K ≤ N; anything else is a `ValueError` (never a silent full run)."""
    k, sep, n = value.partition("/")
    if not (sep and k.isdigit() and n.isdigit() and 1 <= int(k) <= int(n)):
        raise ValueError(f"--shard {value!r} — expected K/N with 1 <= K <= N")
    return int(k), int(n)


def shard(files, k: int, n: int) -> list:
    """The suites of leg `k` of `n` (`--shard K/N`, T-247: the CI job `minimal` runs as three legs). The list in the
    order of `_long_first` is dealt out in turn, so every suite lands in exactly one leg and the long ones spread over
    the legs; a leg keeps the order of the list."""
    mine = {i for pos, i in enumerate(_long_first(files)) if pos % n == k - 1}
    return [f for i, f in enumerate(files) if i in mine]


def run_suite(path):
    """One suite in its own throwaway directory; output buffered (`CompletedProcess`)."""
    name = os.path.basename(path)
    # Each suite gets its OWN throwaway directory: TMPDIR, HOME and the
    # XDG paths point there. That way no state can influence a second run
    # -- and no suite can disturb the next. Afterwards it is deleted.
    # (Policy: "tests are repeatable"; proof: `ci-local --full`.)
    sandbox = tempfile.mkdtemp(prefix=f"tinysesam-{name[:-3]}-")
    env = environment(sandbox)
    try:
        return subprocess.run([sys.executable, STARTER, path], cwd=ROOT, env=env, capture_output=True, text=True)
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)


def main(argv):
    # --no-browser: the browser suites are the slowest. Only for interim runs, never before a push.
    skip_browser = "--no-browser" in argv
    argv = [a for a in argv if a != "--no-browser"]
    # --shard K/N: only leg K of N (T-247) — the legs of a CI matrix together run every suite once.
    leg = None
    if "--shard" in argv:
        i = argv.index("--shard")
        try:
            leg = shard_parse(argv[i + 1] if i + 1 < len(argv) else "")
        except ValueError as error:
            print(f"ERROR: {error}", file=sys.stderr)
            return 2
        argv = argv[:i] + argv[i + 2 :]
    if argv:
        files = [os.path.join(HERE, a if a.endswith(".py") else f"test_{a}.py") for a in argv]
    else:
        files = sorted(glob.glob(os.path.join(HERE, "test_*.py")))
    if skip_browser:
        files = [f for f in files if os.path.basename(f) not in BROWSER_SUITES]
    total_before = len(files)
    if leg is not None:
        files = shard(files, *leg)
    try:
        jobs = jobs_determine()
    except ValueError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    print(f"▸ Test-Jobs: {jobs}", flush=True)
    if leg is not None:
        print(f"▸ Shard {leg[0]}/{leg[1]}: {len(files)} of {total_before} suites", flush=True)
    ok, skipped, failed = [], [], []
    # Started according to `start_order` (with one job: the list, i.e. the serial run).
    # Printed in the order of the list, as soon as a suite AND all before it are done
    # — never in the order in which they happen to finish.
    pool = ThreadPoolExecutor(max_workers=jobs)
    try:
        running = [None] * len(files)
        for i in start_order(files, jobs):
            if os.path.exists(files[i]):
                running[i] = pool.submit(run_suite, files[i])
        for path, future in zip(files, running, strict=True):
            name = os.path.basename(path)
            if future is None:
                print(f"  ??   {name} (not found)", flush=True)
                failed.append(name)
                continue
            r = future.result()
            if r.returncode == 0:
                print(f"  ok   {name}", flush=True)
                ok.append(name)
            elif r.returncode == SKIP_EXIT:
                # The suite bailed out itself — the reason is in its own output.
                reason = (r.stdout or r.stderr or "").strip().splitlines()
                # Do not truncate: the line names the command to install it (`pip install 'tinysesam[…]'`),
                # and a truncation before the closing bracket looked like a typo in the command.
                print(f"  skip {name}" + (f" ({reason[-1]})" if reason else ""), flush=True)
                skipped.append(name)
            else:
                print(f"  FAIL {name} ({_exit_text(r.returncode)})", flush=True)
                sys.stdout.write(_fail_output(r.stdout or "") or "  ── no output on stdout ──\n")
                sys.stdout.flush()
                sys.stderr.write(_error_output(r.stderr or ""))
                sys.stderr.flush()
                failed.append(name)
    finally:
        # On Ctrl-C do not start any more waiting suites; let running ones finish.
        pool.shutdown(wait=True, cancel_futures=True)
    total = len(files)
    print(f"\n{len(ok)}/{total} green, {len(skipped)} skipped, {len(failed)} failed")
    if failed:
        return 1

    # A floor against "green because nothing was measured".
    #
    # Up to here "nothing failed" was enough for exit 0 — even for "0 green, everything
    # skipped". That is exactly what the run looked like in a git worktree: the hygiene suites took
    # `.git` (a file there) for "no repo", bailed out, and `scripts/check.sh` printed
    # "✓ all green" above it. The same class of bug that exit 77 was introduced against, just
    # one level higher.
    if not ok:
        print("\nERROR: not a single suite ran — that is not a green run.", file=sys.stderr)
        return 1
    share = len(skipped) / total if total else 0
    if share > 0.5:
        print(
            f"\nERROR: {len(skipped)} of {total} suites skipped ({share:.0%}). "
            "A run that waves off more than it measures says nothing — missing prerequisites "
            "must be installed, or narrow the selection.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
