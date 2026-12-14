"""Small tally for test suites — collects results instead of aborting at the first failure.

This file is copied here by `repokit sync` — do not edit by hand.

A repo can use this class (`r.check(name, condition)`) or stay with bare
`assert`. The check functions in `hygiene.py` return lists and fit
both. Whoever wants to see all violations at once takes `Report`; whoever wants to stop at the first
failure takes `assert`.

The output tokens `FEHL`, `<n> ok, <n> Fehler, <n> übersprungen` are literal: `tests/run_all.py` of the repos reads them.
"""
from __future__ import annotations

from typing import Callable


class Report:
    """Small tally — every suite reports exit 0/1."""

    def __init__(self, title: str) -> None:
        self.title = title
        self.ok = 0
        self.fail = 0
        self.skipped = 0
        print(f"\n{title}")

    def check(self, name: str, passed: bool, info: str = "") -> bool:
        if passed:
            self.ok += 1
            print(f"  ok   {name}", flush=True)
        else:
            self.fail += 1
            print(f"  FEHL {name}{': ' + info if info else ''}", flush=True)
        return bool(passed)

    def run(self, name: str, fn: Callable[[], object]) -> None:
        try:
            fn()
            self.check(name, True)
        except Exception as exc:  # noqa: BLE001
            self.check(name, False, str(exc))

    def skip(self, name: str, why: str) -> None:
        self.skipped += 1
        print(f"  skip {name}: {why}", flush=True)

    def done(self) -> int:
        extra = f", {self.skipped} übersprungen" if self.skipped else ""
        print(f"\n{self.ok} ok, {self.fail} Fehler{extra}", flush=True)
        return 1 if self.fail else 0
