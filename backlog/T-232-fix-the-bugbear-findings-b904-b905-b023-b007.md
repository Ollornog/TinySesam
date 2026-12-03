---
id: T-232
type: Task
title: "Fix the bugbear findings B904, B905, B023, B007 and take them out of the ignore list"
status: erledigt
points: 3
milestone: M-7
tags: [lint]
created: '2026-12-02'
---
# T-232 — Fix the bugbear findings B904, B905, B023, B007

**Story points:** 3 · follow-up of [T-197](T-197-ruff-in-ci-and-the-format-pass.md) (M-4 S4)

T-197 put bugbear (`B`) into the rule set; four rules had findings and are in `ignore` until they are fixed (ruff
0.17.6, 2026-12-02):

- B904 (41: 36 in `tinysesam/`, 5 in tests): `raise` inside `except` without `from` — the cause is lost or misleading
  in the traceback.
- B905 (25: 7 in `tinysesam/`): `zip()` without `strict=` — unequal lengths are cut off silently.
- B023 (16, tests): a closure over a loop variable — it sees the last value, not the one of its round.
- B007 (8, tests): an unused loop variable.

## Content

Fix each finding (or a `# noqa: <rule>` with its reason where the behaviour is intended), then remove the four rules
from `ignore` in `pyproject.toml`. A B023 finding that changes what a test checks is a test bug: fix it, and say so.

## Acceptance

`ruff check` clean with the four rules active; the suites green.
