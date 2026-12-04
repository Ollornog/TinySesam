---
type: Task
title: Sprint lane runs mypy, the minimal install and the fuzz suites
status: erledigt
id: T-246
points: 3
milestone: M-7
created: '2026-12-04'
---
# T-246 — Sprint lane runs mypy, the minimal install and the fuzz suites

**Story points:** 3 · found in the S6 closing pre-check

Found in S6 (closing pre-check): the sprint lane skips `full` and `minimal`, so three kinds of red reached only the master's pre-check — mypy (`tests/test_types.py`, a lock in T-242), the fuzz suites (a stand-in without the new `dpop=` of T-68, `hypothesis` missing in the agent's venv) and the minimal install (a T-242 test that needs the passkey extra). Run in the sprint lane, when the classifier says code: `tests/test_types.py`, the four fuzz suites in their short run, and the `minimal` job (core only + `[test]`). Keep the lane fast: measure the added minutes before and after, and say so in the PR. Done when a sprint PR that breaks each of the three (mutation) is red in the sprint lane.
