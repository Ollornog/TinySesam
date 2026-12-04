---
type: Task
title: Shard the minimal job so the sprint lane stays fast
status: offen
id: T-247
points: 2
milestone: M-7
created: '2026-12-04'
---
# T-247 — Shard the minimal job so the sprint lane stays fast

**Story points:** 2 · found in [T-246](T-246-sprint-lane-runs-mypy-the-minimal-install-and-the.md)

Since T-246 a sprint pull request with code runs `minimal` (core install, mypy, the fuzz suites' short run). Measured
on #607: `minimal` took 9 min 25 s, the whole `tests` workflow 9 min 48 s — before, the sprint lane took 3.5 min
(`repeat`) to 6 min (with the browser leg `pages`). The job is now the lane's longest leg. Split `minimal` into two or
three legs of a matrix (by suite, as `browser-suite` does since T-107), with an aggregate so the protection names one
check; keep `tests/test_ci_aggregate.py`'s guard on its install (`[test]` and `mypy`). Done when the sprint lane of a
code pull request is back near 6 minutes and a mutation of each of the three kinds is still red there.
