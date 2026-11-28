---
type: Task
title: Duplicate import of security in tinysesam/router.py
status: erledigt
points: 1
id: T-155
milestone: M-7
created: '2026-11-28'
---
# T-155 — Duplicate import of security in tinysesam/router.py

**Story points:** 1

ruff F811: `security` is imported twice in `tinysesam/router.py`. Remove the duplicate and let the lint stage catch the next one.

Done 2026-11-28: the duplicate removed, and 27 more module-level re-imports in the suites (ruff F811, `ruff --fix --select F811`). `tests/test_repo.py` mirrors F811 (a module-level re-import before any use, with self-probes), so the pre-push hygiene catches the next one.
