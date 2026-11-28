---
type: Task
title: Lint configuration for tests
status: offen
points: 1
id: T-184
milestone: M-7
created: '2026-11-28'
---
# T-184 — Lint configuration for tests

**Story points:** 1 · follow-up of M-3 S1

ruff reports about 220 style findings in tests/ (mostly E501 line length); the repository has no lint configuration and checks only F811 (T-155). Decide the rule set (pyproject [tool.ruff]), fix or exclude, and run it in the hygiene test.
