---
type: Task
title: ruff in the CI and the format pass
status: offen
points: 3
id: T-197
milestone: M-7
created: '2026-11-29'
---
# T-197 — ruff in the CI and the format pass

**Story points:** 3 · split from [T-184](T-184-lint-configuration-for-tests.md) (M-3 S3)

The rule set is in `pyproject.toml` and the code is clean under it (T-184), but nothing runs it. Once a workflow or
`scripts/check.sh` names ruff, the shared kit's pre-push hook also runs `ruff format --check` on every changed Python
file — 343 files are not ruff-formatted. Do the format pass as one mechanical pull request (no other change, its own
commit for `git blame --ignore-rev`), then run `ruff check` and `ruff format --check` in CI (a pinned ruff, as mypy) and
in `scripts/check.sh`.
