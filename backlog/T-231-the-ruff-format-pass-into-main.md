---
id: T-231
type: Task
title: "The ruff format pass into main, and `ruff format --check`"
status: erledigt
points: 2
milestone: M-7
tags: [ci, lint]
created: '2026-12-02'
---
# T-231 — The ruff format pass into main, and `ruff format --check`

**Story points:** 2 · split from [T-197](T-197-ruff-in-ci-and-the-format-pass.md) (M-4 S4)

`ruff check` runs in CI and in `scripts/check.sh` since T-197; the format settings are in `pyproject.toml`
(`[tool.ruff.format]`), but `exclude = ["*.py"]` keeps every file out of formatting. The pass itself (ruff 0.17.6: 349
files) waits because it moves CodeQL alerts.

## Why not inside a sprint

CodeQL names an alert by `primaryLocationLineHash`: a hash of the next 100 characters from the start of the line,
spaces and tabs skipped (codeql-action, `src/fingerprints.ts`). Reformatting changes line breaks, quotes and trailing
commas, so a dismissed alert comes back as a new open one. Measured against main's Python analysis at 3809833 (a port of
that hash, 25 of 25 results matched before the pass): **11 of the 25 dismissed alerts lose their fingerprint**:

| Alert | Rule | Location at 3809833 |
|---|---|---|
| 548 | `py/clear-text-logging-sensitive-data` | `tinysesam/_manager_users.py:1452` |
| 382 | `py/clear-text-logging-sensitive-data` | `tinysesam/security.py:799` |
| 267 | `py/clear-text-logging-sensitive-data` | `tinysesam/security.py:806` |
| 295 | `py/clear-text-logging-sensitive-data` | `tinysesam/security.py:815` |
| 300 | `py/overly-permissive-file` | `tinysesam/security.py:244` |
| 543 | `py/url-redirection` | `tinysesam/_routes_forward.py:292` |
| 545 | `py/url-redirection` | `tinysesam/_routes_forward.py:529` |
| 249 | `py/url-redirection` | `tinysesam/router.py:113` |
| 218 | `py/url-redirection` | `tinysesam/router.py:785` |
| 443 | `py/weak-sensitive-data-hashing` | `tests/test_session_pepper.py:154` |
| 288 | `py/bad-tag-filter` | `tests/test_admin.py:305` |

The sprint lane's CodeQL (`scripts/_codeql_sprint.py`, compared with main by the same hash) would be red, and nothing can
be dismissed before an upload. The pass also touches nearly every file — mid-sprint it conflicts with every other branch.

## Content

1. After a sprint is closed, a pull request **straight into main** with the pass alone: remove `exclude = ["*.py"]` from
   `[tool.ruff.format]`, `ruff format .` at the pinned version, nothing else in that commit (for
   `.git-blame-ignore-revs`).
2. Measure again first: the hash port (kept outside the repository by the maintainer; it reproduces the SARIF's
   `primaryLocationLineHash`) over main's newest Python SARIF and the formatted tree — the list above may have changed.
3. The pull request's CodeQL run uploads the new fingerprints: dismiss each new alert through the API with the reason
   of its predecessor (`.github/codeql/accepted.md`), and add the rows in a second commit of the same pull request;
   its analysis is then green.
4. Add the pass's commit to `.git-blame-ignore-revs`, and run `ruff format --check` in the CI job `lint` and in
   `scripts/check.sh`; `tests/test_repo.py` (`ruff_problems`) requires it from then on.

## Acceptance

- `ruff format --check .` clean in CI and `scripts/check.sh`; the kit's pre-push hook checks changed files for real.
- No open CodeQL alert from the pass; every re-dismissed alert has its row.
