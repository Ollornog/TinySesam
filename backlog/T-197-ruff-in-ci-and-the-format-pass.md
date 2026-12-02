---
type: Task
title: ruff in the CI and the format pass
status: erledigt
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

## Done (M-4 S4)

The lint part; the format pass is [T-231](T-231-the-ruff-format-pass-into-main.md) (it moves 11 dismissed CodeQL
alerts, measured — it goes into main on its own after a sprint).

- Rule set chosen by measuring with ruff 0.17.6 (`pyproject.toml`, with the reason per class): T-184's set plus W, B,
  PLE, ISC001, YTT, T10, LOG and RUF's bug rules. Ignored: B008 for good (FastAPI's `Depends()` idiom), B904, B905, B023,
  B007 until [T-232](T-232-fix-the-bugbear-findings-b904-b905-b023-b007.md); B011 in tests (never run under `-O`).
  Not chosen: style rules (pyupgrade 437, import order 374, line length 1242, unused `noqa` 1075) — formatter's job or
  churn; `S` (8678 × `assert` in the suites).
- Fixed: 24 PLE2502/PLE2515 findings — raw bidi and invisible characters in 33 string literals of 13 files, now written
  as escapes (same values), 4 trailing spaces, one `getattr` with a constant; three deliberate cases carry `# noqa` with
  the reason (B004, B010, B018).
- CI job `lint` (every lane, required through `suite-ok`), ruff from `.github/lint/requirements.txt` with hashes
  (Dependabot pip, the audit gate's `pip-audit`); `scripts/check.sh` runs the same version from a hashed environment
  under `$XDG_CACHE_HOME/tinysesam-ruff/`. The kit's files are excluded. `[tool.ruff.format]` holds the settings with
  `exclude = ["*.py"]`, so the kit's pre-push hook (which runs `ruff format --check` once CI names ruff) checks nothing
  until T-231.
- `tests/test_repo.py` `ruff_problems`: the job, its hashes, its place in `suite-ok`, no lane condition, check.sh —
  six self-probes.
