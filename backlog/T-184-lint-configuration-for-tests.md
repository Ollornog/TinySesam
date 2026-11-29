---
type: Task
title: Lint configuration for tests
status: erledigt
points: 1
id: T-184
milestone: M-3
created: '2026-11-28'
---
# T-184 — Lint configuration for tests

**Story points:** 1 · follow-up of M-3 S1

ruff reports about 220 style findings in tests/ (mostly E501 line length); the repository has no lint configuration and checks only F811 (T-155). Decide the rule set (pyproject [tool.ruff]), fix or exclude, and run it in the hygiene test.

## Done (M-3 S3)

- `pyproject.toml` `[tool.ruff]`: line length 120, `select = ["E4", "E7", "E9", "F"]` (ruff's classic defaults,
  named because ruff 0.17 widened its default set), `tests/**` ignores E402, E702, E731, `tools/**` E402.
- The 45 findings fixed with ruff 0.17.6: imports on one line, f-strings without placeholders, ambiguous names, unused
  variables (four leftovers of the admin panel's refactoring, one in the OIDC routes, the showcase, a test), two
  imports below module constants.

Decision: **the run in CI is split off** ([T-197](T-197-ruff-in-ci-and-the-format-pass.md)): the shared kit's pre-push
hook treats a repository whose CI names ruff as ruff-formatted and runs `ruff format --check` on every changed file;
343 files are not ruff-formatted. Formatting them is a mechanical pass of its own.
