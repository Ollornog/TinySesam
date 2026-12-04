---
type: Task
title: Pre-push runs the pinned ruff when none is on PATH
status: erledigt
id: T-248
points: 1
milestone: M-7
created: '2026-12-04'
---
# T-248 — Pre-push runs the pinned ruff when none is on PATH

**Story points:** 1 · found in [T-246](T-246-sprint-lane-runs-mypy-the-minimal-install-and-the.md)

The kit's pre-push hook runs `ruff check` and `ruff format --check` only when a `ruff` is on PATH; otherwise it prints
a hint and the push goes on. In S7 a test file that was not formatted went out that way and the CI job `lint` was the
first to say so (#607). The repository's extra (`.githooks/pre-push.zusatz`) could build the pinned tool of
`.github/lint/requirements.txt` (hashes) into a cache once and run it on the changed Python files — the same version
the CI job uses. Done when a push of an unformatted file from a machine without `ruff` is stopped locally (mutation).

## Done

- `.githooks/pre-push.zusatz` step 0: with no `ruff` on PATH (and outside the sprint lane, where the CI job `lint` runs
  in every lane) it installs `.github/lint/requirements.txt` with `--require-hashes` once into
  `$XDG_CACHE_HOME/tinysesam-ruff/<version>/` (the environment `scripts/check.sh` keeps) and runs `ruff check` and
  `ruff format --check` on the changed Python files only. First push about 2 s for the install, then well under a second.
  Without network it says "NOT checked here" and the push goes on (the kit's rule for a missing tool).
- `tests/test_repo.py` (`prepush_ruff_problems`, five self-probes) keeps the step wired.
- Mutation: a commit with an unformatted file pushed through the kit hook from a shell without ruff stops with "ruff
  format --check is red"; with the step switched off the same push went through ("ruff is not installed here"); the
  formatted file goes through.
- `tests/test_english_code.py` takes the kit's file name `.githooks/pre-push.zusatz` for a kit name (`KIT_NAMES`); the
  first run of #618 was red in `minimal` on it.
