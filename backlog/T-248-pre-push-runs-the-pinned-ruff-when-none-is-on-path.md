---
type: Task
title: Pre-push runs the pinned ruff when none is on PATH
status: offen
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
