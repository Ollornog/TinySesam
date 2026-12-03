---
id: T-234
type: Task
title: "Hygiene check mirrors CodeQL py/import-and-import-from"
status: erledigt
points: 1
milestone: M-7
tags: [tests, codeql]
created: '2026-12-03'
---
# T-234 — Hygiene check mirrors CodeQL py/import-and-import-from

**Story points:** 1 · found in [T-145](T-145-panel-browser-tests-account-switch-race-and-cdp-helper.md) (#569)

PR #569 went red only in the CodeQL sprint lane: `tests/test_browser.py` imported `_cdp` both as `import _cdp` and
`from _cdp import Chrome` (`py/import-and-import-from`). `tests/test_repo.py` mirrors other CodeQL rules before the
push (`py/side-effect-in-assert`, a name imported twice, T-155) but not this one, and ruff has no rule for it. Add the
check (module level, same module both ways) with a self-probe, so the finding shows in the pre-push hook.
