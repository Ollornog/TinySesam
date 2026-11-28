---
type: Task
title: CodeQL py/unused-global-variable on _URLS_AND_HASHES in test_english_code.py
status: erledigt
points: 1
id: T-154
milestone: M-7
created: '2026-11-28'
---
# T-154 — CodeQL py/unused-global-variable on _URLS_AND_HASHES in test_english_code.py

**Story points:** 1

Open main finding `py/unused-global-variable` on `_URLS_AND_HASHES` in `tests/test_english_code.py` (module global used inside a function, the same pattern T-104 fixed). Rewrite it, or dismiss it with an entry in `accepted.md`.

Done 2026-11-28: rewritten — `urls_and_hashes()` (cached) instead of the module global `_URLS_AND_HASHES`; alert 306 stays dismissed, its row in `.github/codeql/accepted.md` names the rewrite.
