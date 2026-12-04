---
id: T-238
type: Task
title: "Hygiene check mirrors CodeQL py/unsafe-cyclic-import and py/unused-global-variable"
status: erledigt
points: 2
milestone: M-7
tags: [tests, codeql]
created: '2026-12-03'
---
# T-238 — Hygiene check mirrors CodeQL py/unsafe-cyclic-import and py/unused-global-variable

**Story points:** 2 · found in [T-237](T-237-split-the-modules-that-the-format-pass-pushed-over.md) (#580)

PR #580 went red three times only in the CodeQL sprint lane, with rules the pre-push hook does not mirror: 31
`py/unsafe-cyclic-import` (a new module imported names of `gate_client` at the top while the client named the
module's names in an `if TYPE_CHECKING:` import — CodeQL counts that import as executed), then `py/cyclic-import` (the
same cycle through an import inside a function), and twice `py/unused-global-variable` (a private module constant used
only by the modules that import it: the index `_PART_METHODS`, then `_FETCH_TIMEOUT` and `_MAX_JWKS_BYTES` of
`_gate_base.py`). Mirror both in
`tests/test_repo.py` like `py/import-and-import-from` (T-234): an import cycle between modules of `tinysesam/` in the
forms CodeQL flagged in #580 (a `TYPE_CHECKING` import, an import inside a function) — measured first against main,
where `templates.py` and `_area.py` import each other inside functions without a finding —, and a private
module-level name no other statement of its module uses and no `__all__` names. Each with a self-probe from #580.
