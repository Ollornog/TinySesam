---
type: Bug
title: max_accounts can be exceeded by concurrent account creation
status: erledigt
id: B-26
milestone: M-3
created: '2026-11-29'
---
# B-26 — max_accounts can be exceeded by concurrent account creation

**Story points:** 1 · found in M-3 S2 (T-172)

The account quota of a tenant is checked before the insert, not in the same transaction. Two concurrent registrations can pass the check together and exceed `max_accounts` by one. Acceptance: parallel creations stop at the quota.

## Done (M-3 S3)

- `Store.create_user(..., max_people=)` inserts with `INSERT … SELECT … WHERE (SELECT COUNT(*) …) < ?` — the quota is
  counted in the same statement (SQLite runs one statement atomically under the write lock) and `QuotaReached` comes
  back when it is full; `_create_account` turns it into the same `ConfigError` (field `quota`) as the check before.
- Acceptance: `tests/test_tenant_guards.py` (a creation that passed a stale check is refused; twelve creations at
  once stop exactly at the quota).

Decisions:

- **The check before the INSERT stays** for the clear early answer; the INSERT is the guard.
