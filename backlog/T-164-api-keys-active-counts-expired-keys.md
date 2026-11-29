---
type: Task
title: api_keys_active counts expired keys
status: erledigt
points: 1
id: T-164
milestone: M-3
created: '2026-11-28'
---
# T-164 — api_keys_active counts expired keys

**Story points:** 1

Follow-up of T-106. The account overview's api_keys_active counts keys past expires_at; the list follows it on purpose and an expired key shows by expires_at. Count only keys that are neither revoked nor expired, or rename the field. Acceptance: test with one expired key.

## Done (M-3 S3)

- `Store.count_active_api_keys`: not revoked and not past `expires_at` — the rule of `verify_api_key`. It feeds the
  account overview's `api_keys_active`, the password-change result and the account JSON alike; the list `api_keys`
  still shows an expired key by its `expires_at`.
- Acceptance: `tests/test_account_overview.py` A11b (one expired key: listed, not counted, does not sign in).
  Mutation: 1, 1 red.

Decision: **count, do not rename** — every reader of the number means "keys that still sign in".
