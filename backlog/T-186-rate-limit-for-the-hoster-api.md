---
type: Task
title: Rate limit for the hoster API
status: erledigt
points: 1
id: T-186
milestone: M-4
created: '2026-11-29'
---
# T-186 — Rate limit for the hoster API

**Story points:** 1 · found in M-3 S2 (T-172)

`/auth/hoster/api/*` relies on the API key check alone. Add a limiter of its own (per key and per address) like the account API.

## Done (2026-12-01, M-4 S1)

`tinysesam/_hoster_api.py`: `PER_ADDRESS_MINUTE` (300, counted before the key check, so guessed keys count) and
`PER_KEY_MINUTE` (120, after it, keyed by the key's stored peppered digest, `Store.token_digest` — a plain SHA-256
of the key was a new CodeQL finding, `py/weak-sensitive-data-hashing`) in the hoster tenant's namespace of the
instance limiter, like the permission API's reads; 429 `too_many` with `Retry-After: 60`. No setting: fixed budgets,
as the permission API has. Proof: `tests/test_hoster.py` (key budget spent → 429 from any address, the other key 200;
address budget spent with guessed keys → 429 also for a valid key, another address 200); mutation of each of the two
checks → red.
