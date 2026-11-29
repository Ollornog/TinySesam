---
type: Task
title: Hourly housekeeping without opening every tenant
status: erledigt
points: 2
id: T-180
milestone: M-3
created: '2026-11-28'
---
# T-180 — Hourly housekeeping without opening every tenant

**Story points:** 2 · follow-up of M-3 S1

_gc_all opens every tenant database each hour; above open_max it churns the open cache. Clean only tenants opened since the last run, or keep a due time per tenant in the hoster database. Acceptance: 1,000 tenants with open_max 50 — one housekeeping run opens only due tenants and leaves the cache of active tenants in place.

## Done (M-3 S3)

- `Tenants._gc_all` cleans only the tenants that are due (`_gc_due`): every tenant used since the last run (marked on
  every lease of a request or `open`), and of the others those not cleaned within `SWEEP_SEC` (a day), the longest ago
  first, at most `ceil(N / SWEEP_RUNS)` per run. Archived tenants never; a failed one stays due.
- A tenant opened for the housekeeping is opened **cold** (`_acquire(cold=True)`): it does not count as a use, an open
  tenant keeps its place in the order, a tenant opened for it goes to the front of the set and is the first to close.
- Acceptance: `tests/test_tenant_housekeeping.py` — 1,000 tenants, `open_max` 50, after a restart: one run cleans the
  ten in use and 42 others (opening only those), the ten stay open, at most 50 open; a day of hourly runs reaches every
  tenant with at most 42 opened per run; within the day only a used one is cleaned and nothing is opened.

Decisions:

- **In memory, not in the hoster database:** the time of the last run per tenant lives in the process. After a restart
  the sweep starts again, spread over the day — no schema change of the hoster database, and a lost time costs one
  extra clean-up at most.
- **The day as the upper bound:** expired rows of an unused tenant authenticate nothing; what has a deadline (unconfirmed
  accounts, the account API's grace, the audit retention) is met within a day.
- The start's own opening of `main` (and `hoster`) is no use.
