---
type: Task
title: Hourly housekeeping without opening every tenant
status: offen
points: 2
id: T-180
milestone: M-3
created: '2026-11-28'
---
# T-180 — Hourly housekeeping without opening every tenant

**Story points:** 2 · follow-up of M-3 S1

_gc_all opens every tenant database each hour; above open_max it churns the open cache. Clean only tenants opened since the last run, or keep a due time per tenant in the hoster database. Acceptance: 1,000 tenants with open_max 50 — one housekeeping run opens only due tenants and leaves the cache of active tenants in place.
