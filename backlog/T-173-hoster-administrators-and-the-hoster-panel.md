---
type: Task
title: Hoster administrators and the hoster panel
status: offen
points: 5
id: T-173
milestone: M-3
created: '2026-11-28'
---
# T-173 — Hoster administrators and the hoster panel

**Story points:** 5 · split from [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md), decision [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)

ADR-20 point 6. Hoster administrators are accounts of the reserved tenant hoster, signed in on the hoster host; a hoster panel shows tenants with names, state and numbers only. No view into accounts, secrets or audit rows of a tenant, no acting as a tenant administrator. Acceptance: browser test of the panel; a hoster session refused on every tenant route.

From M-3 S1: switching tenants off is allowed only while `main` is the only tenant — decide whether the reserved tenant `hoster` counts (today it blocks switching off).
