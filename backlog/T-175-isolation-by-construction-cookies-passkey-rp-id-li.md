---
type: Task
title: 'Isolation by construction: cookies, passkey RP ID, limits and OAuth issuer per tenant'
status: offen
points: 5
id: T-175
milestone: M-3
created: '2026-11-28'
---
# T-175 — Isolation by construction: cookies, passkey RP ID, limits and OAuth issuer per tenant

**Story points:** 5 · split from [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md), decision [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)

ADR-20 points 10, 11. Session cookies host-only per tenant host (a cookie_domain spanning tenants is a configuration error), passkey RP ID = tenant host, throttles and lockouts in the tenant file plus a global per-address limit in memory against spraying across tenants, one OAuth issuer per tenant (its base URL), OAuth clients unknown across tenants. Acceptance: tests per point, mutation of each guard red.

From M-3 S1: the RP ID is the tenant's primary host — decide and test alias hosts of one tenant; measure the global per-address limit across two tenants.
