---
type: Task
title: 'Tenant core: hoster database and the store of a tenant chosen by host name'
status: erledigt
points: 8
id: T-170
milestone: M-3
created: '2026-11-28'
---
# T-170 — Tenant core: hoster database and the store of a tenant chosen by host name

**Story points:** 8 · split from [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md), decision [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)

ADR-20 points 2, 3, 12. A tenant registry in the library: a small hoster database (tenants, host names, state, quotas, allowed sign-in methods), one SQLite file per tenant opened on demand with a bounded cache of open connections (designed for 1,000 tenants), the tenant of a request found by exact host match behind a trusted proxy, unknown host 404 without touching a tenant file, base_url per tenant from its primary host name. The application gets the tenant's auth per request; without tenants nothing changes (one file, no hoster database). Server configuration [tenants] in the TOML file. Acceptance: two tenants on two hosts in one process, library and server; a single-tenant installation is byte-for-byte unchanged in behaviour.
