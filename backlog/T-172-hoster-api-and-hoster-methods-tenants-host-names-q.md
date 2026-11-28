---
type: Task
title: 'Hoster API and hoster methods: tenants, host names, quotas, lifecycle'
status: offen
points: 8
id: T-172
milestone: M-3
created: '2026-11-28'
---
# T-172 — Hoster API and hoster methods: tenants, host names, quotas, lifecycle

**Story points:** 8 · split from [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md), decision [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)

ADR-20 points 4, 5. Python methods and the server's hoster API (/auth/hoster/api/*, service key with scope hoster): create, rename, lock, archive, delete (only archived, only with the typed tenant ID), host names, quotas; reserved tenants main and hoster cannot be deleted; every change an event an application can follow. TinySesam is the source of the tenant list. Acceptance: API and methods with vectors; delete refused for a non-archived or reserved tenant or a wrong typed ID.
