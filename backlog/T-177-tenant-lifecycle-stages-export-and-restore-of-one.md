---
type: Task
title: Tenant lifecycle stages, export and restore of one tenant
status: offen
points: 3
id: T-177
milestone: M-3
created: '2026-11-28'
---
# T-177 — Tenant lifecycle stages, export and restore of one tenant

**Story points:** 3 · split from [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md), decision [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)

ADR-20 point 5. Locked (sign-in refused, data kept), archived (hosts answer 404), deleted (file and key destroyed, ID free). CLI and methods: backup, export and restore of one tenant's file without touching others. Acceptance: each stage measured on its hosts; restore of one tenant leaves the others unchanged.
