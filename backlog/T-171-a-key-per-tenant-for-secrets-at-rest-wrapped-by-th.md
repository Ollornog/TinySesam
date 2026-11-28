---
type: Task
title: A key per tenant for secrets at rest, wrapped by the instance key
status: erledigt
points: 5
id: T-171
milestone: M-3
created: '2026-11-28'
---
# T-171 — A key per tenant for secrets at rest, wrapped by the instance key

**Story points:** 5 · split from [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md), decision [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)

ADR-20 point 8. Every tenant file gets its own vault key, stored wrapped (envelope) by the instance key in the hoster database; rotation of the instance key rewraps only. Deleting a tenant destroys its key with the file. Acceptance: a tenant file copied to another tenant cannot decrypt; after delete the wrapped key is gone.
