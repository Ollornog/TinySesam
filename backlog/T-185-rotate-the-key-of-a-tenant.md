---
type: Task
title: Rotate the key of a tenant
status: offen
id: T-185
milestone: M-4
created: '2026-11-29'
---
# T-185 — Rotate the key of a tenant

**Story points:** 3 · found in M-3 S2 (T-177)

Each tenant has its own envelope key wrapped by the instance key; `keys rotate --tenant` refuses today. Add rotation of a tenant key with reencrypt of the tenant's secrets and retiring the old key, library and command line. `main` keeps the instance key and its rotation path.
