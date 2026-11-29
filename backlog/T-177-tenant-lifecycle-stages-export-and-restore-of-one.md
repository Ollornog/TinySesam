---
type: Task
title: Tenant lifecycle stages, export and restore of one tenant
status: erledigt
points: 5
id: T-177
milestone: M-3
created: '2026-11-28'
---
# T-177 — Tenant lifecycle stages, export and restore of one tenant

**Story points:** 5 (was 3; +2 from M-3 S1) · split from [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md), decision [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)

ADR-20 point 5. Locked (sign-in refused, data kept), archived (hosts answer 404), deleted (file and key destroyed, ID free). CLI and methods: backup, export and restore of one tenant's file without touching others. Acceptance: each stage measured on its hosts; restore of one tenant leaves the others unchanged.

From M-3 S1 (T-170/T-171): the CLI (`keys`, `backup`, `restore`, …) opened on a tenant file does not find the tenant's wrapped key, and export/backup must carry it; `locked`/`archived` exist as a column of the hoster database but are not enforced yet — both belong here.

## Done (M-3 S2)

- At the door (`Tenants.app`, one read `HosterStore.lookup_host`): `locked` → 403 on every route of the tenant's hosts,
  `archived` → 404; neither opens the tenant's file; housekeeping skips archived tenants.
- `Tenants.export_tenant` / `restore_tenant` (tier B, library; the server's way is the command line) and
  `tinysesam tenants list|export|restore`, `keys`/`gate-key --tenant` (`tinysesam/_tenant_files.py`). Acceptance:
  `tests/test_tenant_lifecycle.py` (each stage on its hosts, export opens single-tenant, restore leaves the others
  byte-identical, refusals, command line).

Decisions:

- **Locked closes the whole tenant** (403 for sign-in, sessions, pages and forward-auth), not only the sign-in form: a
  hoster locks a customer to stop the service; the data stay and open sessions count again after unlocking.
- **An export carries the tenant's key in plain beside the copy** (`<file>.key`, 0600, noted `tenant:<id>`), so it is
  a self-contained single-tenant backup a leaving customer can open. `main` never exports the instance key.
- **Restore only into the same tenant** (the note in the key file decides; a key file without notes is accepted) —
  moving a tenant's data into another ID is no restore.
- The tenant's vault key is not rotated by `keys rotate`; that stays with the hoster database (a later task if needed).
