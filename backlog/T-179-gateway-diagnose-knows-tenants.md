---
type: Task
title: gateway diagnose knows tenants
status: erledigt
points: 1
id: T-179
milestone: M-3
created: '2026-11-28'
---
# T-179 — gateway diagnose knows tenants

**Story points:** 1 · follow-up of M-3 S1

diagnose and keys list on a tenants instance look at one database only. With [tenants]: list the tenants of the hoster database, per tenant schema, key source and update blockers, and the hoster database itself. Acceptance: a tenants instance with two tenants and one broken key shows the broken tenant.

## Done (M-3 S2)

`tinysesam diagnose` / the gateway's `diagnose` with `[tenants]`: hoster database schema and kind, counts per state,
per tenant state, file schema, key source (wrapped key opens with the instance key or not, missing), update blockers;
tenant IDs numbered in ID order (the report is meant for a public bug form). `keys list` per tenant is
`keys list --tenant <id> --config …` (T-177). Acceptance: `tests/test_diagnose.py` part 7 (two tenants, a tampered
wrapped key and a missing file show on their tenant).
