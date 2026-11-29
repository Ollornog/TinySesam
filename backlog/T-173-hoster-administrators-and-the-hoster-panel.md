---
type: Task
title: Hoster administrators and the hoster panel
status: erledigt
points: 5
id: T-173
milestone: M-3
created: '2026-11-28'
---
# T-173 — Hoster administrators and the hoster panel

**Story points:** 5 · split from [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md), decision [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)

ADR-20 point 6. Hoster administrators are accounts of the reserved tenant hoster, signed in on the hoster host; a hoster panel shows tenants with names, state and numbers only. No view into accounts, secrets or audit rows of a tenant, no acting as a tenant administrator. Acceptance: browser test of the panel; a hoster session refused on every tenant route.

From M-3 S1: switching tenants off is allowed only while `main` is the only tenant — decide whether the reserved tenant `hoster` counts (today it blocks switching off).

## Done (M-3 S2)

- The hoster panel `/auth/hoster` (`tinysesam/_hoster_panel.py`), served by `Tenants.app` on the hosts of the tenant
  `hoster` beside the hoster API — library and server alike; elsewhere 404. JSON under `/auth/hoster/panel/tenants`.
- `tinysesam tenants admin --config … <user>`: the first hoster administrator on the server.
- Acceptance: `tests/test_hoster_panel.py` (who may, what it shows, every action, a hoster session on 73 route/method
  pairs of a tenant answers like no cookie, switching off, the command line; library and server) and
  `tests/test_hoster_panel_browser.py` (sizes and themes, the actions in own dialogs, a planted hoster session on a
  tenant's host).

Decisions:

- **A hoster administrator is an administrator (`is_admin`) of the tenant `hoster`**, with a session — no new role:
  the tenant exists only for the hoster, so its administrators are the hoster's. Its own admin panel manages them.
- **The panel calls the `Tenants` methods directly** (actor `panel:<name>`), not the hoster API: the API stays for
  service keys, the panel for sessions with CSRF and step-up; an API key on the panel is refused.
- **"Numbers"** = accounts of people and service accounts, counted read-only in the tenant's file (no `TinySesam`
  opened, nothing else read), 100 tenants per list request — no counter columns in the hoster database (schema stays 1).
- **Switching off: the reserved `hoster` does not count.** It holds the hoster's own accounts, no customer's; nobody
  loses access to anything of theirs. Switching off is allowed while `main` (and `hoster`) are the only tenants; the
  hoster database and the file of `hoster` stay and come back when tenants are switched on again. Customer tenants
  still refuse the start and are named alone.
- **The first hoster administrator from the command line** (`tinysesam tenants admin`): nobody registers into
  `hoster`, and the claim token of a fresh tenant needs an account first.
