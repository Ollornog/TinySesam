---
type: Task
title: 'Hoster API and hoster methods: tenants, host names, quotas, lifecycle'
status: erledigt
points: 8
id: T-172
milestone: M-3
created: '2026-11-28'
---
# T-172 — Hoster API and hoster methods: tenants, host names, quotas, lifecycle

**Story points:** 8 · split from [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md), decision [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)

ADR-20 points 4, 5. Python methods and the server's hoster API (/auth/hoster/api/*, service key with scope hoster): create, rename, lock, archive, delete (only archived, only with the typed tenant ID), host names, quotas; reserved tenants main and hoster cannot be deleted; every change an event an application can follow. TinySesam is the source of the tenant list. Acceptance: API and methods with vectors; delete refused for a non-archived or reserved tenant or a wrong typed ID.

## Done (M-3 S2)

- Methods of `Tenants` (tier B, server parity through the hoster API): `create_tenant`, `list_tenants`, `get_tenant`,
  `rename_tenant`, `set_tenant_state`, `set_tenant_hosts`, `set_tenant_quotas`, `delete_tenant`, `tenant_events`.
- Hoster API `/auth/hoster/api/*` (`tinysesam/_hoster_api.py`), served by `Tenants.app` on the hosts of the reserved
  tenant `hoster` — so library and server alike. Acceptance: `tests/test_hoster.py` (vectors for every method and
  route, library and server).

Decisions:

- **The hoster host is configured:** `tenants.hoster_host` registers the reserved tenant `hoster` (own file and key)
  at start, like `main` takes the host of `base_url`. Without it there is no tenant `hoster` and no hoster API.
- **"Service key with scope hoster"** = an automation key of a service account of the tenant `hoster`. That tenant
  exists only for the hoster, so no extra role or scope list is needed; a person's (human) key, a session or a key of
  any other tenant is refused. The hoster tenant runs with `allow_signup=False` and `apikey_enabled=True` whatever the
  instance configuration says.
- **Rename changes the display name only**; the ID names the file, binds the key (AAD) and is the claim `ts_tenant`.
- **Reserved tenants stay `active`** and keep their configured primary host (aliases may change).
- **Quota `max_accounts`** (people only) enforced in `_create_account`, read fresh from the hoster database per
  creation; it is the only quota for now.
- **Events** as a feed in the hoster database (`tenant_event`, newest 10,000 kept), read with `after=<last id>`; no
  push hook. The hoster schema stays 1 (tenants are unreleased).
- A changed host list drops the open tenant (closed after its last request), so `base_url`, RP ID and origins follow.
