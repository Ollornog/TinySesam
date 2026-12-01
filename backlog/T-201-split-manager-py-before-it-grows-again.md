---
type: Task
title: Split manager.py before it grows again
status: erledigt
points: 2
id: T-201
milestone: M-4
created: '2026-11-29'
---
# T-201 — Split manager.py before it grows again

**Story points:** 2 · found in M-3 S3

`tinysesam/manager.py` is at 1,495 of 1,500 lines (`tests/test_store_parts.py`). Move a group of methods into a `_manager_<part>.py` building block before the next feature needs room.

## Done (2026-12-01)

The constructor's tail moved into the building block `tinysesam/_manager_startup.py`: `_start_clients` (LDAP, SAML,
OIDC, passkey clients and the warning about a missing extra) and `_start_checks` (demo mode and the start notices
about existing data). The constructor calls both, so the block loads with every instance; importing the package loads
nothing new. `manager.py`: 1,495 → 1,297 lines; `tests/api_surface.json` unchanged.
