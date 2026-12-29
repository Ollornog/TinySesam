---
type: Task
title: App API that reads the effective role to permission mapping of its own application
status: erledigt
id: T-271
milestone: M-4
points: 3
created: '2026-12-29'
---
# T-271 — App API that reads the effective role to permission mapping of its own application

An application behind the gate (UnderDoc) wants to check at start whether the roles on its allowlist carry the permissions it reserves for administrators. GET /auth/api/apps/{id}/permissions with an automation key of the application's own service account (scope permissions:read) returns the effective mapping as permissions_of evaluates it: roles with their active, current permissions, admin_implies_permissions and what administrators get. Read-only, only the key's own application; Go helper FetchPermissionMap.

## Done

- `TinySesam.permission_map(app)` and `GET /auth/api/apps/{id}/permissions` (`tinysesam/_permissions_api.py`), rights
  and negatives in `tests/test_permissions_server.py` (d): own key only, no key, a wrong key, another application's key,
  a person's key, without `permissions:read`, read-only, throttled; agreement with `permissions_of` per role and for an
  administrator.
- Go: `FetchPermissionMap`, `PermissionMap` (`Of`, `RolesWith`), `PermissionMapError` (`clients/go/permissions_test.go`).
- Spec §3.4, both READMEs, `clients/go/README.md`, `CONFIGURATION.md`.
