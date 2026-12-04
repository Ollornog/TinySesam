---
type: Task
title: Hoster panel resets a tenant's own sign-in choice
status: erledigt
id: T-243
points: 2
milestone: M-7
created: '2026-12-04'
---
# T-243 — Hoster panel resets a tenant's own sign-in choice

**Story points:** 2 · found in [T-242](T-242-tests-for-the-unchecked-s5-cases-a-tenant-admin-s.md)

The panel dialog of T-187 tells a tenant's administrators that only the hoster can set the sign-in back after they locked themselves out. The hoster can — through `set_tenant_sign_in(id, None)` and the hoster API (`PUT …/sign_in {"methods": null}`, both driven end to end by `tests/test_tenant_admin_sign_in.py`) — but not in the hoster panel: it changes only the allowance (`sign_in_methods`), and narrowing the allowance below the tenant's choice is refused by the configuration check (no method left). Add a panel action that shows the tenant's choice and sets it back to the configured sign-in (fresh confirmation, event `tenant.sign_in` with the panel actor), with a browser test.
