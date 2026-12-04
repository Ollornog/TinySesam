---
type: Task
title: Own-provider form in the tenant's Sign-in tab and the switch in the hoster panel
status: erledigt
id: T-245
points: 3
milestone: M-7
created: '2026-12-04'
---
# T-245 — Own-provider form in the tenant's Sign-in tab and the switch in the hoster panel

**Story points:** 3 · found in [T-239](T-239-tenant-admins-set-their-own-provider-with-an-outbo.md)

T-239 lets a tenant's administrators set their own OIDC provider or LDAP directory through `POST <admin>/api/sign_in` (`oidc`/`ldap` in the body) once the hoster allows it (`set_tenant_own_providers`, hoster API `PUT …/own_providers`). Neither panel shows it yet: the tab **Sign-in** of the admin panel has no form for the provider (issuer, client ID and secret; directory URL, StartTLS, bind DN and password, base — the secret only as set/not set, a new address asks for it again), and the hoster panel has no switch per tenant next to the allowed methods. Add both, with the confirmation dialog of the tab and a browser test (`tests/test_tenant_sign_in_browser.py`, `tests/test_hoster_panel_browser.py`).
