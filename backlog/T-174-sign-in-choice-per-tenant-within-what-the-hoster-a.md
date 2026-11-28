---
type: Task
title: Sign-in choice per tenant within what the hoster allows
status: offen
points: 8
id: T-174
milestone: M-3
created: '2026-11-28'
---
# T-174 — Sign-in choice per tenant within what the hoster allows

**Story points:** 8 · split from [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md), decision [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)

ADR-20 point 7. Per tenant: passkey (default), password and TOTP, password only, OIDC with the tenant's own provider (groups from a claim, account by preferred_username), LDAP per tenant, registration on or off (default off). The hoster sets the allowed methods; provider secrets live in the tenant's vault. SAML stays per instance. Acceptance: two tenants with different methods and providers in the acceptance stack.
