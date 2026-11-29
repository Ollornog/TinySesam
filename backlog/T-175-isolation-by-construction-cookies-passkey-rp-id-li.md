---
type: Task
title: 'Isolation by construction: cookies, passkey RP ID, limits and OAuth issuer per tenant'
status: erledigt
points: 5
id: T-175
milestone: M-3
created: '2026-11-28'
---
# T-175 — Isolation by construction: cookies, passkey RP ID, limits and OAuth issuer per tenant

**Story points:** 5 · split from [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md), decision [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)

ADR-20 points 10, 11. Session cookies host-only per tenant host (a cookie_domain spanning tenants is a configuration error), passkey RP ID = tenant host, throttles and lockouts in the tenant file plus a global per-address limit in memory against spraying across tenants, one OAuth issuer per tenant (its base URL), OAuth clients unknown across tenants. Acceptance: tests per point, mutation of each guard red.

From M-3 S1: the RP ID is the tenant's primary host — decide and test alias hosts of one tenant; measure the global per-address limit across two tenants.

## Done (M-3 S2)

- Cookies: `cookie_domain` with tenants is a configuration error (`tenant_findings`); a tenant's sign-in sets no
  `Domain`.
- Passkeys: RP ID = primary host on every host; passkey origins = the primary host and the aliases under its domain.
- Limits: `tenants._TenantLimiter` — each tenant's keys in a namespace of its own within the instance's one limiter;
  `_rate_ok` takes the per-address budget from the shared limiter. Lockouts in the tenant's file (unchanged).
- OAuth: issuer = the tenant's base URL; clients live in the tenant's database.
- Acceptance: `tests/test_tenant_isolation.py`, every guard with a mutation (7, all red).

Decisions:

- **Alias hosts and the RP ID:** the RP ID stays the primary host (one passkey per person and tenant, whatever host
  they come by). An alias under the primary's domain is a passkey origin; an alias of another domain is not — the
  browser would refuse the RP ID there, and listing it made the configuration check stop the tenant's start (a bug
  found here: a tenant with a foreign alias and passkeys answered 503). Related Origin Requests
  (`/.well-known/webauthn`, WebAuthn Level 3) would let such an alias use the primary's passkeys in the browsers that
  support it; not built now (browser support, a relaxed configuration check) — a follow-up if a hoster needs it.
  After a change of the primary host the old passkeys do not sign in (documented).
- **Global limit per address = the instance's sign-in budget** (`rate_limit_max` per window), shared by all tenants —
  the budget an address had at a single-tenant instance; measured with two tenants (3 attempts on acme, then beta
  refuses the same address at once). Every other in-memory key is per tenant: found while measuring, account IDs and
  names of different tenants shared mail and notice throttles.
- **OAuth clients across tenants:** unknown by construction (one database per tenant); the test proves it at the door
  (`/auth/oauth/authorize` of the other tenant refuses the client).
