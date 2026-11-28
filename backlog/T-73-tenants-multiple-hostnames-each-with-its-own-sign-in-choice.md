---
id: T-73
type: Task
title: Tenants — multiple hostnames, each with its own sign-in choice
status: offen
points: 21
milestone: M-3
tags: [idea, tenants, gate, forward-auth, proposal]
created: '2026-11-21'
---
# T-73 — tenants: multiple hostnames, each with its own sign-in choice

**Story points:** 21 (placeholder for the whole idea; larger than 21 once built — split it into entries after the ADR decides).

**Status: decision in progress.** Milestone [M-3](M-3-tenants.md) since 2026-11-28; data model and the gate as the
source settled in [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md) (one database per
tenant). This entry is split into buildable entries once ADR-20 is decided.

Source: a public Go application that wants to ship TinySesam as its bundled gate — for single users as well as for
hosters who run one instance for many customers. Its own design notes ("tenants and sign-in") would rather put the
tenant topic into TinySesam as a feature than build it twice.

## What it would mean

- **A tenant is found by its hostname** — a subdomain of the hoster, optionally a domain of its own. No paths: a
  hostname keeps cookies and the CSP apart, a path would not.
- **Sign-in choice per tenant:**
  - passkey (the default), password + TOTP, password only;
  - OIDC with the tenant's own provider — the client secret per tenant, encrypted in the vault;
  - registration per tenant on or off, otherwise by invitation.
- **Admins per tenant, and a hoster admin.** Every tenant has its own admins. A hoster admin manages tenants only:
  create, lock, delete, set the account quota. They see no content and no account secrets.
- **Strict separation.** Account, passkey (RP ID = the tenant's hostname), session, audit log and throttle belong to
  the tenant. An account of one tenant never opens another.
- **The tenant in the gate header.** The gate passes the tenant on to the application, signed, like user and groups
  (gate token, ADR-9). The application trusts only this header.
- **Single-tenant mode is the default**, and in it nothing about tenants is visible.

## Open questions

- ~~Data model: a `tenant` column on every table versus one database per tenant.~~ One database per tenant (ADR-20).
- Interplay with forward-auth cookies per host, the OAuth authorization server (an issuer per tenant), SAML and LDAP,
  and the rate-limit keys.
- Migration path for existing single-tenant installations.
