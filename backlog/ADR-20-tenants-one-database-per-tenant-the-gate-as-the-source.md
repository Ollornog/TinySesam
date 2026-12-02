---
id: ADR-20
type: Decision
title: "Tenants: one database per tenant, found by host name, the gate as the source of the tenant list"
status: erledigt
tags: [architecture, tenants, gateway, security]
created: 2026-11-28
---
# ADR-20 — Tenants: one database per tenant, the gate as the source

**Status: decided** by the maintainer on 2026-11-28: points 1 and 2 and the direction first, the remaining points and
the recommendations of the open questions with "passt" the same day. [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md)
is split into T-170 to T-178 of [M-3](M-3-tenants.md).

## Context

TinySesam is a building block for other developers' applications. An application that serves many customers from one
instance — a hoster's offer, a SaaS — needs tenants in its sign-in: separate accounts, administrators and sign-in
choices per customer, and a tenant it can trust on every request. **TinySesam defines tenancy; applications build it
in** — the same direction as accounts, roles and permissions: the application does not keep a second book of who
belongs where. The first application to adopt it is a public Go document system that signs in only through the gate
and holds a placeholder for tenants until the gate has them.

What an application gets:

- the tenant as a signed value checked by its gate client — `Remote-Tenant` in header mode, a claim in token mode
  ([T-84](T-84-token-mode-delivery-to-the-application.md)), or the tenant of the request in library mode;
- one tenant list, kept by TinySesam: the application reads the tenant, it does not map host names itself (it may
  compare as a second check) and manages tenants through TinySesam's hoster API, not a list of its own;
- the single-tenant mode without any tenant claim keeps working exactly as today.

Hardening and the independent review ([M-4](M-4-trust-hardening-and-launch.md)) come after this milestone, so that they
cover the state that stays.

## Options for the data

- **A tenant column on every table.** One file, one migration, one backup; a hoster overview is one query. But SQLite
  has no row-level security: every query of every store building block must carry the tenant, and one forgotten
  condition — redeeming a one-time link, a throttle row, a reset token — opens an account of one customer to another.
  Unique keys and foreign keys all become composite. One tenant under attack holds the single writer lock for all.
  Deleting, exporting or restoring one tenant means rows across every table.
- **One database per tenant** (chosen). A request opens only the file of its tenant, so a foreign row is not filtered
  out but absent. The store code stays as it is. A tenant is deleted, exported, backed up and restored as a file; it can
  have a key of its own; an attack on one tenant writes only its file. The price: a hoster overview reads N files (a
  small hoster database holds the counters), and a schema step runs per file at its first open, as it already does.

## Decision

1. **A tenant is a host name** (a subdomain of the hoster, optionally a domain of its own; several names per tenant),
   never a path: a host keeps cookies, CSP and the passkey RP ID apart. *(settled 2026-11-28)*
2. **One SQLite database per tenant**, chosen by the request's host name; a small **hoster database** holds the tenants,
   their host names, state, quotas, allowed sign-in methods and the hoster administrators. Without tenants nothing
   changes: one database, no hoster database, no claim, no header. *(settled 2026-11-28)*
3. **Host name to tenant:** the host is read only from a request that came through a trusted proxy and must match a
   registered name exactly; an unknown host gets 404 and touches no tenant file. `base_url` per tenant is derived from
   its primary host name — the rule "addresses come from `base_url`, never from `Host`" holds per tenant.
4. **The gate is the source of the tenant list.** A hoster API on the hoster host (`/auth/hoster/api/*`, service key
   with scope `hoster`) creates, renames, locks, archives and deletes tenants and edits host names and quotas; every
   change is an event the application can follow. The application's hoster area calls this API instead of keeping its
   own book.
5. **Lifecycle in three stages, as the application has them:** *locked* (sign-in refused, data kept), *archived* (the
   tenant is out of service, its hosts answer 404), *deleted* (only from archived, only with the typed tenant ID; the
   file and its key are destroyed, the ID becomes free). Reserved tenants (`main`, `hoster`) cannot be deleted.
   **Export** of a tenant's accounts as a TinySesam backup of its file.
6. **Hoster administrators are accounts of the reserved tenant `hoster`**, signed in on the hoster host. They manage
   tenants only — names, state, numbers — and never see accounts, secrets or audit rows of a tenant. There is no "act as
   a tenant administrator". Every tenant has administrators of its own.
7. **Sign-in per tenant** within what the hoster allows: passkey (default), password + TOTP, password only, OIDC with
   the tenant's own provider (groups from a claim, account by `preferred_username`), **LDAP per tenant** (small
   companies with a directory), registration on or off (default off, invitations otherwise). SAML only per instance for
   now. A tenant's provider secrets are stored in the tenant's vault.
8. **One key per tenant for secrets at rest**, wrapped by the instance key and kept in the hoster database (envelope);
   deleting the tenant destroys its key with the file.
9. **The tenant in the gate:** claim `ts_tenant` in the gate token and header `Remote-Tenant`, stripped from the client
   by every template and set by TinySesam like `Remote-Permissions`. One gate signing key per instance; the claim is
   signed, and the gate clients check that `ts_tenant` belongs to the request's host. Spec and all five gate clients
   gain the field; a client without a configured tenant mapping ignores it, so single-tenant applications see no change.
10. **Isolation by construction, then by test:** session cookies are host-only per tenant host (a `cookie_domain`
    spanning tenants is a configuration error), throttles and lockouts live in the tenant's file, a global per-address
    limit in memory guards against spraying across tenants. An acceptance test tries every route of tenant A with
    sessions, links, keys, tokens and passkeys of tenant B.
11. **The OAuth authorization server has one issuer per tenant** (the tenant's base URL); clients registered in one
    tenant are unknown in another.
12. **Library and server alike** (ADR-16, the promise of M-2). The server is built from the library, so tenants live in
    the library: per request TinySesam picks the tenant's store by the host, and the application works with the
    tenant's `auth` as it does today; the hoster functions are Python methods too, the server serves them as the hoster
    API. The acceptance matrix gains the axis "with tenants" for library and server.

## Settled questions (maintainer, 2026-11-28)

- Expected size per instance: 10, 100, 1,000+ tenants? **Design for 1,000** (files opened on demand, a bounded cache of
  open connections).
- Grace before a deleted tenant's ID is free again: **none beyond the archive stage** (archiving is the grace).
- SAML per tenant: **not now** (Entra works through OIDC).

## Amendment (maintainer, 2026-11-29, after M-3 S2)

- Point 7, "passkey (default)": **as long as the hoster sets nothing, a tenant signs in like the instance** (its
  configuration). Nothing breaks when tenants are switched on, and it runs without the `passkey` extra. A hoster who
  wants passkey only allows only `passkey` (`set_tenant_sign_in_methods`).

## Amendment (M-4 S1, 2026-12-01, T-193)

- Point 11, resources: **a tenant's OAuth resources are derived, not configured** — the path of each `oauth_resources`
  entry on each alias host of the tenant (never its primary host; `main` keeps its configured list; a tenant without
  an alias keeps the configured list, whose hosts decide for another tenant). The hoster gives a tenant a resource host
  with `set_tenant_hosts`; no hoster method and no setting per tenant. Decided in the sprint under the repository's
  rules (small surface, no setting without a reader); reasons in
  [T-193](T-193-oauth-resources-per-tenant.md).
- **A tenant without an alias has OAuth off** (M-4 S2, 2026-12-02, [T-203](T-203-tenant-without-alias-hosts-while-oauth-is-on.md)):
  it has no resource, so instead of the configured list (tokens accepted nowhere) its OAuth server is off; the start
  and the hoster methods that leave a tenant without an alias warn.

## Consequences

- New hoster database with its own schema and stamp; tenant files use the existing schema and steps.
- [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md) is split into entries of
  [M-3](M-3-tenants.md) after this decision; [T-84](T-84-token-mode-delivery-to-the-application.md) joins M-3 because
  token mode carries `ts_tenant`.
- **The existing database becomes the tenant `main`** (precision of point 2, maintainer 2026-11-28, T-170): switching
  tenants on keeps `db_path` as the file of the reserved tenant `main`, with the host of `base_url` as its primary host
  name — nothing is copied, no row migrates, accounts, sessions, passkeys, TOTP, API keys and open links keep working;
  the hoster database comes into being at that start. Switching off is possible while `main` is the only tenant and is
  refused with other tenants.
- Applications adopt it after the release that closes M-3: they read the signed tenant, drop an own host-to-tenant map
  and manage tenants through the hoster API. The first adopter's own hoster area then calls that API or goes.
