---
type: Task
title: OAuth resources per tenant
status: erledigt
points: 3
id: T-193
milestone: M-4
created: '2026-11-29'
---
# T-193 — OAuth resources per tenant

**Story points:** 3 · found in M-3 S3 (T-178)

`oauth_resources` is the instance's list, and a resource may not lie on TinySesam's own address. Forward auth on a
resource host decides for the tenant that host belongs to, so a tenant other than `main` issues access tokens (its
database, its issuer) that no resource accepts — the instance configuration cannot name a resource host per tenant.
Isolation is not affected (T-178). Decide how a tenant gets resources on its own hosts — a rule derived from the
instance list (for example the path of each resource on every alias host of the tenant) or a hoster method next to
`set_tenant_hosts` — and prove it with the acceptance matrix (access token at the tenant's resource: 200).

## Decision (2026-12-01, M-4 S1)

**A rule derived from the instance list, no hoster method.** A tenant other than `main` gets the path of each
`oauth_resources` entry on each of its alias hosts — scheme and port as configured, the host replaced, never the
primary host (its TinySesam address). Without an alias it keeps the configured list (its tokens are accepted nowhere,
as before; the configuration check keeps demanding a resource while OAuth is on). `main` keeps its configured list.

Why:
- **Small surface, nothing new to configure.** No new public method (which would need a tier and a route of the hoster
  API), no column in the hoster database (a schema step), no setting. The hoster already decides which hosts are a
  tenant's (`set_tenant_hosts`, ADR-20 point 4); an alias host is an application host of the tenant by that decision.
- **The same circle as T-192.** A tenant trusts exactly its host names: redirect targets, `forward_apps`,
  `oidc_clients` — and now its resources. It no longer carries `main`'s resource hosts.
- **Safe by construction.** Forward auth routes an alias to its tenant, so only that tenant's store can know the token;
  the audience binds a token to one alias and path. A token of another tenant is unknown there (acceptance matrix).
- The hoster method stays possible later if a tenant needs a path the instance list does not have; nothing here
  would have to be undone.

Proof: `tests/test_tenant_acceptance.py` (beta's token at `https://login.beta.example/mcp` 200 with `Remote-Tenant:
beta`, the tokens of main and acme there 401; beta's at main's resource 401) and `tests/test_tenant_isolation.py`
(the rule: several aliases, port, primary host, no alias, `main`, `set_tenant_hosts` at once, the resource document).
