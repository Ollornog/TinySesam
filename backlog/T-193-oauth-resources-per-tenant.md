---
type: Task
title: OAuth resources per tenant
status: offen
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
