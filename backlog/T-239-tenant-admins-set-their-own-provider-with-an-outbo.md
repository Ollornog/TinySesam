---
id: T-239
type: Task
title: "Tenant admins set their own OIDC/LDAP provider, with an outbound guard"
status: erledigt
points: 5
milestone: M-7
tags: [tenants, security]
created: '2026-12-03'
---
# T-239 — Tenant admins set their own OIDC/LDAP provider, with an outbound guard

**Story points:** 5 · found in [T-187](T-187-tenant-administrators-choose-their-sign-in-in-thei.md)

T-187 lets a tenant's administrators choose the sign-in methods in their admin panel; an own OIDC provider or LDAP
directory is still set only by the hoster (`set_tenant_sign_in` with `oidc`/`ldap`, hoster API). A provider is a server
the instance connects to: a customer who sets its address could point the instance into the hoster's network (SSRF —
the OIDC discovery fetch, an LDAP bind to loopback, a private range or a cloud metadata address). A check only when the
address is saved leaves DNS rebinding open, so it was not taken into T-187.

- Only with the hoster's permission per tenant (a switch next to `sign_in_methods`).
- OIDC only over https, LDAP only over ldaps or StartTLS.
- The address is checked **when the connection is made**: resolve, check the IP and connect to exactly that IP, the
  certificate checked against the host name — no rebinding. Refused: loopback, private ranges, link-local, ULA,
  metadata addresses (and the unspecified/multicast ones).
- Optionally an allow list of the hoster.
- An audit event for every change of a tenant's provider (without its secret).
