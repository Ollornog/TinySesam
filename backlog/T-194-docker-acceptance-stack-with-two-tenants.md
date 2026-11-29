---
type: Task
title: Docker acceptance stack with two tenants
status: offen
points: 3
id: T-194
milestone: M-4
created: '2026-11-29'
---
# T-194 — Docker acceptance stack with two tenants

**Story points:** 3 · found in M-3 S3 (T-178)

The quickstart stack (`deploy/quickstart`, `tests/test_quickstart.py`) runs one tenant. A variant with `[tenants]`, two
tenant hosts behind Caddy over TLS and two identity providers (one tenant with its own OIDC provider, one with
passwords or LDAP) shows the whole chain in containers: the tenant of the host, `Remote-Tenant` at the application,
another tenant's session and gate token refused at the proxy, `acceptance.sh` per tenant host.
