---
type: Task
title: Docker acceptance stack with two tenants
status: erledigt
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

## Result (2026-12-02)

- `deploy/quickstart/docker-compose.tenants.yml` over the quickstart's compose file: the gateway from `tenants.toml`
  (`[tenants]`, `gate_token_enabled`, `gate_link_enabled`, `forward_login = "page"` — "direct" needs OIDC as the only
  method), Caddy from `Caddyfile.tenants` (the sign-in hosts in one site; per application host
  `import tenant-app <primary host> <application host>`, the gate template with the tenant's issuer and audience).
- Found on the way: with tenants `http://tinysesam:8000/auth/gate/jwks.json` names no tenant host and gets 404, so
  caddy-jwt never had a key and every gate token took the way back — the template fetches the key set over a loopback
  site with main's host. `acceptance.sh` took TinySesam's own 303 of `/.tinysesam/after-logout` in code-exchange mode
  for the gate; it accepts it now and still fails on the gate's 302.
- `tests/test_quickstart.py` runs a third stack (CI job `gate-caddy`, `TINYSESAM_QUICKSTART_IMAGES`): the hoster API
  creates acme (its own OIDC provider — `tests/_test_idp.py` in a container of the gateway image) and beta
  (passwords); kim signs in through acme's provider, bob with beta's password, each account in its tenant only; each
  application host reaches its tenant through the code exchange, `Remote-Tenant` names it; the other tenant's
  session, connection and gate token are refused at the proxy; `acceptance.sh` passes on both application hosts.
- Mutation: without `issuer_whitelist`/`audience_whitelist` in `Caddyfile.tenants` the other tenant's gate token
  opens the application and the suite turns red.
