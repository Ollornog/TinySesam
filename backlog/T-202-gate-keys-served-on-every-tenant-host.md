---
type: Task
title: Gate keys served on every tenant host
status: erledigt
points: 2
id: T-202
milestone: M-4
created: '2026-12-02'
---
# T-202 — Gate keys served on every tenant host

**Story points:** 2 · found in M-4 S1 (T-194)

With tenants, `/auth/gate/jwks.json` answers only on a host of `main`; the proxy fetching it from the service address gets 404 and every gate token falls back to the slow path. `deploy/quickstart/Caddyfile.tenants` works around it with a loopback site carrying the host of `main`. Serve the gate keys on every host like `/healthz`, then remove the workaround from the template. Test: proxy fetch without a tenant host gets the key set.

## Done (2026-12-02, M-4 S2)

- **Which keys:** the instance's gate keyring — every tenant signs with `main`'s (ADR-20 point 9, T-176), so the key set
  of the service address is every tenant's; there are no gate keys per tenant. Served exactly what a tenant host serves
  (`keys.jwks`: the active key and the previous ones within their overlap, public keys only).
- `Tenants.app` answers `GET /auth/gate/jwks.json` before it looks for a tenant — every host (the service address, an
  unknown or archived host, a tenant host alike) and every peer, as `/healthz` does in the server and the single-tenant
  mode serves it; only while `forward_auth_enabled` is on (the route of `_routes_forward`). No tenant file is opened;
  any other path on a host without a tenant still gets 404. Library and server alike (ADR-16).
- `deploy/quickstart/Caddyfile.tenants`: the loopback site with main's host is gone; `jwk_url` asks the upstream.
- Proof: `tests/test_tenant_gate.py` (service address, unknown and archived host, a peer outside `trusted_proxies`: the
  instance's key set; other paths 404; forward auth off: 404; the archived tenant not opened) and
  `tests/test_quickstart.py` (the gate token alone opens each tenant's application — caddy-jwt has the key). Mutation:
  without the answer in `Tenants.app` the service address gets 404 and the suite turns red.
