---
type: Task
title: Gate keys served on every tenant host
status: offen
points: 2
id: T-202
milestone: M-4
created: '2026-12-02'
---
# T-202 — Gate keys served on every tenant host

**Story points:** 2 · found in M-4 S1 (T-194)

With tenants, `/auth/gate/jwks.json` answers only on a host of `main`; the proxy fetching it from the service address gets 404 and every gate token falls back to the slow path. `deploy/quickstart/Caddyfile.tenants` works around it with a loopback site carrying the host of `main`. Serve the gate keys on every host like `/healthz`, then remove the workaround from the template. Test: proxy fetch without a tenant host gets the key set.
