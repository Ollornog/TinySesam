---
type: Task
title: 'The tenant in the gate: ts_tenant, Remote-Tenant and the five gate clients'
status: erledigt
points: 8
id: T-176
milestone: M-3
created: '2026-11-28'
---
# T-176 — The tenant in the gate: ts_tenant, Remote-Tenant and the five gate clients

**Story points:** 8 · split from [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md), decision [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)

ADR-20 point 9. Claim ts_tenant in the gate token and header Remote-Tenant, stripped from the client and set by TinySesam in every proxy template (Caddy, nginx, Traefik, measured through real proxies); spec section and vectors; the five gate clients check that ts_tenant belongs to the request's host and ignore it without a configured tenant mapping. Acceptance: vectors incl. a tenant of another host; forged Remote-Tenant never reaches the application.

From M-3 S1: (1) the gate key is one per tenant today (T-170), ADR-20 point 9 wants one per instance — decide here, with the JWKS route and the proxies' `jwk_url` in mind. (2) T-84 settled the transport: `ts_tenant` is a claim of the gate token and travels through every template; the templates only add the strip line for `Remote-Tenant`, the set lines on the way back and `ts_tenant` in `meta_claims` of Caddyfile.gate. (3) The gate clients default to the cookie; behind the templates in token mode the token arrives in `X-TinySesam-Gate-Token` — decide whether the clients default to that header or the docs say it louder.

## Done (M-3 S3)

- Server: slot `tenant` (`Remote-Tenant`, claim `ts_tenant`) for a tenant of `Tenants`, always and only there
  (`_forward_header_map`, `_forward_values`); `forward_headers["tenant"]` renames, an empty value or the slot without
  tenants stops the start. `/auth/forward` and `/auth/verify` pick the tenant of `X-Forwarded-Host` (`tenants._tenant_of`).
  A tenant issues gate tokens only for its own host names (`_gate_hosts`, `auth._tenant_hosts`).
- One gate key per instance: `Tenants` lends `main`'s gate keyring to every tenant (`_tenant_gate_keyring`); `main` opens
  first at every start; `tinysesam keys … --purpose gate --tenant` refuses.
- Templates: strip and set lines for `Remote-Tenant` in every template, `ts_tenant` in `meta_claims` and on the fast path
  of `Caddyfile.gate`, a commented `proxy_set_header Host $host` for tenant mappings in `nginx.conf`; `acceptance.sh`
  sends a forged `Remote-Tenant` (without sign-in, on the share path, with a session).
- Spec §3.5, error class `tenant`, attack classes `tenant-mapping`, `tenant-other-host`, `tenant-missing`;
  `spec/vectors/tenant.json` (13 header, 9 token vectors) from TinySesam's own paths; the earlier files are unchanged.
- The five clients: Python `GateClient(tenants=…)`, `Identity.tenant`, `TenantError`; Go `Config.Tenants`,
  `HeaderNames.Tenant`, `VerifyHost`, `RequestHost`, `ClassTenant`; Rust `TenantMap`, `with_tenants`,
  `with_tenant_header`, `…_for_host`, `HeaderError::Tenant`/`TokenError::Tenant`; JS/TS `tenants`, `GateRequest.host`,
  `verify(jws, host)`, `requestHost`; PHP `tenants:` on both factories, `GateRequest` host, `verify($jws, $host)`,
  `ErrorClass::Tenant`. Each runs `tenant.json`.
- Acceptance: `tests/test_tenant_gate.py` (headers, claims, the tenant of the application's host, aliases, one key,
  issuing hosts, single-tenant unchanged, slot rules, command line, the Python client against real tokens);
  `test_gate_vectors.py` with three new relaxations; `test_remote_auth.py`, `test_acceptance_script.py`,
  `test_gate_caddy.py` and `test_proxies.py` (real Caddy, nginx, Traefik) with a forged `Remote-Tenant`.

Decisions:

- **(1) One gate key per instance** (ADR-20 point 9 as written): `main`'s keyring signs for every tenant, one JWKS on
  every host, one rotation. The tenants stay apart by `iss` (each tenant's base URL — the proxy's `issuer_whitelist`
  refuses another tenant's token), `aud` (the host) and `ts_tenant`, and a tenant issues only for its own hosts. A
  per-tenant key would have needed a JWKS and a `sign_key` per tenant at every proxy.
- **The tenant of a forward-auth check is the one of `X-Forwarded-Host`.** nginx's `auth_request` and Traefik's
  `forwardAuth` call TinySesam's own address (its `Host` names no tenant); the decision is about the application's host
  anyway. An unknown host there is 404, no fallback to `Host`.
- **The client's mapping is host → tenant ID**, the request's host its `Host` value (normalized), read only to look up
  what to expect. Issuer and audience stay configured: in token mode one client per tenant host, or header mode for
  many hosts. Without a mapping nothing is read — not even a malformed value fails.
- **(3) The clients keep the cookie as their default token source**; the spec says louder (§4.2) and every client
  documents `X-TinySesam-Gate-Token` behind the templates. Changing a default would silently move where a credential
  is taken from.
- **(2) T-84** already carried any claim through every template; only the strip and set lines and `meta_claims` were
  missing — added.
- `main` in tenant mode sends `Remote-Tenant: main`.
