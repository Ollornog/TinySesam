---
id: T-68
type: Task
title: DPoP for service tokens — bind a service's access token to its key (RFC 9449)
status: erledigt
points: 8
milestone: M-7
blocked_by: [T-60]
tags: [oauth, m2m, dpop]
created: 2026-11-20
---

# T-68 — DPoP for service tokens

Left open by [ADR-13](ADR-13-oauth-for-services-private-key-jwt.md): a service's access token is a bearer token for
its lifetime (15 min) at its resource. DPoP (RFC 9449) would bind it to the service's key — a copied token alone is
useless.

Why not in T-60: the proof is checked at the **resource**, i.e. in `/auth/forward` for every request. That needs
the `DPoP` header passed through the proxy, `htm`/`htu` rebuilt from `X-Forwarded-*` (exactly the normalisation
problem that made ADR-13 drop RFC 9421), a `jti` store per request, and `cnf.jkt` on the token row. Claude Code has
no DPoP either (its tokens stay bearer).

Done when: the token endpoint issues `token_type: DPoP` with `cnf.jkt` to a service that sends a `DPoP` proof;
forward auth refuses such a token without a valid proof (method, URL as the client sent it, `ath`, `iat`, `jti`
single use); the proxy templates pass the header; the reference client signs the proofs; negative tests with
mutations; an ADR amendment says how `htu` is compared behind the proxy.

## Done (2026-12-04, M-7 S6)

- Decision: amendment to [ADR-13](ADR-13-oauth-for-services-private-key-jwt.md) (rules, `htu` behind the proxy, no
  server nonce, no per-service requirement).
- Built: in `tinysesam/oauth_services.py` the proof check (`dpop_check`), `htu` normalisation and `ath`, the token endpoint binds
  (`token_type: DPoP`, `oauth_token_dpop`), forward auth checks (`Authorization: DPoP`, `DPoP`, `X-Forwarded-Method`,
  only from `trusted_proxies`; DPoP challenge), `jti` store `oauth_dpop_proof` with housekeeping, schema 31, the
  metadata (RFC 8414/RFC 9728). Reference client: `pair --dpop` / `ServiceClient(…, dpop=True)`, a proof per request,
  `authorization(method, url)`, no fallback to bearer, a new token after another process rotated the key.
- Proxy templates: nginx (`nginx.conf`, `nginx-path.conf`) set `X-Forwarded-Method`, Traefik passes `DPoP`
  (`authRequestHeaders`); Caddy passed both already.
- Tests: `tests/test_oauth_dpop.py` (one negative test per rule, each proven by a mutation), `tests/test_proxies.py`
  (nginx, nginx + PHP, Traefik with the real proxies), `tools/oauth-e2e/services_e2e.py` step 8 (Caddy, TLS).
