---
id: T-84
type: Task
title: 'Token mode: deliver the gate token to the application'
status: erledigt
points: 5
milestone: M-3
tags: [gate, clients, proxy]
created: '2026-11-22'
---
# T-84 — token mode: deliver the gate token to the application

Found while writing the gate client specification ([T-28](T-28-go-variant-small-gate-client.md)). In token mode
(`spec/gate-client.md` §4) the application checks the gate token itself instead of trusting `Remote-*`. With today's
`deploy/forward-auth/Caddyfile.gate` it never gets a valid one:

- the proxy strips every `tinysesam_*` cookie before the application, the gate cookie included (B-20);
- on the way back through `/auth/forward` the fresh token travels only in `X-TinySesam-Gate-Cookie` → `Set-Cookie` to
  the browser; the request that reaches the application carries the expired token or none.

## To decide and build

- How the proxy passes the token: keep the gate cookie for token-mode hosts, or a request header with the bare token
  (also on the way back, e.g. a second answer header of `/auth/forward` with the token alone).
- Templates for Caddy, nginx and Traefik, measured through the real proxies like `tests/test_gate_caddy.py`.
- The spec's §4.2 then names the source; the vectors stay as they are (they check the token, not its transport).

## Decided (2026-11-28): a request header with the bare token

**`X-TinySesam-Gate-Token`**, set only by the proxy, on both ways: on the fast path from the gate cookie jwtauth has
just verified (`{http.request.cookie.__Host-tinysesam_gate}`), on the way back from a second answer header of
`/auth/forward` with the same name that carries the bare token next to `X-TinySesam-Gate-Cookie`.

Why not keep the gate cookie for token-mode hosts:

- on the way back the request holds the expired cookie or none — the proxy would have to rewrite the `Cookie` header
  with the fresh token (needs the bare token anyway); nginx can only do that with a regex chain, Traefik not at all
  (it can only drop the whole `Cookie` header, B-20), so Traefik would hand the application every TinySesam cookie;
- a header is one exact value: no cookie parsing, no second cookie of the same name, and every gate client already
  reads a configured header (`TokenHeader`/`tokenHeader`/`token_header`).

Security: the header is stripped from the client on every path in every template (Caddy `request_header -…` at the
site, nginx `proxy_set_header … ""`/`fastcgi_param … ""`, Traefik `authResponseHeaders` deletes it before copying
TinySesam's). Passing it on is **opt-in per host** (commented lines marked `token mode`; Traefik: a copy of
`tinysesam-strip-credentials` without the line): the token is a credential valid at that host for
`gate_token_ttl_sec`, and an application in header mode does not need it (A-3). Nothing new leaves TinySesam — the
cookie header already carried the token. No token text in a log: Caddy redacts `Cookie`/`Set-Cookie` in its access log
and never logs an upstream's answer headers, nginx and Traefik do not log these headers — measured in
`tests/test_gate_caddy.py` and `tests/test_proxies.py`, together with TinySesam's own log.

Limits: a request signed in with an API key, an OAuth token or an app password gets no gate token (it is issued only
for a session) — in token mode it is unauthenticated. Later claims ride inside the token: `ts_tenant` (T-176) needs no
new transport.

Built: `_gate_token` (the bare token; `_gate_cookie` wraps it), the answer header, the five templates plus the strip in
the quickstart and home-network Caddyfiles, spec §4.2, README, `docs/OPERATIONS.md`, `SECURITY.md`.
