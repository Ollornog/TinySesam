---
id: ADR-21
type: Decision
title: "Signed identity for every request let through: a short-lived identity token beside the Remote-* headers, with a key of its own"
status: erledigt
tags: [architecture, forward-auth, gate, security, crypto, clients]
created: 2026-12-29
---

# ADR-21 — A signed identity for every request let through: the identity token

**Status: decided** on 2026-12-29 in the sprint of [T-269](T-269-signed-identity-for-every-request-let-through.md).

## Context

An application behind TinySesam learns who is asking in one of two ways (`spec/gate-client.md` §1):

- **Header mode:** it trusts the `Remote-*` headers the proxy sets. It has nothing to check them against but the
  network address of the peer (`TrustedProxies` in the Go client). One wrong prefix there — a /24 where the proxy's /32
  was meant, a container network shared with other services — and anyone who reaches the application directly sends
  `Remote-Groups: admin` and is an administrator without signing in. Found by an application's review on 2026-12-29
  (finding HIGH): the trust rests on a network setting nobody tests.
- **Token mode:** it checks the gate token ([ADR-9](ADR-9-gate-token-at-the-proxy.md)) itself. But TinySesam issues a
  gate token only for a full browser **session** (`_gate_token`: *"never for an API key"*). A request signed in with an
  API key (service accounts), an OAuth access token (MCP agents, [ADR-11](ADR-11-oauth-authorization-server-in-tinysesam.md))
  or an app password ([T-66](T-66-app-passwords-for-webdav-caldav-and-git-at-the-gate.md)) arrives without one, and a client in token mode refuses it. An
  application that serves people and machines can therefore only choose header mode.

Why the gate token is never issued for an API key (the docstring of `_gate_token`): *"a machine holds no cookie, and a
token from a key would live on in the browser after the key is revoked."* The gate token is a **cookie the proxy
accepts as a credential** for up to `gate_token_ttl_sec` (≤ 3600 s) without asking TinySesam. Minted for a key, it
would be a second, longer-lived credential beside the key — exactly what must not exist.

## Options

1. **Issue the gate token for every kind.** Rejected: it is the credential the proxy accepts; it would outlive a
   revoked key and could be planted as a cookie.
2. **An HMAC or signature over the `Remote-*` headers** (one header `Remote-Signature`). Needs its own canonical form
   of the headers (names, order, renaming by `forward_headers`, UTF-8 over Latin-1), a new verifier in every client,
   and still a time and host binding — a JWS with claims, in a home-made encoding.
3. **A second token kind: the identity token.** A JWS like the gate token — the clients already verify exactly that
   (`parseJWS`, `finishToken`) — but with its own type, its own key, its own header, never a cookie, issued on every
   successful check of `/auth/forward` for every kind of sign-in.

## Decision

**Option 3.**

**The token.** JWS Compact, `alg: EdDSA`, header exactly `alg`, `typ`, `kid` (as the gate token, spec §4.1):

| | gate token (ADR-9) | identity token (this decision) |
|---|---|---|
| `typ` | `tinysesam-gate+jwt` | `tinysesam-identity+jwt` |
| key purpose ([ADR-12](ADR-12-key-purposes-keyrings-and-rotation.md)) | `gate` | `identity` — `TINYSESAM_IDENTITY_KEY` (+ `_PREVIOUS`), `identity_key_file`, else `key_material` |
| key set | `/auth/gate/jwks.json` | `/auth/identity/jwks.json` |
| issued for | a full browser session | every request `/auth/forward` lets through: `session`, `apikey`, `oauth`, `app-password` |
| travels as | cookie `__Host-tinysesam_gate` (+ header `X-TinySesam-Gate-Token`) | the request header **`X-TinySesam-Identity`** only, never a cookie |
| lifetime | `gate_token_ttl_sec`, 30–3600 s | `identity_token_ttl_sec`, 10–300 s, default 60 |
| switch | `gate_token_enabled` | `identity_token_enabled` (default off; gateway: `TINYSESAM_IDENTITY_TOKEN_ENABLED`) |

**Claims.** `iss` = `gate_issuer()`; `aud` = `gate.audience(host, roles)` — the host of the forwarded URL and the roles
the check required, the same string the gate token carries; `sub` = account ID; `iat` = `nbf` = the wall clock;
`exp` = `nbf + identity_token_ttl_sec`; `jti` random. The identity as `ts_<slot>` for **exactly the slots the
`Remote-*` headers carry** (`_forward_header_map`: `user`, `name`, `email`, `groups`, `id`, `auth`, `kind`, `perms`,
`tenant` as configured, `kind` always), from ONE computation of `_forward_values` for headers and claims. `ts_auth` is
the real way in (`session`, `apikey`, `oauth`, `app-password`) — not fixed to `session` as in the gate token.

**Binding.** To the host and the required roles by `aud` (issued only for a host of `_gate_hosts()`, like the gate token
— so a direct call of `/auth/forward` with a foreign `X-Forwarded-Host` gets none; and without `?roles=` the audience
lacks the roles, so it never fits a route that requires them). To TinySesam by `iss` and the key. To the token kind by
`typ` and by the key: a proxy that verifies gate cookies knows only the gate key and refuses an identity token planted as
a gate cookie whatever its `aud` (caddy-jwt cannot check `typ`, ADR-9) — the separation rests on the key, not on a
header field. To the request by the header comparison (below), not cryptographically.

**Replay.** Not prevented within the lifetime: whoever obtains a token (from an application's logs, a compromised
intermediary) and reaches the application directly can present it, with matching `Remote-*` headers, until `exp` plus
the client's leeway — at most 300 s + 60 s, by default 60 s + 10 s. No `jti` store: the token is minted per check, but a
proxy may reuse an answer (nginx `auth_request` with a cache), and a store per application instance protects nothing
across instances. The residual risk is named in `SECURITY.md`; `TrustedProxies` stays recommended on top.

**Why "never for an API key" still holds.** The reason was: no second credential beside the key, none that outlives
its revocation, none in a browser. The identity token is none of these. It is never a cookie and never set in a
browser. It is not accepted as a credential by TinySesam or by the proxy (own key, own type). Each one is minted
by a check that has just looked up the key, the OAuth grant or the app password, so it says *"this request was checked
a moment ago"*, never *"this key is valid"*. A revoked key gets no new token, and the old one expires after at
most `identity_token_ttl_sec`. `_gate_token` keeps its rule unchanged, and so do the tests that pin it.

**The client side: signed header mode.** A third mode in `spec/gate-client.md` (§4a), first in the Go client
(`SignedHeaderMode`):

1. The identity comes from the **claims** of a valid identity token in `X-TinySesam-Identity`, checked like a gate token
   (spec §4.4 with `typ` `tinysesam-identity+jwt`, the identity key set, `iss`, `aud`, lifetime ≤ 300 s, default
   leeway 10 s, because `nbf` is the moment of the check and a client clock one second behind would otherwise refuse
   every request).
2. The `Remote-*` headers are a **tripwire**, not a source: every configured header must equal its claim byte for byte
   (an absent header equals an empty or absent claim — the proxy templates leave empty headers out), a header without a
   claim is refused, a repeated header is refused. A mismatch is the error class `header_mismatch`.
3. **No token, no identity.** A request without `X-TinySesam-Identity` is anonymous (`unauthenticated`) — and a
   request that carries `Remote-*` headers but no identity token is refused outright (`header_mismatch`), never read
   as in header mode: a missing token must not switch the application silently back to the trust it is leaving.
   The fast path of `Caddyfile.gate` (a valid gate cookie, `/auth/forward` is not asked, so no identity token) is
   therefore not served by this mode; a client that also accepts the gate token there is a later extension (T-270).
4. Never a fallback to plain header mode. With a tenant mapping, `ts_tenant` must be the tenant of the request's host,
   as in the other modes (spec §3.5, class `tenant`).
5. The key set comes from a configured JWKS URL through the application's HTTP client (own CA, internal route), or
   from fixed keys; the URL of the gate or approval key set is refused at configuration.

**Proxy templates.** Every template (Caddy, Caddy with the gate, nginx, nginx by path, Traefik) removes an
`X-TinySesam-Identity` sent by the client on every path, share paths included, and sets it only from the answer of
`/auth/forward` — the duty it already has for `Remote-*` (spec §2.1).

**Backward compatibility.** Default off: nothing changes for an installation that does not switch it on. Switched on,
`/auth/forward` answers one more header; an application in header or token mode ignores it. A template from before
does not pass it on, and a client in signed header mode then refuses every request (`unauthenticated`) — failing closed;
the order is TinySesam, then the proxy template, then the application, as for spec version 2. The token is checked
against the size limit of spec §4.4 (4096 bytes) when issued; a larger one is not sent and logged.

**Other clients.** The Python, Rust, JS/TS and PHP clients implement signed header mode later (T-270); the spec marks
the mode optional, and its vectors (`spec/vectors/identity.json`) are listed as not implemented in their runners.

## Consequences

- An application that serves people and machines can verify every request it lets in, whatever its network setup.
- One more key purpose (`identity`) with rotation, `keys list`, `diagnose` and its own JWKS — the same pattern as
  `approval`, no new mechanism.
- One signature per checked request (Ed25519, tens of microseconds) when switched on.
- Revocation of a key takes effect at the application after at most `identity_token_ttl_sec` for a token already
  issued; every new request is checked anew.
- Replay within the lifetime remains (see above).
