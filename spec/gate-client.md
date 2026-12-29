# Gate client specification

Version 2 (format 2 of the vectors). Status: draft for the first clients ([T-28](../backlog/T-28-go-variant-small-gate-client.md)).

**Changes from version 1:** the identity carries `account_kind` (`user` or `service`), from the header `Remote-Kind`
or the claim `ts_kind`; both are mandatory, and a request or token without them is refused (§2.2 rules 6–8, §4.4 step
9). The top bar data carries `menu_links` (§8). There is no transition rule: a version 2 client against an older
TinySesam or an older proxy template refuses every request, which is intended — update TinySesam and the proxy first,
then the applications (`SECURITY.md`). A version 1 client keeps working against a version 2 TinySesam: it reads six
headers and ignores unknown claims.

**Additions within version 2 ([T-101](../backlog/T-101-stage-s5-permissions-at-the-server-and-in-the-clients.md)):**
the identity carries `permissions` — the account's permissions for the application, from the header
`Remote-Permissions` or the claim `ts_perms` (§3.4); `account.json` carries `permissions` (§8a); a client offers
`has_permission` and `register_permissions` (§3.4). The member is optional on the wire — missing means "none" — so a
client without it still conforms to every earlier vector; `vectors/permissions.json` holds the new ones.

**Additions within version 2 ([T-176](../backlog/T-176-the-tenant-in-the-gate-ts-tenant-remote-tenant-and.md)):**
the identity carries `tenant` — the tenant of a TinySesam with tenants
([ADR-20](../backlog/ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)), from the header
`Remote-Tenant` or the claim `ts_tenant` (§3.5). A client checks it only with a configured **tenant mapping** (host
name → tenant ID) and ignores both without one, so a single-tenant application and every earlier vector see no change;
`vectors/tenant.json` holds the new ones, with the error class `tenant`.

**Additions within version 2 ([T-199](../backlog/T-199-token-mode-with-an-issuer-per-host-in-the-gate-cli.md)):**
token mode may take issuer and audience **per host** (`token_hosts`, §3.5) instead of one pair, so one client serves
many tenant hosts. Optional configuration — a client without it conforms to every earlier vector; the vectors are the
`token_hosts` list of `vectors/tenant.json`.

**Additions within version 2 ([T-269](../backlog/T-269-signed-identity-for-every-request-let-through.md),
[ADR-21](../backlog/ADR-21-signed-identity-for-every-request-the-identity-token.md)):** a third, optional mode,
**signed header mode** (§4a): the `Remote-*` headers count only together with an identity token
(`X-TinySesam-Identity`) whose claims they must equal, for every kind of sign-in. A client without it conforms to every
earlier vector; `vectors/identity.json` holds the new ones, with the error class `header_mismatch`.

A **gate client** is a small library inside an application that runs behind TinySesam's gate
([ADR-9](../backlog/ADR-9-gate-token-at-the-proxy.md)). It answers one question per request: *who is this, and may
they do this?* It does not sign anyone in, holds no session and issues nothing. Sign-in, sessions, approvals per
application and the issuing of gate tokens stay in TinySesam.

This document is normative. The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as described in
RFC 2119 and RFC 8174 when, and only when, they appear in capitals. The test vectors in [`vectors/`](vectors/) are part
of the specification: a client conforms when it passes every vector of the parts it implements. Clients live under
[`clients/`](../clients/README.md) (Go, Rust, JS/TS, PHP), the Python client is the module
`tinysesam.gate_client` in the package itself (WSGI/ASGI, no FastAPI dependency).

## 1. Two operating modes

| | Header mode | Token mode |
|---|---|---|
| The application trusts | the `Remote-*` headers the proxy sets | the signature of the gate token |
| Who checks the token | the proxy (Caddy with caddy-jwt, `deploy/forward-auth/Caddyfile.gate`) or `/auth/forward` | the client |
| Needs | a proxy that fulfils §2.1, and no other way to the application | the public gate key(s), §4 |
| Identity from | `Remote-User`, `-Name`, `-Email`, `-Groups`, `-Id`, `-Auth`, `-Kind`, `-Permissions` | the claims `sub`, `ts_user`, `ts_name`, `ts_email`, `ts_groups`, `ts_id`, `ts_auth`, `ts_kind`, `ts_perms` |

A third, optional mode, **signed header mode** (§4a), trusts the `Remote-*` headers only together with the identity
token TinySesam issued for the request and only when they equal its claims; it serves every kind of sign-in and does
not rest on the peer's address alone.

A client MUST implement at least one mode and SHOULD implement both. The mode MUST be chosen explicitly by
configuration; a client MUST NOT fall back from token mode or signed header mode to header mode, nor guess the mode
from the request. In token
mode the client MUST ignore every `Remote-*` header for identity and authorization.

Both modes produce the same **identity**:

| Field | Type | Meaning |
|---|---|---|
| `user` | string | the account name (sign-in identifier) |
| `name` | string | the display name, may be empty |
| `email` | string | may be empty |
| `groups` | list of strings | the roles, see §3.3 |
| `id` | string | the account ID, decimal digits; the only value that survives a rename |
| `auth` | string | how the request signed in: `session`, `oauth`, `apikey`, `app-password`, or empty |
| `kind` | `session` or `token` | `session` only when `auth` is exactly `session`, otherwise `token` |
| `account_kind` | `user` or `service` | what the account is: `service` for a service account, otherwise `user`; never empty |
| `permissions` | list of strings | the account's permissions for this application, see §3.4; empty when none is sent |
| `tenant` | string | the tenant of the request's host, see §3.5; empty without a tenant mapping |

An application SHOULD key its own records by `id`, never by `user`, `name` or `email`.

`kind` says how the request signed in, `account_kind` what the account is: a paired service acting as a person is
`kind = token` and `account_kind = user`. The field is called `account_kind` because `kind` was taken in version 1;
the header, the claim and TinySesam's `forward_headers` slot are still `Remote-Kind`, `ts_kind` and `kind`.

## 2. Header mode

### 2.1 Duties of the proxy

The client cannot verify where a header came from. Header mode is only safe when the deployment guarantees all of
the following, and a client's documentation MUST state them:

1. The proxy **removes** every `Remote-User`, `Remote-Name`, `Remote-Email`, `Remote-Groups`, `Remote-Id`,
   `Remote-Auth`, `Remote-Kind`, `Remote-Permissions` and `Remote-Tenant` the client sent, on **every** path — including public share paths, where it then
   sets none. (A proxy template older than version 2 passes a client's `Remote-Kind` through unchanged; the client
   cannot tell. Hence the order: proxy first, then the applications.) It removes a client's `X-TinySesam-Gate-Token`
   and `X-TinySesam-Identity` the same way; both come only from TinySesam's answer (§4.2, §4a.1).
2. The proxy sets each header only from TinySesam's answer (`/auth/forward`) or from the claims of a gate token it has
   verified itself, and sets a header only when the value is not empty.
3. The application is reachable **only** through that proxy (bound to a loopback or private address, or protected by
   mutual TLS). A second way in — a published port, a sidecar, another virtual host — makes every header forgeable.
4. The proxy removes TinySesam's cookies (`tinysesam_*`, `__Host-tinysesam_*`) and the client's `Authorization` and
   `X-Api-Key` before the application, unless the application checks them itself. A server-side top bar or account
   helper (§8, §8a) needs the session cookie at the application; letting exactly that one through is a deliberate
   exception with a price, described in §8.

A client SHOULD offer a list of trusted peer addresses and refuse header mode for requests from any other peer. It MUST
NOT read identity from any other header (`X-Forwarded-User`, `X-Remote-User`, `X-Auth-Request-*`, …). It MAY let the
header names be configured, because TinySesam's `forward_headers` can rename them; the vectors use the default names.

### 2.2 Reading the headers

Header field names are case-insensitive. For each of the eight headers (`Remote-Permissions` included — missing or
empty is no error, it means no permissions):

1. A field that occurs more than once (also under different spellings) is an error `header`. The client MUST NOT
   join the values or pick one.
2. The value is UTF-8 on the wire: TinySesam always sends the UTF-8 bytes of the value, also for names beyond
   Latin-1. The client MUST decode the octets as strict UTF-8; invalid or overlong sequences are an error `header`.
3. A value containing a C0 control character (U+0000–U+001F, tab included) or DEL (U+007F) is an error `header`. The
   client MUST NOT strip such characters: `boss\x01` stripped would be the name of another account. TinySesam removes
   them before sending, so a well-formed request never has one.
4. A missing or empty `Remote-User` is the error `unauthenticated`.
5. A non-empty `Remote-Id` that is not one or more ASCII digits `0`–`9` is an error `header` (Unicode digits such as
   U+0661 are not digits here).
6. A missing or empty `Remote-Kind` is an error `header` — never taken as `user`. A client SHOULD log it as
   `header: Remote-Kind missing (TinySesam/proxy older than spec v2?)`, without values.
7. A `Remote-Kind` that is not exactly `user` or `service` (case-sensitive, no folding, no trimming inside) is an
   error `header`.
8. `Remote-Kind: service` together with `Remote-Auth: session` is an error `header`: a service account has no session,
   and TinySesam never sends this pair.

The rules apply in this order. Rule 4 comes before rules 5–8: a request without `Remote-User` is `unauthenticated` even
when `Remote-Kind` is missing too — an anonymous request on a public share path must not appear as `header`.

Leading and trailing whitespace of a field value is not part of the value (RFC 9110 §5.5); HTTP libraries remove it.

### 2.3 `Remote-Auth` and the kind of a request

`Remote-Auth` says how the request signed in ([T-75](../backlog/T-75-sign-in-kind-in-forward-auth.md)):

| Value | Kind | Note |
|---|---|---|
| `session` | `session` | a browser session; also every gate token |
| `oauth` | `token` | an OAuth access token |
| `apikey` | `token` | an API key; never carries `admin` |
| `app-password` | `token` | an app password (WebDAV, CalDAV, Git) |
| empty, missing, any other value | `token` | `auth` is reported empty |

The groups of a token request are **incomplete on purpose** (a token never carries `admin`, an OAuth token may carry a
subset). Therefore:

- A request is a session only when `Remote-Auth` is exactly `session` (case-sensitive). An empty or missing value — an
  older TinySesam, a renamed header set, an unknown way in — counts as a token, never as a session.
- A client MUST NOT conclude from a group missing in a token request that the account lacks it (do not revoke, do not
  sync it away). It MAY offer a guard that requires `kind == session`.

### 2.4 Errors in header mode

| Class | When |
|---|---|
| `unauthenticated` | no or empty `Remote-User` |
| `header` | a repeated field, invalid UTF-8, a control character, a malformed `Remote-Id`, a missing or malformed `Remote-Kind`, `service` with `session` |
| `tenant` | with a tenant mapping (§3.5): the host is not in it, or `Remote-Tenant` is missing or another tenant's |

## 3. Identity rules shared by both modes

### 3.1 Comparison

Names, groups, the issuer and the audience are compared **exactly**, code point by code point: no case folding, no
Unicode normalization, no trimming beyond §3.3, no confusable mapping. `Admin` is not `admin`, and a Cyrillic `а` in
`аdmin` makes another group. A client MUST NOT add any of these conveniences to a guard.

### 3.2 Display

Names may contain any character except C0 controls and DEL — bidirectional overrides (U+202E) and zero-width
characters included. Rendering them safely (escaping in HTML, isolating bidi text) is the application's job; a client
SHOULD say so.

### 3.3 Groups

`Remote-Groups` and the claim `ts_groups` carry the roles as **one string**, joined with `,` (TinySesam joins without
spaces; the admin flag appears as the group `admin`). To read it:

1. Split at every `,`.
2. Remove leading and trailing spaces (U+0020) from each entry. A tab is a control character and has already been
   refused (§2.2, §4.5).
3. Drop empty entries and repeated entries (keep the first occurrence, keep the order).

There is **no escape mechanism**: a backslash, a quote or a percent sign is an ordinary character, and a role name that
contains a comma cannot be represented (TinySesam refuses commas, control characters and surrounding spaces in role
names, [T-85](../backlog/T-85-role-names-without-comma.md)). `has_role(identity, role)` is `role ∈ groups`, exactly.
A client MUST NOT imply other roles from `admin`; whether an admin passes every role check is the application's
decision and not part of the identity.

### 3.4 Permissions

`Remote-Permissions` and the claim `ts_perms` carry the account's permissions for the application of the request's
host ([ADR-17](../backlog/ADR-17-permission-layer-and-admin-levels.md); TinySesam's `apps[id].hosts`) as **one
string**, joined with `,`. They are read exactly like the groups (§3.3): split at every `,`, trim spaces, drop empty
and repeated entries, no escapes. A missing header or claim, or an empty value, is the empty list — never an error and
never "unknown": TinySesam sends nothing for a host of no application and for an account without permissions.

- `has_permission(identity, permission)` is `permission ∈ permissions`, exactly (§3.1). A client MUST NOT imply a
  permission from `admin`, from a role, from a prefix (`docs.*`) or from another application's set.
- A permission name follows `^[a-z][a-z0-9_-]{0,31}(\.[a-z0-9_-]{1,32}){1,3}$`; a client compares what it gets and does
  not refuse a request for an entry outside the rule (TinySesam never sends one; comparing exactly makes it harmless).
- **When a change counts:** in token mode and at the proxy's fast path once the gate token expires
  (`gate_token_ttl_sec`, default 300 s); through `/auth/forward`, in TinySesam's library and through the service path
  (`GET /auth/api/users/{id}/permissions?app=`) at the next request.
- **Registering** (`register_permissions(base_url, app, permissions, api_key)`): the client sends the application's
  whole manifest as `PUT <base_url>/auth/api/apps/<app>/permissions` with the JSON body `{"permissions": [...]}` and the
  automation key of the application's service account in `X-Api-Key` (scope `permissions:register`), straight to
  TinySesam, never through the proxy. Before it sends anything it refuses (error `invalid`): a base URL that is not
  `https` (plain `http` only to a loopback address, §5 rule 1), an application id outside `^[a-z][a-z0-9_]{0,31}$`, a
  manifest that is no list or has more than 200 entries, an entry that is no object or whose `name` breaks the rule
  above, and a name twice. Registering grants nothing; TinySesam answers `added`, `updated`, `returned` and
  `orphaned` (lists of names) and checks labels and descriptions itself. `vectors/permissions.json` (`register`)
  fixes the request and the refusals.
- **The mapping** (optional for a client, addition within version 2, T-271): `GET <base_url>/auth/api/apps/<app>/permissions`
  with the same key (scope `permissions:read`) returns `{"app", "permissions", "roles", "admin_implies_permissions",
  "administrators"}` — the application's current permissions, each role that holds at least one with its names (a
  role absent holds none), and what the admin flag alone gives — the group `admin` in `Remote-Groups`/`ts_groups` is
  that flag, never a role, so a client resolves `admin` to `administrators`. TinySesam answers only for the key's own
  application.
  A client that offers it applies the base URL and application id rules of registering, and refuses an answer whose
  `app` is not the one asked for. It is for a check at start (does a role the application trusts carry a permission it
  reserves for administrators?), never a substitute for §3.4's per-request set.

### 3.5 Tenant

A TinySesam with tenants (ADR-20: one database per tenant, found by host name) names the tenant of every successful
check: the header `Remote-Tenant` and the claim `ts_tenant` carry its **tenant ID** (`^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$`,
e.g. `acme`; the installation's own database is the tenant `main`). TinySesam takes it from the application's host,
never from the request; without tenants it sends neither. The proxy strips a client's `Remote-Tenant` like every other
`Remote-*` header (§2.1).

A client offers an optional **tenant mapping**: host name → tenant ID, from configuration (the hosts the application
serves and the tenant of each — the same list as TinySesam's hoster database). The mapping is the application's second
check (ADR-20 point 9): a header or token of another tenant never passes on a host of this one.

- **Without a mapping** the client MUST NOT read `Remote-Tenant` or `ts_tenant`: no duplicate, encoding, control
  character or type check, no error; `tenant` is empty. A single-tenant application sees no change.
- **With a mapping**, after every other rule (header mode: after §2.2 rule 8; token mode: after §4.4 step 10):
  1. The request's host is its `Host` (HTTP/2 `:authority`) as the proxy delivers it, without a port, in ASCII lower
     case, without a trailing dot. A host that is missing, not ASCII, or not a key of the mapping → `tenant`.
  2. Header mode: `Remote-Tenant` is read with §2.2 rules 1–3 (twice, invalid UTF-8 or a control character → `header`).
     Token mode: a `ts_tenant` that is present but no string, or contains a control character → `claims`.
  3. A missing or empty value, or one that is not exactly (§3.1) the mapping's tenant of the host → `tenant`.
  4. `tenant` is that value.
- The keys of the mapping are compared after the same normalization. An empty mapping, a key that is no host name, two
  keys that are the same host, or a value that is no tenant ID is a configuration error. A client MAY let the header
  name be configured like the others (TinySesam's `forward_headers` slot `tenant`).
- The host is the one thing a client reads from the request here, and only to look up what it expects — never to
  accept what it finds. In token mode issuer and audience stay configured (§4.4). An application in token mode that
  serves several tenant hosts — each tenant has its own issuer (its base URL) and the audience is the application's
  host — configures them **per host** (T-199): a mapping `token_hosts`, host → `{issuer, audience}`, instead of the one
  `issuer` and `audience`:
  - it requires the tenant mapping and names exactly its hosts (compared after the normalization of step 1); a host
    in one and not the other, `issuer` or `audience` set besides it, an empty mapping, an entry that is not exactly
    `issuer` and `audience`, or an empty value is a configuration error (the message names the host, never a secret);
  - the request's host (step 1, the same function as for the tenant mapping — no other header) selects the entry
    **before the token is read**: a host that is missing or not a key → `tenant`, whatever the token says (after the
    token was taken from its source, §4.2 — no token is still `unauthenticated`); the token's claims choose nothing;
  - §4.4 then runs with that entry's issuer and audience, and the tenant rule above follows as always. A token issued
    for another tenant host fails at the issuer or the audience of the request's host.
  One client per host, or header mode (one client covers every host), stay possible.
- The proxy MUST pass the original `Host` to the application (Caddy and Traefik do by default; nginx:
  `proxy_set_header Host $host;`) — otherwise every request fails with `tenant`, closed.

## 4. Token mode

### 4.1 The token

A gate token is a JWS in Compact Serialization (RFC 7515) with three base64url segments `header.payload.signature`,
signed with Ed25519. TinySesam issues it in `tinysesam/gate.py` (`issue`) when `/auth/forward` succeeds for a browser
session with `gate_token_enabled`.

**Header** — exactly these three members, nothing else:

| Member | Value |
|---|---|
| `alg` | `EdDSA` (exactly; RFC 8037) |
| `typ` | `tinysesam-gate+jwt` (compared ASCII case-insensitively, without an `application/` prefix) |
| `kid` | 16 lowercase hexadecimal digits: the first 16 hex digits of SHA-256 over the 32 raw public key bytes |

**Payload** — a JSON object:

| Claim | Type | Meaning |
|---|---|---|
| `iss` | string | the issuer: TinySesam's `base_url` without a trailing slash (`"tinysesam"` without `base_url`) |
| `aud` | string, or array of strings | the audience: the application's host, with required roles `host\|roles=a,b;c` (`gate.audience`) |
| `sub` | string | the account ID |
| `iat`, `nbf` | integer | issuing time, equal to each other (seconds since the epoch) |
| `exp` | integer | expiry: `nbf + gate_token_ttl_sec` (30–3600 s, default 300) |
| `jti` | string | a random identifier |
| `ts_user`, `ts_name`, `ts_email`, `ts_groups`, `ts_id`, `ts_auth`, `ts_perms` | string | the identity; each only when the installation's `forward_headers` include that slot (`ts_perms`: the slot `perms`, §3.4) |
| `ts_kind` | string | **mandatory since version 2:** `user` or `service`, in every token whatever `forward_headers` lists. A gate token is issued only for a session, so in practice it is always `user` |
| `ts_tenant` | string | only from a TinySesam with tenants, and there always: the tenant ID (§3.5) |

Unknown claims MUST be ignored. `ts_auth` of a gate token is always `session`; a token without `ts_auth` counts as kind
`token` (§2.3). The identity of a valid token is: `user` = `ts_user`, `name` = `ts_name`, `email` = `ts_email`,
`groups` = §3.3 over `ts_groups`, `id` = `sub`, `auth`/`kind` from `ts_auth` as in §2.3, `account_kind` = `ts_kind`,
`permissions` = §3.4 over `ts_perms`; any other missing claim gives an empty value. A token issued before the update has no `ts_kind` and is refused until it
expires (at most `gate_token_ttl_sec`); the proxy then takes the way back through `/auth/forward`, and the browser gets a
fresh token.

### 4.2 Where the token comes from

The client reads the token from exactly one configured source: the gate cookie (default name `__Host-tinysesam_gate`,
`gate_cookie_name`) or a request header named by configuration. More than one gate cookie in a request is an error
`malformed`. A client MUST NOT take the token from a query parameter, a form field or `Authorization` unless that
source is configured explicitly.

**Delivery by the proxy** ([T-84](../backlog/T-84-token-mode-delivery-to-the-application.md)): behind TinySesam's proxy
templates the source is the request header **`X-TinySesam-Gate-Token`**, carrying the bare token. The templates strip
TinySesam's cookies, the gate cookie included, before the application (§2.1 duty 4), so the cookie is not a source
there. The proxy sets the header for an application in token mode:

- on the fast path (`Caddyfile.gate`) to the gate cookie it has just verified;
- on the way back through `/auth/forward` (every template) to the fresh token of TinySesam's answer header
  `X-TinySesam-Gate-Token` — the same token as in `X-TinySesam-Gate-Cookie`, which goes to the browser; the request
  itself carries the expired token or none.

The proxy removes an `X-TinySesam-Gate-Token` sent by the client on every path, in either mode, and sets none for an
application in header mode (the lines are commented out in the templates). TinySesam issues a gate token only for a
browser session with `gate_token_enabled` at a protected host (§4.1): a request signed in with an API key, an OAuth
token or an app password arrives without one, and a client in token mode answers it `unauthenticated`. A deployment
that does not strip the gate cookie MAY configure the cookie as the source instead. Claims added later (such as
`ts_tenant`, §3.5) travel inside the token; the transport does not change.

**The default source stays the cookie** (T-176, decided): switching a client's default to a header would silently move
where it takes a credential from. Behind TinySesam's templates, therefore, a client in token mode MUST be configured
with the header `X-TinySesam-Gate-Token`; a client's documentation SHOULD say so next to its token-mode example.

### 4.3 Keys

The client knows the public keys from its configuration, never from the token:

- **Fixed key:** the output of `tinysesam gate-key --db …` (32 raw bytes, standard Base64 — the proxy's `sign_key`).
  The client computes its `kid` as in §4.1. It MAY accept several fixed keys (before and after a rotation).
- **JWKS:** a URL configured by the operator, normally `https://<auth host>/auth/gate/jwks.json`, fetched as in §5.
  A URL whose path (without trailing slashes) ends in `/approvals/jwks.json` is the approval key set and is refused
  at configuration ([`approval-token.md`](approval-token.md) §3).

Both reduce to a key set `kid → 32-byte Ed25519 public key`. A JWKS entry is usable only when all of these hold;
otherwise it is skipped and the others stay usable:

- `kty` is `OKP` and `crv` is `Ed25519`;
- `x` is strict base64url (§4.4) of exactly 32 bytes;
- `kid` is a string equal to the first 16 hex digits of SHA-256 over those 32 bytes (a `kid` of one's own choosing,
  e.g. in a test fixture, makes the entry unusable: a set with no usable entry is a failed fetch and gives
  `key_unavailable`, §5; with other usable entries the token gets `kid`);
- `alg`, if present, is `EdDSA`; `use`, if present, is `sig`; `key_ops`, if present, is an array containing `verify`;
- it has no `d` (private material), `x5u`, `x5c`, `x5t`, `x5t#S256` or `jku`.

Two entries with the same `kid` make that `kid` unusable. A document that is not an object, has no `keys` array, or has
more than 32 entries is the error `jwks_invalid` (for the fetch: a failed fetch, §5).

### 4.4 Checking order

The client checks in this order and reports the class of the **first** failing step. The vectors expect exactly that
class.

1. **Size.** More than **4096 bytes** → `malformed`. (A cookie value cannot be larger in every browser; the largest
   real token is far below.)
2. **Structure.** Exactly three segments separated by `.`; header and payload not empty; each segment consists only of
   `A–Z a–z 0–9 - _`, carries no padding `=`, no whitespace, no line break, and is **canonical** base64url (re-encoding
   the decoded bytes gives the same text; the unused low bits of the last character are zero). Anything else, the JWS
   JSON Serialization included → `malformed`.
3. **Header JSON.** Strict UTF-8 without a byte order mark, a JSON object, no member name twice, no `NaN`/`Infinity`
   → otherwise `malformed`.
4. **Header members.** Any member besides `alg`, `typ`, `kid` — `crit`, `jwk`, `jku`, `x5u`, `x5c`, `cty`, `zip`, `b64`
   among them — → `header`. `alg` not exactly the string `EdDSA` → `header`. `typ` not `tinysesam-gate+jwt` (ASCII
   case-insensitive) → `header`. `kid` missing, not a string, or not 16 lowercase hex digits → `kid`.
5. **Signature length.** The decoded signature is not exactly 64 bytes (an empty one included) → `signature`.
6. **Key.** The `kid` is not in the key set (after §5 for JWKS) → `kid`; no key set can be obtained → `key_unavailable`.
7. **Signature.** Ed25519 verification of the signature over the ASCII bytes `header-segment.payload-segment` with that
   key fails → `signature`. The algorithm is the client's constant, never the header's value.
8. **Payload JSON.** As step 3 → `malformed`. The payload MUST NOT be parsed before the signature is verified.
9. **Claim types and consistency** → `claims`:
   `iss` and `sub` are strings, `sub` not empty; `aud` is a string or a non-empty array of strings; `iat`, `nbf`,
   `exp` are integers (JSON numbers without fraction; not booleans, not strings) from 0 to 2^53 − 1; `jti`, if present,
   is a string; every `ts_*` identity claim that is present is a string; no identity claim and not `sub` contains a C0
   control character or DEL (§2.2 — refused, not stripped); `ts_id`, if present, equals `sub`; `iat` is not later than
   `nbf`; `ts_kind` is present and exactly `user` or `service`; `ts_kind` is not `service` while `ts_auth` is
   `session`.
10. **Values**, in this order:
    `iss` ≠ the configured issuer → `issuer`;
    the configured audience is not `aud` (string) or not an element of `aud` (array) → `audience`;
    `exp ≤ nbf` or `exp − nbf > 3600` → `lifetime`;
    `nbf > now + leeway` → `not_yet_valid`;
    `exp + leeway ≤ now` → `expired`.

Issuer and audience come from the client's configuration — the audience is the exact string the proxy would name in
`audience_whitelist`, including `|roles=…` when the route requires roles. A client MUST NOT derive them from the
request (`Host`, `X-Forwarded-Host`, the URL); with `token_hosts` (§3.5, T-199) the request's host only looks up the
configured pair, and a host outside it is refused before step 1.

**Clock leeway.** The default is **0**: TinySesam issues and the proxy checks without tolerance. A client MAY allow a
configured leeway of at most **60 seconds**; a larger value, a negative or a non-integer one is a configuration error
at start-up. With leeway `L` a token is valid while `nbf ≤ now + L` and `now < exp + L`. The vectors carry `leeway`
per vector.

### 4.5 Errors in token mode

| Class | Step | Meaning |
|---|---|---|
| `malformed` | 1–3, 8 | size, structure, base64url, JSON, duplicate members, more than one gate cookie |
| `header` | 4 | a forbidden or unknown header member, wrong `alg`, wrong `typ` |
| `kid` | 4, 6 | `kid` missing or malformed, or not in the key set |
| `signature` | 5, 7 | wrong length or verification failed |
| `key_unavailable` | 6 | no key set could be obtained (§5) |
| `claims` | 9 | wrong type, control character, inconsistency, a missing or malformed `ts_kind` |
| `issuer` | 10 | wrong `iss` |
| `audience` | 10 | wrong `aud` |
| `lifetime` | 10 | `exp − nbf` not in (0, 3600] |
| `not_yet_valid` | 10 | before `nbf − leeway` |
| `expired` | 10 | at or after `exp + leeway` |
| `tenant` | after 10 | with a tenant mapping (§3.5): the host is not in it, or `ts_tenant` is missing or another tenant's — also `Remote-Tenant` in header mode |

Every class means the same to the application: **not authenticated**. The classes exist for logs and tests.

## 4a. Signed header mode (optional)

**Addition within version 2 ([ADR-21](../backlog/ADR-21-signed-identity-for-every-request-the-identity-token.md),
[T-269](../backlog/T-269-signed-identity-for-every-request-let-through.md)).** A third mode, optional for a client:
the `Remote-*` headers count only together with an **identity token** TinySesam issued for this very check, and only
when every header equals its signed claim. Unlike header mode it does not rest on the network address of the peer
(§2.1 duty 3); unlike token mode it serves every kind of sign-in — session, API key, OAuth access token, app password.
Its vectors are `vectors/identity.json` (format 1). Clients so far: Go (`SignedHeaderMode`); the others follow
([T-270](../backlog/T-270-signed-header-mode-in-the-python-rust-js-ts-and.md)) and list the file as
not implemented in their runners.

### 4a.1 The identity token

TinySesam with `identity_token_enabled` answers every 200 of `/auth/forward` with the header
**`X-TinySesam-Identity`** carrying a JWS like the gate token (§4.1), with these differences:

| | gate token (§4.1) | identity token |
|---|---|---|
| `typ` | `tinysesam-gate+jwt` | `tinysesam-identity+jwt` |
| key | the gate key, `/auth/gate/jwks.json` | the identity key (its own purpose), `/auth/identity/jwks.json` |
| issued for | a browser session | every request let through |
| `exp − nbf` | 30–3600 s | 10–300 s (`identity_token_ttl_sec`, default 60) |
| `ts_auth` | always `session` | the real way in: `session`, `apikey`, `oauth`, `app-password` |
| travels as | a cookie, and `X-TinySesam-Gate-Token` | the request header `X-TinySesam-Identity` only, never a cookie |

`iss`, `aud` (the host and the required roles, `host|roles=…`), `sub`, `iat` = `nbf`, `jti` are as in §4.1. The
identity claims are **exactly the slots the `Remote-*` headers of the same answer carry** (`forward_headers`;
`ts_kind` always; `ts_tenant` from a TinySesam with tenants), with the control characters dropped and the spaces at
both ends removed — the value an application reads in the header. A token larger than 4096 bytes is not issued.

**The proxy** removes an `X-TinySesam-Identity` sent by the client on every path, share paths included, and sets it
only from TinySesam's answer, beside the `Remote-*` headers (§2.1 duties 1 and 2 apply to it as to them). The
templates in `deploy/forward-auth/` do both. The fast path of `Caddyfile.gate` does not ask `/auth/forward` and
therefore carries no identity token: an application in signed header mode does not use that fast path.

### 4a.2 Checking

The client is configured with issuer and audience (as in §4.4: never from the request; with tenants, per host as in
§3.5 — TinySesam signs every tenant with the instance's one identity key, `iss` the tenant's base URL, `aud` the host,
and the request's host alone selects the pair, before the token is read), the identity key set (fixed
keys or a JWKS URL fetched as in §5 — a URL ending in `/gate/jwks.json` or `/approvals/jwks.json` is a configuration
error), the header names (as in header mode, renamable) and optionally a clock leeway and trusted peers. Per request:

1. With trusted peers configured, a request from another peer → `untrusted_peer` (a client class, as in header mode).
2. `X-TinySesam-Identity` more than once → `malformed`. Missing or empty: if any configured `Remote-*` header is
   present → **`header_mismatch`** (headers without a signature are refused, never read as in header mode — a missing
   token must not switch the application back to the trust it is leaving); otherwise → `unauthenticated`.
3. The token is checked as in §4.4 with `typ` `tinysesam-identity+jwt` in step 4 and `exp − nbf > 300` → `lifetime`
   in step 10. **Clock leeway:** the default is **10 seconds**, at most 60: `nbf` is the moment of the check, and a
   client clock one second behind TinySesam's would otherwise refuse every request.
4. **The tripwire.** For each configured header and its claim (`Remote-User` ↔ `ts_user`, `Remote-Name` ↔ `ts_name`,
   `Remote-Email` ↔ `ts_email`, `Remote-Groups` ↔ `ts_groups`, `Remote-Id` ↔ `ts_id`, `Remote-Auth` ↔ `ts_auth`,
   `Remote-Kind` ↔ `ts_kind`, `Remote-Permissions` ↔ `ts_perms`, `Remote-Tenant` ↔ `ts_tenant`): a header that occurs
   more than once (field names compared ASCII case-insensitively), or whose value is not byte for byte the claim's →
   `header_mismatch`. An absent header equals an absent or empty claim, an empty header the same (the templates leave
   empty headers out). The comparison is exact: no trimming beyond what the HTTP parser does, no case folding.
5. The identity comes from the **claims**, as in §4.1 (`user` = `ts_user`, …); a token without `ts_user` → `claims`.
   With a tenant mapping, §3.5 applies to `ts_tenant` (`tenant`).

| Class | Meaning |
|---|---|
| `header_mismatch` | a `Remote-*` header differs from its claim, occurs twice, or arrives without an identity token |
| the classes of §4.5 | the identity token itself |

**Replay.** A client in this mode does not keep a `jti` store. A token copied from a request (an application's log, a
compromised intermediary) can be presented again, with matching headers, to an application reachable around the proxy
until `exp + leeway` — by default 70 s. Keep trusted peers configured where the network allows it; the identity token
removes the single point of failure of header mode, not the duty to keep the application behind its proxy.

## 5. Fetching the key set (JWKS)

caddy-jwt 1.4.0 waited without a deadline for a key set whose first fetch failed, holding a lock — every later request
hung ([ggicci/caddy-jwt#117](https://github.com/ggicci/caddy-jwt/issues/117), the reason `Caddyfile.gate` used
`sign_key` from 0.26.2 until caddy-jwt 1.5.0 fixed it). A gate client MUST NOT behave like that. The rules, with the values the vectors assume:

1. **The URL** comes from configuration only, `https` (plain `http` only to a loopback address). A client MUST NOT
   follow `jku`, `x5u` or any URL from a token, and SHOULD NOT follow redirects to another host.
2. **Deadline.** One fetch takes at most **5 seconds** in total (connect, TLS, headers, body), and its body at most
   **64 KiB**; beyond either it is a failed fetch. No request ever waits longer than this deadline for keys: while a
   fetch is running, other requests either share its result within the same deadline or proceed with the cached set.
   A client MUST include a test against a server that accepts the connection and never answers.
3. **Freshness.** A successful set is fresh for `max-age` of its `Cache-Control` (default **300 s** when absent or
   unreadable), clamped to **60–3600 s**. `no-cache`/`no-store` do not shorten it below 60 s.
4. **Failed fetch:** a network error, a status other than 200, a body that is no strict JSON, `jwks_invalid`, or a set
   without a single usable entry. A failed fetch never replaces the cached set.
5. **Rate.** At most one fetch attempt per **10 s**, whatever the reason (a stale set, an unknown `kid`, a failure).
6. **Order per request:** if there is no set or it is no longer fresh, fetch (if step 5 allows). Then: no set at all,
   or the set is more than **3600 s** past its freshness → `key_unavailable`. If the token's `kid` is not in the set and
   no fetch happened in this request, fetch once more (if step 5 allows). Still unknown → `kid`.
7. A `kid` that fails step 4 of §4.4 never triggers a fetch.

The scenarios in `vectors/jwks.json` simulate the fetches; the deadline, the body limit and the sharing of a running
fetch need tests of their own in each client.

## 6. Failing closed

- Every error, an exception or a panic inside the client included, means **not authenticated**. A client MUST NOT let a
  request through because a check could not be carried out (no key, a timeout, an unexpected type).
- A guard that fails answers 401 (not authenticated) or 403 (authenticated, role missing); a browser route MAY redirect
  to a sign-in address from configuration. The response MUST NOT contain the token, the claims or the error detail.
- Logs carry the error class and the `kid`, never the token, a claim value or a header value of a credential. (caddy-jwt
  logs parts of rejected candidates as `token_string`; that is the counter-example.)
- Configuration errors (no issuer, no audience, no key, a leeway above 60 s, header mode without opt-in) stop the
  application at start-up instead of failing open later.

## 7. What a client MUST NEVER do

- take the algorithm, the key, a key URL or a certificate from the token (`alg`, `jwk`, `jku`, `x5u`, `x5c`);
- accept `alg: none`, an HMAC algorithm, or any algorithm but `EdDSA`;
- accept a token whose signature it has not verified, or parse the payload before verifying it;
- use the `kid` as a file name, a URL part, a database key or in a log line without the format check of §4.4;
- strip control characters from an identity instead of refusing it, or normalize, case-fold or trim names beyond §3.3;
- derive the issuer or audience from the request;
- trust `Remote-*` headers in token mode, or fall back to header mode when a token is missing;
- block a request for longer than the fetch deadline, retry a fetch on every request, or keep using a key set more than
  3600 s past its freshness;
- mint, refresh or extend a gate token (that is TinySesam's job);
- implement Ed25519, base64url decoding of keys or JSON parsing by hand when a maintained library exists (see
  [`clients/README.md`](../clients/README.md)); the structural pre-checks of §4.4 are the client's own code.

## 8. Top bar data (optional)

An application that draws its own top bar fetches TinySesam's data same-origin at `/.tinysesam/topbar.json` on its own
host (the proxy passes `/.tinysesam/*` to TinySesam) or server-side at `/auth/topbar.json` with the request's cookie
([T-76](../backlog/T-76-top-bar-link-visibility.md)).

**Server-side or in the browser.** A server-side helper forwards TinySesam's cookies of the incoming request (only
names starting with `tinysesam_` or `__Host-tinysesam_`, only to the configured URL). Behind a proxy that keeps
duty 4 of §2.1 they never reach the application, so a server-side fetch always reads *signed out*. Letting them through
hands the application the person's browser session: with the session cookie the application — or whoever takes it
over — acts as that person at TinySesam and at every other application behind the gate until the session ends. The
**recommended** way is therefore the browser's: the page fetches `/.tinysesam/topbar.json` or
`/.tinysesam/account.json` same-origin, the proxy passes them to TinySesam with the browser's cookies, and the
application never holds the session. Server-side only for an application one trusts with the session, and then the
proxy lets through exactly what the fetch needs — the session cookie (`tinysesam_session`, the name of
`session_cookie`, set for `cookie_domain`) and, for a host outside the cookie domain, its connection cookie
`__Host-tinysesam_link` (T-26) — and keeps stripping every other TinySesam cookie (CSRF, gate, unlock, flow).
`deploy/forward-auth/Caddyfile.gate` carries this as a commented variant, measured in `tests/test_gate_caddy.py`.

A helper for it MUST:

- treat anything but a JSON object with `signed_in: true` (the boolean) and a string `name` as signed out;
- render only links whose `href` is an absolute `http`/`https` URL or a path that starts with exactly one `/` (not
  `//`, not `/\`), without whitespace or control characters — `javascript:`, `data:` and protocol-relative targets are
  dropped;
- treat every title and name as text, never as markup;
- not cache the answer across sessions (TinySesam sends `no-store`).

The normalized result has the members `brand`, `signed_in`, `name`, `links` and `menu_links` (each a list of
`title`, `href`; `menu_links` are the entries of the account menu, `[]` when the answer has none or no list),
`account`, `admin_panel` and `logout` (each an `href` or `null`), `approvals` (below) and `frame` (§8d);
`vectors/topbar.json` shows it.
The same `href` rule applies to both link lists.

An answer MAY carry further members; a client MUST ignore what it does not know and keep normalizing the rest. With
approvals switched on (T-89) TinySesam adds `approvals`: `{"pending": <count>, "href": <URL of /auth/approvals>}` — the
number of approvals waiting for this account and where to decide them. The normalized `approvals` is
`{"pending", "href"}` when `pending` is a JSON integer from 0 to 2^53 − 1 (not a boolean, not a string, no fraction)
and `href` passes the rule above, otherwise `null` — also when signed out. Whoever shows it shows the number with a
word ("Approvals (2)"), never a coloured dot alone. Every client tolerated the member before it was normalized (the
vector `approvals-pending` passed all five unchanged, T-89 stage B part 2).

## 8a. Account overview data (optional)

An application that shows the person's security state on its own settings page (sign-in methods, sessions, connected
programs) fetches it like the top bar: same-origin at `/.tinysesam/account.json` on its own host, or server-side at
`/.tinysesam/account.json` respectively `/auth/account.json` with only TinySesam's cookies of the request
([T-91](../backlog/T-91-app-frame-and-account-overview.md)) — which reach the application only by the deliberate
exception of §8 ("Server-side or in the browser"); the browser way is the recommended one. It is an optional helper: a client without it is still a
complete gate client. TinySesam answers only for a full browser session — an API key, an OAuth token, an app password
or a half session gets `401` — so the check "a person, by browser" stays with TinySesam and the application needs no
route of its own. Reading only: every change happens on TinySesam's account page or its action pages (§8c), which
the links lead to.

A helper for it MUST:

- treat anything but status `200` with a JSON object whose `signed_in` is `true` (the boolean) as signed out — in
  particular `401` (`{"authenticated": false, "signed_in": false}`), `403` (another site's request, below), `404` (a
  host the installation does not protect) and `429` (60 reads per account and minute, with `Retry-After`);
- keep only `href`s that pass the rule of §8 (an absolute `http`/`https` URL or a path starting with exactly one `/`,
  without whitespace or control characters) and set every other one to `null`;
- treat every name and string as text, never as markup — the answer carries no markup member;
- ignore members it does not know and keep normalizing the rest; read a member of the wrong type as missing;
- not cache the answer across sessions (TinySesam sends `no-store` and `Vary: Cookie`).

The members (TinySesam's answer; `null` means "not offered by this installation", `[]` "offered, empty"):

| Member | Type | Meaning |
|---|---|---|
| `signed_in` | boolean | always `true` in a `200` answer |
| `account` | object | `username` (string), `display_name` (string), `source` (list of strings: `local`, `oidc`, `saml`, `ldap`; two or more = a mixed account) |
| `sign_in.password` | string or null | `"set"`, `"unset"`, `"directory"` (kept in a directory), `null` (passwords off) |
| `sign_in.totp` | object or null | `enabled` (boolean), `recovery_left` (integer or null), `recovery_low` (boolean) |
| `sign_in.passkeys` | object or null | `count` (integer), `items` (list of `name`, `created_at`, `last_used`) |
| `sign_in.pin` | boolean or null | a PIN is set |
| `sign_in.trusted_browsers` | object or null | the browsers that skip the authenticator code (T-212; `null` without "trust this browser"): `count` (integer), `items` (list of `label` — a short "browser · system", text —, `created_at`, `expires_at`, `last_used`, `current`) |
| `sessions` | object | `count` (integer), `items` (list of `created_at`, `last_seen`, `method`, `device`, `current`) |
| `programs.oauth` | list or null | connected programs (OAuth): `name`, `created_at`, `last_used` |
| `programs.services` | list or null | paired services: `name`, `created_at`, `last_used` |
| `programs.app_passwords` | list or null | live app passwords: `name`, `created_at`, `last_used`, `expires_at` |
| `programs.api_keys_active` | integer or null | number of active API keys |
| `programs.api_keys` | list or null | the API keys `api_keys_active` counts (T-106; not revoked — an expired one shows by its `expires_at`): `name`, `kind` (`automation` or `human`), `created_at`, `last_used`, `expires_at` |
| `approvals` | object or null | `pending` (integer) |
| `admin` | object or null | on an application's host, for a person who administers accounts inside its area (§8b): `accounts` (the path of the administration data, `/.tinysesam/admin/accounts.json`); `null` for anyone else and on any other host |
| `events` | list | the account's own events of the account page (T-106), newest first, at most 20: `at` (time), `event` (TinySesam's event name, text — an application shows it or its own word for it, and keeps an unknown one as text), `by_admin` (boolean: another person caused it) |
| `permissions` | object or null | on an application's host (§3.4): `app` (string, the application id) and `names` (list of strings); `null` on any other host — except `/auth/account.json?app=<id>` on TinySesam's origin, which names the person's own permissions for that application (T-142; on an application's host the host decides) |
| `links` | object | `account`, `sessions`, `totp`, `passkeys`, `devices`, `app_passwords`, `services`, `trusted_browsers` (the section `#trusted`, T-224), `approvals`: each an `href` or `null` |
| `actions` | object | the own action pages of §8c (T-105): `username`, `email`, `password`, `pin`, `totp`, `recovery_codes`, `passkeys`, `api_keys`, `app_passwords`, `sessions`, `trusted_browsers`, `programs`, `services` — each an `href` or `null` (not offered to this account) |

Every entry of `sessions.items` also carries `handle` (the session handle: an opaque random reference, never the token
or its hash; text, an application must not read a format into it) and `end` (the action page that ends exactly that
session, `null` for the session of the request). Both, and `actions`, are normalized since T-148; a client before it
dropped them like members it does not know.

`programs.api_keys`, `events` and `admin` (T-106) are normalized since T-161; a client before it dropped them like
members it does not know. `sign_in.trusted_browsers` and the action `trusted_browsers` are normalized since T-212;
a client before it dropped them likewise; `links.trusted_browsers` since T-224 (a client before it dropped it likewise).
A trusted browser carries no id and never its token or digest: the action
page `trusted_browsers` lists and revokes them.

**Refusals** (T-106). Every answer but a `200` carries `error`, a text for programs (the person sees the
application's own words): `signed_out` (`401`, also with `authenticated` and `signed_in` `false`), `cross_site`
(`403`), `not_found` (`404`), `rate_limited` (`429`, with `Retry-After`; `detail` stays). **Fetch Metadata**: a
request a browser marks as another site's (`Sec-Fetch-Site: cross-site` or `same-site`) gets `403` `cross_site`
before anything else is looked at — the page of the application's own host sends `same-origin`, a typed address
`none`, a server-side fetch none of them. There is no CORS header either way.

Times are Unix seconds (integer) or `null` (never used). `device` is a coarse "browser · system" taken from the
User-Agent, or `null`; `current` is `true` for the session of this request, `false` for the others, `null` when the
answer does not know the request's session — the same for a trusted browser's `current` and the request's browser,
which is always `null` on an application's host (the trust cookie is host-only on TinySesam's own host).
The answer never carries an address, a hash, a secret, a key prefix or the
id of another object. On an application's host the links carry `app=<host>`, so TinySesam's account page opens in that
application's frame; the anchors (`#sessions`, `#totp`, `#passkeys`, `#devices`, `#app-passwords`, `#services`, `#trusted`) are
stable.

The normalized result of a helper (`vectors/account.json` shows it):

- **Signed out** — any answer but a `200` with a JSON object whose `signed_in` is `true`: `{"signed_in": false}` with
  `account`, `sign_in`, `sessions`, `programs`, `approvals`, `permissions`, `links`, `actions`, `events` and `admin`
  all `null`.
- **Signed in** — every member of the table is present, unknown ones are dropped:
  - a text, a flag or a count of the wrong type reads as `null`; a count or a time is a JSON integer from 0 to
    2^53 − 1 (a negative number, a fraction, a boolean or a string is none);
  - `account`, `sign_in`, `sessions`, `programs`, `links` and `actions` are always objects: an answer without them,
    or with another type, gives the object with every member `null`;
  - `sign_in.totp`, `sign_in.passkeys` and `sign_in.trusted_browsers` are an object or `null` (not offered);
    `programs.oauth`, `programs.services` and `programs.app_passwords` a list or `null`; `sessions.items`,
    `sign_in.passkeys.items` and `sign_in.trusted_browsers.items` always a list (`[]` when the answer has none or no
    list); an entry of a list that is no object is dropped, the members of an entry follow the same rules (a trusted
    browser: `label` text, `created_at`, `expires_at` and `last_used` times, `current` a flag; an unknown member
    dropped);
  - `approvals` is `{"pending": <count>}` when `pending` is a count, otherwise `null`;
  - `permissions` is `{"app": <text or null>, "names": [<texts>]}` when the answer's member is an object (an entry of
    `names` that is no string is dropped; `names` that is no list reads as `[]`), otherwise `null` — also signed out;
  - every member of `links` and of `actions`, and every session's `end`, is an `href` that passes the rule of §8, or
    `null`; an action name besides the thirteen of the table is dropped (the administration's actions of §8c are no
    members); a session's `handle` is text or `null`;
  - `sign_in.password` is kept as text — a value besides the three of the table is for the application to ignore;
  - `account.source` is a list of texts or `null`: an entry that is no string is dropped, a value that is no list reads
    as `null`, an unknown text is kept for the application to ignore;
  - `events` is always a list (`[]` when the answer has none or no list) of `{"at", "event", "by_admin"}` (a time, a
    text, a flag); `programs.api_keys` a list of `{"name", "kind", "created_at", "last_used", "expires_at"}` or `null`
    (not offered) — `kind` is kept as text, an unknown one for the application to ignore; an entry of either list that
    is no object is dropped, a member of the wrong type reads as `null`, an unknown member (an address, a key prefix)
    is dropped;
  - `admin` is `{"accounts": <href>}` when the answer's member is an object whose `accounts` passes the rule of §8,
    otherwise `null` — an unknown member of it is dropped.

## 8b. Administration data (optional)

An application that draws its own administration page ([T-106](../backlog/T-106-stage-s10-headless-reading-events-keys-admin-data-insid.md))
reads the accounts it may show from `/.tinysesam/admin/accounts.json` on its own host (the member `admin.accounts`
of §8a names it exactly for the people who may read it, so a page asks only then) — like §8a, same-origin in the
browser, with the browser's cookies; there is no route for it on TinySesam's origin — and links every change to an
administration action page (§8c). Like §8a it is an optional helper and reading only. The panel stays as it is and
stays a link; nothing is switched off.

- **Where and for whom.** Only on a host of an application of `apps` (its `hosts`), only with the panel switched on
  (`admin_enabled`), only for a full browser session of a person who administers accounts inside this application's
  area: an administrator, or a delegate (`admin_delegates`) whose role names the application in `apps`. A delegate of
  another area and any other signed-in person get `403` `forbidden` — one answer for all of them. The other refusals
  are those of §8a (`401` `signed_out` — also for an API key, an OAuth token, an app password or a half session —,
  `403` `cross_site`, `404` `not_found` on a host the installation does not protect, `429` `rate_limited`: 60 reads
  per account and minute); `no-store` and `Vary: Cookie`. Reading asks no fresh confirmation: every action page asks
  one for its action.
- **What it answers.** `app` (the application id), `links.panel` (the panel, an `href` or `null` without its pages),
  `links.next` (the next page, see paging; `null` on the last) and `accounts`: every account the person may
  administer — an administrator every account but service accounts, a delegate the accounts of its scopes, the list
  of the panel — each with:

| Member | Type | Meaning |
|---|---|---|
| `id` | string | the account id: the claim `ts_id` and the header `Remote-Id` |
| `username`, `display_name` | string | as in §8a |
| `source` | list of strings | as `account.source` in §8a |
| `roles` | list of strings | the account's roles |
| `disabled` | boolean | the account is locked |
| `totp` | boolean or null | a confirmed authenticator app; `null` with TOTP off |
| `permissions` | list of strings | the account's permissions for this application (§3.4) |
| `actions` | object | each administration action of §8c (`admin_totp_reset`, `admin_lock`, `admin_unlock`, `admin_roles`, `admin_key_revoke`, `admin_program_revoke`, `admin_session_end`, `admin_signin_link`) → the address of its page for this account (with `app=<host>` and `target=<id>`; the application adds `return` and `state`), or `null` where the person may not do it on this account now |

- **Paging** ([T-167](../backlog/T-167-admin-overview-fewer-queries-and-paging.md)). The accounts come in the
  panel's order (by username, compared octet by octet in UTF-8), at most `limit` per answer: `?limit=<n>` asks for
  `n` (clamped to 1–500; anything that is no integer, and no `limit`, gives 100), `?after=<username>` starts after
  that username (cut to 200 characters). `links.next` is the address of the next page — a path on the application's
  host, `/.tinysesam/admin/accounts.json?limit=<n>&after=<the last username, percent-encoded>` — and `null` on the
  last page. A page reads its pages same-origin like the first one; an account renamed or created between two pages
  can be missing or appear twice, like in any list read in pages. The number of database queries of one answer does
  not grow with the number of accounts.
- **Limits.** An `href` in `actions` is a convenience, not a right: the page checks the person's rights again on
  every request and asks a confirmation for that one action. The admin flag, the owner, deletion, the role catalog,
  hardening and the configuration are not part of the answer and never reachable from an application — they stay
  instance-wide, in the panel. The answer never carries a hash, a secret, a key prefix, an address or an email
  address.
- **Clients** (T-161, optional like §8a). A client with the account helper offers one function that normalizes the
  body of a `200` answer — the page reads it same-origin in the browser; the function needs no fetch of its own. The
  normalized result is always `{"app", "links": {"panel", "next"}, "accounts": [...]}`: anything that is no JSON
  object reads as `{"app": null, "links": {"panel": null, "next": null}, "accounts": []}`; `app` is text or `null`;
  `links` that is no object gives `panel` and `next` `null`, and each of them that fails the rule of §8 is `null`; `accounts` that is no list reads as `[]`, an entry that is
  no object is dropped. Every account has every member of the table: `id`, `username` and `display_name` text or
  `null`; `source` a list of texts or `null` (as `account.source` of §8a); `roles` and `permissions` the string
  entries of a list, `[]` for no list; `disabled` and `totp` a flag or `null`; `actions` always an object with the
  eight administration actions, each an `href` that passes the rule of §8 or `null` — an action name besides the eight
  is dropped, as is every unknown member. No caching across sessions. The vectors are the list `admin_accounts` of
  `vectors/account.json`.

## 8c. Action pages (optional)

An application that draws everything itself writes nothing itself
([T-105](../backlog/T-105-stage-s9-headless-writing-action-pages-with-a-way-back.md)): for every change it sends the
person — by navigation, never by a script call — to an action page on TinySesam's origin and gets them back. No client
code is needed; the browser does everything. The addresses come from the member `actions` of §8a (on the application's
host they carry `app=<host>`, so the page stands in the application's frame); `null` means the installation does not
offer that action to this account.

```text
GET <actions.password>&return=<url>&state=<opaque>        (?return=… when the href carries no query)
  → the way back: <url>?ts_action=password&ts_result=done&state=<opaque>
```

- **One object.** `session_end` acts on one session: its address is the member `end` of that session in §8a
  (`…/auth/act/session_end?target=<handle>`), not a member of `actions`. A handle of another account, an unknown one or
  that of the current session gives the page "not offered" — one answer for all three.
- **The request.** The application adds `return` — the address to come back to, an `http(s)` URL on its own host — and
  optionally `state` (printable ASCII `0x21`–`0x7e`, at most 128 characters; anything else is dropped). TinySesam
  accepts a `return` that passes its redirect rule (the host of `base_url` or of `trusted_redirect_hosts`, no user
  part, no control character, no `//host`, no other scheme) and, in an app frame, lies on exactly the frame's host. Any
  other `return` is replaced in silence by the frame's home, without the three parameters.
- **The page.** On TinySesam's origin only — never under `/.tinysesam/`, where the application's host counts as
  TinySesam's own origin —, framed with the application's name and icon, never framed itself (`frame-ancestors
  'none'`). A GET changes nothing. Signed out, or by API key, the sign-in page comes first and leads back to the same
  address; an action that creates new access asks for a fresh confirmation first. Every secret — password, TOTP code,
  recovery code, API key, app password, pairing code — is typed or shown on this page only.
- **The way back.** A link on the page leads to `return` with `ts_action` (the action's name), `ts_result` and `state`
  in the query (before a fragment; values of these three names already in `return` are replaced). `ts_result` is a hint
  for a message, never a proof — anyone can type it: `done` (a change worked on the page), `cancelled` (the person went
  back without one), `unavailable` (not offered). The application reads §8a again; whoever needs a binding confirmation
  uses the approvals ([`approval-token.md`](approval-token.md)).
- An application MUST treat `state` as its own opaque value (TinySesam neither reads nor stores it) and SHOULD check
  that a `state` it gets back is one it issued, so a link from elsewhere cannot fake its message.
- **The client's call** (T-148, optional like §8a). A client with the account helper offers one function that builds
  the address of the request above from an `href` (a member of `actions`, or a session's `end` — so ending one session
  by its handle is `action_url(session.end, return, state)`), `return` and an optional `state`. It MUST refuse (the
  configuration error of the language, vector error `invalid`) an `href` that fails the rule of §8 or carries a
  fragment (`#`), a `return` that is not an absolute `http://`/`https://` URL (case-insensitive scheme) of printable
  ASCII (`0x21`–`0x7e`), and a `state` that is not printable ASCII of at most 128 characters; an empty or absent
  `state` is none. The result is the `href`, then `&` when it carries a `?` and `?` otherwise, then
  `return=<return>` and, with a state, `&state=<state>`, both escaped octet by octet — every character but
  `A-Z a-z 0-9 - . _ ~` as `%XX` with upper-case hex digits. The client sends nothing: the application sends the
  person there by navigation. The vectors are the list `action_urls` of `vectors/account.json`.
- **Reading the way back** (T-158, optional like the call above). A client with the account helper offers one function
  that reads the way back from the address the person came back on — an absolute URL, a path with its query, or the
  query alone with its `?` — and the `state` the application issued (none or empty for none):
  1. The query is what lies between the first `?` and the first `#` of the address. It is split at `&`, a pair at its
     first `=` (a pair without `=` has the empty value). Only pairs whose name is exactly `ts_action`, `ts_result` or
     `state` as written count (`ts%5Faction` is none); every other parameter is the application's.
  2. Neither `ts_action` nor `ts_result`: no way back, an ordinary visit — the function says so (vector
     `expected.return: null`), it refuses nothing.
  3. Otherwise it refuses with `invalid`: one of the three names more than once, `ts_action` or `ts_result` missing, a
     value whose written form is not printable ASCII (`0x21`–`0x7e`) or carries a `%` without two hex digits, an action
     besides the 22 names of the register (the fourteen own ones — the thirteen of `actions` and `session_end` — and
     the eight administration actions below), a result besides `done`, `cancelled` and `unavailable`, and a `state` that
     is not printable ASCII of at most 128 characters. A value is decoded before it is compared: `+` is a space,
     `%XX` the octet (either case of hex digit); names are compared exactly, case included.
  4. Then it compares the `state` that came back (none: empty) with the one issued, octet by octet in constant time,
     and refuses with `state` when they differ — also when one side has none.
  5. Otherwise the result is `{"action", "result"}`: a hint for a message, never a proof.
  An application that issued several states (one per link) asks with each of them. The vectors are the list
  `action_returns` of `vectors/account.json`.
- **Administration** ([T-147](../backlog/T-147-administration-actions-on-action-pages-area-admin.md)). The same
  pages act on another account for a person who administers it: `admin_lock`, `admin_unlock`, `admin_roles`,
  `admin_totp_reset`, `admin_key_revoke`, `admin_program_revoke`, `admin_session_end` and `admin_signin_link`, at
  `…/auth/act/<name>?target=<account id>` with `app`, `return` and `state` as above. They are not members of
  `actions`: the application builds the address from its own list of accounts (the id is the claim `ts_id`), for
  example from the address of `actions.sessions` with the last path segment replaced. Each asks for a confirmation of
  THAT action on the page (password, TOTP code, PIN, a passkey or a fresh sign-in at the provider, T-156 — a fresh
  confirmation window is not enough) and acts with the
  rights of the person at the moment of the confirmation; anything the person may not do, or that does not apply to
  the account, gives "not offered". A sign-in link is shown on the page only. The admin flag, owner, deletion and the
  role catalog are not offered here. Since T-106 the addresses come ready-made per account from `actions` of the
  administration data (§8b).

## 8d. Shell component (optional)

An application that shows TinySesam's bar instead of drawing its own loads the shell component
([T-103](../backlog/T-103-stage-s7-shell-on-top-and-at-the-side-one-component-lay.md)) — no client code at all, the
browser does everything.

```html
<head>
  <script src="/.tinysesam/shell.js" nonce="…"></script>   <!-- library: /auth/shell.js -->
</head>
<body>
  <ts-shell layout="top" current="/docs"></ts-shell>         <!-- layout="top" | "side" recommended -->
```

- **Where.** `shell.js` and `shell.css` lie beside the data: `/.tinysesam/` on the application's host (the proxy passes
  `/.tinysesam/*` to TinySesam, see §8; only a host TinySesam protects, else `404`) and `/auth/` for an application with
  TinySesam as a library. With `topbar_enabled = false` both answer `404`. They carry `Cache-Control: no-cache` and an
  `ETag`, so a changed configuration shows at once.
- **What the script does.** It restores light/dark before the first paint (the class `dark` on `<html>`, the choice in
  `localStorage.themeMode`), adds `shell.css` to the document (the `--ts-*` tokens and the room for the side bar) with
  its own nonce, and defines `<ts-shell>`. The element fetches `topbar.json` beside the script (same origin, the
  browser's cookies) and draws the bar of TinySesam's own pages in its shadow DOM, with the same CSS. A page with a
  strict CSP needs nothing but the nonce on the `<script>`: every element the component adds carries it, and it uses no
  inline handler, no `style=` attribute and no system dialog. Only a logo (`brand_icon`) given as a path is an image
  on TinySesam's origin (`base_url`), so such a page's `img-src` names that origin; a `data:image/…` logo needs nothing.
- **Attributes.** `layout`: `top` (the top bar) or `side` (a 248 px side bar on the left; the `<body>` gives way with
  `padding-left`; below 900 px it folds back into the top bar). Without it the answer's `frame.layout` holds — but only
  once the answer arrived, so a page in the side layout shifts sideways then; an application SHOULD set the attribute
  (T-144) and leave it out only where the operator decides the layout (`apps[id].layout`, `shell_layout`).
  `current`: the path of the page shown; the link to it carries `aria-current="page"`.
- **Differences to TinySesam's own pages, on purpose.** "Sign out" is a link to `logout.href` (TinySesam's sign-out
  page) — a form would need TinySesam's CSRF token, which the application's page does not hold —, and without an app
  frame the name leads to `/` of the page's own origin. With `base_url` set, the answer names TinySesam's own pages
  (`account`, `admin_panel`, `approvals`, `logout`) as absolute addresses on its origin, because a page on another host
  reads it; the library's bar (`auth.topbar`, drawn on a page of the application TinySesam is mounted in) names the
  same pages as paths. Beyond that the component draws the library's markup
  ([T-163](../backlog/T-163-top-bar-parity-with-base-url-absolute-links-in-top.md)).

The member `frame` of the answer of §8 (always present; the clients normalize it since T-143):

| Member | Type | Meaning |
|---|---|---|
| `frame.layout` | `"top"` or `"side"` | `apps[id].layout` of the application whose `hosts` name this host, else `shell_layout` |
| `frame.name` | string or null | the application's name in its app frame (`forward_apps[host]` with `home` or `links`), else `null` |
| `frame.icon` | string or null | the application's icon in its app frame (`apps[id].icon`, T-151): a path as an absolute address on TinySesam's origin (the page that draws it lies on another), a `data:image/…` address as it is; `null` without an icon or an app frame |
| `frame.home` | href or null | where "‹ name" leads back to — only for a signed-in person, like the bar of TinySesam's framed pages |
| `frame.links` | list of `title`, `href` | the frame's links the person may see, as addresses on the application's host; `[]` signed out |

The normalized `frame` is always an object `{"layout", "name", "icon", "home", "links"}`: `layout` is `"side"` when the
answer says exactly `side`, otherwise `"top"`; `name` is text or `null`; `icon` is kept when it passes the rule of §8
or is a `data:image/` address of the type `png`, `gif`, `jpeg`, `webp` or `svg+xml` followed by `;` or `,` and at least
one more character, all printable ASCII without `"`, `'`, `<`, `>` and `\` — anything else is `null`; `home` an `href`
that passes the rule of §8 or `null`; `links` the `{title, href}` entries that pass the rule of the bar's links
(anything that is no list counts as none). Signed out — the bar of §8 normalizes as signed out — `home` is `null` and
`links` `[]` whatever the answer says; `layout`, `name` and `icon` stay. A `frame` that is missing or no object reads
as `{"layout": "top", "name": null, "icon": null, "home": null, "links": []}`, also for an answer that is no object.
Whoever draws the icon does so as an image (`<img src>`), never as markup; a page with a strict CSP names TinySesam's
origin in its `img-src` for an icon given as a path (like the logo above).

In an app frame `account.href` and `approvals.href` carry `app=<host>`, so TinySesam's pages open in that frame.
`/auth/topbar.json?app=<host>` answers the same `frame` for a library; a host without an entry changes nothing in the
answer. Every `href` the component draws passes the rule of §8; titles and names are text, never markup.

A link of `topbar_links`, `topbar_menu_links` or a frame may be limited to the holders of one permission of one
application (`{"permission": "docs.delete", "app": "docs"}`, besides `{"admin": true}` and `{"role": "…"}`): the answer
lists it only for them. Visibility is a convenience, not a protection — the target checks the permission itself.

## 9. Test vectors

Generated by `scripts/_gate_vectors.py` from TinySesam's own issuing path with fixed test keys and a fixed clock;
never edit them by hand. `tests/test_gate_vectors.py` checks that they are current, that every attack class below has
a vector, and that the Python gate client (`tinysesam.gate_client`) passes all of them. Every file carries `"format": 2`;
a client MUST check that number in its tests, so that vectors of another version cannot pass it unseen. Since every
request TinySesam answers carries `Remote-Kind`, the header vectors about other defects carry `Remote-Kind: user`.

| File | Content |
|---|---|
| `keys.json` | the three **test keys** (`A` active, `B` previous, `X` attacker): seed, public JWK, `sign_key_base64` (the proxy's `sign_key` form). Public test material — never use it anywhere else. |
| `token.json` | token mode: `input` (`jws`, `now`, `leeway`, `issuer`, `audience`, `jwks`) → `expected` (`ok` + `claims` + `identity` [+ `has_role`], or `ok: false` + `error`) |
| `headers.json` | header mode: `input.headers` → `expected` (`identity` [+ `has_role`] or `error`). A header value is a string of octets, one code point U+0000–U+00FF per octet (convert with Latin-1); a list means the field occurred more than once |
| `jwks.json` | `sets`: a JWKS document → usable `kids` in order, or `error: jwks_invalid`; `scenarios`: steps with `now`, `jws` and a simulated `fetch` answer (`status`, `cache_control`, `body` or `body_text`, or `error`) → `expect` (`fetched`, `ok`, `error`). A client that fetches where no `fetch` is given fails the step |
| `topbar.json` | §8: `input.topbar` → the normalized `expected.topbar` |
| `account.json` | §8a: `input.account` (the body of a `200` answer) → the normalized `expected.account`; `action_urls` (§8c, the client's call): `input` `href`, `return`, `state` (a string or `null`) → `expected.url`, or `error: invalid`; `action_returns` (§8c, reading the way back): `input` `url`, `state` (a string or `null`) → `expected.return` (`{"action", "result"}` or `null`), or `error: invalid` / `error: state`; `admin_accounts` (§8b): `input.answer` (the body of a `200` answer) → the normalized `expected.admin` |
| `tenant.json` | §3.5: `headers` (`input` `headers`, `host`, `tenants` — the mapping or `null` for none → `expected.tenant` or `error`) and `tokens` (as in `token.json` plus `host` and `tenants`, the same expectations), and `token_hosts` (T-199: as `tokens`, but `input.token_hosts` — host → `{issuer, audience}` — in place of `issuer` and `audience`; `token_hosts_config` is the same mapping once). The identities of `token.json` and `headers.json` do not list `tenant`; this file does |
| `permissions.json` | §3.4: `headers` (as in `headers.json`, `expected.permissions` + `has_permission`, or `error`), `tokens` (as in `token.json`, the same expectations) and `register` (`input` `base_url`, `app`, `permissions` → `expected.request` `method`, `url`, `body`, or `error: invalid`). The identities of `token.json` and `headers.json` do not list `permissions`; this file does |

Every vector has an `id`, a `reason` and an `attack` class (`null` for a plain valid case). Every attack vector carries
**one defect**: with that one check switched off it would be accepted, so a client that lacks the check fails the
vector instead of refusing it with the same class for another reason. The suite measures this for every token and
header vector; the few whose defect cannot occur alone (a malformed `kid` is never in a key set, a token that is not
three segments, a missing claim) are listed there with the reason. Each file names its
`defaults` (`issuer`, `audience`, `now`) — the cache scenarios use them for every step.

### Attack classes

| Class | What it attacks |
|---|---|
| `alg-none` | `alg: none`, with or without a signature, in any spelling |
| `alg-confusion-hs256` | HS256 with the public key (raw bytes or Base64 text) as the HMAC secret |
| `alg-wrong` | another, missing or misspelt `alg` (`ES256`, `Ed25519`, `eddsa`, an array) |
| `typ-wrong` | a plain JWT, no `typ`, the `application/` form |
| `crit` | `crit`, also with `b64: false` (RFC 7797) |
| `embedded-key` | `jwk`, `jku`, `x5u`, `x5c` in the header |
| `header-unknown-member` | `cty`, `zip` and other members |
| `foreign-key` | a key outside the set, under its own or a trusted `kid` |
| `kid-unknown` | a well-formed `kid` that is not (or no longer) in the set |
| `kid-manipulated` | `kid` missing, as a path, as SQL, 1500 characters long, a number, upper case, with NUL |
| `empty-signature` | an empty third segment |
| `bad-signature` | a short, flipped or foreign signature, a changed payload |
| `base64-padding` | `=` padding |
| `base64-alphabet` | the standard alphabet (`+`, `/`), a line break |
| `base64-noncanonical` | non-zero unused bits |
| `segments` | two, four, five segments, an empty segment |
| `oversize` | one step above 4096 bytes (and the largest valid token as its counterpart) |
| `jws-json-serialization` | flattened and general JWS JSON |
| `duplicate-members` | a claim or a header member twice |
| `json-encoding` | invalid UTF-8, a byte order mark, `NaN`, an array instead of an object |
| `claim-types` | a claim of the wrong type, out of range, missing, or inconsistent (`ts_id`, `iat`, `ts_kind`) |
| `unicode-control` | CR/LF (header injection), NUL, DEL, tab in a claim |
| `unicode-homoglyph` | a Cyrillic `а`, a zero-width joiner, a bidi override — valid, but never `admin` |
| `expired` | at `exp`, long after, at the edge of the leeway |
| `not-yet-valid` | before `nbf`, at the edge of the leeway |
| `lifetime` | more than 3600 s, `exp` before `nbf` |
| `issuer` | another issuer, a trailing slash, a prefix |
| `audience` | another host, upper case, missing or different roles, an array without a match |
| `remote-auth` | the kinds of `Remote-Auth`, empty, missing, unknown, wrong case |
| `remote-kind` | `Remote-Kind` missing, empty, in another case, unknown, twice, `service` with `session`; the four valid pairs with `Remote-Auth` |
| `groups-parsing` | commas, spaces, empty and repeated entries, case, no escapes |
| `header-missing-user` | no or empty `Remote-User` |
| `header-duplicate` | a `Remote-*` field twice, also in two spellings |
| `header-injection` | a control character in a header value |
| `header-encoding` | invalid and overlong UTF-8 |
| `id-format` | a `Remote-Id` that is no ASCII number |
| `jwks-entry` | key set entries that must be skipped |
| `jwks-shape` | key set documents that are invalid as a whole |
| `jwks-cache` | the fetch rules of §5 |
| `topbar-href` | `javascript:`, `data:`, protocol-relative and other unsafe links |
| `topbar-types` | an answer of the wrong shape, an `approvals` that is no count, a `frame` of the wrong shape or with members of the wrong type |
| `account-href` | unsafe links in the account overview and in the administration data (§8b) |
| `account-types` | an account overview or administration data of the wrong shape, members of the wrong type, unknown and missing members |
| `action-request` | the address of an action page (§8c): an unsafe `href` or one with a fragment, a `return` that is no absolute printable-ASCII `http(s)` URL, a `state` outside the rule |
| `action-return` | the way back of an action page (§8c): an unknown action or result, one of the three names twice or missing, a broken escape, a value outside printable ASCII, a `state` outside the rule or not the one issued |
| `permissions-parsing` | commas, spaces, empty and repeated entries, case, a prefix, `admin` — exact comparison, nothing implied |
| `permissions-header` | `Remote-Permissions` twice, with a control character, invalid UTF-8; a `ts_perms` of the wrong type or with a control character |
| `register-manifest` | manifests the client refuses before sending: names outside the rule, a name twice, too many entries, an application id outside the rule, a plain `http` base URL |
| `tenant-mapping` | without a tenant mapping a malformed `Remote-Tenant` or `ts_tenant` is not read at all |
| `tenant-other-host` | a tenant of another host, another case, a host the mapping does not name, no host |
| `tenant-missing` | no or an empty `Remote-Tenant` / `ts_tenant` with a mapping (a TinySesam without tenants) |

### Relation to TinySesam's own check

`tinysesam.gate.check` checks a token the way the proxy does: one fixed key, no clock leeway. The vector suite runs it
too: it accepts every valid vector and rejects every vector of the classes `signature`, `issuer`, `audience`,
`not_yet_valid` and `expired`. A client is deliberately stricter in `malformed`, `header`, `kid`, `claims` and
`lifetime` — the proxy (caddy-jwt, Go's JOSE library) and `gate.check` accept some of those tokens, which only a holder
of the private key can mint.

## 10. References

- [ADR-9](../backlog/ADR-9-gate-token-at-the-proxy.md) — gate token at the proxy; [ADR-12](../backlog/ADR-12-key-purposes-keyrings-and-rotation.md) — key purposes, keyrings and rotation.
- `tinysesam/gate.py` (issuing, audience), `TinySesam._forward_values` and `_header_value` (headers),
  `deploy/forward-auth/Caddyfile.gate` (the proxy side).
- RFC 7515 (JWS), RFC 7517 (JWK), RFC 7519 (JWT), RFC 8037 (Ed25519 in JOSE), RFC 8725 (JWT best practices),
  RFC 9110 (HTTP semantics).
