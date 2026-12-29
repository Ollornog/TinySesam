# Cryptography inventory and post-quantum readiness

Every place where TinySesam uses a key, a signature, a MAC, a hash or a cipher — what algorithm, how large the key,
where the key lives, how it rotates, and what a quantum computer would change about it (T-124). Keys and their
rotation are decided in [ADR-12](../backlog/ADR-12-key-purposes-keyrings-and-rotation.md), the gate token in
[ADR-9](../backlog/ADR-9-gate-token-at-the-proxy.md), service keys in
[ADR-13](../backlog/ADR-13-oauth-for-services-private-key-jwt.md), tenant keys in
[ADR-20](../backlog/ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md).

**The list is checked.** `tests/test_crypto_inventory.py` scans the shipped package and the four gate clients and is
red when a cryptographic call appears that has no row in the [appendix](#appendix-call-sites), or when a row names a
call that is gone. A new call therefore needs a row and an entry of the tables below:
`python tests/test_crypto_inventory.py --missing` prints the missing rows. What the scan counts, and what it leaves out
on purpose (random tokens from the operating system, constant-time comparison, pure encodings), is in the docstring of
that test.

## Quantum risk, in short

A cryptographically relevant quantum computer (CRQC) breaks the public-key algorithms in use today (RSA, ECDH, ECDSA,
EdDSA) and halves the strength of symmetric keys and hashes. That gives three classes, used in the column "quantum
risk" below:

- **HNDL** (harvest now, decrypt later): confidentiality protected by a public-key key exchange. Traffic recorded today
  can be decrypted once a CRQC exists. For TinySesam that is the **TLS handshake** — a recorded sign-in would reveal
  the password typed into it, which may still be valid then. Countered by a hybrid post-quantum key exchange
  (X25519MLKEM768); see [Transport](#transport-measured).
- **Forgery later**: signatures (gate token, approval confirmation, ID tokens, passkeys). A recording gives nothing; a
  CRQC could forge **new** signatures with a key that is still trusted then. Short token lifetimes do not help against
  that — the long-lived public keys are the target. To be migrated before a CRQC exists, which is what the deadlines
  below are about; nothing is lost by recording today.
- **None**: symmetric encryption with 256-bit keys (AES-256-GCM), HMAC-SHA-256/512, SHA-256 and the password hashes
  (Argon2id, scrypt, PBKDF2). Grover's algorithm halves their effective strength; 128 bits remain. NIST: every approved
  symmetric primitive with at least 128 bits of classical security meets post-quantum security category 1, and NIST
  does not expect to replace them (NIST IR 8547, §4.1.3).

## Deadlines

| Source | Key establishment (TLS) | Signatures | Form |
|---|---|---|---|
| NIST IR 8547, final, 2026-10-27 | ECDH, finite-field DH, RSA key transport: deprecated after 2030, disallowed after 2035 | ECDSA, EdDSA, RSA (≥ 112-bit security): deprecated after 2030, disallowed after 2035 | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205); hybrids allowed |
| BSI TR-02102-1, version 2026-01 | purely classical key agreement recommended only until the end of 2031 (very high protection needs: end of 2030); HNDL named a relevant threat | classical signatures until the end of 2035 | post-quantum **only hybrid** with a classical algorithm (ML-KEM-768/1024 for key agreement; ML-DSA, SLH-DSA, XMSS, LMS for signatures) |

Sources: <https://csrc.nist.gov/pubs/ir/8547/final> (PDF: <https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf>),
<https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf>. For an
installation outside US federal use and outside the BSI's remit both are orientation, not obligation. TinySesam
follows the stricter reading: **hybrid only** (BSI), the key exchange first (HNDL), signatures by 2030.

## Keys

The installation's keys, one purpose each, each a keyring with an active key and previous ones (ADR-12). Rotation is
`tinysesam keys rotate|reencrypt|retire` per purpose (`--tenant` for a tenant's vault key).

| Entry | Key | Material | Where it lives | Rotation | Quantum risk |
|---|---|---|---|---|---|
| **K1** | vault key | 32 random bytes (AES-256-GCM); key ID = HMAC-SHA-256(key, `tinysesam/kid/vault`), 12 hex | `TINYSESAM_SECRETS_KEY` (+ `_PREVIOUS`), `secrets_key_file`, else `<db>.key` beside the database (0600) | rotate → reencrypt → retire; retire refuses while a value names the key | none |
| **K2** | gate signing key | 32-byte random Ed25519 seed; `kid` = SHA-256(public key), 16 hex | `TINYSESAM_GATE_KEY` (+ `_PREVIOUS`), `gate_key_file`, else table `key_material` encrypted with K1 | rotate; the previous key stays in `/auth/gate/jwks.json` for 3600 s (`gate.TTL_MAX`) | forgery later |
| **K3** | approval signing key | 32-byte random Ed25519 seed; `kid` as K2 | `TINYSESAM_APPROVAL_KEY` (+ `_PREVIOUS`), `approval_key_file`, else `key_material` (K1) | as K2, own key set `/auth/approvals/jwks.json` | forgery later |
| **K10** | identity signing key (ADR-21) | 32-byte random Ed25519 seed; `kid` as K2 | `TINYSESAM_IDENTITY_KEY` (+ `_PREVIOUS`), `identity_key_file`, else `key_material` (K1) | as K2, own key set `/auth/identity/jwks.json`; the previous key stays published for 600 s (`keys.IDENTITY_OVERLAP_SEC`) | forgery later |
| **K4** | OAuth pepper | ≥ 32 random bytes, HMAC-SHA-256 key; key ID as K1 with `tinysesam/kid/oauth-pepper` | `TINYSESAM_OAUTH_PEPPER` (+ `_PREVIOUS`), `oauth_pepper_file`, else `key_material` (K1) | rotate; retire refuses while a code or token from before is valid | none |
| **K5** | tenant vault keys (T-171, T-185, B-31) | 32 random bytes per tenant (AES-256-GCM) | the hoster database, table `tenant_key`, wrapped with K1 (AAD = tenant and position) | `keys rotate|retire --tenant`, `Tenants.rotate_tenant_key`, hoster API `POST …/tenants/{id}/key/rotate` (T-206); a key generation per tenant makes every process reload | none |
| **K6** | service keys (ADR-13) | Ed25519 or P-256 key pair made by the service; the server keeps the public JWK | the service's key file (0600); `oauth_client_key` | the client rotates at half of the lifetime (default 90 days), 1 h overlap | forgery later |
| **K7** | passkeys | the authenticator's key pair (COSE: EdDSA, ES256, RS256 offered) | the authenticator; the server keeps the COSE public key (`webauthn_cred.public_key`) | the person adds a new passkey and removes the old one | forgery later |
| **K8** | trusted-browser key (T-208) | ECDSA P-256 key pair, `extractable: false`, made by WebCrypto | the browser (IndexedDB); the server keeps the SPKI with the trust row | a new key with every new trust grant | forgery later |
| **K9** | WebAuthn handle salt, password-repeat key | 32 random bytes each | the setting `webauthn_handle_salt` (database); the repeat key only in the process memory | the salt never (it names accounts to authenticators); the repeat key with every restart | none |

Random tokens (sessions, API keys, links, codes, `jti`s, nonces) come from the operating system's CSPRNG through
`secrets` (Python), `crypto.getRandomValues` (browser) or the platform (clients); session tokens and API keys carry
256 bits. They involve no algorithm that could weaken and are not in the call-site list.

## Uses

| Entry | What | Algorithm and size | Key | Quantum risk |
|---|---|---|---|---|
| **V2** | a tenant's export over the hoster API (T-190): its database and its key file as one package | AES-256-GCM in blocks of 1 MiB (STREAM): a fresh 32-byte data key per package, nonce = 7-byte random prefix ‖ block index (4 bytes) ‖ end marker; AAD = `tinysesam/tenant-transfer` ‖ format version ‖ tenant ID ‖ kid of K1 ‖ block index ‖ end marker; the data key wrapped with V1 under K1 (context bound to the tenant ID) | a data key per package, wrapped with K1 | none |
| **V1** | reversible secrets at rest: TOTP secrets, OIDC refresh and ID tokens, OAuth successor pairs, K2–K4 and K10 in `key_material`, K5, tenant sign-in secrets | AES-256-GCM, 96-bit random nonce, AAD = `tinysesam/vault/v2` ‖ kid ‖ context (table, column, row); format `v2:<kid>:<b64url>` | K1 (K5 inside a tenant) | none |
| **S1** | gate token (ADR-9): proxy and gate clients verify it; the identity token (ADR-21, the same `gate.issue`): a signed copy of the `Remote-*` headers for every request `/auth/forward` lets through, checked by gate clients in signed header mode, never a cookie | JWS Compact, `alg` `EdDSA` (Ed25519), header `typ` `tinysesam-gate+jwt` (gate, 30–3600 s) or `tinysesam-identity+jwt` (identity, 10–300 s) and `kid` | K2 (gate), K10 (identity) | forgery later |
| **S2** | approval confirmation (T-89) | JWS Compact, `EdDSA`, `typ` `tinysesam-approval+jwt`, `kid`; `ts_payload_sha256` = SHA-256 over the RFC 8785 form of the action | K3 | forgery later |
| **S3** | OAuth service client assertion (`private_key_jwt`), pairing proof, key rotation proof, DPoP proof (T-68, RFC 9449: the key travels in the proof's `jwk`, the token is bound to its RFC 7638 thumbprint) | JWS via joserfc; `Ed25519`, `EdDSA` (same key), `ES256` — the header's `alg` must belong to the stored key's type (DPoP: the type of the key in the proof) | K6 | forgery later |
| **S4** | OIDC ID tokens from the provider | JWS via joserfc against the provider's JWKS; allow-list `RS256…RS512`, `PS256…PS512`, `ES256…ES512`, `EdDSA` (`OIDCClient.ID_TOKEN_ALGS`), never HMAC or `none` | the provider's | forgery later (the provider's keys) |
| **S5** | SAML assertions from the identity provider | XML-DSig via python3-saml/xmlsec; assertions must be signed; SHA-1 in signature or digest refused (`rejectDeprecatedAlgorithm`) | the provider's X.509 certificate | forgery later |
| **S6** | passkeys: registration, sign-in, approval, admin-action and reauth (step-up) confirmation; the user handle | WebAuthn via py_webauthn; offered `EdDSA` (-8), `ES256` (-7), `RS256` (-257); challenge 32 random bytes or SHA-256 over a bound context; user handle HMAC-SHA-512(salt, account id) | K7, K9 | forgery later |
| **S7** | trusted browser (T-208, T-209): the browser proves its key on each use | ECDSA P-256 with SHA-256 over `tinysesam-trusted-browser:` ‖ challenge; challenge single-use, 120 s; the cookie token kept as a peppered digest (D1) | K8 | forgery later |
| **D1** | stored digests of tokens: sessions, API keys, app passwords, OAuth codes and tokens, magic links, recovery codes, QR device secrets, trusted-browser tokens | HMAC-SHA-256 with the pepper over a label, the kind and the token (sessions: over the SHA-256 of the token) | K4 | none |
| **D2** | API keys of 0.30.x and older: looked up once by their plain SHA-256, then rewritten as D1 | SHA-256 (the keys are 256-bit random, not passwords) | — | none |
| **D3** | key IDs | HMAC-SHA-256 (symmetric keys, K1/K4), SHA-256 of the public key (Ed25519 keys) | — | none |
| **D4** | bindings and challenges: PKCE S256, approval, admin-action and reauth passkey challenges (the reauth flow key too), approval payload digest, pairing-code binding, OIDC flow secrets held in memory, DPoP `ath` (the access token's hash in a proof, T-68) | SHA-256 | — | none |
| **D5** | not security: the shell's `ETag`, a short stable suffix for a generated user name (`ldap-…`, `saml-…`, `oidc-…`) | SHA-256 (truncated) | — | none |
| **P1** | passwords and PINs | Argon2id (argon2-cffi defaults: t = 3, m = 64 MiB, p = 4, 32-byte hash, 16-byte salt) with the `[argon2]` extra; else scrypt n = 2^15, r = 8, p = 3; rehash on sign-in when weaker | — | none |
| **P2** | "the same wrong password again" (not counted twice) | PBKDF2-HMAC-SHA-256, 20,000 rounds, truncated to 64 bits, memory only, per window | K9 | none |
| **T1** | TOTP | RFC 6238, HMAC-SHA-1, 6 digits, 30 s; 160-bit secret encrypted with V1 | — | none |
| **X1** | incoming TLS (browsers, programs → proxy) | the proxy's; see [Transport](#transport-measured) | the proxy's certificate | **HNDL** — hybrid X25519MLKEM768 measured |
| **X2** | outgoing TLS (TinySesam → provider, SMTP, LDAP, JWKS) | Python `ssl` (OpenSSL of the platform or the image): httpx and urllib take the default context; `mailer.tls_context`; `_outbound.tls_context` for a guarded provider (T-239: the default context, connected to the checked address, the certificate checked against the host name); `ldap3.Tls` with `CERT_REQUIRED` (`CERT_NONE` only with `ldap_tls_verify = false`, never under the outbound guard) | — | **HNDL** — hybrid in the image (measured), depends on OpenSSL ≥ 3.5 elsewhere |
| **C1** | Go client (`clients/go`) | verifies S1 (gate and identity token, signed header mode in `signed.go`) and S2: `crypto/ed25519`; `kid` and payload digest `crypto/sha256`; JWKS over `crypto/tls` (Go ≥ 1.24 offers X25519MLKEM768 by default) | K2, K3, K10 public | forgery later |
| **C2** | Rust client (`clients/rust`) | verifies S1 and S2: `ed25519-dalek`; `sha2`; JWKS (feature `jwks`) over reqwest with rustls | K2, K3 public | forgery later |
| **C3** | JavaScript/TypeScript client (`clients/js`) | verifies S1 and S2: WebCrypto `Ed25519` (`crypto.subtle.importKey/verify`), `SHA-256` (`digest`) | K2, K3 public | forgery later |
| **C4** | PHP client (`clients/php`) | verifies S1 and S2: libsodium `sodium_crypto_sign_verify_detached`; `hash('sha256')`; JWKS over curl | K2, K3 public | forgery later |

The OAuth access tokens for people and services (ADR-11, ADR-13) are opaque random strings checked by D1 — no
signature, nothing to migrate.

## Transport (measured)

Measured on 2026-12-02 with the images of this commit: the quickstart's Caddy (`deploy/forward-auth/caddy-gate`,
Caddy v2.11.9 built with Go 1.27.4) with `deploy/quickstart/Caddyfile` in TLS mode `internal`, and the gateway image
(`Dockerfile`: Python 3.15.2, OpenSSL 3.5.9; httpx 0.28.1). Clients: a Go 1.27.4 program reading
`tls.ConnectionState.CurveID`, and Python 3.15.2 / OpenSSL 3.5.9 reading `SSLSocket.group()`.

| Leg | Client offers | Negotiated |
|---|---|---|
| browser/program → quickstart Caddy | Go 1.27.4 default | TLS 1.3, **X25519MLKEM768** |
| | Python 3.15.2 / OpenSSL 3.5.9 default | TLS 1.3, **X25519MLKEM768** |
| | only X25519 (Go and OpenSSL) | TLS 1.3, X25519 — the fallback works |
| | only P-256 (Go) | TLS 1.3, P-256 |
| | only SecP256r1MLKEM768 (Go, OpenSSL) | handshake failure — Caddy does not offer it |
| gateway image → provider (a Go 1.27.4 TLS server) | httpx and urllib, default context: X25519MLKEM768, X25519, P-256, X448, P-384, P-521, ffdhe2048, ffdhe3072 | TLS 1.3, **X25519MLKEM768** |
| library mode on a platform Python with OpenSSL 3.0.16 (Python 3.13.5) → the same server | X25519, P-256, X448, P-521, P-384, ffdhe2048…8192 — no hybrid group | TLS 1.3, X25519 |

What follows from it:

- **Caddy ≥ 2.10 offers X25519MLKEM768 by default** (`defaultCurves` = x25519mlkem768, x25519, secp256r1). A `curves`
  line in a `tls` block **replaces** that list — a list without `x25519mlkem768` switches post-quantum key exchange off.
  No shipped template has one; `tests/test_crypto_inventory.py` keeps it so for every Caddyfile, nginx and Traefik file
  in `deploy/` (also `ssl_ecdh_curve`, `ssl_conf_command Groups`, `curvePreferences`) and checks that every pinned
  Caddy is ≥ 2.10 and the Go that builds it ≥ 1.24. `tests/test_quickstart.py` measures the negotiated group in the
  running stack (default → X25519MLKEM768, X25519-only → x25519).
- Caddy sets its curve list explicitly, so Go 1.26's further defaults (SecP256r1MLKEM768, SecP384r1MLKEM1024) do not
  reach it; only the names Caddy knows can be configured. X25519MLKEM768 is the one browsers offer (Chrome/Edge 131+,
  Firefox 132+, Safari 26+).
- The gateway image's outgoing connections are hybrid **because** its base (Debian 13) brings OpenSSL 3.5. In library
  mode TinySesam uses whatever OpenSSL the platform's Python links: with OpenSSL below 3.5 the connections to the
  provider, the mail server and LDAP are classical only. `tinysesam diagnose` (and `python -m tinysesam.gateway diagnose`) says
  which, in the line "Outgoing TLS": the OpenSSL version and whether the default context offers X25519MLKEM768, read
  from its own ClientHello in memory — no network, nothing written (T-221).
- The nginx and Traefik templates (`deploy/forward-auth/nginx*.conf`, `traefik.yml`) set no groups; what they offer
  depends on the OpenSSL of the nginx build and on Traefik's Go and defaults — **not measured** here. The clients'
  JWKS fetch uses the runtime's TLS (Go ≥ 1.24: hybrid by default; Node, rustls, PHP's curl: not measured).
- The `cryptography` wheels bring their own OpenSSL (4.x in the measured versions) with ML-KEM and ML-DSA since
  `cryptography` 48 — that is the library for any post-quantum primitive TinySesam might need itself, and it is
  independent of the `ssl` module's OpenSSL.

## Agility

The goal: a move to another signature algorithm is a new key and a new `alg` value, not a new token format.
`tests/test_crypto_agility.py` pins what is in place:

- **Every signed token names its algorithm and its key** in the JWS header (`alg`, `kid`, `typ`), and every `kid` is
  computed from the public key alone (SHA-256 of the raw public key; RFC 7638 thumbprints for service keys) — a rule
  that works for any key type.
- **Allow-lists, never the header's word.** The gate token and the approval confirmation accept exactly `EdDSA`
  (TinySesam's `gate.check`, the Python gate client, the approval check, and the four clients by the spec's vectors
  `alg-none`, `alg-confusion-hs256`, `alg-wrong`); the service assertion accepts `Ed25519`, `EdDSA` and `ES256`, each
  only with its own key type (`oauth_services.ALGORITHMS`); ID tokens only the asymmetric `ID_TOKEN_ALGS`. A header
  naming `none`, `HS256`, `ES384` or `ML-DSA-65` is refused before any key is used.
- **The format takes a second algorithm.** An ES256 signature in the gate token's exact format parses and is refused at
  the algorithm step (class `header`), not as malformed: a verifier that knows the new algorithm needs a new allow-list
  entry and a key lookup by key type, not a new parser. The service assertion already carries two algorithms side by
  side.
- **Key sets can carry the next key before anyone signs with it.** An EC P-256 key and an ML-DSA-65 key as RFC 9964
  writes it (`kty` `AKP`, the key in `pub`) next to the Ed25519 key leave every verifier working: the gate client and
  the approval check (Python), the four clients (vectors `next-alg-ec` and `next-alg-akp` in `spec/vectors/jwks.json`),
  and the OIDC client (joserfc 1.8.0 skips an `AKP` entry — joserfc issue #104 is fixed). An `OKP`/`EC` entry with a
  curve joserfc does not know, or a malformed one, fails joserfc's import of the whole set (`KeyError`, `ValueError`);
  since [T-220](../backlog/T-220-oidc-skip-a-provider-jwks-entry-joserfc-cannot-load.md) the OIDC client then loads
  the set entry by entry, skips and logs what joserfc refuses, and refuses only a set with no usable key (not cached).
  The gate clients skip such an entry by the spec (vector `skip-crv-unknown`).
- **Passkeys keep their algorithm.** The stored passkey is the authenticator's COSE public key, unchanged; the COSE key
  names its `alg` (label 3), and py_webauthn reads it from there. py_webauthn 3.0.1 already knows the COSE ids of
  ML-DSA (-48, -49, -50), but nothing offers them (below).

What exchanging the gate or approval algorithm needs (not built): a key purpose with a key type besides Ed25519
(`keys.SIGNING`), `alg` taken from the key in `gate.issue`/`approval_token.issue` instead of the constant, the JWKS
entry of that key type, the new `alg` in the allow-lists of TinySesam's checks, the spec (`spec/gate-client.md`
§4.3/§4.4) and the four clients — and, at the proxy, a caddy-jwt that verifies it. Rollout: publish the new key,
update the clients, then sign with it; the old key stays in the set for 3600 s.

## Plan: post-quantum signatures (not built)

Nothing here is urgent: signatures are not HNDL, and the deadlines are 2030–2035. What is waited for, and the rule:

1. **Hybrid only** (BSI): no pure ML-DSA for the gate token, the confirmation or service keys. The candidate is a
   composite ML-DSA + Ed25519 or ML-DSA + ES256 signature (`ML-DSA-44-Ed25519`, `ML-DSA-65-ES256` …) from
   draft-ietf-jose-pq-composite-sigs (working-group draft -07, 2026-11-23, not an RFC). Pure ML-DSA for JOSE/COSE is
   RFC 9964 (`ML-DSA-44/65/87`, `kty` `AKP`).
2. **Waits for**: the composite draft as an RFC; joserfc support (1.8.0 has neither ML-DSA nor composite; jwcrypto has
   ML-DSA since PR #384, PyJWT not); `cryptography` has ML-DSA since 47/48 (hazmat) — the primitive is there; the gate
   clients' libraries (Go `crypto/mldsa` since 1.27, Rust, WebCrypto, libsodium) and **caddy-jwt** at the proxy.
3. **Then**: one keyring per purpose with a composite key, `alg` from the key, the new `alg` in every allow-list and
   in the vectors, the rollout of the [Agility](#agility) section. The size grows (an ML-DSA-65 signature is 3309 bytes,
   the gate client's 4096-byte token limit and the cookie size need a look). Tracked as
   [T-222](../backlog/T-222-hybrid-post-quantum-signatures-for-tinysesam-s-own-tokens.md).
4. **Passkeys are watched, not changed**: WebAuthn has no post-quantum algorithm yet (expected with Level 4; Firefox
   fails an ML-DSA-only registration; FIDO MDS lists no certified ML-DSA authenticator; 1Password ≥ 8.12.44 can create
   ML-DSA passkeys for sites that accept them). TinySesam keeps offering EdDSA, ES256, RS256 until the browsers and
   authenticators move; the stored COSE key already carries whatever algorithm comes.
5. **Provider tokens (S4, S5)** follow the providers: when one signs with ML-DSA or a composite, `ID_TOKEN_ALGS` and
   joserfc must know it — until then such a token is refused, never accepted unchecked.

Sources: RFC 9964 <https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/>,
<https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/>, RFC 10024 (hybrid TLS groups)
<https://www.rfc-editor.org/rfc/rfc10024.html>, <https://github.com/authlib/joserfc/issues/104>,
<https://cryptography.io/en/latest/changelog/>, <https://go.dev/doc/go1.27>,
<https://caddyserver.com/docs/caddyfile/directives/tls>, <https://bugzilla.mozilla.org/show_bug.cgi?id=2064183>.

## Appendix: call sites

Generated by hand, checked by `tests/test_crypto_inventory.py`: one row per file, function and call (`—` for a client
file, `<js>` for JavaScript inside the package, `.sign`/`.verify`/`.encrypt`/`.decrypt` on a key object). The entry
names the row of the tables above.

<!-- crypto-sites:start -->
| Entry | File | Function | Call |
|---|---|---|---|
| C1 | `clients/go/approval.go` | — | `crypto/ed25519` |
| C1 | `clients/go/approval.go` | — | `crypto/sha256` |
| C1 | `clients/go/gate.go` | — | `crypto/ed25519` |
| C1 | `clients/go/jwks.go` | — | `crypto/ed25519` |
| C1 | `clients/go/keys.go` | — | `crypto/ed25519` |
| C1 | `clients/go/keys.go` | — | `crypto/sha256` |
| C1 | `clients/go/signed.go` | — | `crypto/ed25519` |
| C1 | `clients/go/token.go` | — | `crypto/ed25519` |
| C3 | `clients/js/src/approval.ts` | — | `crypto.subtle.digest` |
| C3 | `clients/js/src/approval.ts` | — | `crypto.subtle.verify` |
| C3 | `clients/js/src/keys.ts` | — | `crypto.subtle.digest` |
| C3 | `clients/js/src/keys.ts` | — | `crypto.subtle.importKey` |
| C3 | `clients/js/src/token.ts` | — | `crypto.subtle.verify` |
| C4 | `clients/php/src/ApprovalVerifier.php` | — | `hash()` |
| C4 | `clients/php/src/ApprovalVerifier.php` | — | `sodium_crypto_sign_verify_detached()` |
| C4 | `clients/php/src/Internal/Token.php` | — | `sodium_crypto_sign_verify_detached()` |
| C4 | `clients/php/src/KeySet.php` | — | `hash()` |
| C2 | `clients/rust/src/approval.rs` | — | `use sha2` |
| C2 | `clients/rust/src/keys.rs` | — | `use ed25519_dalek` |
| C2 | `clients/rust/src/keys.rs` | — | `use sha2` |
| C2 | `clients/rust/src/token.rs` | — | `use ed25519_dalek` |
| D4 | `tinysesam/_admin_actions.py` | `challenge` | `hashlib.sha256` |
| X2 | `tinysesam/_outbound.py` | `tls_context` | `ssl.create_default_context` |
| X2 | `tinysesam/_diagnose.py` | `_tls_offer` | `ssl.MemoryBIO` |
| X2 | `tinysesam/_diagnose.py` | `_tls_offer` | `ssl.create_default_context` |
| P2 | `tinysesam/_manager_factors.py` | `_password_repeated` | `hashlib.pbkdf2_hmac` |
| S6 | `tinysesam/_manager_factors.py` | `_webauthn_user_handle` | `hmac.new` |
| D5 | `tinysesam/_manager_ldap.py` | `_check_ldap` | `hashlib.sha256` |
| D5 | `tinysesam/_manager_saml.py` | `_check_saml` | `hashlib.sha256` |
| S7 | `tinysesam/_manager_trust.py` | `<js>` | `crypto.subtle.exportKey` |
| S7 | `tinysesam/_manager_trust.py` | `<js>` | `crypto.subtle.generateKey` |
| S7 | `tinysesam/_manager_trust.py` | `<js>` | `crypto.subtle.sign` |
| S7 | `tinysesam/_manager_trust.py` | `_trust_proven` | `.verify` |
| S7 | `tinysesam/_manager_trust.py` | `_trust_proven` | `hazmat.asymmetric.ec.ECDSA` |
| S7 | `tinysesam/_manager_trust.py` | `_trust_proven` | `hazmat.asymmetric.utils.encode_dss_signature` |
| S7 | `tinysesam/_manager_trust.py` | `_trust_proven` | `hazmat.hashes.SHA256` |
| S7 | `tinysesam/_manager_trust.py` | `_trust_spki` | `hazmat.serialization.load_pem_public_key` |
| D5 | `tinysesam/_shell.py` | `asset` | `hashlib.sha256` |
| D2 | `tinysesam/_store_apikeys.py` | `api_key_before_pepper` | `hashlib.sha256` |
| V1 | `tinysesam/_store_keys.py` | `_open` | `.decrypt` |
| V1 | `tinysesam/_store_keys.py` | `_seal` | `.encrypt` |
| D1 | `tinysesam/_store_sessions.py` | `session_hash` | `hashlib.sha256` |
| V2 | `tinysesam/_hoster_transfer.py` | `Opener._header` | `.decrypt` |
| V2 | `tinysesam/_hoster_transfer.py` | `Opener._open` | `.decrypt` |
| V2 | `tinysesam/_hoster_transfer.py` | `_aead` | `hazmat.ciphers.aead.AESGCM` |
| V2 | `tinysesam/_hoster_transfer.py` | `seal` | `.encrypt` |
| V1 | `tinysesam/_tenant_base.py` | `unwrap` | `.decrypt` |
| V1 | `tinysesam/_tenant_base.py` | `wrap` | `.encrypt` |
| V1 | `tinysesam/_tenant_sign_in.py` | `read` | `.decrypt` |
| V1 | `tinysesam/_tenant_sign_in.py` | `reencrypt` | `.decrypt` |
| V1 | `tinysesam/_tenant_sign_in.py` | `reencrypt` | `.encrypt` |
| V1 | `tinysesam/_tenant_sign_in.py` | `write` | `.encrypt` |
| D1 | `tinysesam/app_passwords.py` | `digest` | `hmac.new` |
| S2 | `tinysesam/approval_token.py` | `issue` | `.sign` |
| D4 | `tinysesam/approval_token.py` | `payload_digest` | `hashlib.sha256` |
| D4 | `tinysesam/approvals.py` | `challenge` | `hashlib.sha256` |
| D4 | `tinysesam/approvals.py` | `payload_hash` | `hashlib.sha256` |
| D4 | `tinysesam/client.py` | `ServiceClient.pair` | `hashlib.sha256` |
| D4 | `tinysesam/client.py` | `dpop_proof` | `hashlib.sha256` |
| S3 | `tinysesam/client.py` | `dpop_proof` | `joserfc.jws.serialize_compact` |
| S3 | `tinysesam/client.py` | `new_key` | `joserfc.jwk.ECKey.generate_key` |
| S3 | `tinysesam/client.py` | `new_key` | `joserfc.jwk.OKPKey.generate_key` |
| S3 | `tinysesam/client.py` | `sign` | `joserfc.jws.serialize_compact` |
| S1 | `tinysesam/gate.py` | `check` | `.verify` |
| S1 | `tinysesam/gate.py` | `check` | `hazmat.asymmetric.ed25519.Ed25519PublicKey.from_public_bytes` |
| S1 | `tinysesam/gate.py` | `issue` | `.sign` |
| D3 | `tinysesam/gate.py` | `key_name_id` | `hashlib.sha256` |
| S1 | `tinysesam/gate_client.py` | `GateClient.identify` | `.verify` |
| D3 | `tinysesam/gate_client.py` | `_key_id` | `hashlib.sha256` |
| S1 | `tinysesam/gate_client.py` | `_verify_signature` | `.verify` |
| S1 | `tinysesam/gate_client.py` | `_verify_signature` | `hazmat.asymmetric.ed25519.Ed25519PublicKey.from_public_bytes` |
| D3 | `tinysesam/keys.py` | `fingerprint` | `hmac.new` |
| S1 | `tinysesam/keys.py` | `gate_private` | `hazmat.asymmetric.ed25519.Ed25519PrivateKey.from_private_bytes` |
| X2 | `tinysesam/mailer.py` | `tls_context` | `ssl.create_default_context` |
| D1 | `tinysesam/oauth.py` | `OAuthServer._digest` | `hmac.new` |
| D4 | `tinysesam/oauth.py` | `code_digest` | `hashlib.sha256` |
| D4 | `tinysesam/oauth.py` | `pkce_s256` | `hashlib.sha256` |
| D4 | `tinysesam/oauth_services.py` | `ath_of` | `hashlib.sha256` |
| D4 | `tinysesam/oauth_services.py` | `code_binding` | `hashlib.sha256` |
| S3 | `tinysesam/oauth_services.py` | `verify` | `joserfc.jws.deserialize_compact` |
| S4 | `tinysesam/oidc.py` | `OIDCClient._registry` | `joserfc.jws.JWSRegistry` |
| S4 | `tinysesam/oidc.py` | `OIDCClient._verify` | `joserfc.jwt.JWTClaimsRegistry` |
| S4 | `tinysesam/oidc.py` | `OIDCClient._verify` | `joserfc.jwt.decode` |
| D4 | `tinysesam/oidc.py` | `_hash` | `hashlib.sha256` |
| S4 | `tinysesam/oidc.py` | `_import_jwks` | `joserfc.jwk.KeySet` |
| S4 | `tinysesam/oidc.py` | `_import_jwks` | `joserfc.jwk.KeySet.import_key_set` |
| D4 | `tinysesam/oidc.py` | `pkce_pair` | `hashlib.sha256` |
| D5 | `tinysesam/oidc.py` | `register_oidc_routes.oidc_callback` | `hashlib.sha256` |
| P1 | `tinysesam/passwords.py` | `<module>` | `argon2.PasswordHasher` |
| P1 | `tinysesam/passwords.py` | `hash_password` | `hashlib.scrypt` |
| P1 | `tinysesam/passwords.py` | `verify_password` | `.verify` |
| P1 | `tinysesam/passwords.py` | `verify_password` | `hashlib.scrypt` |
| S5 | `tinysesam/saml_.py` | `SAMLClient._auth` | `onelogin.saml2.auth.OneLogin_Saml2_Auth` |
| S5 | `tinysesam/saml_.py` | `SAMLClient.metadata` | `onelogin.saml2.settings.OneLogin_Saml2_Settings` |
| S5 | `tinysesam/saml_.py` | `authn_instant` | `onelogin.saml2.utils.OneLogin_Saml2_Utils.parse_SAML_to_time` |
| S5 | `tinysesam/saml_.py` | `authn_instant` | `onelogin.saml2.xml_utils.OneLogin_Saml2_XML.to_etree` |
| D1 | `tinysesam/store.py` | `Store._session_digest` | `hmac.new` |
| D1 | `tinysesam/store.py` | `Store._token_digest` | `hmac.new` |
| T1 | `tinysesam/totp.py` | `matching_step` | `pyotp.TOTP` |
| T1 | `tinysesam/totp.py` | `new_secret` | `pyotp.random_base32` |
| T1 | `tinysesam/totp.py` | `provisioning_uri` | `pyotp.TOTP` |
| V1 | `tinysesam/vault.py` | `Vault.decrypt` | `.decrypt` |
| V1 | `tinysesam/vault.py` | `Vault.encrypt` | `.encrypt` |
| S6 | `tinysesam/webauthn_.py` | `approval_options` | `webauthn.generate_authentication_options` |
| S6 | `tinysesam/webauthn_.py` | `approval_verify` | `webauthn.verify_authentication_response` |
| S6 | `tinysesam/webauthn_.py` | `register_passkey_routes.login_begin` | `webauthn.generate_authentication_options` |
| S6 | `tinysesam/webauthn_.py` | `register_passkey_routes.login_finish` | `webauthn.verify_authentication_response` |
| S6 | `tinysesam/webauthn_.py` | `register_passkey_routes.reg_begin` | `webauthn.generate_registration_options` |
| S6 | `tinysesam/webauthn_.py` | `register_passkey_routes.reg_finish` | `webauthn.verify_registration_response` |
| D4 | `tinysesam/webauthn_.py` | `reauth_challenge` | `hashlib.sha256` |
| D4 | `tinysesam/webauthn_.py` | `reauth_flow_key` | `hashlib.sha256` |
<!-- crypto-sites:end -->
