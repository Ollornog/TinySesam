# Threat model

What TinySesam defends against, what it does not, and which test holds each promise (T-122). The page adds no claim of
its own: every line comes from [SECURITY.md](../SECURITY.md), the decisions in [`backlog/`](../backlog/) (ADRs) and the
[cryptography inventory](crypto.md). Where a statement there has no test of its own, it is listed under
[Gaps](#gaps), not as a promise.

**Status: hardened, not independently reviewed.** Every audit so far was done by the project itself (rounds in
`backlog/`, fuzzing, attack rounds). An outside review is prepared ([review brief](review-brief.md),
[T-123](../backlog/T-123-independent-review-external-penetration-test-or-human.md)) but has not happened.

**How the list is kept.** `tests/test_security_doc.py` reads the [promise table](#promises): every row has an ID and at
least one link to a test file, every linked file exists, every ID named elsewhere on this page is in the table. A
promise without a test does not pass the suite — it belongs under [Gaps](#gaps).

## What is protected

- **The accounts**: who may sign in as whom — passwords, PINs, TOTP secrets, recovery codes, passkeys, sessions, API
  keys, app passwords, OAuth grants and service keys, one-time links.
- **The decisions**: roles, permissions, the admin and owner flags, the hardening values, approvals — who may change
  what.
- **The keys**: the vault key (secrets at rest), the pepper (token digests), the gate key (gate tokens), the approval
  key (confirmations), per tenant the wrapped tenant key ([ADR-12](../backlog/ADR-12-key-purposes-keyrings-and-rotation.md),
  [crypto.md](crypto.md#keys)).
- **The separation**: one application from another, one tenant from another, the hoster from the tenants.

## Trust boundaries

| Boundary | What crosses it | Trusted for |
|---|---|---|
| Browser ↔ TinySesam | cookies, forms, JSON with CSRF token, Fetch Metadata | nothing: every request is checked (session, CSRF, origin, fresh confirmation) |
| Proxy ↔ TinySesam | `/auth/forward` subrequests, `X-Forwarded-*` | the client address and the host — only from a peer in `trusted_proxies` |
| Proxy ↔ application | the request, `Remote-*` headers or the gate token | in header mode the application trusts the proxy entirely ([spec §2.1](../spec/gate-client.md#21-duties-of-the-proxy)); in token mode only the signature |
| Application ↔ TinySesam (server) | `account.json`, `topbar.json`, the account API with the application's key, approvals | the application gets only what its key and the person's session allow; it holds no TinySesam secret |
| Application ↔ TinySesam (library) | — the same process | **no boundary**: a flaw anywhere in the application reaches every secret ([SECURITY.md](../SECURITY.md#trust-boundaries-library-server-application)) |
| Identity provider → TinySesam | ID tokens, SAML assertions, LDAP binds, groups | identity, verified address, groups — never a second factor ([ADR-7](../backlog/ADR-7-factors-not-from-the-idp.md)) |
| TinySesam ↔ database file | rows | the file alone gives no reversible secret and no usable token (the keys live elsewhere) |
| TinySesam ↔ key files | the vault key, gate key, approval key | everything — whoever reads them and the database holds the installation |
| Hoster ↔ tenant | the hoster API, the hoster panel | names, state, quotas of tenants — never accounts, secrets or audit rows ([ADR-20](../backlog/ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)) |

## Attackers

Each attacker names the promises (IDs of the [table](#promises)) that stand against it and what remains.

### A network attacker

Reads and changes traffic, sends requests from anywhere, guesses. Stands against it: P1–P8. What remains: TinySesam
needs HTTPS in front of it — without it cookies, passwords and tokens travel in clear text (the operator's duty, see
[Left to the operator](#left-to-the-operator-and-the-application)). The TLS key exchange of the shipped Caddy is hybrid
post-quantum (P8); a recorded handshake of another proxy or of library mode on an older OpenSSL is classical only.

### A user — a person with an account, or whoever holds one of their credentials

Signs in as themselves and tries to reach further: another account, more roles, the admin flag; or holds a stolen
cookie or token of someone else. Stands against it: P9–P20. What remains: a delegated admin can take over the accounts
in its scope — on purpose, behind a fresh confirmation and the audit ([SECURITY.md](../SECURITY.md#operating-notes-important));
a stolen trust cookie skips the TOTP step where the browser key is usable too (P17); an access token or app password is
a bearer secret for its lifetime.

### A compromised application

Runs behind the gate (server mode) or uses its own key against the account API, and turns hostile. Stands against it:
P21–P27. What remains: whatever its key may do — create accounts with its own roles until a limit stops it, ask for
approvals of its own types; and in **library mode** there is no boundary at all.

### A writer to (or reader of) the database file

A stolen backup, a shared volume, an injection elsewhere — the file without the key files. Stands against it: P28–P31.
What remains: whoever reads the whole data directory with `<db>.key` beside it holds the vault key, and without an own
source for the gate key also that one; keep the vault key outside the data directory.

### A malicious or compromised identity provider

Answers sign-ins with whatever it likes. Stands against it: P32–P35, P46. What remains: the provider decides who a federated
person is — a provider that lies about an identity signs that identity in; TinySesam keeps it from becoming more than
that identity (no factor, no binding by address, no role that fails the role-name rule).

### A compromised proxy

Sits between browser and application. In **header mode** the application trusts the proxy's `Remote-*` headers
entirely: a compromised proxy is the application's identity ([spec §1](../spec/gate-client.md#1-two-operating-modes)).
In **token mode** the gate client checks the signature itself, so a proxy cannot invent an identity; it can still
replay a token it saw within the token's lifetime. Stands against it: P36–P38. In **signed header mode** (ADR-21) a
proxy, or anyone reaching the application around it, cannot invent or change an identity either — every `Remote-*`
must equal the identity token's claims — but can replay a seen token with its headers until it expires (no `jti`
store; default 60 s plus 10 s leeway). Stands against it: P49.

### A tenant against another tenant, and the hoster

A tenant administrator, or anybody holding a credential of tenant B, tries tenant A; the hoster tries to read a tenant.
Stands against it: P39–P43. What remains: the instance key and the gate key are one per instance
([ADR-20](../backlog/ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md) points 8 and 9); whoever runs
the instance runs every tenant.

## Promises

| ID | Promise | Held by |
|---|---|---|
| P1 | Every cookie TinySesam sets carries its flags (HttpOnly, Secure, SameSite); the session cookie is `__Host-` by default. | [test_cookies.py](../tests/test_cookies.py), [test_cookie_prefix.py](../tests/test_cookie_prefix.py) |
| P2 | Every write route checks the CSRF token; a cross-site browser request is refused. | [test_csrf.py](../tests/test_csrf.py) |
| P3 | Every built-in page runs under a strict nonce CSP without inline handlers; pages that decide are never framed. | [test_csp.py](../tests/test_csp.py), [test_response_hardening.py](../tests/test_response_hardening.py), [test_browser.py](../tests/test_browser.py) |
| P4 | A redirect target is a path or an address on TinySesam's own or a trusted host — never one the request names alone. | [test_next_whatwg.py](../tests/test_next_whatwg.py), [test_next_in_links.py](../tests/test_next_in_links.py), [test_fuzz_text.py](../tests/test_fuzz_text.py) |
| P5 | Links in mail and one-time links are built from `base_url`, never from the `Host` header. | [test_magic.py](../tests/test_magic.py), [test_register.py](../tests/test_register.py) |
| P6 | Guessing is throttled: lockout per account and address, a series limit without window, a rate limit, a fail2ban line for every failure. | [test_hardening.py](../tests/test_hardening.py), [test_t13_decisions.py](../tests/test_t13_decisions.py), [test_ratelimit.py](../tests/test_ratelimit.py), [test_fail2ban_reason.py](../tests/test_fail2ban_reason.py) |
| P7 | Basic auth at the gate takes only an app password, never the account's password, so it cannot skip the second factor. | [test_app_passwords.py](../tests/test_app_passwords.py) |
| P8 | The shipped proxy templates keep the hybrid post-quantum key exchange (X25519MLKEM768): no curve list drops it. | [test_crypto_inventory.py](../tests/test_crypto_inventory.py), [test_quickstart.py](../tests/test_quickstart.py) |
| P9 | New access — passkey, TOTP, PIN, API key, app password, cross-device approval, OAuth consent — needs a fresh confirmation; an API key never gives one. | [test_h2_hardening.py](../tests/test_h2_hardening.py) |
| P10 | A key never does more than its owner: its scope is cut to the owner's roles, an automation key never carries the admin flag. | [test_apikey_kind_operator_lock.py](../tests/test_apikey_kind_operator_lock.py), [test_apikeys.py](../tests/test_apikeys.py) |
| P11 | A delegated admin acts only on accounts in its scope, never on an administrator, owner, service account or peer, and assigns permissions only in its area. | [test_delegates.py](../tests/test_delegates.py), [test_admin_permissions.py](../tests/test_admin_permissions.py), [test_fuzz_admin.py](../tests/test_fuzz_admin.py) |
| P12 | There is always an owner; an owner is never deleted, locked or demoted, and only an owner changes an owner account or the hardening values. | [test_owner.py](../tests/test_owner.py), [test_fuzz_admin.py](../tests/test_fuzz_admin.py) |
| P13 | An administration action on an action page asks a confirmation of its own for every single action — an open confirmation window is not enough. | [test_admin_actions.py](../tests/test_admin_actions.py) |
| P14 | The own account as data (`account.json`) answers only a full browser session, never chooses another account, never carries an address, hash, secret or key prefix, and refuses a cross-site read. | [test_account_overview.py](../tests/test_account_overview.py), [test_headless_reading.py](../tests/test_headless_reading.py) |
| P15 | Action pages are TinySesam's own, never framed; their way back is a checked link and carries no secret. | [test_action_pages.py](../tests/test_action_pages.py) |
| P16 | An approval: a token only proposes; only a browser session of the same account decides, with a step-up for that approval; one decision wins. | [test_approvals.py](../tests/test_approvals.py) |
| P17 | A trusted browser skips only the TOTP step of the sign-in — never a fresh confirmation, never for an administrator by default; the database keeps only a digest of its cookie, and without a signature of its non-extractable WebCrypto key a copied cookie does not count. | [test_trusted_browser.py](../tests/test_trusted_browser.py), [test_trusted_pages_browser.py](../tests/test_trusted_pages_browser.py) |
| P18 | Role names carry no comma, control character or surrounding space anywhere they are configured or written. | [test_role_names.py](../tests/test_role_names.py) |
| P19 | The built-in pages escape every value, also in the live DOM of a browser. | [test_escaping_browser.py](../tests/test_escaping_browser.py), [test_fuzz_text.py](../tests/test_fuzz_text.py) |
| P20 | A TOTP code counts once — the setup code included — and only within the configured steps; one-time links are short-lived. | [test_h4_auth_hardening.py](../tests/test_h4_auth_hardening.py), [test_chain.py](../tests/test_chain.py) |
| P21 | The proxy templates strip every `Remote-*` header, the gate cookie, a client's gate token and the credentials (`Authorization`, `X-Api-Key`) before the application. | [test_attack_round_a.py](../tests/test_attack_round_a.py), [test_gate_caddy.py](../tests/test_gate_caddy.py), [test_proxies.py](../tests/test_proxies.py) |
| P22 | The account API reaches only accounts the application created, sets only roles of its allowlist and cannot take over an account that was used. | [test_accounts_api.py](../tests/test_accounts_api.py), [test_accounts_stage_b.py](../tests/test_accounts_stage_b.py), [test_fuzz_http.py](../tests/test_fuzz_http.py) |
| P23 | Resetting an account's access needs an approval by a person holding a role that no application's allowlist names. | [test_reset_access.py](../tests/test_reset_access.py) |
| P24 | An application cannot grant itself a permission: registering grants nothing until an administrator assigns it. | [test_permissions.py](../tests/test_permissions.py), [test_permissions_server.py](../tests/test_permissions_server.py) |
| P25 | A confirmation for an application's action carries the operator's text, its own key, `typ` and `aud`, and exists exactly once. | [test_approvals_apps.py](../tests/test_approvals_apps.py), [test_approval_vectors.py](../tests/test_approval_vectors.py) |
| P26 | A gate client accepts only a token signed with an allowed algorithm by a published key, for its own host, and refuses a missing or unknown account kind. | [test_gate_client.py](../tests/test_gate_client.py), [test_gate_vectors.py](../tests/test_gate_vectors.py), [test_remote_kind.py](../tests/test_remote_kind.py), [test_crypto_agility.py](../tests/test_crypto_agility.py) |
| P27 | The OAuth server: PKCE S256 only, exact redirect URIs, single-use codes, refresh rotation with reuse detection, tokens bound to a resource; a service proves its private key, the assertion's algorithm bound to the key type. | [test_oauth.py](../tests/test_oauth.py), [test_oauth_services.py](../tests/test_oauth_services.py), [test_oauth_pairing.py](../tests/test_oauth_pairing.py) |
| P28 | A copy of the database without the vault key gives no reversible secret; each value is bound to its row. | [test_keys.py](../tests/test_keys.py) |
| P29 | Session handles and one-time tokens are stored as HMAC with a pepper outside the database: a writer cannot plant a session. | [test_session_pepper.py](../tests/test_session_pepper.py), [test_keys.py](../tests/test_keys.py) |
| P30 | The gate key is never derived from the vault key; every key has one purpose and rotates without loss. | [test_keys.py](../tests/test_keys.py), [test_security_doc.py](../tests/test_security_doc.py) |
| P31 | A passkey is stored as the authenticator's public key only. | [test_crypto_agility.py](../tests/test_crypto_agility.py) |
| P32 | An ID token is checked against the provider's keys with `iss`, `aud`, `exp` and `nonce`, only with an asymmetric algorithm, across a key rotation. | [test_oidc_jwks.py](../tests/test_oidc_jwks.py) |
| P33 | A provider identity is linked only by the person (fresh confirmation here, active sign-in there), never by an address. | [test_identity_link.py](../tests/test_identity_link.py), [test_oidc_link.py](../tests/test_oidc_link.py), [test_saml_link.py](../tests/test_saml_link.py) |
| P34 | A confirmation through the provider counts only with a fresh `auth_time` / `AuthnInstant`; a silent round confirms nothing. | [test_h4_auth_hardening.py](../tests/test_h4_auth_hardening.py), [test_saml_reauth.py](../tests/test_saml_reauth.py) |
| P35 | Groups from a provider become roles only under the role-name rule. | [test_idp_group_claim.py](../tests/test_idp_group_claim.py), [test_role_names.py](../tests/test_role_names.py) |
| P36 | `Remote-Kind` fails closed: a missing, unknown or contradicting value is refused. | [test_remote_kind.py](../tests/test_remote_kind.py), [test_gate_vectors.py](../tests/test_gate_vectors.py) |
| P37 | No log line of TinySesam or of the shipped proxies holds token text. | [test_gate_caddy.py](../tests/test_gate_caddy.py), [test_proxies.py](../tests/test_proxies.py) |
| P38 | The gate token and the confirmation have keys, types and audiences of their own: one never passes as the other. | [test_approvals_apps.py](../tests/test_approvals_apps.py) |
| P39 | No tenant reaches another: every credential of tenant B — session, one-time link, API key, OAuth token, passkey — is refused on every route of tenant A, as a library and as a server. | [test_tenant_acceptance.py](../tests/test_tenant_acceptance.py) |
| P40 | Isolation by construction: cookies host-only per tenant host, the passkey RP ID per tenant, lockouts in the tenant's file, one OAuth issuer per tenant. | [test_tenant_isolation.py](../tests/test_tenant_isolation.py) |
| P41 | The tenant in the gate is signed (`ts_tenant`) and checked against the request's host; a forged `Remote-Tenant` changes nothing. | [test_tenant_gate.py](../tests/test_tenant_gate.py) |
| P42 | A hoster administrator sees tenant fields and counts, never an account, an address or an audit row; a hoster session is refused on every tenant route. | [test_hoster_panel.py](../tests/test_hoster_panel.py), [test_hoster.py](../tests/test_hoster.py) |
| P43 | Each tenant's secrets at rest have a key of their own, wrapped by the instance key and destroyed with the tenant. | [test_tenant_keys.py](../tests/test_tenant_keys.py), [test_tenant_lifecycle.py](../tests/test_tenant_lifecycle.py) |
| P44 | The parsers and the HTTP surface are fuzzed with properties (never a 5xx, an accepted change inside its rules), each finding kept as a regression. | [test_fuzz_tokens.py](../tests/test_fuzz_tokens.py), [test_fuzz_http.py](../tests/test_fuzz_http.py), [test_fuzz_admin.py](../tests/test_fuzz_admin.py), [test_fuzz_findings.py](../tests/test_fuzz_findings.py) |
| P45 | Every cryptographic call is in the inventory; tokens name algorithm and key, and verifiers use allow-lists, never the header's word. | [test_crypto_inventory.py](../tests/test_crypto_inventory.py), [test_crypto_agility.py](../tests/test_crypto_agility.py) |
| P46 | A factor secret never comes from the identity provider: a TOTP secret or a PIN in an OIDC claim, a SAML attribute or an LDAP attribute is ignored, the account keeps its own factor state ([ADR-7](../backlog/ADR-7-factors-not-from-the-idp.md)). | [test_factors_not_from_idp.py](../tests/test_factors_not_from_idp.py) |
| P47 | A passkey gesture counts for its purpose only: the reauth page's challenge is bound to the session and one request (B-33), an approval's and an administration action's to theirs, the sign-in's is random — one never passes as another, and each counts once. | [test_reauth_passkey.py](../tests/test_reauth_passkey.py), [test_admin_actions.py](../tests/test_admin_actions.py), [test_stepup_browser.py](../tests/test_stepup_browser.py) |
| P48 | Nothing TinySesam answers stays in a browser cache: every response carries `Cache-Control: no-store` (ASVS 14.3.1); sign-out sends no `Clear-Site-Data`, which stalled Chrome for seconds (B-34). | [test_csp.py](../tests/test_csp.py), [test_response_hardening.py](../tests/test_response_hardening.py) |
| P49 | Every request `/auth/forward` lets through (session, API key, OAuth token, app password) can carry an identity token with a key of its own, signing exactly the `Remote-*` of the same answer, bound to host and roles; a gate client in signed header mode refuses a header that differs from its claim, a header twice, `Remote-*` without a token, the gate key and the gate type; the templates never pass a client's token on (ADR-21). | [test_identity_token.py](../tests/test_identity_token.py), [test_gate_caddy.py](../tests/test_gate_caddy.py), [test_proxies.py](../tests/test_proxies.py), [test_tenant_gate.py](../tests/test_tenant_gate.py), [signed_test.go](../clients/go/signed_test.go) |

## Since M-4

What the milestone [M-4](../backlog/M-4-trust-hardening-and-launch.md) and the tenants of M-3 added to the picture:

- **Tenant isolation** (ADR-20): one database per tenant, chosen by the host from a trusted proxy; P39–P43.
- **"Trust this browser"** ([T-209](../backlog/T-209-trust-this-browser-skip-the-second-factor-for-a-se.md),
  [T-208](../backlog/T-208-trusted-browser-bound-to-a-non-extractable-webcryp.md)): a trade of convenience against the
  second factor. A stolen cookie alone no longer skips the TOTP step — it needs a signature of the browser's
  non-extractable key. Any script on TinySesam's origin in that browser (an XSS, an extension, malware in the profile)
  can still use that key; there is no hardware guarantee. Off by default; P17.
- **Administration confirmation** ([T-147](../backlog/T-147-administration-actions-on-action-pages-area-admin.md),
  [T-156](../backlog/T-156-administration-action-confirmed-by-passkey-or-prov.md)): every administration action on an
  action page asks its own confirmation — a secret, a passkey bound to that action, or a fresh provider sign-in; P13.
- **Fuzzing** ([T-121](../backlog/T-121-server-side-fuzzing.md), [T-215](../backlog/T-215-fuzz-the-hoster-api-and-the-admin-panel-json.md),
  [T-216](../backlog/T-216-fuzz-the-escaping-of-the-script-rendered-pages.md),
  [T-223](../backlog/T-223-fuzz-the-remaining-admin-panel-routes-and-the-account-pag.md)): seconds in every run, two
  minutes per target every night; P19, P44.
- **Post-quantum** ([crypto.md](crypto.md)): the key exchange of the shipped Caddy is hybrid (X25519MLKEM768), P8 —
  that answers "harvest now, decrypt later". Signatures are classical (Ed25519, ES256, the providers' algorithms); they
  are no HNDL risk, and the hybrid signatures wait for standards and libraries
  ([T-222](../backlog/T-222-hybrid-post-quantum-signatures-for-tinysesam-s-own-tokens.md)). The format already takes a
  second algorithm (P45).

## Left to the operator and the application

| What | Why it is not TinySesam's | Where |
|---|---|---|
| HTTPS in front of TinySesam and every application; `rp_id`/origin matching the domain | TinySesam does not terminate TLS | [SECURITY.md](../SECURITY.md#operating-notes-important) |
| `trusted_proxies` and `trusted_redirect_hosts` only for hosts you own | otherwise `X-Forwarded-For` is forgeable and a redirect target is open | [SECURITY.md](../SECURITY.md#operating-notes-important) |
| `cookie_domain` only when every host under it is as trusted as TinySesam | a cookie for the whole domain cannot carry `__Host-`; any host can toss one | [SECURITY.md](../SECURITY.md#operating-notes-important) |
| The vault key outside the data directory, backed up apart from the database | the default `<db>.key` beside the file protects only against a leaked file alone | [SECURITY.md](../SECURITY.md#operating-notes-important), [OPERATIONS.md](OPERATIONS.md) |
| The proxy's duties in header mode (and in signed header mode: strip `X-TinySesam-Identity`), and no other way to the application | the client cannot see where a header came from; a copied identity token can be replayed until it expires | [spec §2.1](../spec/gate-client.md#21-duties-of-the-proxy) |
| Not logging `Authorization`, `X-TinySesam-Gate-Token` or request headers in the application | an app password and an access token are bearer secrets | [SECURITY.md](../SECURITY.md#operating-notes-important) |
| The application's own checks before it acts on a confirmation (order of [spec/approval-token.md](../spec/approval-token.md), `jti` until `exp`) and object-level rights | TinySesam carries out nothing for stage B and knows no objects | [SECURITY.md](../SECURITY.md#approvals-for-application-actions-stage-b-a-signed-one-time-confirmation), [ADR-17](../backlog/ADR-17-permission-layer-and-admin-levels.md) |
| The duties of a wrapper that hands `account_overview` to another language (`Remote-Kind: user`, `Remote-Auth: session`, that `Remote-Id`, `no-store`) | TinySesam cannot enforce them on that path | [SECURITY.md](../SECURITY.md#app-frame-and-the-own-account-as-data) |
| `Cache-Control: no-store` on the application's own pages that show account data (TinySesam sends no `Clear-Site-Data` on sign-out, B-34) | those responses are the application's | [README](../README.md#security) |
| Library mode for code you do not fully trust | one process, one boundary | [SECURITY.md](../SECURITY.md#trust-boundaries-library-server-application) |
| Whom to make delegate, approver or owner | each can do what the role says, on purpose | [SECURITY.md](../SECURITY.md#operating-notes-important) |
| Reading what is confirmed | a person who confirms without reading is the remaining risk of approvals | [SECURITY.md](../SECURITY.md#approvals-stage-a-a-token-proposes-the-person-confirms) |
| The first-admin token in a URL: small `admin_claim_ttl_min`, a token file instead of stderr, redeem at once | a URL lands in logs and history | [SECURITY.md](../SECURITY.md#operating-notes-important) |
| Updating dependencies within the deadlines; the proxy before the applications | known vulnerabilities and `Remote-Kind` fail closed only with current templates | [SECURITY.md](../SECURITY.md#vulnerable-dependencies) |
| Samba and other non-HTTP protocols | out of scope | [SECURITY.md](../SECURITY.md#operating-notes-important) |

Known limits that stay as they are: a block or sign-out reaches the proxy's fast path only when the gate token expires
([ADR-9](../backlog/ADR-9-gate-token-at-the-proxy.md)); a person's access token is not bound to its client's key (a
service's is, when it pairs with DPoP — [T-68](../backlog/T-68-dpop-for-service-tokens.md); Claude Code has no DPoP);
nginx's and Traefik's TLS groups are not measured
([crypto.md](crypto.md#transport-measured)).

## Gaps

Statements of SECURITY.md or an ADR that no test of their own holds yet — named here, not promised: none at the
moment. The last one, ADR-7 (factor secrets never come from the identity provider), is P46 since
[T-225](../backlog/T-225-test-that-factor-secrets-never-come-from-the-ident.md).

## Reporting

A vulnerability goes through private reporting ([SECURITY.md](../SECURITY.md#reporting-a-vulnerability)), never a
public issue. A confirmed finding becomes a `B-` entry in [`backlog/`](../backlog/) with its fix and a test that fails
without it.
