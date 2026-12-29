# Review brief

For a person outside the project who reviews TinySesam — a penetration test or a code review (T-123). Every audit so
far was the project's own; the README says so ("hardened, not independently reviewed") until a review report exists.
This page says what to look at, how to stand up a probe installation, how to run the project's own tests and fuzz
targets, and how to report. There is no budget for a paid audit: the [call for review](call-for-review.md) asks the
community, says what counts as a review and how reviewers are credited.

**Start with the [threat model](threat-model.md):** the attackers considered, the trust boundaries, the promises with
the test behind each, what is left to the operator and the application, and the known gaps. A finding that breaks a
promise there, or shows a promise that is missing, is what this review is for.

## Scope

At least these areas, each with its entrance in the code and its rules in [SECURITY.md](../SECURITY.md):

| Area | Code | Rules and tests |
|---|---|---|
| Sign-in and step-up (password, PIN, TOTP, passkey, OIDC, SAML, LDAP, one-time links, the fresh confirmation for new access) | `tinysesam/_manager_signin.py`, `router.py`, `oidc.py`, `saml_.py`, `ldap_.py`, `webauthn_.py`, `totp.py`, `passwords.py` | threat model P6, P7, P9, P20, P32–P35 |
| Sessions and tokens (session cookie and handle, API keys, app passwords, one-time tokens, the pepper, the vault) | `_store_sessions.py`, `_manager_apikeys.py`, `vault.py`, `keys.py` | P1, P10, P28–P31; [docs/crypto.md](crypto.md) |
| The OAuth authorization server (MCP clients, services with `private_key_jwt`, pairing codes) | `oauth.py`, `oauth_services.py` | P27; [ADR-11](../backlog/ADR-11-oauth-authorization-server-in-tinysesam.md), [ADR-13](../backlog/ADR-13-oauth-for-services-private-key-jwt.md), [ADR-14](../backlog/ADR-14-pairing-code-as-consent-given-in-advance.md) |
| The gate and forward auth (`/auth/forward`, the gate token, the proxy templates, the gate clients in five languages) | `_routes_forward.py`, `gate.py`, `gate_client.py`, `deploy/forward-auth/`, `clients/`, [spec/gate-client.md](../spec/gate-client.md) | P21, P26, P36–P38; [ADR-9](../backlog/ADR-9-gate-token-at-the-proxy.md) |
| The account and approval API (`account.json`, action pages, the account API of applications, approvals of stage A and B) | `_manager_account.py`, `_actions.py`, `_routes_actions.py`, `provisioning.py`, `approvals.py`, `approval_token.py` | P13–P16, P22–P25 |
| The admin panel (roles, delegates, owner, permissions, hardening values) | `admin.py`, `_admin_actions.py`, `_admin_permissions.py` | P11–P13; [ADR-17](../backlog/ADR-17-permission-layer-and-admin-levels.md) |
| Tenants (one database per tenant, the hoster API and panel, the tenant in the gate) | `_hoster_*.py`, `tenants.py` | P39–P43; [ADR-20](../backlog/ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md) |
| "Trust this browser" (the trust cookie, the WebCrypto key, its script) | `_manager_trust.py`, `_routes_trust.py`, `_store_trust.py` | P17; [SECURITY.md](../SECURITY.md#trusted-browser) |

Out of scope: the identity providers themselves, the proxies' own code (Caddy, nginx, Traefik, caddy-jwt), the
operator's duties of the threat model's table "Left to the operator and the application", and non-HTTP protocols.

## A probe installation

Use only documentation names and addresses (`example.com`, RFC 5737) and throwaway data. Three ways, from the smallest:

1. **The library in a Python shell** — the probe instance of [AGENTS.md](../AGENTS.md#pitfalls): a `TinySesam` on a
   database in a temporary directory, every feature switched on by its configuration field
   ([CONFIGURATION.md](../CONFIGURATION.md)). `examples/showcase.py` is the reference front end the browser suites
   drive.
2. **The quickstart stack without tenants** — gateway, Caddy with caddy-jwt and an example application, README
   "Gateway and Caddy in 5 minutes":

   ```bash
   cp deploy/quickstart/example.env deploy/quickstart/.env && chmod 600 deploy/quickstart/.env
   $EDITOR deploy/quickstart/.env      # OIDC provider, two host names, TS_TLS=internal for a closed network
   docker compose -f deploy/quickstart/docker-compose.yml up -d
   ```

3. **The quickstart with tenants** — `deploy/quickstart/docker-compose.tenants.yml` over the same compose file, the
   gateway from `tenants.toml`, Caddy from `Caddyfile.tenants` (README "The quickstart with tenants"; switching on and
   managing tenants: [OPERATIONS.md](OPERATIONS.md#switching-tenants-on)).

**A test identity provider.** `tests/_test_idp.py` is a small OpenID provider (authorization code with PKCE, RS256 ID
tokens, accounts and groups from a dictionary) — the browser suites run it on a loopback port, and the quickstart
suite runs it in a container of the gateway image; `tests/_saml_idp.py` is its SAML counterpart. Both are test
material: the key is made per instance and thrown away with it.

**The same stacks, automated.** `tests/test_quickstart.py` builds both quickstart stacks (without tenants in the TLS
modes `ip` and `internal`, with two tenants over TLS — one with the test identity provider, one with passwords) from
the real compose files and images, and tears them down afterwards. It needs Docker and the two images of the checkout:

```bash
docker build -t tinysesam-caddy-gate:probe deploy/forward-auth/caddy-gate
docker build -t tinysesam-gateway:probe .
TINYSESAM_QUICKSTART_IMAGES="tinysesam-gateway:probe tinysesam-caddy-gate:probe" python tests/test_quickstart.py
```

Its docstring says what it measures; `deploy/forward-auth/acceptance.sh` checks a running gate from outside (forged
`Remote-*`, the gate cookie, `X-TinySesam-Gate-Token`, `X-TinySesam-Identity`).

## The project's own tests

```bash
pip install -e ".[all,test]"         # [test]: Hypothesis for the fuzz suites
python tests/run_all.py              # every suite, in parallel, each in its own throwaway directory
python tests/run_all.py test_oauth.py test_delegates.py   # a few
scripts/check.sh                     # the full gate: suites, browser tests (Chrome), hygiene, website, clients
```

Suites are plain assert scripts (no pytest); each docstring says what it proves and, for a fix, the mutation that
turns it red. The Docker suites (`test_quickstart.py`, `test_proxies.py`, `test_gate_caddy.py` with a real Caddy,
`test_saml_image.py`) skip without their variables — a skip is no green; their docstrings name the variable.

**Fuzz targets** ([CONTRIBUTING.md](../CONTRIBUTING.md) rule 7, harness `tests/_fuzz.py`): `test_fuzz_tokens.py`,
`test_fuzz_http.py`, `test_fuzz_text.py`, `test_fuzz_admin.py`, each target a property, each with a self-probe. The
normal run is seconds with fixed inputs; a long run with fresh seeds:

```bash
TINYSESAM_FUZZ_SECONDS=600 python tests/run_all.py test_fuzz_admin.py
TINYSESAM_FUZZ_SECONDS=600 TINYSESAM_FUZZ_TARGETS=panel_api,account_api python tests/test_fuzz_admin.py
```

A red run prints the target, the seed and the smallest failing input. The findings so far are regressions in
`tests/test_fuzz_findings.py`.

## Reporting

Privately, as [SECURITY.md](../SECURITY.md#reporting-a-vulnerability) says (GitHub private vulnerability reporting or
mail) — never a public issue for a vulnerability. Every finding becomes a `B-` entry in [`backlog/`](../backlog/) with
its fix and a test that fails without it, or an accepted risk with a reason; the report, or its summary, is published
with the fixes. Once a report exists, the README's label changes from "hardened, not independently reviewed" to naming
the review.
