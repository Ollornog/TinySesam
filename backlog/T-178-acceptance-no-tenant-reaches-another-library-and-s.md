---
type: Task
title: 'Acceptance: no tenant reaches another, library and server'
status: erledigt
points: 8
id: T-178
milestone: M-3
created: '2026-11-28'
---
# T-178 — Acceptance: no tenant reaches another, library and server

**Story points:** 8 · split from [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md), decision [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)

ADR-20 point 10. An attack test tries every route of tenant A with sessions, one-time links, API keys, gate and OAuth tokens and passkeys of tenant B, as a library and as a server; the acceptance matrix gains the axis with tenants; an example with two tenants. Acceptance: the test fails when any one isolation guard is removed (mutation per guard).

## Done (M-3 S3)

- `tests/test_tenant_acceptance.py`, library (`Tenants.app` with an application of its own: `/app/me` behind
  `require_user`, `/app/admin` behind `require_admin`, `/app/totp-confirm` through `totp_confirm_setup`) and server
  (`gateway.build_app` from a TOML file with `[tenants]`):
  - **every route:** session cookie, API key (`X-API-Key` and bearer), OAuth access token and gate cookie of beta on
    every route/method pair of acme and of main, main's on acme, the hoster's session on acme — 544 pairs (library),
    524 (server), each with every credential; the answer equals the one to a forged credential of the same shape and
    is never a 2xx where the request without it gets none; the target's own CSRF pair in every request;
  - **every link and code:** the five purposes of `TOKEN_PATHS` (sign-in, address check, invitation via
    `create_invite`, reset, address change), the account API's sign-in link, recovery code, the password of the account
    of the same name, consent pairing code, service pairing code (with a valid proof), authorization code, refresh token,
    client ID, the access token and the session at the application host (forward auth), the gate token at the target's
    gate client (issuer) and at the source's own client for the target's host (tenant mapping), `next=` to the source's
    host, the passkey signed for the target's RP ID — refused, unknown to the target's store;
  - **counter-probe:** after `_gc_all` (T-180) each credential works in its own tenant;
  - the tenant of a request: unknown host and untrusted peer 404, alias reaches its tenant, forward auth for an unknown
    application host 404; each tenant's OAuth issuer is its base URL, its reset link on its own host (T-183);
    `cookie_domain` with tenants refused;
  - **without `[tenants]`:** a database made by a single-tenant installation keeps session, API key, sign-in link and
    recovery code with the same answers as `main` and after switching off again (acme archived and deleted); none opens
    anything on acme; the schema stamp never moves.
- Mutations (product code, one guard each): a tenant opens main's file, unknown host → main, host read from any peer,
  forward auth by `Host`, redirect hosts not per tenant (T-192), gate `iss` constant, `ts_tenant` always `main`,
  passkey RP ID of the instance, `cookie_domain` allowed, gate client ignores the tenant mapping, base URL not per
  tenant — 11 red. The tenant branch of `_gate_hosts` is an equivalent mutant since T-192 (both ways compute the same
  set; it stays as a second bolt) — 11 of 12 red.

Decisions:

- **Baseline "forged credential of the same shape", not "no credential":** a presented but unknown API key is refused
  (403) where no credential at all is sent to the sign-in (303) — a difference of the shape, the same on every
  installation. The matrix asserts the tenant adds nothing to it, plus never a 2xx where the bare request gets none.
- **Isolation found holding; one functional gap:** `oauth_resources` is the instance's list and may not lie on
  TinySesam's own address, so a tenant other than `main` issues access tokens no resource accepts (forward auth on a
  resource host decides for the host's tenant). Isolation is not touched (another tenant's token is unknown
  everywhere); documented in `docs/OPERATIONS.md`, follow-up [T-193](T-193-oauth-resources-per-tenant.md).
- **Docker stack with two tenants and different providers: not in this sprint** — the server matrix runs the real
  server build from TOML; the proxies with `Remote-Tenant` are measured in real Caddy, nginx and Traefik (T-176), the
  tenant's own OIDC provider and LDAP in `tests/test_tenant_sign_in.py`. A compose stack with two tenant hosts, two
  identity providers and TLS is its own piece: [T-194](T-194-docker-acceptance-stack-with-two-tenants.md).
