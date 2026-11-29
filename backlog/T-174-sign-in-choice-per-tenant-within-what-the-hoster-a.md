---
type: Task
title: Sign-in choice per tenant within what the hoster allows
status: erledigt
points: 8
id: T-174
milestone: M-3
created: '2026-11-28'
---
# T-174 — Sign-in choice per tenant within what the hoster allows

**Story points:** 8 · split from [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md), decision [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)

ADR-20 point 7. Per tenant: passkey (default), password and TOTP, password only, OIDC with the tenant's own provider (groups from a claim, account by preferred_username), LDAP per tenant, registration on or off (default off). The hoster sets the allowed methods; provider secrets live in the tenant's vault. SAML stays per instance. Acceptance: two tenants with different methods and providers in the acceptance stack.

## Done (M-3 S2)

- `tinysesam/_tenant_sign_in.py`: the allowance, the choice, the configuration that follows. `Tenants`
  methods (tier B, server parity through the hoster API): `set_tenant_sign_in_methods`
  (`PUT …/tenants/{id}/sign_in_methods`), `get_tenant_sign_in` / `set_tenant_sign_in` (`GET|PUT …/tenants/{id}/sign_in`);
  `public()` carries `sign_in_methods` (schema 1 of the hoster database, the column was free).
- Acceptance: `tests/test_tenant_sign_in.py` — two tenants with different methods and providers: acme only through its
  own OIDC provider (a real one on a loopback port, groups → roles, account by `preferred_username`), beta password +
  TOTP required and its own LDAP directory; `main` unchanged; the secret encrypted with the tenant's key; the hoster API.
  The docker acceptance stack (`deploy/quickstart`) is not extended — that belongs to T-178.

Decisions:

- **Two levels, one vocabulary:** `passkey`, `password`, `totp`, `oidc`, `ldap`, `signup`. The hoster's list restricts;
  `[]` (default) restricts nothing. Being allowed switches nothing on — a method is on when the tenant chose it (or,
  without a choice, when the instance configures it) and the hoster allows it.
- **Without allowance and choice the instance configuration is the tenant's sign-in** — `main` and every existing
  setup sign in exactly as before, and an instance without the `[passkey]` extra keeps working. ADR-20 names passkey as
  the default; here it is the default only where the instance configures passkeys (question to the maintainer in the
  sprint report).
- **`totp` chosen = TOTP required after a password**, expressed as the factor chain `["password", "totp"]` (strict);
  `totp_required` is a dead switch that stops the start.
- **The provider's secret lives in the tenant's database** (setting `tenant_sign_in`), encrypted with the tenant's key,
  context bound to the tenant ID — not in the hoster database (it holds no secret of a tenant). A provider or secret
  left out of a change keeps the stored one; shown only as `client_secret_set` / `bind_password_set`.
- **Every change is checked like a configuration before it is stored** — also a narrowed allowance: a tenant must never
  be left with a configuration it cannot start with (e.g. the hoster takes away its only method → `invalid`).
- **Who chooses in this sprint:** the hoster methods and the hoster API set both levels. The tenant administrator's own
  form for its choice (a section of its admin panel) is a follow-up.
