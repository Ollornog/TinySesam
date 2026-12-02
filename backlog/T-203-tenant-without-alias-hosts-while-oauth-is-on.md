---
type: Task
title: Tenant without alias hosts while OAuth is on
status: erledigt
points: 2
id: T-203
milestone: M-4
created: '2026-12-02'
---
# T-203 — Tenant without alias hosts while OAuth is on

**Story points:** 2 · found in M-4 S1 (T-193)

Since T-193 a tenant other than `main` gets its OAuth resources from its alias hosts. A tenant without an alias keeps the instance list and issues access tokens that no resource accepts. Warn at start (config check, per tenant) or switch OAuth off for that tenant; decide and test.

## Decision (2026-12-02, M-4 S2)

**Both, in this shape: OAuth off for that tenant, and a warning.** A tenant other than `main` without an alias host has
no OAuth resource; its derived configuration gets `oauth_enabled = False` (with `oauth_service_clients`,
`oauth_pairing_consent_enabled` off and `oauth_resources = []`, `_tenant_hosts.oauth_off`). It issues no token at all —
no metadata, no authorize, token or registration endpoint (404) — instead of a token no resource accepts. The hoster
switches it on by giving the tenant an application host (`set_tenant_hosts`, the tenant is rebuilt at its next request).

Why not "refuse token issuance" with OAuth on and an empty resource list:
- **The repository's own rule refuses that configuration.** `config_check` demands a resource while OAuth is on (an
  error at construction and again before `router()`); a tenant built with OAuth on and no resource would not start, and
  exempting tenant configurations would be a second rule in the check. Switching the feature off uses the existing
  switch: none of its modules or routes load (T-112).
- **Nothing points a client at such a tenant anyway.** An MCP client finds the authorization server through the
  resource's metadata (RFC 9728) on the resource host; a tenant without an alias has no resource host, so no document
  names its issuer. A client configured by hand gets 404 at `/.well-known/oauth-authorization-server`: "no
  authorization server here", the clear refusal.
- **The T-192 circle.** A tenant trusts only its own host names; keeping `main`'s resource list (and showing its
  application names on the consent page) contradicted it.

The warning (German in `_config_check_de.py`): at start one line for all tenants in service without an alias while
OAuth is on — ten IDs named, the rest counted (an instance is designed for 1,000 tenants; one line per tenant would be
noise), `main` and `hoster` left out, archived ones too — and one line from `create_tenant` and `set_tenant_hosts` (the
hoster API calls them) for the tenant they leave without an alias. The hoster API answer keeps its shape (a field there
would change a documented answer for a state that is legitimate: a tenant without applications yet).

Proof: `tests/test_tenant_isolation.py` (no alias: 404 at metadata, authorize, token, registration; an alias switches it
on, removing the last off; the warnings at create, set hosts and start, ten named and counted, German, none with OAuth
off). The acceptance matrix gives acme an alias so that it carries OAuth credentials. Mutation: the old fallback (the
configured list) back and the switch-off removed — red; each warning call removed — red.
