---
type: Task
title: A tenant trusts only its own redirect hosts
status: erledigt
points: 2
id: T-192
milestone: M-3
created: '2026-11-29'
---
# T-192 — A tenant trusts only its own redirect hosts

**Story points:** 2 · found in M-3 S3 (T-183)

Tenants inherited `trusted_redirect_hosts` from `main` and so accepted `next=` and other redirect targets — the
absolute `totp_path` and `reset_path` of T-183 included — on hosts of `main`. A tenant trusts only its own hosts
(primary and aliases) plus what the hoster sets for it explicitly; `main` without `[tenants]` unchanged.

## Done (M-3 S3)

- `tinysesam/_tenant_hosts.py`, applied in `Tenants._tenant_config`: a tenant other than `main` gets
  `trusted_redirect_hosts` = its host names from the hoster database; `forward_apps` and `oidc_clients` keep only
  entries for its hosts (`forward_frame_default` goes empty when its host is not among them); an absolute
  `totp_path`, `reset_path` or top bar link target on the host of `base_url` is moved to the tenant's primary host (as
  `base_url`). `main` keeps its configured list and gains its aliases.
- `config_check` with tenants: an absolute `totp_path`, `reset_path` or top bar link target on a host other than that
  of `base_url` stops the start (English and German) — no tenant but `main` could follow it, and a tenant must start
  with the configuration it derives.
- Acceptance: `tests/test_tenant_isolation.py` section "redirect hosts per tenant" — `safe_next` and `link_next_ok`
  of acme and main against each other's hosts (configured and alias), a real sign-in with `next=` on both hosts, the
  derived page targets, links, `forward_apps`, `oidc_clients`, the start refusal. 8 mutations, 8 red.

Decisions:

- **What the hoster sets explicitly = the tenant's host names** (`Tenants.set_tenant_hosts`, hoster API, panel) —
  no second list, no schema change of the hoster database. An application host of a tenant must be one of its host
  names anyway: the forward-auth decision is routed by `X-Forwarded-Host` and the gate token is issued only for those
  hosts (T-176). One list keeps redirect targets, gate tokens and routing aligned.
- **Rebase, not refuse, on the host of `base_url`**: that host is `main`'s primary host, every tenant has its own
  primary host — the same derivation as `base_url`. Other hosts are refused at start rather than dropped silently.
