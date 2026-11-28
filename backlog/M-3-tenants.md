---
id: M-3
type: Milestone
title: "Tenants — one instance for many customers, each with its own accounts and sign-in"
status: offen
rank: 3
tags: [tenants, gateway, security, roadmap]
created: 2026-11-28
---
# M-3 — Tenants

**Done when (measured):** a hoster runs one TinySesam instance for many customers. Each tenant is found by its host
name, has its own database, accounts, administrators and sign-in choice; a hoster administrator manages tenants without
seeing their accounts; an application behind the gate receives the tenant as a signed value and can rely on it. An
acceptance test proves that no session, link, key, token or passkey of one tenant opens anything of another — as a
library and as a server alike — and a single-tenant installation runs exactly as before. Decision: [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md).

**Order in the roadmap:** after [M-2](M-2-shell-and-headless-every-ui-mode-local-idp-mixed-users.md), before
[M-4](M-4-trust-hardening-and-launch.md) (maintainer, 2026-11-28): the hardening and the independent review cover the
state that stays.

## Tasks

| Task | Title | SP |
|---|---|---|
| [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md) | tenants (split into entries once ADR-20 is decided) | 21 |
| [T-84](T-84-token-mode-delivery-to-the-application.md) | token mode: deliver the gate token to the application (carries `ts_tenant`) | 5 |

Sums: see `dokutool offen`.
