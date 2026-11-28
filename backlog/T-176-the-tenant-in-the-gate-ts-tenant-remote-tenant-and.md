---
type: Task
title: 'The tenant in the gate: ts_tenant, Remote-Tenant and the five gate clients'
status: offen
points: 8
id: T-176
milestone: M-3
created: '2026-11-28'
---
# T-176 — The tenant in the gate: ts_tenant, Remote-Tenant and the five gate clients

**Story points:** 8 · split from [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md), decision [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)

ADR-20 point 9. Claim ts_tenant in the gate token and header Remote-Tenant, stripped from the client and set by TinySesam in every proxy template (Caddy, nginx, Traefik, measured through real proxies); spec section and vectors; the five gate clients check that ts_tenant belongs to the request's host and ignore it without a configured tenant mapping. Acceptance: vectors incl. a tenant of another host; forged Remote-Tenant never reaches the application.

From M-3 S1: (1) the gate key is one per tenant today (T-170), ADR-20 point 9 wants one per instance — decide here, with the JWKS route and the proxies' `jwk_url` in mind. (2) T-84 settled the transport: `ts_tenant` is a claim of the gate token and travels through every template; the templates only add the strip line for `Remote-Tenant`, the set lines on the way back and `ts_tenant` in `meta_claims` of Caddyfile.gate. (3) The gate clients default to the cookie; behind the templates in token mode the token arrives in `X-TinySesam-Gate-Token` — decide whether the clients default to that header or the docs say it louder.
