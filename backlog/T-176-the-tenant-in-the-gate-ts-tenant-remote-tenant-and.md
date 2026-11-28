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
