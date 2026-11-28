---
type: Task
title: 'Acceptance: no tenant reaches another, library and server'
status: offen
points: 8
id: T-178
milestone: M-3
created: '2026-11-28'
---
# T-178 — Acceptance: no tenant reaches another, library and server

**Story points:** 8 · split from [T-73](T-73-tenants-multiple-hostnames-each-with-its-own-sign-in-choice.md), decision [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)

ADR-20 point 10. An attack test tries every route of tenant A with sessions, one-time links, API keys, gate and OAuth tokens and passkeys of tenant B, as a library and as a server; the acceptance matrix gains the axis with tenants; an example with two tenants. Acceptance: the test fails when any one isolation guard is removed (mutation per guard).
