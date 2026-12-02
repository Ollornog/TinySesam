---
type: Task
title: Tenant without alias hosts while OAuth is on
status: offen
points: 2
id: T-203
milestone: M-4
created: '2026-12-02'
---
# T-203 — Tenant without alias hosts while OAuth is on

**Story points:** 2 · found in M-4 S1 (T-193)

Since T-193 a tenant other than `main` gets its OAuth resources from its alias hosts. A tenant without an alias keeps the instance list and issues access tokens that no resource accepts. Warn at start (config check, per tenant) or switch OAuth off for that tenant; decide and test.
