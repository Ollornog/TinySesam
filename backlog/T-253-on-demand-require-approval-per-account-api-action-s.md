---
id: T-253
type: Task
title: 'On demand: `require_approval` per account API action (stage C)'
status: offen
points: 5
milestone: M-7
tags: [account-api, approvals, on-demand]
created: 2026-12-04
---
# T-253 — On demand: `require_approval` per account API action (stage C)

**Story points:** 5 · **Milestone:** [M-7](M-7-after-1-0.md)

Split from [T-120](T-120-leftovers-of-approvals-account-api-and-app-frame.md) (draft "account API", stage C). Only when an
application asks.

An operator marks actions of the account API (`disable`, `delete`, role changes) as needing a person's approval: the
call answers with an approval instead of acting, TinySesam carries the action out after the confirmation.
