---
id: T-254
type: Task
title: 'On demand: an application joins existing accounts with their consent'
status: offen
points: 5
milestone: M-7
tags: [account-api, on-demand]
created: 2026-12-04
---
# T-254 — On demand: an application joins existing accounts with their consent

**Story points:** 5 · **Milestone:** [M-7](M-7-after-1-0.md)

Split from [T-120](T-120-leftovers-of-approvals-account-api-and-app-frame.md) (draft "account API", stage C). Only when an
application asks.

Today an application manages only the accounts it created (`managed_by`) or the operator handed over (adopt). Joining:
the holder consents once (a page with a step-up) that the application manages the account within its allowlist.
