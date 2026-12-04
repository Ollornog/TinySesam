---
id: T-255
type: Task
title: 'On demand: CLI import of an application''s approval type snippet'
status: offen
points: 2
milestone: M-7
tags: [approvals, cli, on-demand]
created: 2026-12-04
---
# T-255 — On demand: CLI import of an application's approval type snippet

**Story points:** 2 · **Milestone:** [M-7](M-7-after-1-0.md)

Split from [T-120](T-120-leftovers-of-approvals-account-api-and-app-frame.md). Only when an application asks.

`tinysesam approvals import <file>`: checks an application's snippet of action types (`apps[…].approvals.types`) with
`config_check` and writes it into the server's configuration or `types_file`.
