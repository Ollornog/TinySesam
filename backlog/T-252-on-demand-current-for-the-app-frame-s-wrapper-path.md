---
id: T-252
type: Task
title: 'On demand: `current` for the app frame''s wrapper path'
status: offen
points: 3
milestone: M-7
tags: [frame, spec, on-demand]
created: 2026-12-04
---
# T-252 — On demand: `current` for the app frame's wrapper path

**Story points:** 3 · **Milestone:** [M-7](M-7-after-1-0.md)

Split from [T-120](T-120-leftovers-of-approvals-account-api-and-app-frame.md). Only when an application asks.

The app frame (T-91) cannot mark the current session on the wrapper path: the gate token carries no session reference.
Needs a change of `spec/gate-client.md` (a session reference in the gate token or a view member), its vectors and every
gate client.
