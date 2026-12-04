---
id: T-250
type: Task
title: 'Report that a confirmed application action was carried out'
status: erledigt
points: 1
milestone: M-7
tags: [approvals, audit]
created: 2026-12-04
---
# T-250 — Report that a confirmed application action was carried out

**Story points:** 1 · **Milestone:** [M-7](M-7-after-1-0.md)

Split from [T-120](T-120-leftovers-of-approvals-account-api-and-app-frame.md).

- `POST /auth/api/approvals/{id}/executed` (`{"result": "ok" | "failed"}`, empty body = ok) → `204`, one audit line
  `approval_reported` (id, type, app, result). Only the requester, only an application action (class b) whose
  confirmation was handed out (`consumed` without `result`); otherwise `409 conflict`. Once per approval (a mark in
  `flow`), a repeated report answers the same. No schema change, the row does not change.
- Spec `spec/approval-token.md` §1 step 5 (additive, optional), README en + de, `SECURITY.md`, `docs/OPERATIONS.md`.
- `tests/test_approval_executed.py`, six mutations.
