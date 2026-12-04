---
id: T-120
type: Task
title: "On demand: leftovers of approvals, account API and app frame"
status: erledigt
points: 3
milestone: M-7
tags: [approvals, provisioning, frame, on-demand]
created: 2026-11-23
---
# T-120 — On demand: leftovers of approvals, account API and app frame

**Story points:** 3 (a collection; each leftover becomes its own entry with its own estimate when an application asks) · **Milestone:** [M-7](M-7-after-1-0.md)

Collected from [T-89](T-89-approvals-confirm-one-sensitive-action-with-a-step.md),
[T-90](T-90-account-api-for-applications-stage-a-create-read-u.md) and
[T-91](T-91-app-frame-and-account-overview.md), closed with their core done. Nothing here is planned until an
application asks for it.

- Approvals: optional `POST /auth/api/approvals/{id}/executed` (audit only); `Idempotency-Key` for requests; a CLI
  import of an application's type snippet.
- Account API: `require_approval` per action (stage C), joining existing accounts with their consent; the holder's
  account page names the application as the origin of a link or lock ("by Example").
- App frame: `current` for the wrapper path (the gate token carries no session reference; needs a spec change).
- Ending a single session or program from the application moved to
  [T-105](T-105-stage-s9-headless-writing-action-pages-with-a-way-back.md) (session handle, stage S9).

Each item becomes its own entry when it is picked up.

**Closed (S7, 2026-12-04):** split into entries of their own. Built in S7 (the two smallest, 2 of 3 SP):
[T-249](T-249-account-page-names-the-application-behind-an-own-ev.md) (the account page names the application) and
[T-250](T-250-report-that-a-confirmed-application-action-was-carr.md) (`POST /auth/api/approvals/{id}/executed`).
Open: [T-251](T-251-idempotency-key-for-approval-requests.md) (`Idempotency-Key`, 2 SP — did not fit beside the other
two), [T-252](T-252-on-demand-current-for-the-app-frame-s-wrapper-path.md) (`current` in the app frame, spec change),
[T-253](T-253-on-demand-require-approval-per-account-api-action-s.md) (`require_approval`, stage C),
[T-254](T-254-on-demand-an-application-joins-existing-accounts-wi.md) (joining existing accounts),
[T-255](T-255-on-demand-cli-import-of-an-application-s-approval-t.md) (CLI import of the type snippet). Found on the way:
[T-256](T-256-the-holder-sees-locks-and-role-changes-made-to-the.md) (locks and role changes never reach the holder's page).
