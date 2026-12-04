---
id: T-249
type: Task
title: 'The holder''s account page names the application behind an own event'
status: erledigt
points: 1
milestone: M-7
tags: [account-api, account-page]
created: 2026-12-04
---
# T-249 — The holder's account page names the application behind an own event

**Story points:** 1 · **Milestone:** [M-7](M-7-after-1-0.md)

Split from [T-120](T-120-leftovers-of-approvals-account-api-and-app-frame.md) (draft "account API" §8).

- `own_events` carries `app` (the application id) for a line written through the account API: the suffix
  `app=<id> actor_claimed=…` that `audit()` appends to every line of such a request, recognised only at the end and only
  on a line another account wrote. `by_admin` stays true for it, so the account data of the gate clients (spec §8a,
  `events`) is unchanged.
- The account page says "by Example" (the operator's name in the page's language, else the id) instead of "by an
  administrator" — today for the sign-in links an application issued: a lock or a role change is logged under the acting
  account, see [T-256](T-256-the-holder-sees-locks-and-role-changes-made-to-the.md).
- `tests/test_app_origin_events.py`, four mutations.
