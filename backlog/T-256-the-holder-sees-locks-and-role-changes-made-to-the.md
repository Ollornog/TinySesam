---
id: T-256
type: Task
title: 'The holder sees locks and role changes made to the account'
status: erledigt
points: 2
milestone: M-7
tags: [account-page, audit]
created: 2026-12-04
---
# T-256 — The holder sees locks and role changes made to the account

**Story points:** 2 · **Milestone:** [M-7](M-7-after-1-0.md)

Found while building [T-249](T-249-account-page-names-the-application-behind-an-own-ev.md).

The panel's actions (`user_disable`, `user_enable`, `user_roles`, …) are logged under the ACTING account with `uid=` in
the detail — by an administrator as by an application through the account API. `own_events` filters by the holder's
name, so "Recent activity" never shows that the account was locked, unlocked or given other roles. Draft "account API"
§8 promises these events to the holder ("by Example").

Done when: `own_events` also finds the lines about the account (by `uid=`, within the same watermark rules), the page
names the origin (administrator or application), tests with mutations; no change to the gate clients' `events` view
unless the spec follows.

## Done

- `own_events` (through `_own_events`) also asks `Store.recent_audit` for the lines of `_ABOUT_EVENTS` whose detail
  carries the token `uid=<id>` (`user_disable`, `user_enable`, `user_roles`, `user_password_reset`,
  `totp_reset_by_admin`, `mfa_enrollment_granted_by_admin`, `mfa_enrollment_revoked_by_admin`,
  `provision_display_name`). A list, not every `uid=`: `provision_denied` carries a `uid=` an application typed, and
  `admin_action` repeats the action's own line.
- Watermark: those lines count from the account's creation (`setup_limit`; an id is never given twice, AUTOINCREMENT).
  The name's watermark keeps guarding the lines under the name; it does not apply to an id, which never changes hands.
- A line under another account's name is always foreign (`by_admin`, no IP), with or without `actor=`; the page says
  "by an administrator" or "by <application>" (T-249). The detail never leaves `own_events`.
- The gate clients' `events` (`account_overview`, spec §8a) call `_own_events(about_account=False)`: unchanged.
- `tests/test_holder_sees_account_actions.py` (panel and account API for real; another account, `uid=<id>0`, an
  application's `provision_denied`, a line from before the account; the page), six mutations.
