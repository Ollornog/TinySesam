---
id: T-256
type: Task
title: 'The holder sees locks and role changes made to the account'
status: offen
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
