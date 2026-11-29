---
type: Bug
title: max_accounts can be exceeded by concurrent account creation
status: offen
id: B-26
milestone: M-3
created: '2026-11-29'
---
# B-26 — max_accounts can be exceeded by concurrent account creation

**Story points:** 1 · found in M-3 S2 (T-172)

The account quota of a tenant is checked before the insert, not in the same transaction. Two concurrent registrations can pass the check together and exceed `max_accounts` by one. Acceptance: parallel creations stop at the quota.
