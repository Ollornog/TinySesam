---
type: Task
title: Trusted browsers on the headless surface
status: erledigt
points: 3
id: T-212
milestone: M-4
created: '2026-12-02'
---
# T-212 — Trusted browsers on the headless surface

**Story points:** 3 · found in M-4 S2 (T-209)

The account page lists the trusted browsers (T-209) with revoke, but `account.json` and the action pages do not: an
application that draws its own settings page (surface "headless", Ex4) cannot show them or send the person to revoke
them. Add `sign_in.trusted_browsers` (count, label, times, `current`; never the digest) to `account_overview`, an own
action page `trusted_browsers` (scope `own`, class `window`), the member in the gate clients (spec §8a) and Ex4.

Done when: Ex4 shows the trusted browsers from account.json and revokes one through the action page and back; the
clients normalise the new member.
