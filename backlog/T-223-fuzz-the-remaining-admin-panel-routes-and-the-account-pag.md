---
id: T-223
type: Task
title: "Fuzz the remaining admin panel routes and the account page JSON"
status: erledigt
points: 3
milestone: M-4
tags: [security, fuzzing, hardening]
created: 2026-12-02
---
# T-223 — Fuzz the remaining admin panel routes and the account page JSON

**Story points:** 3 · follow-up of T-215

T-215 put the hoster API and part of the admin panel's JSON under a fuzz target (`panel_api`). Extend `panel_api` to the
routes it does not reach yet: security, invite, signin-link, permissions, resources, mfa-enrollment, owner, delete and
service-pairing. Add one fuzz target for the JSON routes of the account page.

## Acceptance
- Each listed route is hit by `panel_api` with structure-aware bodies; the property stays "never a 5xx, an accepted
  change stays inside its rules".
- A target for the account page's JSON routes in `tests/test_fuzz_http.py` (or the suite T-215 chose).
- A self-probe with an error planted in the product for each new target; the targets run in the short run and the
  nightly `fuzz` job.
