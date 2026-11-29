---
type: Task
title: Headless building block for the TOTP confirmation with throttle
status: erledigt
points: 2
id: T-182
milestone: M-3
created: '2026-11-28'
---
# T-182 — Headless building block for the TOTP confirmation with throttle

**Story points:** 2 · follow-up of M-3 S1

T-108 made registration, reset and setup headless; confirming a new TOTP factor still goes through the JSON endpoint /auth/totp/setup. Add a library method that confirms through the sign-in building blocks (throttle, count, lock, log) and the fresh-confirmation bolt. Acceptance: the Ex2 headless variant enrols TOTP without TinySesam rendering a page; mutation without throttle goes red.

## Done (M-3 S3)

- `TinySesam.totp_confirm_setup(request, response, code=…, next=…, csrf=…)` (tier B, library): the checks of
  `POST /auth/totp/setup` — CSRF, a person's session or the half session of a mandatory setup (never an API key), the
  fresh confirmation, no confirmed TOTP yet — and the code through `_totp_setup_check`, which the route now calls too:
  throttle (`_rate_ok`), the `totp_setup` bucket booked and checked in one step, the log line. Recovery codes once; in a
  mandatory setup the code is the TOTP step and the renewed cookie goes onto `response`.
- Ex2 headless confirms on its own form (`/setup/totp/confirm`) — no TinySesam page and no JSON endpoint.
- Acceptance: `tests/test_example_ex2_headless.py` step 4 (CSRF, a wrong code on the own page, the bucket closes at
  `totp_setup_max_attempts` with 429 and then refuses the right code, codes shown once).

Decisions:

- **One inner step for route and block** (`_totp_setup_check`): the two cannot drift apart, as with the other T-108
  blocks. The block answers a dict (`invalid`, `ratelimit`, …) where the route raises.
