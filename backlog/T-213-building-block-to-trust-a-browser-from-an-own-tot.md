---
type: Task
title: Building block to trust a browser from an own TOTP page
status: erledigt
points: 2
id: T-213
milestone: M-4
created: '2026-12-02'
---
# T-213 — Building block to trust a browser from an own TOTP page

**Story points:** 2 · found in M-4 S2 (T-209, T-208) · public API: decide the tier

"Trust this browser" is offered only on TinySesam's own TOTP page (`POST /auth/totp` with `trust`/`trust_key`). An own
page built on `login_totp` has no way to grant it, and its sign-in page no way to carry the key's proof. Decide the
public shape (a `trust` argument of `login_totp` and the cookie through `LoginResult.set_cookie`, or a method of its
own), give it a tier with a `server` entry, and document the page script for own pages.

Done when: the README's own-login-page recipe grants and uses a key-bound trust; tests as in T-208.

## Done (M-4 S2, PO 2026-12-02)

`login_totp(…, trust=…)` — no new method: the public key (or `True`) as an added keyword of the tier-A building
block, `server` stays `POST /auth/totp` (the built-in TOTP page now goes the same way); the trust cookie travels with
`LoginResult.set_cookie`. The one more piece the chain needs is the page script for own pages, served as the route
`GET /auth/trusted-browsers.js` (no Python name): own pages cannot reach TinySesam's inline scripts, and a copy in the
docs would fall out of step with the cookie names of the configuration. Tests: `tests/test_trusted_browser.py` I, the
README recipe in Chrome under a strict CSP (`tests/test_trusted_pages_browser.py` U5).
