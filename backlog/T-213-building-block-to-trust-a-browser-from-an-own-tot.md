---
type: Task
title: Building block to trust a browser from an own TOTP page
status: offen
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
