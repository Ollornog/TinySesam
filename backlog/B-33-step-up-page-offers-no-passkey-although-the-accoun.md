---
type: Bug
title: Step-up page offers no passkey, although the account has one
status: offen
id: B-33
milestone: M-5
created: '2026-12-07'
---
# B-33 — Step-up page offers no passkey, although the account has one

Found in T-261 with a real authenticator (main 2f5eeee). /auth/reauth builds its methods from stepup_options() — TOTP, PIN, password — and never offers the passkey; only _confirm_options() (admin action pages, approvals) adds it. A passkey is the strongest factor TinySesam has, yet it cannot refresh a session's step-up window; an account with a passkey only is told to sign out and in again (err.stepup_relogin). Fix: offer the passkey on the reauth page with a challenge bound to the session and the reauth request (as T-156 binds it to the ticket), counted as a step-up (audit stepup with amr=passkey). Test plus mutation. Points: 3.
