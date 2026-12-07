---
type: Bug
title: Step-up page offers no passkey, although the account has one
status: erledigt
id: B-33
milestone: M-5
created: '2026-12-07'
---
# B-33 — Step-up page offers no passkey, although the account has one

Found in T-261 with a real authenticator (main 2f5eeee). /auth/reauth builds its methods from stepup_options() — TOTP, PIN, password — and never offers the passkey; only _confirm_options() (admin action pages, approvals) adds it. A passkey is the strongest factor TinySesam has, yet it cannot refresh a session's step-up window; an account with a passkey only is told to sign out and in again (err.stepup_relogin). Fix: offer the passkey on the reauth page with a challenge bound to the session and the reauth request (as T-156 binds it to the ticket), counted as a step-up (audit stepup with amr=passkey). Test plus mutation. Points: 3.

## Done (2026-12-08)

- `stepup_options()` names `passkey` when passkeys are on and the account has one; `stepup_methods`/`stepup_strict`
  accept the name (`config_check.STEPUP_PROCEDURE`, needs `passkey_enabled`). `_confirm_options` keeps it once.
- `POST /auth/reauth/passkey` (tier B, in `webauthn_.register_passkey_routes`): CSRF, a full session, throttled;
  challenge SHA-256(`"tinysesam-reauth:"` ‖ nonce ‖ session ‖ "|" ‖ account), the nonce under a key derived from the
  session for 300 s. `POST /auth/reauth` takes the answer in `webauthn` → `_confirm_passkey` → `_confirm` (the same
  freshness, new token and audit `stepup`, now with `amr=<method>`); the nonce is consumed whatever the outcome.
- Tests: `tests/test_reauth_passkey.py` (P1–P6: page, options, freshness, once, purposes and sessions apart,
  `stepup_methods`), `tests/test_stepup_browser.py` S1/S2 (Chrome's virtual authenticator). Mutations, each red and
  restored: the challenge taken from the answer instead of rebuilt (P5: a sign-in answer confirmed the session);
  `set_session_mfa` skipped for the passkey (P3: the window did not open); `peek_flow` instead of `pop_flow` (P4: a
  challenge counted after a refused answer).
