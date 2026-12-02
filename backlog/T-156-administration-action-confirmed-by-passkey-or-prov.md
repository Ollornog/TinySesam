---
type: Task
title: Administration action confirmed by passkey or provider sign-in
status: erledigt
points: 5
id: T-156
milestone: M-4
created: '2026-11-28'
---
# T-156 — Administration action confirmed by passkey or provider sign-in

**Story points:** 5

Follow-up of T-147. An administration action page confirms the one action by password, TOTP or PIN today. Add passkey (WebAuthn assertion bound to the ticket) and a fresh provider sign-in (OIDC/SAML with max_age/prompt=login) as confirmation, for accounts without a local secret. Acceptance: Ex4 runs one admin action confirmed by passkey and one by provider in the browser; the ticket stays single-use and bound to person, action and account.

## Done (M-4 S2)

`tinysesam/_admin_actions.py` (`confirm`, `passkey_options`, `bound`, `grant`): a passkey with the challenge
SHA-256(prefix ‖ nonce ‖ ticket ‖ person ‖ action ‖ account), the nonce kept for the one ticket; a fresh provider
sign-in from the page's button (`/auth/oidc/start?act=`, `/auth/saml/login?act=`), the callback's one-time grant under
the ticket, checked against the person and the ticket's time at the POST. The ways to confirm one action are shared
with the approvals (`_confirm_options`). Tests: `tests/test_admin_actions.py` H/I (passkey, OIDC with negatives: other
person, other action, replay, stale and missing `auth_time`, a grant older than the ticket), `tests/test_saml_reauth.py`
(SAML), `tests/test_headless_browser.py` X10 (Ex4 in the browser: passkey by a virtual authenticator, provider by the
test provider).
