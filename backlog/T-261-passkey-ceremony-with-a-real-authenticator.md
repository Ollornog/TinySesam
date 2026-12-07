---
id: T-261
type: Task
title: "Passkey ceremony with a real authenticator, not only the virtual one over CDP (maintainer at the device)"
status: erledigt
points: 2
milestone: M-5
tags: [passkey, webauthn, e2e, release]
created: 2026-12-05
---
# T-261 — Passkey ceremony with a real authenticator

**Story points:** 2 (own share; the maintainer's share is a few minutes at a device) · **Milestone:** [M-5](M-5-api-stable-1-0.md)

Every passkey run so far — CI and stage — used a virtual authenticator over CDP (`WebAuthn.addVirtualAuthenticator`
in `tests/e2e_stage.py`, `tests/test_headless_browser.py`, `tests/test_related_origins_browser.py`). It proves the
server side with a real `rp_id`, but not a real authenticator: attestation formats, user verification and the
browser's own dialogs of a platform authenticator or a security key never reached TinySesam. M-5 asks for real
counterparts.

## Content
- Own share: a stage or test instance on a real domain with a certificate (the stage of
  [T-260](T-260-ceremony-paths-against-real-counterparts-with-the-1-0-candidate.md) serves), a short checklist, the
  log lines to look at afterwards.
- **Maintainer's share (needs a person at a device):** with at least one real authenticator (a platform authenticator
  of a phone or laptop, or a security key) register a passkey on the account page, sign out, sign in without a
  password, confirm one step-up with the passkey, remove the passkey.
- Findings become `B-` entries before 1.0.

## Acceptance
- The five steps went through with a real authenticator; the authenticator type (platform or roaming, no product
  name needed) and the TinySesam commit are recorded here and in M-5; the audit log shows the registration and a
  `login` event with the passkey as its method, the security log its `login ok` line.
