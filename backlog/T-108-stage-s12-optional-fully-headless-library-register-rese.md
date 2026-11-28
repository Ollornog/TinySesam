---
id: T-108
type: Task
title: "Stage S12 (optional) — fully headless library: register, reset password, setup status"
status: erledigt
points: 5
milestone: M-3
blocked_by: [T-96, T-112]
tags: [library, headless, optional]
created: 2026-11-23
---
# T-108 — Stage S12 (optional) — fully headless library: register, reset password, setup status

**Story points:** 5 · **Estimate:** 8–10 h (from the concept, not measured) · **Milestone:** [M-7](M-7-after-1-0.md) (moved from M-2 on 2026-11-28: optional, not a condition of the release that closes M-2)

Building blocks `register`, `reset_password`, `setup_status`; JSON for TOTP start, magic-link request, QR start. Only for the library (one trust boundary); a server application never types a secret itself.

## Acceptance
- A variant of Ex2 with no built-in page except the consent pages.

## Roadmap (2026-11-23)

Waits for the module cut ([T-112](T-112-modules-split-manager-py-and-store-py-into-one-building.md)): the new
building blocks go into their feature module.

## Done (2026-11-28)

- Building block `tinysesam/_manager_selfservice.py`: `register`, `request_password_reset`, `reset_password`,
  `magic_link_request`, `qr_start`, `totp_start`, `setup_status` (tier B, `server: "library: …"`). The built-in routes
  `/auth/register`, `/auth/forgot`, `/auth/reset`, `/auth/magic/request` call the same inner `_…_outcome` functions —
  the route bodies moved there unchanged, so the existing suites of those routes check the shared code.
- Answers are JSON-ready dicts (`ok`, `reason`, `status`, `message`, `next` plus the data); the session cookie and the
  deferred mail go onto the `response` the application returns.
- Acceptance: `examples/ex2/headless.py` — every form the application's own; TinySesam renders only the consent pages
  (sign-in link confirmation, cross-device approval, address confirmation), measured at the ASGI level in
  `tests/test_example_ex2_headless.py`, also per tenant (`Tenants.app(factory)` with the tenant's `auth`).
- Kept: the application serves `/auth/totp` and `/auth/reset` itself (TinySesam's redirects and mail links name those
  paths, `TOKEN_PATHS`); the TOTP code is confirmed through the JSON endpoint `POST /auth/totp/setup`, polling and
  finishing the cross-device sign-in through `/auth/qr/status` and `/auth/qr/finish` (JSON/redirect, no page).
