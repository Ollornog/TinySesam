---
type: Task
title: Configurable targets for the TOTP and reset pages
status: offen
points: 3
id: T-183
milestone: M-5
created: '2026-11-28'
---
# T-183 — Configurable targets for the TOTP and reset pages

**Story points:** 3 · follow-up of M-3 S1

Redirects and mail links name /auth/totp and /auth/reset; a headless application must serve exactly these paths. Make the targets configurable (checked against base_url and trusted_redirect_hosts). Acceptance: Ex2 headless serves its own paths; a target on a foreign host is refused by config_check.
