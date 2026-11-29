---
type: Task
title: Configurable targets for the TOTP and reset pages
status: erledigt
points: 3
id: T-183
milestone: M-3
created: '2026-11-28'
---
# T-183 — Configurable targets for the TOTP and reset pages

**Story points:** 3 · follow-up of M-3 S1

Redirects and mail links name /auth/totp and /auth/reset; a headless application must serve exactly these paths. Make the targets configurable (checked against base_url and trusted_redirect_hosts). Acceptance: Ex2 headless serves its own paths; a target on a foreign host is refused by config_check.

## Done (M-3 S3)

- `TinySesamConfig.totp_path` (default `/auth/totp`) and `reset_path` (default `/auth/reset`), tier B: where every
  sign-in with an open TOTP step leads (`_factor_entry`) and the page the reset link opens (`magic_url`). A path of the
  application or an absolute http(s) address on the host of `base_url` or of `trusted_redirect_hosts`, no query, no
  fragment — `config_check` refuses anything else at start (English and German).
- Ex2 headless serves its own `/sign-in/code` and `/password/reset`.
- Acceptance: `tests/test_example_ex2_headless.py` steps 5, 6 and 13 (the own pages in the flow; a foreign host, a
  query, a protocol-relative and a relative value refused; an absolute address on an own host in the link and the
  redirect).

Decisions:

- **Absolute addresses allowed, held to the own hosts:** an application on another host of the installation can serve
  the pages; the rule is the one of redirect targets (`base_url`, `trusted_redirect_hosts`), checked once at start.
- The built-in routes `/auth/totp` and `/auth/reset` stay where they are; only the links and redirects follow the
  configuration.
