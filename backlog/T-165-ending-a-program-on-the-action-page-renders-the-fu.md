---
type: Task
title: Ending a program on the action page renders the full account page
status: erledigt
points: 1
id: T-165
milestone: M-3
created: '2026-11-28'
---
# T-165 — Ending a program on the action page renders the full account page

**Story points:** 1

Follow-up of T-106. The action page for ending a program posts by fetch, which follows the redirect and renders the full account page needlessly. Answer the fetch without the redirect. Acceptance: test counts the requests of the action.

## Done (M-3 S3)

- `POST /auth/oauth/devices/{id}/revoke` answers `{"ok": true}` when the request asks for JSON; the account page's
  script sends `Accept: application/json` and reloads its own page. The plain form (no script) keeps the redirect to
  the account page.
- Acceptance: `tests/test_action_pages.py` F (the script asks for JSON; one request, no `Location`; the plain form
  still 303). Mutations: 2, 2 red.

Decision: **`Accept` instead of `redirect: "manual"`** — an opaque redirect gives the script no status to read.
