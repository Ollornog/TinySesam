---
type: Task
title: test_quickstart runs acceptance.sh with ECHO=1
status: erledigt
points: 1
id: T-166
milestone: M-3
created: '2026-11-28'
---
# T-166 — test_quickstart runs acceptance.sh with ECHO=1

**Story points:** 1

Follow-up of T-141. The forgery checks of deploy/forward-auth/acceptance.sh run against a stand-in proxy and real Caddy, not against the quickstart stack. Let test_quickstart run acceptance.sh with ECHO=1. Acceptance: a quickstart template without the strip line turns the test red.

## Done (M-3 S3)

- `tests/test_quickstart.py` runs `acceptance.sh` with `ECHO=1` against the stack (the quickstart's whoami reflects
  the headers) and asserts the forged-`Remote-*` checks ran.
- Mutation: `deploy/quickstart/Caddyfile` without `request_header -Remote-Tenant` turns the suite red (local Docker
  run with images of the branch; the suite's own checks forge no `Remote-Tenant`, so only `ECHO=1` sees it) — 1, 1 red.
