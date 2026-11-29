---
type: Task
title: Rate limit for the hoster API
status: offen
id: T-186
milestone: M-4
created: '2026-11-29'
---
# T-186 — Rate limit for the hoster API

**Story points:** 1 · found in M-3 S2 (T-172)

`/auth/hoster/api/*` relies on the API key check alone. Add a limiter of its own (per key and per address) like the account API.
