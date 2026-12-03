---
type: Task
title: nginx template sets Host for applications with a tenant map
status: erledigt
id: T-200
milestone: M-7
points: 1
created: '2026-11-29'
---
# T-200 — nginx template sets Host for applications with a tenant map

**Story points:** 1 · found in M-3 S3 (T-176)

`proxy_set_header Host $host` is only commented in the nginx forward-auth template; without it a gate client with a tenant map refuses every request (safe, but in the way). Make it the default after a probe with existing applications (`deploy/forward-auth/acceptance.sh`).
