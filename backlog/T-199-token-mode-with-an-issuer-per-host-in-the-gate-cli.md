---
type: Task
title: Token mode with an issuer per host in the gate clients
status: erledigt
id: T-199
milestone: M-7
points: 3
created: '2026-11-29'
---
# T-199 — Token mode with an issuer per host in the gate clients

**Story points:** 3 · found in M-3 S3 (T-176)

In token mode each tenant host needs its own gate client today, because a client knows one issuer. Let a client map hosts to issuers, so one client serves many tenant hosts. Language-neutral vectors and all five clients.
