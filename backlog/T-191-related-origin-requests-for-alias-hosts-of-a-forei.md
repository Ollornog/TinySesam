---
type: Task
title: Related origin requests for alias hosts of a foreign domain
status: erledigt
id: T-191
milestone: M-7
tags: [on-demand]
points: 3
created: '2026-11-29'
---
# T-191 — Related origin requests for alias hosts of a foreign domain

**Story points:** 3 · found in M-3 S2 (T-175) · only on demand

Passkeys work on the primary host and aliases under its domain. An alias of a foreign domain is no passkey origin. Serve `/.well-known/webauthn` (WebAuthn related origin requests) so such aliases can use the passkeys of the tenant.
