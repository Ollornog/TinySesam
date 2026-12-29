---
type: Task
title: 'Sliding session lifetime: each visit renews "stay signed in", with an optional hard cap'
status: erledigt
id: T-268
milestone: M-5
points: 5
created: '2026-12-29'
---
# T-268 — Sliding session lifetime: each visit renews "stay signed in", with an optional hard cap

With `session_ttl_sliding` on, `session_ttl_hours` (and the transient TTL) count from the last visit instead of the sign-in: every request with the session — TinySesam's pages and API, and every check of an application behind the gate — renews it, so 30 days without a visit sign the person out. `session_max_days` is the optional hard cap from the sign-in (ASVS 7.3.2); without it the persistent cookie lives as long as browsers allow (400 days) and is renewed at every sign-in and step-up. Half sessions and superseded tokens in their grace period never slide.
