---
id: T-215
type: Task
title: "Fuzz the hoster API and the admin panel's JSON API"
status: erledigt
points: 2
milestone: M-4
tags: [security, fuzzing, hardening]
created: 2026-12-02
---
# T-215 — Fuzz the hoster API and the admin panel's JSON API

**Story points:** 2 · **Estimate:** 2–3 h · **Milestone:** [M-4](M-4-trust-hardening-and-launch.md)

Follow-up of T-121: its 13 targets cover the token parsers, `/auth/forward`, the OAuth endpoints, the account API of
applications, the approval API, the redirect checks and the built-in pages. Not covered: the hoster API
(`/auth/hoster/api/*`, tenants: names, hosts, quotas, sign-in methods) and the admin panel's JSON (`<admin>/api/*`:
users, roles, keys, permissions). Both now read their bodies through `security.json_body` (T-121), but no property
holds them to "never a 5xx, an accepted change stays inside its rules".

## Content
- Two targets in `tests/test_fuzz_http.py` (or a fourth suite if the setup grows): the hoster API with the hoster key,
  the panel's API with an admin session and CSRF; structure-aware bodies from `tests/_fuzz.py`'s `tweak_object`.
- Properties: no 5xx; a tenant the API accepts has hosts the tenant rules allow (no host of another tenant, no
  reserved one); a role change through the panel never grants what the actor's level forbids.
- A self-probe with an error planted in the product for each target.

## Acceptance
- Both targets in the short run and the nightly `fuzz` job; their self-probes red with the planted error.
