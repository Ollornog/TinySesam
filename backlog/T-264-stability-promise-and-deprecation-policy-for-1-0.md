---
id: T-264
type: Task
title: "Stability promise and deprecation policy for 1.0 in the docs and SECURITY.md"
status: offen
points: 2
milestone: M-5
tags: [api, docs, release]
created: 2026-12-05
---
# T-264 — Stability promise and deprecation policy for 1.0

**Story points:** 2 · **Estimate:** 2–4 h · **Milestone:** [M-5](M-5-api-stable-1-0.md)

The docs describe the tiers as they apply **before** 1.0. `API.md` says of tier A "No break across two minor versions
— the condition for 1.0"; `docs/OPERATIONS.md` says "Tier A follows the 1.0 rule — a break resets the clock". After
1.0 neither sentence is a promise to a user: what is missing is the rule that holds from 1.0.0 on.
`SECURITY.md` ("Supported versions") names only "the latest released minor version", nothing about a major line.
`pyproject.toml` still says `Development Status :: 4 - Beta` (that changes with the release, [T-265](T-265-release-1-0-0.md)).

## Content
- One wording, the same in `API.md` (generated introduction), both READMEs, `docs/OPERATIONS.md` and this milestone:
  from 1.0.0, tier A breaks only in a new major version; tier B keeps its rule (a `DeprecationWarning` for two minor
  versions, a tier-B route announced under "Deprecated" two minor versions ahead); tier C and everything unnamed carry
  no promise.
- `SECURITY.md` "Supported versions": which line gets security fixes after 1.0 (the latest minor of the current
  major; whether the previous major gets fixes for a time is a maintainer decision, asked before it is written).
- The guard that keeps the wordings equal (as for the tier-B route rule) covers the new sentence.

## Acceptance
- The rule stands word for word in the five places, the guard is red when one of them differs (mutation recorded),
  `SECURITY.md` names the supported line after 1.0.
