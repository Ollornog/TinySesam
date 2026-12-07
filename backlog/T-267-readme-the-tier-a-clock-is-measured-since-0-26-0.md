---
id: T-267
type: Task
title: "README: the tier-A clock is measured since 0.26.0, not counted from 0.22.0"
status: erledigt
points: 1
milestone: M-5
tags: [docs, api]
created: 2026-12-06
---
# T-267 — README: the tier-A clock is measured since 0.26.0

**Story points:** 1 · **Milestone:** [M-5](M-5-api-stable-1-0.md) · follows [T-263](T-263-ci-compares-tier-a-with-the-last-two-release-tags.md)

Both READMEs (`README.md`, `i18n/README.de.md`) say the tier-A surface has to hold still for two minor releases,
"counted from 0.22.0". `tests/test_api_surface_tags.py` measures it: tier A is unchanged since v0.26.0. Align the
wording in both languages (measured since 0.26.0). The two-minor criterion is met either way.

## Done when
- Both READMEs say "measured since 0.26.0"; `tests/test_repo.py` stays green.
