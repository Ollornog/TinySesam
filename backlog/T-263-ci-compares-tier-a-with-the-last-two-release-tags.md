---
id: T-263
type: Task
title: "CI compares tier A of the API surface with the release tags, not only with the committed baseline"
status: offen
points: 3
milestone: M-5
tags: [api, ci, release]
created: 2026-12-05
---
# T-263 — CI compares tier A with the release tags

**Story points:** 3 · **Estimate:** 4–6 h · **Milestone:** [M-5](M-5-api-stable-1-0.md)

M-5's measurable done line (roadmap 2026-11-23) says: "the latest two minor releases show no tier-A change in
`tests/api_surface.json` against their predecessor (**compared in CI from the tags**)". The comparison is not built:
`tests/test_api_surface.py` compares the live surface with the committed baseline, and `--update` rewrites that
baseline — a tier-A break that is accepted with `--update` is visible only to whoever reads the diff. No test or
workflow reads `tests/api_surface.json` from a release tag.

Measured by hand on 2026-12-05 (tier-A entries removed, changed or downgraded): v0.32.0→v0.33.0 none,
v0.33.0→v0.34.0 none (one signature extended: `login_totp` gained the keyword `trust` with a default, an extension),
v0.34.0→v0.35.0 none, v0.35.0→v0.36.0 none, v0.36.0→`main` none. The criterion holds; only the machine that holds it
is missing.

## Content
- A check (in `tests/test_api_surface.py` or a script of its own, run by the CI with the tags fetched) that reads the
  baseline at the latest release tag and at HEAD and reports every tier-A entry that went away, changed in a way the
  guard calls a break, or dropped below A. An extension is no finding.
- Allowed only when the version in `pyproject.toml` is a new major (after 1.0); before 1.0 the finding names the
  M-5 clock it resets.
- A self-probe with a planted tier-A break on a synthetic baseline; no skip when the tags are missing (a shallow clone
  fails with the cause).

## Acceptance
- The check runs in the PR CI, is green on `main`, and turns red on a planted tier-A removal and on a planted signature
  break against the latest tag (mutation recorded).
