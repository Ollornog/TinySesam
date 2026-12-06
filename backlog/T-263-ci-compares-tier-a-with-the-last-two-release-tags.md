---
id: T-263
type: Task
title: "CI compares tier A of the API surface with the release tags, not only with the committed baseline"
status: erledigt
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

## Done (2026-12-06)

- **Built:** `tests/test_api_surface_tags.py` (a suite of its own, run by `tests/run_all.py`, so by the CI jobs `full`
  and `minimal`, both with `fetch-depth: 0`). It takes the latest release tag reachable from HEAD (`vX.Y.Z` only, by
  version), reads `tests/api_surface.json` there and in the checked-out tree, and reports every tier-A entry of the tag
  that went away, broke (`assess()` of the surface guard) or dropped below A. A break is allowed only when
  `pyproject.toml` carries a breaking version above the tag (from 1.0 a new major, before 1.0 a new minor — the finding
  then names the M-5 clock it resets). No release tag reachable: red with the cause (`fetch-depth: 0`), never a skip.
- **The M-5 clock** is printed on every run: tier A unchanged since v0.26.0 (10 minor releases, 17 steps up to HEAD);
  the last tier-A change was v0.25.7→v0.26.0 (the defaults of `admin_require_mfa` and `magiclink_ttl_min`).
- **Found while building:** the surface guard called a constant that only gained members a break
  (`SECURITY_EVENTS`, `FORWARD_HEADERS_DEFAULT`, `PasswordChangeResult.REASONS` — four steps between v0.25.6 and v0.32.0).
  It is an extension now (`only_grown` in `tests/test_api_surface.py`); the surface guard stays red until `--update`.
- **Self-probe** on a synthetic baseline: removal, signature break, removed `*`, lost route parameter, removed atom,
  shrunk constant and downgrade are findings; appended parameter, gained key, grown constant, new entry and a tier-B
  removal are not; tag filter (pre-releases, other prefixes); the version rule; the clock; a fresh repository with only a
  pre-release tag fails with the cause.
- **Mutations** (red with the mutation, green without; restored from a saved copy):
  M1 tier-A entry `TinySesam.login_password` removed from the baseline at HEAD → red against v0.36.1 (with
  `pyproject.toml` at 0.37.0 the same finding is allowed, green); M2 parameter `username` removed from its signature →
  red; M3 downgrade check off → self-probe red; M4 `fullmatch` → `match` in the tag filter → two self-probes red;
  M5 no tags returns an empty list instead of failing → self-probe red; M6 `only_grown` accepts a shrink → self-probe
  red; M7 after 1.0 a new minor may break → self-probe red.
- **In the PR CI:** see the pull request of this change (job `minimal`, suite `test_api_surface_tags.py`).
