---
id: T-265
type: Task
title: "Release 1.0.0"
status: offen
points: 2
milestone: M-5
blocked_by: [T-260, T-261, T-262, T-263, T-264]
tags: [release]
created: 2026-12-05
---
# T-265 — Release 1.0.0

**Story points:** 2 · **Estimate:** 2–3 h · **Milestone:** [M-5](M-5-api-stable-1-0.md)

The step that closes M-5, once its conditions hold: the ceremonies ran with the candidate
([T-260](T-260-ceremony-paths-against-real-counterparts-with-the-1-0-candidate.md),
[T-261](T-261-passkey-ceremony-with-a-real-authenticator.md)), the release runs without a manual step
([T-262](T-262-release-without-a-manual-step-the-tag-comes-from-the-automation.md)), the API comparison against the
tags is in CI ([T-263](T-263-ci-compares-tier-a-with-the-last-two-release-tags.md)) and the 1.0 promise is written down
([T-264](T-264-stability-promise-and-deprecation-policy-for-1-0.md)). No open `B-` entry, no expired scanner
exception (see [T-259](T-259-gateway-image-openssl-3-5-10-drop-the-scanner-exceptions.md)).

A published version is final (ADR-6), so the release needs the maintainer's explicit go.

## Content
- `Development Status :: 5 - Production/Stable` in `pyproject.toml`; the CHANGELOG section of 1.0.0 says what 1.0
  promises (link to the rule of T-264) and that nothing breaks against the last 0.x.
- Cut through the automation (`vorbereiten --stufe major --version 1.0.0`), tag by `taggen`.
- Close M-5 with the proof of every condition; move the README label only if T-123 has a report by then.

## Acceptance
- v1.0.0 on PyPI, in the GitHub release and as both images; the tag run including `release-verify` is green; M-5 is
  `erledigt` with every condition linked to its proof.
