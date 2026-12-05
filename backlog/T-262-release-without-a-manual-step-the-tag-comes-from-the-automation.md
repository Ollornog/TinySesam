---
id: T-262
type: Task
title: "Release without a manual step: minor and patch releases cut and tagged by the release automation"
status: offen
points: 3
milestone: M-5
tags: [release, ci]
created: 2026-12-05
---
# T-262 — Release without a manual step: the tag comes from the automation

**Story points:** 3 · **Estimate:** 4–6 h · **Milestone:** [M-5](M-5-api-stable-1-0.md)

[T-228](T-228-release-without-manual-steps-release-test-case-and.md) moved the release test case and the artifact
checks into jobs, and [T-236](T-236-watch-the-first-release-verify-run-at-the-next-rel.md) saw `release-verify` green
at v0.35.0. M-5 has recorded the criterion as met since then. Measured on 2026-12-05 it is not, yet:

- **The tag is set by hand.** v0.34.0, v0.35.0 and v0.36.0 are annotated tags by the maintainer's account, not by the
  release automation. The automation tags only release pull requests its app opened (`release/v<version>`); hand-made
  release branches (`release/0.36.1`, #634) are refused by design. `scripts/_release.py` still ends with "Set the tag:
  `git tag -a …`".
- **The artifacts are still checked by hand.** `scripts/_release.py` step 4 asks for it ("check the artifacts yourself
  — not the traffic light"), although `release-verify` does exactly that; T-236 checked by hand once more.
- **The summary at the top of the release section** ("who needs this release") is written on the release branch, so
  the release pull request carries commits that are not the automation's — one reason the hand path is used.

The automation already cuts minor and major releases (`release.yml` → `automatik=vorbereiten`, `stufe` minor|major
with the target version as approval, since kit 0.80.0): what a human wrote under `[Unreleased]` becomes the release
section. The gap is the repository's own path, not the kit.

## Content
- Write the summary under `[Unreleased]` before the release (in the closing pull request of a sprint), so the release
  pull request needs no edit.
- `scripts/_release.py` (and wherever the docs describe a release) lead to the automation: dispatch `vorbereiten`
  with `stufe` and `version`, merge the app's release pull request, `taggen` sets the tag. No `git tag` by hand, no
  manual artifact check: `release-verify` is the check.
- A test holds `scripts/_release.py` to that (no hand tag, no hand check in its guidance).

## Acceptance
- The next minor or patch release (at the latest 1.0.0) is cut by `vorbereiten`, tagged by `taggen` (the tag's tagger
  is the automation, not a person), and its tag run including `release-verify` is green — the only human act is the
  merge of the release pull request (and the go for minor/major).
- M-5's condition table names that release as the proof.
