---
id: T-262
type: Task
title: "Release without a manual step: minor and patch releases cut and tagged by the release automation"
status: erledigt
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

## Proof: v0.37.0 (2026-12-06)

Status `erledigt`. v0.37.0 was cut by the release automation: `vorbereiten` minor (run 47604196580), release pull
request #643 of the app merged by the maintainer (main `963cffbc`), `taggen` (run 47606370160). The tag v0.37.0 came
out of that `automatik` run; its tag run 47606461972 is green with 20 jobs, `release-verify` and `go-module-verify`
among them. The acceptance said "the tag's tagger is the automation"; the automation sets a lightweight tag without a
tagger (a kit wish for an annotated tag lies with the kit owner), so the proof is the run that created the tag. The
only manual acts were the merge of the release pull request (`RELEASE_DATEIEN` of the auto-merge does not contain
`clients/go/README.md`, deliberately: the human gate stays) and the dispatch of `taggen` afterwards.

## Built (2026-12-06)

- **`scripts/_release.py`** leads to the automation. The epilogue (printed by `vorbereiten`, which runs the script as
  `versionsbefehl`) names the release pull request, `taggen` and `release-verify`; `--how patch|minor|major` prints the
  whole path with the next version: summary under `[Unreleased]` (minor/major), the dispatch
  `gh workflow run release.yml -f automatik=vorbereiten -f stufe=<level>` (minor/major with `-f version=X.Y.Z`), the
  app's release pull request, `taggen` (by itself after the auto-merge, `-f automatik=taggen` after a merge by hand),
  `release-verify`. No `git tag`, no artifact check by hand.
- **Docs:** `CONTRIBUTING.md` "Releasing" and `i18n/CONTRIBUTING.de.md` "Ein Release schneiden" (the convention for the
  summary), one sentence in both READMEs, `AGENTS.md`.
- **Guard:** `tests/test_repo.py` (`release_guidance_findings`): no command of the hand path (`git tag -a`,
  `git push origin v`, "artifacts yourself", `gh release view`, `gh attestation verify`, `go list -m`) in the source or
  the epilogue, the dispatch per level, `taggen`, `release-verify`, `[Unreleased]`, `release/v<version>`; self-probes.
- **Mutations** (red with the mutation, green without; restored from a saved copy): R1 the hand tag back in the
  epilogue; R2 `--how` without the approval version (minor and major red); R3 "check the artifacts yourself" in the
  epilogue; R4 `--how` without the `taggen` dispatch; R5 the guard's pattern matches nothing — its self-probe red.
- **The human gate stays:** the go (the dispatch; minor and major only with the target version, never from a bot) and,
  where the auto-merge declines, the merge of the release pull request.
- **Found while building (open):** the auto-merge accepts a release pull request only when it changes nothing but
  `RELEASE_DATEIEN` (`.github/workflows/dependabot-auto-merge.yml`, block per repo). `scripts/_release.py` also changes
  `clients/go/README.md` (the `go get …@vX.Y.Z` pin of the Go module), which is not in that list. Read from the two
  lists (not observed, no automated release ran since): every release pull request would be declined, the maintainer
  merges it by hand and dispatches `taggen` by hand — still no hand tag, but two acts instead of one. Adding `clients/go/README.md` to `RELEASE_DATEIEN` would let the pull request merge
  itself after green checks (the go stays the dispatch); that is the maintainer's decision, not made here.
- **Also seen:** the kit refuses a patch release over a summary paragraph under `[Unreleased]` (text without a category),
  so a patch carries no "who needs it" line; and `taggen` creates the tag through the API as a lightweight tag (`POST git/refs`
  in `scripts/_release_automatik.py`: a ref of the app, no tag object with a tagger) — the proof at the next release is "created by the app in the `automatik` run",
  not a tagger field.
