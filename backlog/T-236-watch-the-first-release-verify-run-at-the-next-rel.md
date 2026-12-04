---
type: Task
title: Watch the first release-verify run at the next release tag
status: erledigt
id: T-236
points: 1
milestone: M-5
created: '2026-12-03'
---
# T-236 — Watch the first release-verify run at the next release tag

**Story points:** 1

T-228 added the job `release-verify` (`scripts/_release_verify.py`): after publishing it checks the release, the checksums, the attestations, both images, PyPI and the Go module. It was proven against v0.34.0 by hand, but its first run inside release.yml happens only at the next tag. Watch that run; fix what it reports wrongly. Acceptance: release-verify green at the next tag, or its finding fixed. Blocks the M-5 criterion "a release runs through without manual steps".

**Done 2026-12-04:** `release-verify` ran green in the tag run of v0.35.0 (release.yml, all jobs green); the artifacts were checked by hand as well (checksums, attestations of wheel, sdist and both images, amd64+arm64, no `latest`, PyPI, Go module).
