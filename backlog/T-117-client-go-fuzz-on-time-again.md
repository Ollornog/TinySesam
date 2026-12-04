---
id: T-117
type: Task
title: "client-go: fuzz on time again once Go fixes the deadline report"
status: offen
points: 1
milestone: M-7
tags: [clients, go, fuzzing]
created: 2026-11-23
---
# T-117 — client-go: fuzz on time again once Go fixes the deadline report

**Story points:** 1 · **Estimate:** 0.5–1 h · **Milestone:** [M-7](M-7-after-1-0.md)

`.github/workflows/client-go.yml` fuzzes with a count (`-fuzztime=300000x`) because the coordinator reports its own
deadline as a failure (golang/go#75804). Fixed upstream for Go 1.26.12 and 1.27.5.

## Content
- When both supported Go lines carry the fix, go back to a duration and remove the comment.

## Acceptance
- Fuzz step on a duration, green on stable and oldstable; the backlog entry closes with the Go version.

## Status 2026-12-02 (M-4 S4): not yet

- The fix is merged upstream and backported: golang/go#75804 closed 2026-07-23 (milestone Go1.28), the backports
  golang/go#82363 (Go1.27.5) and golang/go#82362 (Go1.26.12) closed 2026-11-17 and 2026-11-20.
- Not released: the newest stable releases are go1.27.4 and go1.26.11 (go.dev/dl). `client-go.yml` fuzzes on
  `stable` and `oldstable`, `clients/go/go.mod` says `go 1.26.0`.
- So nothing changes: the count (`-fuzztime=300000x`) stays until both 1.27.5 and 1.26.12 are out.

## Status 2026-12-04 (M-7 S6): not yet

- Still unreleased: go.dev/dl lists go1.27.4 and go1.26.11 as the newest stable releases, and the release history
  (go.dev/doc/devel/release) ends at go1.27.4; the backports golang/go#82363 (Go1.27.5) and golang/go#82362 (Go1.26.12)
  stay closed. The count (`-fuzztime=300000x`) stays.
