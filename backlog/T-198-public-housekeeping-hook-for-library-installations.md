---
type: Task
title: Public housekeeping hook for library installations with tenants
status: erledigt
id: T-198
milestone: M-7
points: 1
created: '2026-11-29'
---
# T-198 — Public housekeeping hook for library installations with tenants

**Story points:** 1 · found in M-3 S3 (T-180)

The hourly housekeeping across tenants (`_gc_all`) is private. A library installation that runs its own scheduler has no public way to call it. Add a public method (tier B) with a `server` entry.
