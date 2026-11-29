---
type: Task
title: 'Copy probe for an update: backup and key'
status: erledigt
points: 1
id: T-196
milestone: M-3
created: '2026-11-29'
---
# T-196 — Copy probe for an update: backup and key

**Story points:** 1 · from the maintainer for M-3 S3 (a finding of another project's upgrade test)

`docs/OPERATIONS.md` "Updating": a copy for a trial run is taken with `tinysesam backup` (not `cp`: WAL) and `<db>.key`
is copied along — without it the vault cannot be read.

## Done (M-3 S3)

- `docs/OPERATIONS.md`, "Updating: the schema baseline": a paragraph "Try the update on a copy first" — `tinysesam
  backup`, the key file (or `TINYSESAM_SECRETS_KEY` / `secrets_key_file`) along, the copy started with the new
  version, `tinysesam diagnose` before; `tests/test_upgrade_release.py` makes its copies the same way. There is no
  German mirror of `docs/OPERATIONS.md`.
