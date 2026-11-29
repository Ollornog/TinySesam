---
type: Task
title: Upgrade test with a real release database
status: erledigt
points: 2
id: T-195
milestone: M-3
created: '2026-11-29'
---
# T-195 — Upgrade test with a real release database

**Story points:** 2 · from the maintainer for M-3 S3 (a finding of another project's upgrade test)

A database made by the code of `v{Store.LAST_MIGRATING_RELEASE}` (the tag v0.30.0 by `git archive`, as
`schema_from_tag` in `tests/test_schema_baseline.py`), with an account, a TOTP/vault secret and an API key, is opened
with HEAD: schema `Store.SCHEMA_VERSION`, the account there, the vault secret readable with the same `<db>.key`.
Counter-probe: a schema-25 file is refused with `ConfigError` and stays untouched. Without `[tenants]` unchanged, with
`[tenants]` it becomes `main`. The release test case of M-3. Without the tag in the clone: red, not skipped.

## Done (M-3 S3)

- `tests/test_upgrade_release.py`: the tag's code makes the database in a child process (its own imports); copies by
  SQLite's backup API plus the key file. Without `[tenants]`: schema 29, password verifies, TOTP secret decrypts with
  the same `<db>.key`; the 0.30.x API key is refused and logged `pre_pepper` (T-126, the documented step 5 of
  "Upgrading from 0.30.x"). With `[tenants]`: `main` with the same account and secret. Stamped 25: `ConfigError` naming
  schema 26 and 0.30.0, file byte for byte unchanged, no `-wal`/`-shm`. A clone without the tag fails with the fetch
  command.
- Mutations (product code): the baseline refusal, the schema stamp, the key file next to the database, `main` on the
  existing file — 4, 4 red.

Decisions:

- **An own suite**, not a section of `test_schema_baseline.py`: that one compares shapes, this one carries data
  through HEAD's start; both share the tag rule (red without it).
- **The API key of 0.30.x is asserted refused**, not readable: T-72/T-126 decided that (peppered digests, no
  migration); the suite pins the documented upgrade note instead of contradicting it.
