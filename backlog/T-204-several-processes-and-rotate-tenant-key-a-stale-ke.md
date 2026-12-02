---
type: Task
title: 'Several processes and rotate_tenant_key: a stale key ring may write with the retired key'
status: erledigt
points: 2
id: T-204
milestone: M-4
created: '2026-12-02'
---
# T-204 — Several processes and rotate_tenant_key: a stale key ring may write with the retired key

**Story points:** 2 · found in M-4 S1 (T-185)

The one-step library path of `Tenants.rotate_tenant_key` is safe only when one process serves the tenants (documented). Another process with a stale key ring could still encrypt with the old key after retire. Add a generation stamp in the hoster database and reload the ring before writing when it changed; test with two instances on one hoster database.

## Done (2026-12-02, M-4 S2)

- **Hoster schema 2** (`_hoster_store.HOSTER_SCHEMA_VERSION`, versioned like T-172 set it up: `PRAGMA user_version`
  with one step per change): `tenant.key_generation`, raised by `replace_keys` in the same transaction (rotate, retire,
  restore). The step from 1 adds the column with 0 in one transaction with the stamp; an older version refuses schema 2
  (its existing check "written by a newer version"). Documented in `docs/OPERATIONS.md` ("Switching tenants on").
- **One re-reader for both cases** (`_tenant_base.reloader`, extended instead of a second one): it reads the generation
  (one number) and the keys only when it moved. The tenant's vault asks it before every encryption (`Vault(fresh=…)`)
  and on an unknown key ID (T-185). The T-185 limit "at most once per second" is gone: it made a second unknown key
  within a second fail hard (found by this test), and a number read is cheap. Plain reads of known keys read nothing.
- The S1 note "use the command line's steps with several processes" is replaced: `rotate_tenant_key` works across
  processes. A write that read the number just before the rotation and lands during it is counted by `retire`, which
  keeps the old key (`kept`) — the only remaining window is a write that commits after `retire`'s count (milliseconds,
  behind the tenant file's write lock), see the follow-up in the sprint report.
- Proof: `tests/test_tenant_key_rotation.py` — two `Tenants` on one hoster database: rotation + retire in A, a write in
  B (that reads nothing before) lands under the new key, one number read per write and the keys once, nothing on a
  read; the command line's rotate + reencrypt, a write in B, then `retire` retires without a refusal; a hoster database
  of schema 1 (made by this version and stamped back) takes the step. Mutations: no bump in `replace_keys`, no check
  before `encrypt`, no migration step — each red.
