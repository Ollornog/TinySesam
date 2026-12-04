---
type: Task
title: Key rotation and restore of one tenant never overlap across processes
status: erledigt
id: T-244
points: 2
milestone: M-7
created: '2026-12-04'
---
# T-244 — Key rotation and restore of one tenant never overlap across processes

**Story points:** 2 · found in [T-242](T-242-tests-for-the-unchecked-s5-cases-a-tenant-admin-s.md)

T-242 put an exclusive lock across processes on a tenant's restore (`<db>.lock`, then `_tenant_files.restore_lock`). A key rotation (`rotate_tenant_key`, hoster API `key/rotate`, `tinysesam keys --tenant`) also rewrites the tenant's file and its keys in the hoster database, and holds only the in-process locks: a rotation in one process while another restores the same tenant could leave the restored file with the rotation's keys. Take the same lock in the rotation (refused as `in_use`), with a test that holds one while the other runs, as `tests/test_tenant_restore_concurrent.py` does.

## Done (2026-12-04, S6)

- The lock is `_tenant_files.tenant_lock` now (was `restore_lock`) and holds every change of a tenant's file and keys:
  restore (library, hoster API, command line, start), `rotate_tenant_key` (so the hoster API's `key/rotate`), `tinysesam
  keys rotate|retire --tenant` (`key_step`) and `delete_tenant`. The second one is refused as `in_use` (409, exit 1).
- Once it holds the lock, a restore or rotation checks that the tenant is still in the hoster database (`KeyError`:
  404, exit 1): one that read the tenant before a deletion in another process and took the lock after it used to leave
  the restore's copy and marker behind (the keys failed on the foreign key). The deletion also removes copy and marker
  of a stopped restore, and the lock file only after it released it.
- Checked and left as they are: `keys reencrypt --tenant` writes only the file — beside a restore it writes into the
  replaced file, never keys; `gc` touches no keys; `create_tenant` makes a tenant no other process can restore or rotate
  before its row and file exist (a rotation in that moment adds its key, then finds no file and stops with
  `ConfigError`; the new file is written with the keys then in place).
- Tests: `tests/test_tenant_lock_concurrent.py` (two real processes, each change held while the other runs, both ways
  round, and a raced pair); helpers shared with `test_tenant_restore_concurrent.py` in `tests/_tenant_packages.py`.
  Mutations, each caught: no lock in `rotate_tenant_key`, in `key_step`, in `delete_tenant`; no tenant check under the
  lock (in the lock, and per caller: library restore, command-line restore, library rotation, `keys --tenant`); the
  deletion leaving copy and marker.
