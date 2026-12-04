---
type: Task
title: Key rotation and restore of one tenant never overlap across processes
status: offen
id: T-244
points: 2
milestone: M-7
created: '2026-12-04'
---
# T-244 — Key rotation and restore of one tenant never overlap across processes

**Story points:** 2 · found in [T-242](T-242-tests-for-the-unchecked-s5-cases-a-tenant-admin-s.md)

T-242 put an exclusive lock across processes on a tenant's restore (`<db>.lock`, `_tenant_files.restore_lock`). A key rotation (`rotate_tenant_key`, hoster API `key/rotate`, `tinysesam keys --tenant`) also rewrites the tenant's file and its keys in the hoster database, and holds only the in-process locks: a rotation in one process while another restores the same tenant could leave the restored file with the rotation's keys. Take the same lock in the rotation (refused as `in_use`), with a test that holds one while the other runs, as `tests/test_tenant_restore_concurrent.py` does.
