---
id: T-240
type: Task
title: "restore_tenant replaces the keys and the file in one step"
status: erledigt
points: 2
milestone: M-7
tags: [tenants, backup]
created: '2026-12-04'
---
# T-240 — restore_tenant replaces the keys and the file in one step

**Story points:** 2 · found in [T-190](T-190-export-and-restore-of-a-tenant-through-the-hoster.md)

`Tenants.restore_tenant` checks the backup first, then writes the tenant's keys into the hoster database
(`replace_keys`) and only after that copies the file into place (`_files.replace_file`). When the copy fails between
the two (a full disk, a permission error), the tenant has the backup's keys but its old file — the secrets of the old
file no longer open. The hoster API's restore (T-190) inherits it. Make the two one step: copy the file beside the
target first, then the keys, then the `os.replace` — and on a failure after the keys, put the previous keys back.
A test that fails the copy (and the rename) proves the tenant still opens with its old secrets.
