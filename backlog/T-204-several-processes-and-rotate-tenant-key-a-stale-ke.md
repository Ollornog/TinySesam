---
type: Task
title: 'Several processes and rotate_tenant_key: a stale key ring may write with the retired key'
status: offen
points: 2
id: T-204
milestone: M-4
created: '2026-12-02'
---
# T-204 — Several processes and rotate_tenant_key: a stale key ring may write with the retired key

**Story points:** 2 · found in M-4 S1 (T-185)

The one-step library path of `Tenants.rotate_tenant_key` is safe only when one process serves the tenants (documented). Another process with a stale key ring could still encrypt with the old key after retire. Add a generation stamp in the hoster database and reload the ring before writing when it changed; test with two instances on one hoster database.
