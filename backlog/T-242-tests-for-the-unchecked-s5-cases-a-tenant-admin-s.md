---
type: Task
title: 'Tests for the unchecked S5 cases: a tenant admin''s lockout and the hoster''s way back, concurrent
  restores'
status: erledigt
id: T-242
points: 2
milestone: M-7
created: '2026-12-04'
---
# T-242 — Tests for the unchecked S5 cases: a tenant admin's lockout and the hoster's way back, concurrent restores

**Story points:** 2 · found in S5 (T-187, T-190)

- T-187: a tenant administrator who chooses methods that lock every admin out is only warned in a dialog. Test the hoster's way back (`set_tenant_sign_in(id, None)` and the hoster API/panel) end to end: afterwards the admin signs in again as configured.
- T-190/T-240: two restores of the same tenant at once (two processes, and API + CLI) — one wins, the other is refused or waits; the tenant is afterwards exactly one of the two packages, readable, no leftover temporary files or keys.
- Mutation evidence for each new check.
