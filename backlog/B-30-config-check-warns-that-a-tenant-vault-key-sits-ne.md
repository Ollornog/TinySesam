---
type: Bug
title: Config check warns that a tenant vault key sits next to the database although tenant keys are wrapped
  in the hoster database
status: erledigt
points: 1
id: B-30
milestone: M-7
created: '2026-12-02'
---
# B-30 — Config check warns that a tenant vault key sits next to the database although tenant keys are wrapped in the hoster database

**Story points:** 1 · suspected in M-4 S1 (T-194), read in the code only

Per tenant the config check logs "vault key is '/data/tenants/<name>.db.key' next to the database". Tenant keys are wrapped by the instance key in the hoster database. Check whether the file exists in the container; if not, the warning is false and must not appear for tenants (false alarms count as defects).
