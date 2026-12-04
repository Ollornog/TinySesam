---
id: T-251
type: Task
title: 'Idempotency-Key for approval requests'
status: erledigt
points: 2
milestone: M-7
tags: [approvals, api]
created: 2026-12-04
---
# T-251 — Idempotency-Key for approval requests

**Story points:** 2 · **Milestone:** [M-7](M-7-after-1-0.md)

Split from [T-120](T-120-leftovers-of-approvals-account-api-and-app-frame.md); not built in S7 (the 3 SP of T-120 went to
the two smaller parts, T-249 and T-250).

`POST /auth/api/approvals` with `Idempotency-Key` (draft-ietf-httpapi-idempotency-key-header): a repeated request with
the same key and the same body answers the same approval instead of creating a second one; the same key with another
body → `422`; a request still in progress → `409`. Scope per requester (key id or application service account). Without
a schema change: the mapping key → approval id + body digest in `flow` (`claim_flow` decides the race), lifetime
`approval_pending_sec`; a failed creation frees the key. A replay counts against no limit.

Done when: a retried request after a lost answer finds the same `id`/`match_code`, two parallel requests with one key
create one row, tests with mutations, README en + de, spec `approval-token.md` §1 step 1.

## Done

- `tinysesam/_approval_idempotency.py` (building block of the feature `approvals`): `key_of` (structured-field string
  or bare value, 1–255 printable ASCII without `"` and `\`), `begin` (`claim_flow` decides; outcomes `new`, `replay`,
  `in_progress`, `mismatch`), `done` (digest and answer for `approval_pending_sec`), `release` (a failed creation frees
  the key). The work row lives `WORK_SEC` (60 s), so a crashed worker does not block a key for the whole period.
- `Approvals.create`: the check right after the caller is known, before every limit; scope `app:<service account id>`
  (any of its keys) or `key:<key id>`; the flow key `apv-idem:` + SHA-256 of scope and key (`payload_hash`, already in
  the crypto inventory); the body digest over its canonical JSON. The old body is `_create`.
- Codes: `422 idempotency_mismatch`, `409 conflict` (the code the report endpoint uses for "not now"), `400
  invalid_request` for a malformed key. A replay answers `201` with the stored answer.
- `tests/test_approval_idempotency.py` (retry, other body, scope, failed creation, malformed keys, replays against
  the hourly budget, two parallel requests with a slowed creation → one row), five mutations.
