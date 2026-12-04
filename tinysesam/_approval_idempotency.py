"""`Idempotency-Key` for `POST /auth/api/approvals` (T-251, draft-ietf-httpapi-idempotency-key-header).

A requester whose answer got lost sends the same request again with the same key and gets the same approval — the
same `id` and `match_code` — instead of a second one the person would have to confirm. Per requester (an API key, or
an application's service account): the flow row `apv-idem:<digest of requester and key>` holds the digest of the body
and the answer for `approval_pending_sec`. No schema change: the row lives in `flow`, and `Store.claim_flow` decides
the race between two requests with one key — only the first creates; the other sees the row in work (409) or done.

Outcomes of `begin`:
- `new`: this request owns the key; it creates the approval and calls `done` — or `release` when that failed, so the
  key is free again for a corrected request.
- `replay`: the same key with the same body was answered — the stored answer goes out again (201), no limit counts.
- `in_progress`: another request with this key is creating right now (409).
- `mismatch`: the key was used for another body (422).
"""

from __future__ import annotations

import re
from typing import Optional

#: The flow rows of this module.
PREFIX = "apv-idem:"
#: How long a request may take to create its approval before its key counts as free again (a crashed worker must not
#: block a key for the whole pending period).
WORK_SEC = 60
#: The draft's value is a structured-field string (`"…"`); a bare value is taken too. Printable ASCII without `"` and
#: `\`, 1 to 255 characters.
_KEY = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]{1,255}")


def key_of(header: Optional[str]) -> Optional[str]:
    """The key of an `Idempotency-Key` header: None without one, `ValueError` for a value that is no key."""
    if header is None:
        return None
    value = header.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        value = value[1:-1]
    if not _KEY.fullmatch(value):
        raise ValueError("Idempotency-Key: 1 to 255 printable ASCII characters, as a string")
    return value


def begin(store, flow_key: str, digest: str) -> tuple:
    """`(outcome, answer)` for a request with a key — see the module. A row freed or expired between the claim and the
    look is claimed again (at most three times, then it counts as in progress)."""
    for _ in range(3):
        if store.claim_flow(flow_key, WORK_SEC):
            return "new", None
        seen = store.peek_flow(flow_key)
        if seen is None:
            continue
        if not seen.get("digest"):
            return "in_progress", None
        if seen["digest"] != digest:
            return "mismatch", None
        return "replay", seen.get("answer")
    return "in_progress", None


def done(store, flow_key: str, digest: str, answer: dict, ttl: int) -> None:
    """The approval exists: keep its answer for the key's lifetime (`approval_pending_sec`)."""
    store.put_flow(flow_key, {"digest": digest, "answer": answer}, ttl=max(int(ttl), 1))


def release(store, flow_key: str) -> None:
    """The creation failed: the key is free again."""
    store.pop_flow(flow_key)
