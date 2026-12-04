"""`Idempotency-Key` for `POST /auth/api/approvals` (T-251, draft-ietf-httpapi-idempotency-key-header): a retried
request after a lost answer finds the same approval (`id`, `match_code`) instead of creating a second one; the key with
another body is 422, a request with the key still in work 409; the key is the requester's own (an API key, an
application's service account); a failed creation frees it; a replay counts against no limit. No schema change: the
key lives in `flow`, `claim_flow` decides between two requests at once.

Mutations run for the pull request (each turns this suite red):
- `claim_flow` replaced by an unconditional `put_flow`                   → two parallel requests create two rows
- the digest of the body not compared                                   → another body gets the first approval
- the scope without the requester (`scope = "x"`)                       → another key's request gets a foreign approval
- `release` left out                                                    → a corrected request after a 400 gets 409
- a replay also runs `_create`                                          → a second row, and the budget counts it
"""

import os
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import TinySesam, TinySesamConfig  # noqa: E402

BASE = "https://auth.example.com"
PW = "a long probe password 4711"
DELETE = "example.collection.delete_permanently"
FIELDS = {"collection": "c_81f2", "name": "Project Alpha"}
TYPES = {
    DELETE: {
        "fields": {"collection": {"type": "string", "max": 64}, "name": {"type": "string", "max": 120}},
        "title": {"en": "Delete collection permanently"},
        "summary": {"en": "Permanently delete the collection {name} ({collection})."},
    }
}
BUDGET = 4


def ok(name):
    print(f"  ✓ {name}")


def app_entry(account):
    return {"account": account, "name": {"en": account}, "approvals": {"types": TYPES, "return_urls": []}}


auth = TinySesam(
    TinySesamConfig(
        lang="en",
        db_path=os.path.join(tempfile.mkdtemp(), "t.db"),
        passkey_enabled=False,
        oidc_enabled=False,
        cookie_secure=False,
        base_url=BASE,
        approvals_enabled=True,
        apps={
            "example": app_entry("svc-example"),
            "other": dict(
                app_entry("svc-other"),
                approvals={"types": {DELETE.replace("example.", "other."): TYPES[DELETE]}, "return_urls": []},
            ),
        },
        approval_open_per_account=50,
        approval_open_per_token=50,
        approval_requests_per_hour=500,
        approval_app_requests_per_hour=BUDGET,
    )
)
auth.set_security("password_min_length_single_factor", 8)
web = FastAPI()
web.include_router(auth.router())
machine = TestClient(web, base_url=BASE, follow_redirects=False)
svc = auth.create_service("svc-example")
key = auth.create_api_key(svc, name="example")["key"]
second_key = auth.create_api_key(svc, name="example-2")["key"]
other_key = auth.create_api_key(auth.create_service("svc-other"), name="other")["key"]
anna = auth.create_user("anna", password=PW)
bert = auth.create_user("bert", password=PW)
anna_key = auth.create_api_key(anna, name="own")["key"]
anna_key2 = auth.create_api_key(anna, name="own-2")["key"]


def body(subject=anna, **fields):
    return {"type": DELETE, "subject": str(subject), "fields": dict(FIELDS, **fields)}


def ask(k, b, idem=None):
    headers = {"X-Api-Key": k}
    if idem is not None:
        headers["Idempotency-Key"] = idem
    return machine.post("/auth/api/approvals", headers=headers, json=b)


def rows():
    return auth.store._one("SELECT COUNT(*) AS n FROM approval")["n"]


# 1. A retry after a lost answer: the same approval, one row; the structured-field form and the bare value are one key.
n0 = rows()
first = ask(key, body(), '"retry-0001"')
assert first.status_code == 201, first.text
again = ask(key, body(), '"retry-0001"')
bare = ask(key, body(), "retry-0001")
assert again.status_code == bare.status_code == 201, (again.text, bare.text)
assert again.json() == bare.json() == first.json(), (first.json(), again.json())
assert rows() == n0 + 1, (rows(), n0)
ok("the same key and body answer the same id and match_code — one row; '\"k\"' and 'k' are one key")

# 2. The same key with another body: 422, nothing created.
n1 = rows()
other_body = ask(key, body(name="Project Beta"), "retry-0001")
assert other_body.status_code == 422 and other_body.json()["error"] == "idempotency_mismatch", other_body.text
assert rows() == n1
ok("the key with another body: 422 idempotency_mismatch, no row")

# 3. Per requester: the application's other key (same service account) shares the key; another application, an
# account's own key, or that account's second key each have their own.
assert ask(second_key, body(), "retry-0001").json()["id"] == first.json()["id"]
foreign = ask(other_key, {"type": DELETE.replace("example.", "other."), "subject": str(anna), "fields": FIELDS}, "x")
assert foreign.status_code == 201 and foreign.json()["id"] != first.json()["id"], foreign.text
tsa = {"type": "tinysesam.account.disable", "fields": {"account": str(bert)}}
mine = ask(anna_key, tsa, "retry-0001")
mine2 = ask(anna_key2, tsa, "retry-0001")
assert mine.status_code == mine2.status_code == 201, (mine.text, mine2.text)
assert len({first.json()["id"], mine.json()["id"], mine2.json()["id"]}) == 3
assert ask(anna_key, tsa, "retry-0001").json() == mine.json()
ok("per requester: the service account's keys share a key; each account key has its own scope")

# 4. A failed creation frees the key: a 400 with the key, then the corrected request creates.
bad = ask(key, {"type": DELETE, "subject": str(anna), "fields": {"collection": "c_1"}}, "fix-0002")
assert bad.status_code == 400, bad.text
fixed = ask(key, body(collection="c_2"), "fix-0002")
assert fixed.status_code == 201 and fixed.json()["id"] != first.json()["id"], fixed.text
ok("a creation that fails frees the key — the corrected request creates its approval")

# 5. A malformed key is refused before anything else.
for broken in ('"', "", " ", "a" * 256, 'a"b', "a b", "a\\b"):
    r = ask(key, body(), broken)
    assert r.status_code == 400 and r.json()["error"] == "invalid_request", (broken, r.status_code, r.text)
ok("a value that is no key: 400 invalid_request")

# 6. A replay counts against no limit: the application's hourly budget (every request counts there) stays as it was.
# A fresh hour bucket for the application "other" — only the requests below count.
budget_body = {"type": DELETE.replace("example.", "other."), "subject": str(anna), "fields": FIELDS}
used = 1  # the request of "other" in step 3
made = ask(other_key, dict(budget_body, fields=dict(FIELDS, name="budget")), "budget-0003")
assert made.status_code == 201, made.text
for _ in range(BUDGET + 2):
    replay = ask(other_key, dict(budget_body, fields=dict(FIELDS, name="budget")), "budget-0003")
    assert replay.status_code == 201 and replay.json() == made.json(), replay.text
left = BUDGET - used - 1
for i in range(left):
    fresh = ask(other_key, dict(budget_body, fields=dict(FIELDS, name=f"n{i}")))
    assert fresh.status_code == 201, (i, fresh.text)
over = ask(other_key, dict(budget_body, fields=dict(FIELDS, name="over")))
assert over.status_code == 429, over.text
ok(f"{BUDGET + 2} replays leave the hourly budget untouched; the next new request past it is 429")

# 7. Two requests with one key at the same moment: one row. The creation is slowed so the second arrives while the first
# is in work — it answers 409, or the first's approval if it arrives after; never a second row.
slow_add = auth.store.add_approval


def slowed(row):
    time.sleep(0.4)
    return slow_add(row)


auth.store.add_approval = slowed
n2 = rows()
answers = []


def worker():
    c = TestClient(web, base_url=BASE, follow_redirects=False)
    r = c.post(
        "/auth/api/approvals", headers={"X-Api-Key": key, "Idempotency-Key": "parallel-0004"}, json=body(name="P")
    )
    answers.append((r.status_code, r.json()))


threads = [threading.Thread(target=worker) for _ in range(2)]
for t in threads:
    t.start()
for t in threads:
    t.join(30)
auth.store.add_approval = slow_add
codes = sorted(code for code, _ in answers)
assert rows() == n2 + 1, (rows(), n2, answers)
assert codes in ([201, 409], [201, 201]), answers
assert all(a["error"] == "conflict" for code, a in answers if code == 409), answers
assert len({a["id"] for code, a in answers if code == 201}) == 1, answers
after = ask(key, body(name="P"), "parallel-0004")
assert after.status_code == 201 and after.json()["id"] == next(a["id"] for c, a in answers if c == 201), after.text
ok(f"two parallel requests with one key: one row ({codes}); afterwards the key answers that approval")

print("test_approval_idempotency: all green")
