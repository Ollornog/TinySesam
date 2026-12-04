"""`POST /auth/api/approvals/{id}/executed` (T-250): an application reports that it carried out — or failed to carry
out — an action it was confirmed for. Audit only: one line `approval_reported`, the row unchanged.

Mutations run for the pull request (each turns this suite red):
- the state check left out (`row["state"] != "consumed"` struck)          → a pending or rejected approval is reported
- `row["result"]` not checked                                            → a confirmation never handed out is reported
- `row["class"] != "app"` struck                                          → a TinySesam action (class a) is reported
- `claim_flow` left out                                                  → a repeated report writes a second line
- `own` replaced by a plain lookup                                       → a foreign key reports another's approval
- `EXECUTED_RESULTS` check left out                                      → `result: "maybe"` is recorded
"""

import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import TinySesam, TinySesamConfig  # noqa: E402

BASE = "https://auth.example.com"
PW = "a long probe password 4711"
CSRF = "csrfProbeToken0123456789abcdefgh"
DELETE = "example.collection.delete_permanently"
FIELDS = {"collection": "c_81f2", "name": "Project Alpha"}
TYPES = {
    DELETE: {
        "fields": {"collection": {"type": "string", "max": 64}, "name": {"type": "string", "max": 120}},
        "title": {"en": "Delete collection permanently"},
        "summary": {"en": "Permanently delete the collection {name} ({collection})."},
    }
}


def ok(name):
    print(f"  ✓ {name}")


def app_entry(account):
    return {"account": account, "name": {"en": account}, "approvals": {"types": TYPES, "return_urls": []}}


cfg = TinySesamConfig(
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
            app_entry("svc-other"), approvals={"types": {"other.thing.remove": TYPES[DELETE]}, "return_urls": []}
        ),
    },
    approval_open_per_account=50,
    approval_open_per_token=50,
    approval_requests_per_hour=500,
)
auth = TinySesam(cfg)
auth.set_security("password_min_length_single_factor", 8)
web = FastAPI()
web.include_router(auth.router())
machine = TestClient(web, base_url=BASE, follow_redirects=False)
key = auth.create_api_key(auth.create_service("svc-example"), name="example")["key"]
other_key = auth.create_api_key(auth.create_service("svc-other"), name="other")["key"]
anna = auth.create_user("anna", password=PW)
anna_key = auth.create_api_key(anna, name="own")["key"]
spare_key_id = auth.create_api_key(anna, name="spare")["id"]
browser = TestClient(web, base_url=BASE, follow_redirects=False)
browser.cookies.set(
    auth.session_cookie_name, auth.store.create_session(anna, 86400, True, "password", factors=["password"])
)
browser.cookies.set(auth.csrf_cookie_name, CSRF)


def ask(k=key, body=None):
    body = body or {"type": DELETE, "subject": str(anna), "fields": FIELDS}
    r = machine.post("/auth/api/approvals", headers={"X-Api-Key": k}, json=body)
    assert r.status_code == 201, (r.status_code, r.text)
    return r.json()["id"]


def decide(aid, decision="approve"):
    page = browser.get(f"/auth/approvals/{aid}")
    assert page.status_code == 200, page.status_code
    digest = re.search(r"name=payload_hash value='([^']+)'", page.text).group(1)
    form = {"_csrf": CSRF, "decision": decision, "payload_hash": digest, "password": PW}
    assert browser.post(f"/auth/approvals/{aid}", data=form).status_code == 200


def pickup(aid, k=key):
    r = machine.get(f"/auth/api/approvals/{aid}", headers={"X-Api-Key": k})
    assert r.status_code == 200, r.text
    return r.json()


def report(aid, k=key, **kw):
    return machine.post(f"/auth/api/approvals/{aid}/executed", headers={"X-Api-Key": k}, **kw)


def reported(aid):
    return [
        a for a in auth.store.recent_audit(2000) if a["event"] == "approval_reported" and f"id={aid} " in a["detail"]
    ]


# ══ the happy path: confirmed, picked up, reported — once ═══════════════════════════════════════════════════════
done = ask()
decide(done)
got = pickup(done)
assert "confirmation" in got, got
before = dict(auth.store.get_approval(done))
r = report(done)
assert r.status_code == 204 and r.headers["cache-control"] == "no-store" and not r.content, (r.status_code, r.text)
lines = reported(done)
assert len(lines) == 1 and lines[0]["username"] == "anna", lines
assert lines[0]["detail"] == f"id={done} type={DELETE} app=example result=ok actor=svc-example", lines[0]["detail"]
assert dict(auth.store.get_approval(done)) == before, "the report changed the row"
again = report(done, json={"result": "failed"})
assert again.status_code == 204 and len(reported(done)) == 1, again.text
ok(
    "consumed with its confirmation handed out: 204, one line approval_reported result=ok, the row unchanged; again: 204, nothing more"
)

failed = ask()
decide(failed)
pickup(failed)
r = report(failed, json={"result": "failed"})
assert r.status_code == 204, r.text
assert " result=failed " in reported(failed)[0]["detail"], reported(failed)
ok("result=failed is recorded as such")

# ══ refusals ══════════════════════════════════════════════════════════════════════════════════════════════════════
pending = ask()
r = report(pending)
assert r.status_code == 409 and r.json()["error"] == "conflict", r.text
decided = ask()
decide(decided)
r = report(decided)  # approved, but the confirmation was never handed out
assert r.status_code == 409 and r.json()["error"] == "conflict", r.text
rejected = ask()
decide(rejected, "reject")
r = report(rejected)
assert r.status_code == 409, r.text
# The type removed before the pickup: `consumed` with `result=forbidden`, no confirmation was handed out.
gone = ask()
decide(gone)
registered = auth.cfg.apps
auth.cfg.apps = {
    "example": dict(registered["example"], approvals={"types": {}, "return_urls": []}),
    "other": registered["other"],
}
got = pickup(gone)
auth.cfg.apps = registered
assert got["state"] == "consumed" and got.get("result") == "forbidden" and "confirmation" not in got, got
r = report(gone)
assert r.status_code == 409, r.text
assert not reported(pending) and not reported(decided) and not reported(rejected) and not reported(gone)
ok("pending, approved before the pickup, rejected, consumed without a confirmation → 409 conflict, nothing written")

# A TinySesam action (class a): TinySesam carried it out itself, there is nothing for the token to report.
own_id = ask(k=anna_key, body={"type": "tinysesam.apikey.revoke", "fields": {"key": str(spare_key_id)}})
decide(own_id)
got = pickup(own_id, k=anna_key)
assert got["state"] == "consumed", got
r = report(own_id, k=anna_key)
assert r.status_code == 409 and not reported(own_id), r.text
# Even a class (a) row without its `result` (written by a foreign writer) is no application's to report.
auth.store._exec("UPDATE approval SET result=NULL WHERE id=?", (own_id,))
r = report(own_id, k=anna_key)
assert r.status_code == 409 and not reported(own_id), r.text
ok("a TinySesam action (class a, consumed by TinySesam's own execution) → 409")

# Only the requester: another application's key, a person's key, no key — the same answer as an unknown id.
fresh = ask()
decide(fresh)
pickup(fresh)
for k in (other_key, "tsk_" + "x" * 40):
    r = report(fresh, k=k)
    assert r.status_code in (401, 403, 404) and not reported(fresh), (k[:8], r.status_code, r.text)
foreign, unknown = report(fresh, k=other_key), report("apv_" + "a" * 26, k=other_key)
assert foreign.status_code == unknown.status_code == 404 and foreign.json() == unknown.json(), foreign.text
r = machine.post(f"/auth/api/approvals/{fresh}/executed")
assert r.status_code == 401, r.text
ok("another application's key, an unknown key, no key → refused, nothing written; foreign = unknown")

# Bodies: only `result`, only ok|failed, a JSON object.
for body in ({"result": "maybe"}, {"result": "ok", "note": "x"}, [1], "x"):
    r = report(fresh, json=body)
    assert r.status_code == 400 and r.json()["error"] == "invalid_request", (body, r.text)
r = machine.post(
    f"/auth/api/approvals/{fresh}/executed",
    headers={"X-Api-Key": key, "Content-Type": "application/json"},
    content=b"{not json",
)
assert r.status_code == 400, r.text
assert not reported(fresh)
r = report(fresh)
assert r.status_code == 204 and len(reported(fresh)) == 1, r.text
ok("bodies: an unknown member, a result other than ok|failed, no object, broken JSON → 400; no body means ok")

print("test_approval_executed: all green")
