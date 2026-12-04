"""The holder sees what others did to the account (T-256, draft "account API" §8): a lock, an unlock, a role change by
an administrator in the panel or by an application through the account API is logged under the ACTING account with
`uid=<id>` in the detail; "Recent activity" on the account page now shows these lines too — "by an administrator" or
"by <application>", never the actor's IP or the line's detail, never a line about another account, never one from
before the account existed. The account data of the gate clients (`events` of `account_overview`, spec §8a) stays as it
was.

Mutations run for the pull request (each turns this suite red):
- `own_events` passes `about_account=False`                                   → the page shows no lock or role change
- the `uid=` token without its spaces (`% uid={id} %` → `%uid={id}%`)       → a line about uid=<id>0 shows
- `foreign` without `own_name`                                                → the administrator's IP and by_admin=False
- the creation boundary of the `uid=` lines dropped                          → a line from before the account shows
- the event list dropped from the `uid=` branch                              → an application's `provision_denied` shows
- `account_overview` with `about_account=True`                               → the gate clients' events change
"""

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import TinySesam, TinySesamConfig  # noqa: E402

BASE = "https://auth.example.com"
PW = "a long probe password 4711"
ALLOW = ["example-member", "example-editor"]
KEYS = {"ts", "event", "ip", "by_admin", "app"}


def ok(name):
    print(f"  ✓ {name}")


auth = TinySesam(
    TinySesamConfig(
        db_path=os.path.join(tempfile.mkdtemp(), "t.db"),
        passkey_enabled=False,
        oidc_enabled=False,
        cookie_secure=False,
        csrf_enabled=False,
        base_url=BASE,
        magiclink_enabled=True,
        available_roles=list(ALLOW),
        apps={
            "example": {
                "account": "svc-example",
                "name": {"en": "Example Notes"},
                "provisioning": {
                    "roles": list(ALLOW),
                    "scopes": ["users:read", "users:invite", "users:update", "users:disable"],
                },
            }
        },
    )
)
app = FastAPI()
app.include_router(auth.router())
auth.ensure_admin("boss", PW)
svc = auth.create_service("svc-example")
key = auth.create_api_key(svc, name="example")["key"]
api = TestClient(app, base_url=BASE, follow_redirects=False)
H = {"X-Api-Key": key, "TinySesam-On-Behalf-Of": "-"}
bert = api.post("/auth/api/users", headers=H, json={"username": "bert", "roles": ["example-member"]}).json()["id"]
carl = auth.create_user("carl", password=PW)

panel = TestClient(app, base_url=BASE, follow_redirects=False)
assert panel.post("/auth/login", data={"username": "boss", "password": PW}).status_code in (200, 303)
for path, body in (
    (f"/auth/admin/api/users/{bert}/disable", {"disabled": True}),
    (f"/auth/admin/api/users/{bert}/disable", {"disabled": False}),
    (f"/auth/admin/api/users/{bert}/roles", {"roles": ["example-editor"], "is_admin": False}),
    (f"/auth/admin/api/users/{carl}/disable", {"disabled": True}),  # another account: never on bert's page
):
    r = panel.post(path, json=body)
    assert r.status_code == 200, (path, r.status_code, r.text)
assert api.patch(f"/auth/api/users/{bert}", headers=H, json={"roles": ["example-member"]}).status_code == 200
assert api.post(f"/auth/api/users/{bert}/disable", headers=H).status_code == 200

own = auth.own_events(bert, limit=50)
about = [e for e in own if e["event"] in ("user_disable", "user_enable", "user_roles")]
assert [(e["event"], e["app"]) for e in about] == [
    ("user_disable", "example"),
    ("user_roles", "example"),
    ("user_roles", None),
    ("user_enable", None),
    ("user_disable", None),
], about
assert all(e["by_admin"] and e["ip"] is None and set(e) == KEYS for e in about), about
ok("own_events: the panel's lock, unlock and role change and the application's — by_admin, no IP, no detail")

lines_about_carl = [e for e in auth.own_events(carl, limit=50) if e["event"] == "user_disable"]
assert len(lines_about_carl) == 1 and lines_about_carl[0]["by_admin"], lines_about_carl
ok("the lock of another account shows only on that account's page")

# Lines that only look like ones about bert: another id that begins with bert's, an application's typed `uid=`
# (`provision_denied` is no action on the account), and a line older than the account (an id that was not yet his).
dave_id = int(auth.store._one("SELECT seq FROM sqlite_sequence WHERE name='users'")["seq"]) + 1
auth.store.audit_log("user_disable", "boss", "198.51.100.7", f"uid={bert}0 actor_probe=1")
auth.store.audit_log("provision_denied", "svc-example", "198.51.100.7", f"app=example reason=not_found uid={bert}")
auth.store.audit_log("user_roles", "boss", "198.51.100.7", f"uid={dave_id} roles=-->example-editor")
auth.store.db.execute("UPDATE audit SET ts = ts - 3600 WHERE detail = ?", (f"uid={dave_id} roles=-->example-editor",))
auth.store.db.commit()
dave = auth.create_user("dave", password=PW)
assert dave == dave_id, (dave, dave_id)
after = auth.own_events(bert, limit=50)
assert [e["event"] for e in after] == [e["event"] for e in own], (after[:3], own[:3])
assert not [e for e in auth.own_events(dave, limit=50) if e["event"] == "user_roles"], auth.own_events(dave)
ok("no line about uid=<id>0, no provision_denied with the id, nothing from before the account existed")

# The gate clients' account data stays as it was: none of these lines (spec §8a `events`).
auth.set_disabled(bert, False)  # account_overview answers None for a locked account
view = auth.account_overview(auth.get_user(bert))
assert view is not None
gate_events = [e["event"] for e in view["events"]]
# (The unlock just above is a line under bert's own name — no request names another actor — and shows in both.)
assert not {"user_disable", "user_roles"} & set(gate_events) and gate_events[0] == "user_enable", gate_events
assert gate_events == [e["event"] for e in auth._own_events(bert, about_account=False)], gate_events
ok("account_overview: the gate clients' events leave the lines about the account out")

holder = TestClient(app, base_url=BASE, follow_redirects=False)
holder.cookies.set(
    auth.session_cookie_name, auth.store.create_session(bert, 86400, True, "password", factors=["password"])
)
html = holder.get("/auth/account").text
events = html.split("id=eventlist>", 1)[1].split("</ul>", 1)[0]
lines = events.split("</li>")
assert any(" user_disable <small>by Example Notes" in line for line in lines), events
assert any(" user_roles <small>by Example Notes" in line for line in lines), events
assert any(" user_roles <small>by an administrator" in line for line in lines), events
assert any(" user_enable <small>by an administrator" in line for line in lines), events
assert "roles=" not in events and "uid=" not in events and "example-editor" not in events, events
ok("account page: 'by Example Notes' and 'by an administrator' for the lines about the account, never their detail")

print("test_holder_sees_account_actions: all green")
