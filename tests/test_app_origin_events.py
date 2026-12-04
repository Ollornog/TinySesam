"""The holder's account page names the application as the origin of what its service account did (T-249, draft
"account API" §8): "by Example" under "Recent activity" for a line written under the holder's name through the account
API — the sign-in links it issued — not "by an administrator", and never for a line the suffix does not end. (A lock or
a role change is logged under the acting account with `uid=`, by the panel as by the application; since T-256 the
holder's page shows those too — tests/test_holder_sees_account_actions.py.)

Mutations run for the pull request (each turns this suite red):
- `own_events` without the `app` member (`"app": None`)                         → the page says "by an administrator"
- `_BY_APP` without the end anchor (`\\S+ $` → `\\S+`)                           → a line with `app=` inside the detail
- `_BY_APP.search` also for the holder's own lines (`if foreign` dropped)       → the holder's line names the app
- the page reads `by_admin` before `app`                                        → "by an administrator" again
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


def ok(name):
    print(f"  ✓ {name}")


def build(lang="en"):
    cfg = TinySesamConfig(
        lang=lang,
        db_path=os.path.join(tempfile.mkdtemp(), "t.db"),
        passkey_enabled=False,
        oidc_enabled=False,
        cookie_secure=False,
        base_url=BASE,
        magiclink_enabled=True,
        available_roles=list(ALLOW),
        apps={
            "example": {
                "account": "svc-example",
                "name": {"en": "Example Notes", "de": "Example Notes (de)"},
                "provisioning": {
                    "roles": list(ALLOW),
                    "scopes": ["users:read", "users:invite", "users:update", "users:disable"],
                },
            }
        },
    )
    auth = TinySesam(cfg)
    app = FastAPI()
    app.include_router(auth.router())
    return auth, TestClient(app, base_url=BASE, follow_redirects=False)


def page(auth, c, uid):
    c.cookies.set(
        auth.session_cookie_name, auth.store.create_session(uid, 86400, True, "password", factors=["password"])
    )
    r = c.get("/auth/account")
    assert r.status_code == 200, r.status_code
    return r.text


auth, c = build()
svc = auth.create_service("svc-example")
key = auth.create_api_key(svc, name="example")["key"]
anna = auth.create_user("anna", password=PW)
H = {"X-Api-Key": key, "TinySesam-On-Behalf-Of": str(anna)}

made = c.post("/auth/api/users", headers=H, json={"username": "bert", "roles": ["example-member"]})
assert made.status_code == 201, made.text
bert = made.json()["id"]
assert c.post(f"/auth/api/users/{bert}/signin-link", headers=H).status_code == 200

own = auth.own_events(bert, limit=50)
by_app = [e for e in own if e["app"] == "example"]
assert [e["event"] for e in by_app] == ["signin_link_issue", "signin_link_issue"], own
# The account data of the gate clients stays as it was: `by_admin` (not the holder), no IP of the service account.
assert all(e["by_admin"] and e["ip"] is None for e in by_app), by_app
ok("own_events: every line of the account API carries app=example, by_admin stays true, no IP")

# An administrator's line, a line that names an application but was not written through the account API (an
# adoption in the panel), and the holder's own line with the suffix in its detail: none names the application.
auth.store.audit_log("user_disable", "bert", "198.51.100.7", f"uid={bert} actor=boss")
auth.store.audit_log("account_adopted", "bert", "198.51.100.7", f"uid={bert} app=example actor=boss")
auth.store.audit_log(
    "account_released", "bert", "198.51.100.7", f"uid={bert} app=example actor_claimed=x#1 actor=boss reason=probe"
)
auth.store.audit_log("password_changed", "bert", "203.0.113.9", "app=example actor_claimed=x#1")
own = auth.own_events(bert, limit=50)
latest = {e["event"]: e for e in own[:4]}
assert latest["user_disable"]["app"] is None and latest["user_disable"]["by_admin"], latest
assert latest["account_adopted"]["app"] is None and latest["account_released"]["app"] is None, latest
assert latest["password_changed"]["app"] is None and latest["password_changed"]["ip"] == "203.0.113.9", latest
ok("an administrator's line, app= without the account API suffix at the end, the holder's own line: no application")

html = page(auth, c, bert)
events = html.split("id=eventlist>", 1)[1].split("</ul>", 1)[0]
lines = events.split("</li>")
hit = [line for line in lines if " signin_link_issue <small>" in line]
assert len(hit) == 2 and all("by Example Notes" in line for line in hit), hit
assert any(" account_adopted <small>by an administrator" in line for line in lines), events
assert any(" password_changed <small>203.0.113.9" in line for line in lines), events
ok("account page: 'by Example Notes' for the application's lines, 'by an administrator' and the IP for the others")

# German page: the operator's German name; an application no longer configured: its id.
de, cde = build(lang="de")
svc_de = de.create_service("svc-example")
key_de = de.create_api_key(svc_de, name="example")["key"]
hd = {"X-Api-Key": key_de, "TinySesam-On-Behalf-Of": "-"}
carl = cde.post("/auth/api/users", headers=hd, json={"username": "carl", "roles": ["example-member"]}).json()["id"]
assert de.t("acc.events_by_app", app="x") != auth.t("acc.events_by_app", app="x")
html = page(de, cde, carl)
assert f"signin_link_issue <small>{de.t('acc.events_by_app', app='Example Notes (de)')}</small>" in html, html.split(
    "id=eventlist>", 1
)[1][:600]
de.cfg.apps = {}
html = page(de, cde, carl)
assert f"signin_link_issue <small>{de.t('acc.events_by_app', app='example')}</small>" in html, html.split(
    "id=eventlist>", 1
)[1][:600]
ok(
    "German page: the German text with the operator's German name; an application no longer configured is named by its id"
)

print("test_app_origin_events: all green")
