"""T-167: the administration data (`/.tinysesam/admin/accounts.json`, spec §8b) asks the database a fixed number of
times, however many accounts there are, and pages.

  Q1 the number of SQL statements of `admin_overview` is the same for 3 and for 40 more accounts — for an administrator
     and for a delegate — and stays under `CAP` (before T-167: about fifteen per account, 106 for 7 accounts and 781
     for 52). Counted with the connection's trace callback, on the calling thread only (a notice mail of a new API key
     runs on a worker thread and reads the database there).
  Q2 the answer read in batches is the answer of the rules for one account: every account's `actions` equals
     `account_for` + `offered` without a batch (the action page's path), `permissions` equals `permissions_of`, `totp`
     equals `has_confirmed_totp` — for an administrator and a delegate, with an owner, a locked account, revoked and
     expired keys, app passwords, sessions, authenticator apps and a role nobody knows (it grants nothing) in the data.
  Q3 paging: `?limit=3` and `links.next` lead through every account once, in the panel's order (by username), the last
     page has `links.next` null; `limit` is clamped to 1..500 and defaults to 100; the library gives the route's answer.
  Self-probes: the counter sees statements that grow with the accounts; the comparison of Q2 compares something (both
     kinds of `actions`, a confirmed TOTP, a permission).
"""

from __future__ import annotations

import os
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import TinySesam, TinySesamConfig  # noqa: E402
from tinysesam import _admin_actions  # noqa: E402

BASE = "https://auth.example.com"
APP = "docs.example.com"
PW = "a long probe password 4711"
#: The most statements one read of the administration data may take (measured after T-167: 9 for an administrator,
#: 8 for a delegate — the viewer, the accounts, their origins, the authenticator apps, the API keys, the sessions, the
#: app passwords, the role permissions, the role catalog).
CAP = 14


def ok(name):
    print(f"  ✓ {name}")


def make(extra: int):
    auth = TinySesam(
        TinySesamConfig(
            db_path=os.path.join(tempfile.mkdtemp(), "overview.db"),
            passkey_enabled=False,
            cookie_secure=False,
            lang="en",
            base_url=BASE,
            trusted_redirect_hosts=[APP],
            forward_auth_enabled=True,
            account_enabled=True,
            admin_enabled=True,
            totp_enabled=True,
            apikey_enabled=True,
            magiclink_enabled=True,
            smtp_host="mail.example.com",
            available_roles=["docs-reader", "docs-lead"],
            admin_delegates={"docs-lead": {"roles": ["docs-reader"], "apps": ["docs"], "can": ["disable", "roles"]}},
            forward_apps={APP: {"name": "Docs", "home": "/", "app_passwords": True}},
            apps={
                "docs": {
                    "name": "Documents",
                    "hosts": [APP],
                    "permissions": [{"name": "docs.read", "suggested_roles": ["docs-reader"]}],
                }
            },
        )
    )
    auth.set_mailer(lambda *a, **k: None)
    ada = int(auth.create_user("ada", password=PW, is_admin=True))
    lead = int(auth.create_user("lead", password=PW, roles=["docs-lead"]))
    olga = int(auth.create_user("olga", password=PW))
    auth.store._exec("UPDATE users SET is_owner=1 WHERE id=?", (olga,))
    auth.create_user("svc-bot", is_service=True)
    auth.grant_permission("docs-reader", "docs.read", app="docs", by="test")
    # A role no configuration and no catalog knows, with an assignment written past the checks: it grants nothing (B-19).
    assert auth.store.grant_role_permission("ghost", "docs", "docs.read", by=None) == "ok"
    auth.create_user("gus", roles=["ghost"])
    for i in range(extra):
        uid = int(auth.create_user(f"u{i:02d}", roles=["docs-reader"] if i % 2 else []))
        auth.start_session(uid, "password")
        key = auth.create_api_key(uid, name="ci")
        if i % 3 == 0:
            auth.revoke_api_key(key["id"], uid)
        if i % 4 == 0:
            auth.store.set_totp(uid, "JBSWY3DPEHPK3PXP", confirmed=True)
        if i % 5 == 0:
            auth.create_app_password(uid, "mail", hosts=[APP])
        if i % 7 == 0:
            auth.set_disabled(uid, True)
    expired = auth.create_api_key(olga, name="old")
    auth.store._exec("UPDATE api_key SET expires_at=1 WHERE id=?", (expired["id"],))
    return (
        auth,
        {"admin": {**auth.get_user(ada), "_via": "session"}, "delegate": {**auth.get_user(lead), "_via": "session"}},
        ada,
    )


def statements(auth, call) -> int:
    """How many SQL statements `call()` runs on this thread."""
    me, seen = threading.get_ident(), [0]

    def count(_sql):
        if threading.get_ident() == me:
            seen[0] += 1

    auth.store.db.set_trace_callback(count)
    try:
        call()
    finally:
        auth.store.db.set_trace_callback(None)
    return seen[0]


# ══ Q1: the number of statements does not grow with the accounts ════════════════════════════════════════════════
small, small_viewers, _ = make(3)
large, large_viewers, _ = make(40)
for who in ("admin", "delegate"):
    a = statements(small, lambda who=who: small.admin_overview(small_viewers[who], APP))
    b = statements(large, lambda who=who: large.admin_overview(large_viewers[who], APP))
    n_small = len(small.admin_overview(small_viewers[who], APP)["accounts"])
    n_large = len(large.admin_overview(large_viewers[who], APP)["accounts"])
    assert n_large > n_small + 15, (who, n_small, n_large)
    assert a == b, (
        f"{who}: {a} statements for {n_small} accounts, {b} for {n_large} — the count grows with the accounts"
    )
    assert b <= CAP, f"{who}: {b} statements, at most {CAP}"
    ok(f"Q1 {who}: {a} statements for {n_small} accounts and {b} for {n_large} (at most {CAP})")
# Self-probe: the counter sees statements that grow with the accounts.
ids = [int(r["id"]) for r in large.store.list_users()]
grows = statements(large, lambda: [large.store.has_confirmed_totp(u) for u in ids])
assert grows >= len(ids), grows
ok(f"Q1 self-probe: one question per account counts {grows} statements for {len(ids)} accounts")

# ══ Q2: read in batches = the rules for one account ═════════════════════════════════════════════════════════════
seen = {"href": 0, "none": 0, "totp": 0, "permission": 0}
for who, viewer in large_viewers.items():
    data = large.admin_overview(viewer, APP)
    me, scopes = _admin_actions.area_actor(large, viewer, "docs")
    for acc in data["accounts"]:
        uid = int(acc["id"])
        row = large.store.get_user(uid)
        for name in _admin_actions.NAMES:
            account = _admin_actions.account_for(large, me, scopes, name, uid)
            single = account is not None and _admin_actions.offered(large, me, scopes, name, account)
            assert bool(acc["actions"][name]) == single, (who, acc["username"], name, acc["actions"][name], single)
            seen["href" if single else "none"] += 1
        assert acc["permissions"] == large.permissions_of(row, app="docs"), (who, acc["username"], acc["permissions"])
        assert acc["totp"] == large.store.has_confirmed_totp(uid), (who, acc["username"])
        seen["totp"] += bool(acc["totp"])
        seen["permission"] += bool(acc["permissions"])
assert all(seen.values()), seen
ok(f"Q2 every account's actions, permissions and TOTP equal the rules for one account ({seen})")

# ══ Q3: paging ══════════════════════════════════════════════════════════════════════════════════════════════════
admin = large_viewers["admin"]
everyone = [a["username"] for a in large.admin_overview(admin, APP)["accounts"]]
assert everyone == sorted(everyone) and len(everyone) > 9, everyone
assert large.admin_overview(admin, APP)["links"]["next"] is None
app = FastAPI()
app.include_router(large.router())
client = TestClient(app, base_url=BASE, follow_redirects=False)
client.cookies.set(large.session_cookie_name, large.start_session(int(admin["id"]), "password")[0])
walked, address, pages = [], "/.tinysesam/admin/accounts.json?limit=3", 0
while address:
    r = client.get(address, headers={"X-Forwarded-Host": APP})
    assert r.status_code == 200, (address, r.status_code, r.text[:200])
    body = r.json()
    assert len(body["accounts"]) <= 3, body
    walked += [a["username"] for a in body["accounts"]]
    address, pages = body["links"]["next"], pages + 1
    assert address is None or address.startswith("/.tinysesam/admin/accounts.json?limit=3&after="), address
assert walked == everyone, (walked, everyone)
ok(
    f"Q3 `?limit=3` and `links.next`: {pages} pages lead through all {len(walked)} accounts once, in order; "
    "the last page names no next one"
)
assert (
    large.admin_overview(admin, APP, limit=3, after=everyone[2])
    == client.get(
        f"/.tinysesam/admin/accounts.json?limit=3&after={everyone[2]}", headers={"X-Forwarded-Host": APP}
    ).json()
)
for raw, want in (
    (None, 100),
    ("", 100),
    ("x", 100),
    ("0", 1),
    ("-5", 1),
    ("7", 7),
    ("500", 500),
    ("100000", 500),
    (3, 3),
):
    assert _admin_actions.page_limit(raw) == want, (raw, _admin_actions.page_limit(raw), want)
assert len(large.admin_overview(admin, APP, limit=0)["accounts"]) == 1
ok("Q3 `limit` clamped to 1..500 (default 100, anything that is no number too); the library gives the route's page")
print("OK test_admin_overview_queries")
