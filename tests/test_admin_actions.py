"""T-147, surface "headless": administration actions on action pages — scope `admin`, class `each`.

An application links a person who administers accounts to `/auth/act/<admin action>?target=<account id>&app=<id>&
return=<url>&state=<s>`. Checked here:

  A. The register: eight admin actions, none in `account.json`'s `actions`; without the panel (`admin_enabled=False`)
     the pages and their POST route do not exist.
  B. Signed out: the sign-in page first, back to the same address. Neither administrator nor delegate, an unknown or
     an owner's account (for a non-owner): the same "not offered" page, no form, the way back says `unavailable`.
  C. The page: the account by name (bidi-isolated), what happens, the confirmation fields, never framed; a GET changes
     nothing.
  D. Class `each`: a fresh confirmation window is not enough — no secret, a wrong one: nothing happens, the attempt is
     audited; a ticket is used once, bound to the person and the action; a token in the request and a missing CSRF
     token are refused.
  E. Every action does what the panel does — lock, unlock, roles (unoffered roles kept), TOTP reset, revoke a key, a
     program and an app password, end one session by its handle, issue a sign-in link shown once — with the audit
     line `admin_action`, and the way back carries `done` with `state`.
  F. Rights at the moment of the POST: an administrator who lost the flag between page and POST changes nothing.
  G. A delegate: lock and roles on an account in scope; not an admin-only action, not an account out of scope.
  H. A passkey confirms one action (T-156): the WebAuthn challenge is SHA-256(prefix ‖ nonce ‖ ticket ‖ person ‖ action
     ‖ account); the answer for one ticket confirms no other, not twice, not by another person; a token is refused.
  I. A fresh provider sign-in confirms one action (T-156) for an account without a local secret: the page's button
     asks with `max_age=0` and `prompt=login`, bound to the ticket; a stale or missing `auth_time` confirms nothing and
     the page says so (same ticket); the grant counts for this ticket, this person, once, and not when older than the
     ticket; another person's session cannot bind a round to the ticket.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sys
import tempfile
import time
from urllib.parse import parse_qs, urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pyotp  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import TinySesam, TinySesamConfig  # noqa: E402
from tinysesam import _actions  # noqa: E402

BASE = "https://auth.example.com"
APP_HOST = "docs.example.com"
PW = "a long probe password 4711"
ADMIN = (
    "admin_totp_reset",
    "admin_lock",
    "admin_unlock",
    "admin_roles",
    "admin_key_revoke",
    "admin_program_revoke",
    "admin_session_end",
    "admin_signin_link",
)


def ok(name):
    print(f"  ✓ {name}")


def make(**kw):
    cfg = dict(
        db_path=os.path.join(tempfile.mkdtemp(), "adm.db"),
        passkey_enabled=False,
        cookie_secure=False,
        lang="en",
        base_url=BASE,
        trusted_redirect_hosts=[APP_HOST],
        forward_auth_enabled=True,
        totp_enabled=True,
        apikey_enabled=True,
        admin_enabled=True,
        magiclink_enabled=True,
        smtp_host="mail.example.com",
        available_roles=["docs-reader", "docs-editor", "team-lead"],
        oauth_enabled=True,
        oauth_resources=[f"https://{APP_HOST}/mcp"],
        forward_apps={APP_HOST: {"name": "Docs", "home": "/start", "app_passwords": True}},
        apps={"docs": {"name": "Documents", "hosts": [APP_HOST]}},
    )
    cfg.update(kw)
    auth = TinySesam(TinySesamConfig(**cfg))
    app = FastAPI()
    app.include_router(auth.router())
    return auth, app


def session(auth, app, uid, *, age=0):
    """A full browser session; with age=0 its confirmation is FRESH (the window is open — class `each` must ask
    anyway), with an age beyond `stepup_max_age_sec` it is stale (the action's own confirmation must suffice)."""
    c = TestClient(app, base_url=BASE, follow_redirects=False)
    tok = auth.store.create_session(uid, 86400, True, "password", factors=["password"])
    if age:
        then = int(time.time()) - age
        auth.store._exec(
            "UPDATE session SET mfa_at=?, created_at=? WHERE token_hash=?", (then, then, auth.store.session_hash(tok))
        )
    c.cookies.set(auth.session_cookie_name, tok)
    return c


def open_page(c, name, uid, **extra):
    q = {"target": uid, "app": "docs", "return": f"https://{APP_HOST}/admin", "state": "st-1", **extra}
    r = c.get(f"/auth/act/{name}", params=q)
    m = re.search(rf"action='(/auth/act/{name}/[^']+)'", r.text)
    return r, (m.group(1) if m else None)


def confirm(auth, c, form_action, **data):
    return c.post(form_action, data={"_csrf": c.cookies.get(auth.csrf_cookie_name), **data})


def back(html):
    m = re.search(r"id=ts_back class=btn2 href='([^']*)' data-state='(\w+)'", html)
    return m.group(1).replace("&amp;", "&"), m.group(2)


def audits(auth, event):
    return [a for a in auth.store.recent_audit(500) if a["event"] == event]


auth, app = make()
ada = auth.create_user("ada", password=PW)
auth.store.set_admin(ada, True)
bert = auth.create_user("bert", password=PW, display_name="Bert \u202eEvil")
carl = auth.create_user("carl", password=PW)
own = auth.create_user("olga", password=PW)
auth.store.set_admin(own, True)
auth.set_owner(own, True)
c = session(auth, app, ada)

# ── A ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
names = tuple(n for n, a in _actions.ACTIONS.items() if a.scope == "admin")
assert names == ADMIN, names
assert all(_actions.ACTIONS[n].cls == "each" and _actions.ACTIONS[n].target == "account" for n in ADMIN)
view = c.get("/auth/account.json").json()
assert not set(view["actions"]) & set(ADMIN), view["actions"]
off, off_app = make(admin_enabled=False)
oa = off.create_user("ada", password=PW)
off.store.set_admin(oa, True)
oc = session(off, off_app, oa)
assert oc.get(f"/auth/act/admin_lock?target={oa}").status_code == 404
assert oc.post("/auth/act/admin_lock/x", data={}).status_code in (404, 405)
ok("register: eight admin actions of class `each`, none in account.json; without the panel no page, no POST route")

# ── B ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
anon = TestClient(app, base_url=BASE, follow_redirects=False)
r = anon.get(f"/auth/act/admin_lock?target={bert}&app=docs")
assert r.status_code == 303 and "/auth/login?next=" in r.headers["location"], r.headers.get("location")
assert parse_qs(urlsplit(r.headers["location"]).query)["next"][0] == f"/auth/act/admin_lock?target={bert}&app=docs"
plain = session(auth, app, carl)
for who, uid in ((plain, bert), (c, 99999), (c, "x"), (c, own), (c, ada)):
    r, form = open_page(who, "admin_lock", uid)
    assert r.status_code == 200 and form is None and "This is not offered here." in r.text, r.text[-800:]
    assert back(r.text)[1] == "unavailable" and "id=act_target" not in r.text
r, form = open_page(c, "admin_unlock", bert)
assert form is None and back(r.text)[1] == "unavailable", "unlocking an account that is not locked is not offered"
ok("signed out → sign-in and back; no rights, unknown or owner account, nothing to do → the same 'not offered' page")

# ── C ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
r, form = open_page(c, "admin_lock", bert)
assert r.status_code == 200 and form, r.text[-800:]
assert "<bdi>Bert \u202eEvil (bert)</bdi>" in r.text.replace("&#x202e;", "\u202e"), "the account, bidi-isolated"
assert "Locks the account" in r.text and "name=password type=password" in r.text
assert "frame-ancestors 'none'" in r.headers["content-security-policy"] and r.headers["x-frame-options"] == "DENY"
assert "Documents" in r.text, "in the application's frame"
assert not auth.store.get_user(bert)["disabled"], "a GET changes nothing"
ok(
    "page: the account bidi-isolated, what happens, the confirmation fields, the frame, never framed; GET changes nothing"
)

# ── D ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
before = len(audits(auth, "admin_action_denied"))
r = confirm(auth, c, form)  # fresh window, but no secret
assert r.status_code == 400 and not auth.store.get_user(bert)["disabled"], r.status_code
r, form = open_page(c, "admin_lock", bert)
r = confirm(auth, c, form, password="wrong password 1234")
assert r.status_code == 401 and not auth.store.get_user(bert)["disabled"]
assert len(audits(auth, "admin_action_denied")) == before + 2
r = confirm(auth, c, form, password=PW)  # the same ticket again: used
assert r.status_code == 409 and "already used" in r.text and not auth.store.get_user(bert)["disabled"]
_, form = open_page(c, "admin_lock", bert)
other = form.replace("/admin_lock/", "/admin_roles/")
assert confirm(auth, c, other, password=PW).status_code == 409, "a ticket of another action"
assert auth.user_roles(auth.store.get_user(bert)) == [], "the other action did nothing"
_, form = open_page(c, "admin_lock", bert)
olga = session(auth, app, own)
open_page(olga, "admin_lock", carl)  # her own CSRF cookie
assert confirm(auth, olga, form, password=PW).status_code == 409, "a ticket of another person"
_, form = open_page(c, "admin_lock", bert)
r = c.post(form, data={"password": PW})
assert r.status_code == 403 and not auth.store.get_user(bert)["disabled"], "CSRF"
_, form = open_page(c, "admin_lock", bert)
r = c.post(
    form,
    data={"_csrf": c.cookies.get(auth.csrf_cookie_name), "password": PW},
    headers={"Authorization": "Bearer tsk_x"},
)
assert r.status_code == 403 and not auth.store.get_user(bert)["disabled"], "a token in the request"
ok("class each: no or a wrong secret changes nothing (audited); ticket once, per action and person; CSRF; no token")

# ── E ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
done_before = len(audits(auth, "admin_action"))


def run(name, uid, check, client=None, **data):
    client = client or c
    r, form = open_page(client, name, uid)
    assert form, f"{name}: no form — {r.text[-600:]}"
    r = confirm(auth, client, form, password=PW, **data)
    assert r.status_code == 200, f"{name}: {r.status_code} {r.text[-600:]}"
    href, st = back(r.text)
    assert st == "done" and parse_qs(urlsplit(href).query) == {
        "ts_action": [name],
        "ts_result": ["done"],
        "state": ["st-1"],
    }, href
    assert check(), f"{name}: no effect"
    return r


run("admin_lock", bert, lambda: auth.store.get_user(bert)["disabled"] == 2)
run("admin_unlock", bert, lambda: not auth.store.get_user(bert)["disabled"])
auth.set_roles(bert, ["docs-reader", "legacy-role"])
run(
    "admin_roles",
    bert,
    lambda: sorted(auth.user_roles(auth.store.get_user(bert))) == ["docs-editor", "legacy-role"],
    roles=["docs-editor"],
)
auth.store.set_totp(bert, pyotp.random_base32(), confirmed=True)
# A stale window (an hour old): the action's own confirmation is enough, `reset_totp` asks for no window.
run("admin_totp_reset", bert, lambda: not auth.store.has_confirmed_totp(bert), client=session(auth, app, ada, age=3600))
_, form = open_page(c, "admin_totp_reset", bert)
assert form is None, "no authenticator app left: not offered"
key = auth.create_api_key(bert, "probe")
foreign = auth.create_api_key(carl, "carl's")
_, form = open_page(c, "admin_key_revoke", bert)
r = confirm(auth, c, form, password=PW, item=f"key:{foreign['id']}")
assert r.status_code == 409 and not any(k["revoked"] for k in auth.list_api_keys(carl)), "another account's key"
run("admin_key_revoke", bert, lambda: all(k["revoked"] for k in auth.list_api_keys(bert)), item=f"key:{key['id']}")
now = int(time.time())
auth.store.oauth_add_client("probe-cli", "Probe CLI", ["http://127.0.0.1/cb"], now, "192.0.2.1")
grant = auth.store.oauth_create_grant(
    "probe-code",
    "probe-cli",
    bert,
    f"https://{APP_HOST}/mcp",
    "mcp",
    now,
    "192.0.2.1",
    now + 3600,
    [("probe-token-hash", "refresh", "mcp", now + 3600)],
)
run("admin_program_revoke", bert, lambda: auth.store.oauth_grant(grant)["revoked_at"], item=f"grant:{grant}")
pw = auth.create_app_password(bert, "phone", hosts=[APP_HOST])
run("admin_program_revoke", bert, lambda: auth.list_app_passwords(bert)[0]["revoked"], item=f"app_password:{pw['id']}")
auth.store.create_session(bert, 86400, True, "password", factors=["password"])
handle = auth.store.list_sessions(bert)[0]["public_handle"]
r, form = open_page(c, "admin_session_end", bert)
assert f"value='session:{handle}'" in r.text and "token_hash" not in r.text
run("admin_session_end", bert, lambda: not auth.store.list_sessions(bert), item=f"session:{handle}")
r = run("admin_signin_link", bert, lambda: audits(auth, "signin_link_issue"))
link = re.search(r"id=act_link>([^<]+)<", r.text).group(1)
assert link.startswith(f"{BASE}/auth/magic/") and link not in back(r.text)[0], "shown once, never in the way back"
assert len(audits(auth, "admin_action")) == done_before + 9
line = audits(auth, "admin_action")[0]
assert line["username"] == "ada", dict(line)
assert (
    "act=admin_signin_link" in line["detail"]
    and "amr=password" in line["detail"]
    and f"app={APP_HOST}" in line["detail"]
)
_, form = open_page(c, "admin_key_revoke", bert)
assert form is None, "no active key left: not offered"
ok(
    "every action: lock, unlock, roles (others kept), TOTP reset, key, program, app password, one session by handle, "
    "a sign-in link shown once; audited, the way back says done with state"
)

# ── F ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
_, form = open_page(c, "admin_lock", bert)
auth.store.set_admin(ada, False)
r = confirm(auth, c, form, password=PW)
assert r.status_code == 403 and not auth.store.get_user(bert)["disabled"], r.status_code
auth.store.set_admin(ada, True)
ok("rights at the moment of the POST: the flag gone between page and POST → nothing changes")

# ── G ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
dauth, dapp = make(
    available_roles=["docs-reader", "docs-editor", "team-lead", "helpdesk", "guest"],
    admin_delegates={
        "team-lead": {"roles": ["docs-reader", "docs-editor"], "can": ["disable", "roles"]},
        "helpdesk": {"roles": ["guest"], "can": ["disable"]},
    },
)
lead = dauth.create_user("lead", password=PW, roles=["team-lead", "helpdesk"])
member = dauth.create_user("mia", password=PW, roles=["docs-reader"])
outsider = dauth.create_user("otto", password=PW, roles=["other"])
dauth.store.set_totp(member, pyotp.random_base32(), confirmed=True)
dc = session(dauth, dapp, lead)
r, form = open_page(dc, "admin_lock", member)
assert form, r.text[-600:]
assert confirm(dauth, dc, form, password=PW).status_code == 200 and dauth.store.get_user(member)["disabled"]
dauth.set_disabled(member, False)
r, form = open_page(dc, "admin_roles", member)
assert "value='docs-editor'" in r.text and "value='team-lead'" not in r.text, "only the roles in scope"
assert "value='guest'" not in r.text, "not the roles of a delegate role that may not set roles or does not hold mia"
assert confirm(dauth, dc, form, password=PW, roles=["docs-editor", "team-lead"]).status_code == 200
assert dauth.user_roles(dauth.store.get_user(member)) == ["docs-editor"], "a role out of scope is dropped"
# An administrator who is also a team lead loses the flag between page and POST: now a delegate, and an admin-only
# action is no longer theirs — the rights at the POST decide, not those of the page.
adam = dauth.create_user("adam", password=PW, roles=["team-lead"])
dauth.store.set_admin(adam, True)
ac = session(dauth, dapp, adam)
mkey = dauth.create_api_key(member, "probe")
_, form = open_page(ac, "admin_key_revoke", member)
dauth.store.set_admin(adam, False)
r = confirm(dauth, ac, form, password=PW, item=f"key:{mkey['id']}")
assert r.status_code == 409 and not any(k["revoked"] for k in dauth.list_api_keys(member)), r.status_code
for name, uid in (("admin_totp_reset", member), ("admin_lock", outsider)):
    r, form = open_page(dc, name, uid)
    assert form is None and back(r.text)[1] == "unavailable", name
ok(
    "delegate: lock and roles in scope (only the scope's roles); an admin-only action or an account out of scope: not offered"
)

# ── H ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
import importlib.util  # noqa: E402


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def ticket_of(form_action: str) -> str:
    return form_action.rsplit("/", 1)[1]


if all(importlib.util.find_spec(m) is not None for m in ("webauthn", "cbor2")):
    import cbor2
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    pauth, papp = make(passkey_enabled=True, rp_id="auth.example.com", rp_name="Probe", origin=BASE)
    pia = pauth.create_user("pia", password=PW)
    pauth.store.set_admin(pia, True)
    pal = pauth.create_user("pal", password=PW)
    pauth.store.set_admin(pal, True)
    vic = pauth.create_user("vic", password=PW)
    pkey = ec.generate_private_key(ec.SECP256R1())
    nums = pkey.public_key().public_numbers()
    cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")})
    cred_id = os.urandom(32)
    pauth.store.add_webauthn(pia, b64u(cred_id), b64u(cose), 0, ["internal"], "probe")
    counter = [0]

    def assertion(options: dict) -> str:
        counter[0] += 1
        data = hashlib.sha256(b"auth.example.com").digest() + bytes([0x01 | 0x04]) + counter[0].to_bytes(4, "big")
        client = json.dumps(
            {"type": "webauthn.get", "challenge": options["challenge"], "origin": BASE, "crossOrigin": False}
        ).encode()
        sig = pkey.sign(data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return json.dumps(
            {
                "id": b64u(cred_id),
                "rawId": b64u(cred_id),
                "type": "public-key",
                "response": {
                    "clientDataJSON": b64u(client),
                    "authenticatorData": b64u(data),
                    "signature": b64u(sig),
                    "userHandle": None,
                },
            }
        )

    def begin(client, form_action, **headers):
        return client.post(
            form_action + "/passkey",
            headers={"X-CSRF-Token": client.cookies.get(pauth.csrf_cookie_name) or "", **headers},
        )

    pc = session(pauth, papp, pia)
    r, form = open_page(pc, "admin_lock", vic)
    assert "id=act_passkey" in r.text and "id=act_wa" in r.text, "no passkey on the page"
    opts = begin(pc, form).json()
    ticket = ticket_of(form)
    nonce = unb64u(
        json.loads(pauth.store._one("SELECT data FROM flow WHERE key=?", ("actpk:" + ticket,))["data"])["nonce"]
    )
    want = hashlib.sha256(b"tinysesam-admin-action:" + nonce + ticket.encode() + f"{pia}|admin_lock|{vic}".encode())
    assert unb64u(opts["challenge"]) == want.digest(), "the challenge is not bound to ticket, person, action, account"
    assert [x["id"] for x in opts["allowCredentials"]] == [b64u(cred_id)]
    # Another action's page: its own ticket, its own challenge — the gesture for the lock confirms no roles change.
    _, other_form = open_page(pc, "admin_roles", vic)
    other = begin(pc, other_form).json()
    assert other["challenge"] != opts["challenge"], "two tickets share a challenge"
    r = confirm(pauth, pc, other_form, webauthn=assertion(opts), roles=["docs-editor"])
    assert r.status_code == 401 and pauth.user_roles(pauth.store.get_user(vic)) == [], "a gesture of another action"
    # Another person: pal cannot ask for options of pia's ticket, nor confirm with it.
    palc = session(pauth, papp, pal)
    open_page(palc, "admin_lock", vic)  # her own CSRF cookie
    assert begin(palc, form).status_code == 409, "options for another person's ticket"
    assert begin(pc, form, Authorization="Bearer tsk_x").status_code == 403, "a token in the request"
    answer = assertion(opts)
    r = confirm(pauth, palc, form, webauthn=answer)
    assert r.status_code == 409 and not pauth.store.get_user(vic)["disabled"], "another person used the ticket"
    # A challenge kept for another person under pia's ticket (never made by the routes) does not count either.
    r, form = open_page(pc, "admin_lock", vic)
    ticket, nonce = ticket_of(form), os.urandom(32)
    pauth.store.put_flow("actpk:" + ticket, {"nonce": b64u(nonce), "user_id": pal}, ttl=300)
    bound_ = hashlib.sha256(b"tinysesam-admin-action:" + nonce + ticket.encode() + f"{pia}|admin_lock|{vic}".encode())
    r = confirm(pauth, pc, form, webauthn=assertion({"challenge": b64u(bound_.digest())}))
    assert r.status_code == 401 and not pauth.store.get_user(vic)["disabled"], "a challenge kept for another person"
    # pal's POST consumed nothing of pia's: a new page and a new begin confirm.
    r, form = open_page(pc, "admin_lock", vic)
    opts = begin(pc, form).json()
    answer = assertion(opts)
    r = confirm(pauth, pc, form, webauthn=answer)
    assert r.status_code == 200 and pauth.store.get_user(vic)["disabled"] == 2, (r.status_code, r.text[-500:])
    assert "amr=passkey" in audits(pauth, "admin_action")[0]["detail"]
    # Once: the same ticket again (a new gesture) and the same answer on a new ticket do nothing.
    assert confirm(pauth, pc, form, webauthn=assertion(opts)).status_code == 409
    _, form = open_page(pc, "admin_unlock", vic)
    assert confirm(pauth, pc, form, webauthn=answer).status_code == 401 and pauth.store.get_user(vic)["disabled"]
    ok(
        "passkey: the challenge bound to ticket, person, action and account; a gesture for one action confirms no "
        "other, not for another person, not twice; a token is refused"
    )
else:
    print("  - H skipped: extra [passkey] or cbor2 missing (a skip is not a green — check.sh installs it)")

# ── I ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
if all(importlib.util.find_spec(m) is not None for m in ("joserfc", "httpx")):
    from html import unescape

    from tinysesam.oidc import OIDCClient

    IDP = "https://idp.example.com"

    class _Claims(dict):
        def validate(self, *a, **k):
            pass

    oauth_, oapp = make(oidc_enabled=True, oidc_issuer=IDP, oidc_client_id="probe", oidc_client_secret="secret")
    oauth_.oidc._meta = {
        "issuer": IDP,
        "authorization_endpoint": IDP + "/authorize",
        "token_endpoint": IDP + "/token",
        "userinfo_endpoint": IDP + "/userinfo",
        "jwks_uri": IDP + "/jwks",
    }
    oauth_.oidc.userinfo = lambda at, expected_sub="": OIDCClient.check_userinfo({}, expected_sub)
    oc_ = TestClient(oapp, base_url=BASE, follow_redirects=False)

    def round_(client, href, auth_time):
        """One round through the provider from `href` (an address of the page): (provider query, callback answer)."""
        claims = {"sub": "fed-1", "preferred_username": "fiona", "name": "Fiona"}
        if auth_time is not None:
            claims["auth_time"] = auth_time
        oauth_.oidc.exchange = lambda code, redirect_uri, nonce, t=None, **_: (
            _Claims({**claims, "nonce": nonce}),
            {"access_token": "at"},
        )
        start = client.get(href)
        assert start.status_code == 303, (start.status_code, start.text[:300])
        query = parse_qs(urlsplit(start.headers["location"]).query)
        return query, client.get(f"/auth/oidc/callback?code=x&state={query['state'][0]}")

    round_(oc_, "/auth/oidc/start?next=/", int(time.time()))
    fiona = oauth_.store.get_session(oc_.cookies.get(oauth_.session_cookie_name))["user_id"]
    oauth_.store.set_admin(fiona, True)
    assert oauth_.stepup_options(oauth_.get_user(fiona)) == [], "fiona has a local secret"
    vera = oauth_.create_user("vera", password=PW)

    def provider_link(html):
        m = re.search(r"id=act_oidc href='([^']+)'", html)
        return unescape(m.group(1)) if m else None

    r, form = open_page(oc_, "admin_lock", vera)
    ticket = ticket_of(form)
    href = provider_link(r.text)
    assert href and f"act={ticket}" in href and "name=password" not in r.text, r.text[-800:]
    query, cb = round_(oc_, href, int(time.time()) - 3600)
    assert query.get("max_age") == ["0"] and query.get("prompt") == ["login"], query
    assert cb.status_code == 303 and cb.headers["location"].endswith("&stepup=stale"), cb.headers.get("location")
    back_page = oc_.get(cb.headers["location"])
    assert "did not ask for your sign-in again" in back_page.text and f"/admin_lock/{ticket}'" in back_page.text, (
        "back on the page without the stale notice or with another ticket"
    )
    assert confirm(oauth_, oc_, form, method="oidc").status_code == 401, "the stale round confirmed"
    assert not oauth_.store.get_user(vera)["disabled"]
    r, form = open_page(oc_, "admin_lock", vera)
    round_(oc_, provider_link(r.text), None)
    assert confirm(oauth_, oc_, form, method="oidc").status_code == 401, "an answer without auth_time confirmed"
    # The way back reuses a ticket only for its own action and account: another page gets a ticket of its own.
    r, form = open_page(oc_, "admin_lock", vera)
    ticket = ticket_of(form)
    assert f"/admin_lock/{ticket}'" in open_page(oc_, "admin_lock", vera, ticket=ticket)[0].text
    other_page = open_page(oc_, "admin_roles", vera, ticket=ticket)
    assert other_page[1] and ticket not in other_page[0].text, "a ticket of another action"
    other_page = open_page(oc_, "admin_lock", oauth_.create_user("lena2", password=PW), ticket=ticket)
    assert other_page[1] and ticket not in other_page[0].text, "a ticket of another account"
    # Another person's session cannot bind a round to fiona's ticket.
    r, form = open_page(oc_, "admin_lock", vera)
    ticket = ticket_of(form)
    lena = oauth_.create_user("lena", password=PW)
    oauth_.store.set_admin(lena, True)
    lc = session(oauth_, oapp, lena)
    start = lc.get(f"/auth/oidc/start?act={ticket}&next=/")
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    assert oauth_.store.peek_flow("oidc:" + state)["act"] == "", "a round bound to another person's ticket"
    # A grant of another person, or one older than the ticket, does not count.
    born = oauth_.store.peek_flow("actadm:" + ticket)["at"]
    oauth_.store.put_flow("actoidc:" + ticket, {"user_id": lena, "auth_time": born}, ttl=300)
    assert confirm(oauth_, oc_, form, method="oidc").status_code == 401, "a grant of another person"
    r, form = open_page(oc_, "admin_lock", vera)
    ticket = ticket_of(form)
    born = oauth_.store.peek_flow("actadm:" + ticket)["at"]
    oauth_.store.put_flow("actoidc:" + ticket, {"user_id": fiona, "auth_time": born - 3600}, ttl=300)
    assert confirm(oauth_, oc_, form, method="oidc").status_code == 401, "a sign-in older than the ticket"
    assert not oauth_.store.get_user(vera)["disabled"]
    # A fresh round confirms THIS ticket: not the page of another action.
    r, form = open_page(oc_, "admin_lock", vera)
    ticket = ticket_of(form)
    _, cb = round_(oc_, provider_link(r.text), int(time.time()))
    page = oc_.get(cb.headers["location"])
    assert cb.status_code == 303 and "id=act_oidc_ok" in page.text and f"/admin_lock/{ticket}'" in page.text
    _, roles_form = open_page(oc_, "admin_roles", vera)
    assert confirm(oauth_, oc_, roles_form, method="oidc", roles=["docs-editor"]).status_code == 401
    r = confirm(oauth_, oc_, form, method="oidc")
    assert r.status_code == 200 and oauth_.store.get_user(vera)["disabled"] == 2, (r.status_code, r.text[-500:])
    assert "amr=oidc" in audits(oauth_, "admin_action")[0]["detail"]
    assert confirm(oauth_, oc_, form, method="oidc").status_code == 409, "the ticket twice"
    _, form = open_page(oc_, "admin_unlock", vera)
    assert confirm(oauth_, oc_, form, method="oidc").status_code == 401, "one provider sign-in confirmed two actions"
    ok(
        "provider: max_age=0 + prompt=login bound to the ticket; stale or missing auth_time → nothing, the page says so "
        "with the same ticket; another person's grant or session, a sign-in older than the ticket, another action, a "
        "second use → nothing; a fresh one confirms THIS action once"
    )
else:
    print("  - I skipped: extra [oidc] missing (a skip is not a green — check.sh installs it)")

print("OK test_admin_actions")
