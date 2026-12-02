"""T-209: "trust this browser" — the TOTP step skipped for `mfa_remember_days` after a correct first factor.

  A. Off by default: no box on the TOTP page, no route, no cookie; the box ticked anyway trusts nothing.
  B. Granted: the TOTP page at sign-in offers the box; ticked with a correct code, the browser gets a random token in
     an HttpOnly, SameSite=Lax cookie for the days (`__Host-` over HTTPS), the database only its peppered digest — not
     the token, not a plain SHA-256 of it. Never at a step-up of a full session.
  C. Used: the next sign-in with the password lands signed in without the code — audit `trusted_browser_used`, the
     security-log line `second factor skipped` (INFO, not the fail2ban word) — but not fresh: new access asks the reauth
     page. A wrong password with the cookie is a failed sign-in as always (401, counted). Without the cookie, with a
     changed one, with another account's, or after the expiry the code is asked.
  D. Every end of trust: password change, PIN change and removal, TOTP reset and removal, "sign out everywhere", a lock,
     the account's deletion, revoking one browser and all on the account page, revoking all in the panel.
  E. Administration levels: an administrator, the owner and an area administrator are not offered the box and do not
     skip; with `mfa_remember_admins=True` they do.
  F. Configuration: bounds 0..365, a warning without TOTP; the account page lists the browsers (this one marked).
  G. Schema 29 → 30: a database of the state before (made by this version, the table dropped, stamped back) opens and
     trusts.
"""
from __future__ import annotations

import hashlib
import io
import logging
import os
import sqlite3
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pyotp  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import TinySesam, TinySesamConfig, security  # noqa: E402
from tinysesam import config_check  # noqa: E402

BASE = "https://auth.example.com"
PW = "a long probe password 4711"
UA = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"


def ok(name):
    print(f"  ✓ {name}")


def make(**kw):
    cfg = dict(db_path=os.path.join(tempfile.mkdtemp(), "tb.db"), passkey_enabled=False, cookie_secure=False,
               csrf_enabled=False, lang="en", base_url=BASE, totp_enabled=True, mfa_remember_days=30,
               pin_enabled=True, stepup_max_age_sec=900, apikey_enabled=True)
    cfg.update(kw)
    auth = TinySesam(TinySesamConfig(**cfg))
    auth.set_security("rate_limit_max", 1000)      # this suite signs in often from one address; the throttle is not its topic
    app = FastAPI()
    app.include_router(auth.router())
    return auth, app


def person(auth, name="tom", **kw):
    uid = auth.create_user(name, password=PW, **kw)
    secret = pyotp.random_base32()
    auth.store.set_totp(uid, secret, confirmed=True)
    return uid, secret


def code(auth, uid, secret):
    auth.store._exec("UPDATE totp_cred SET last_step=NULL WHERE user_id=?", (uid,))   # one code per step, every time
    return pyotp.TOTP(secret).now()


def browser(app):
    return TestClient(app, base_url=BASE, follow_redirects=False, headers={"User-Agent": UA})


def password(c, name="tom", pw=PW):
    return c.post("/auth/login", data={"username": name, "password": pw, "next": "/done"})


def sign_in(auth, c, uid, secret, *, trust=False, name="tom"):
    r = password(c, name)
    assert r.status_code == 303 and r.headers["location"].startswith("/auth/totp"), r.headers.get("location")
    r = c.post("/auth/totp", data={"code": code(auth, uid, secret), "next": "/done", **({"trust": "1"} if trust else {})})
    assert r.status_code == 303 and r.headers["location"] == "/done", (r.status_code, r.headers.get("location"))
    return r


def skips(auth, app, cookie, name="tom") -> bool:
    """A new browser that carries only `cookie`: does the password alone sign it in?"""
    c = browser(app)
    if cookie:
        c.cookies.set(auth._trust_cookie(), cookie)
    r = password(c, name)
    assert r.status_code == 303, r.status_code
    return r.headers["location"] == "/done"


def trusted_cookie(auth, app, uid, secret, name="tom"):
    c = browser(app)
    r = sign_in(auth, c, uid, secret, trust=True, name=name)
    raw = c.cookies.get(auth._trust_cookie())
    assert raw, r.headers.get("set-cookie")
    return raw, c


def rows(auth, uid):
    return auth.store._all("SELECT * FROM trusted_browser WHERE user_id=?", (uid,))


# ── A ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
off, off_app = make(mfa_remember_days=0)
ou, osec = person(off)
oc = browser(off_app)
password(oc)
assert "name=trust" not in oc.get("/auth/totp").text, "a box without the switch"
r = oc.post("/auth/totp", data={"code": code(off, ou, osec), "next": "/done", "trust": "1"})
assert r.status_code == 303 and not oc.cookies.get(off._trust_cookie()) and not rows(off, ou)
assert not [rt.path for rt in off_app.routes if "trusted" in getattr(rt, "path", "")]
assert off.store.db.execute("SELECT COUNT(*) FROM trusted_browser").fetchone()[0] == 0
ok("off by default: no box, no route; a ticked box trusts nothing")

# ── B ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
auth, app = make()
tom, sec = person(auth)
c = browser(app)
password(c)
page = c.get("/auth/totp").text
assert "name=trust value=1" in page and "30 days" in page, page[-1500:]
r = c.post("/auth/totp", data={"code": code(auth, tom, sec), "next": "/done", "trust": "1"})
assert r.status_code == 303 and r.headers["location"] == "/done"
set_cookie = [v for k, v in r.headers.multi_items() if k == "set-cookie" and v.startswith("tinysesam_trust=")]
assert len(set_cookie) == 1, r.headers
attrs = set_cookie[0].lower()
assert "httponly" in attrs and "samesite=lax" in attrs and "path=/" in attrs and f"max-age={30 * 86400}" in attrs, attrs
raw = c.cookies.get(auth._trust_cookie())
assert raw and len(raw) >= 43, "32 random bytes"
(row,) = rows(auth, tom)
dump = "\n".join(auth.store.db.iterdump())
assert raw not in dump and hashlib.sha256(raw.encode()).hexdigest() not in dump, "the token or a plain hash stored"
assert row["token_hash"] == auth.store.token_digest(raw, "trusted"), "not the peppered digest"
assert row["label"] == "Firefox · Linux" and row["expires_at"] - row["created_at"] == 30 * 86400
assert any(a["event"] == "trusted_browser_added" for a in auth.store.recent_audit(20))
assert "name=trust" not in c.get("/auth/totp").text, "a full session (step-up) is offered the box"
secure, _ = make(cookie_secure=True)
assert secure._trust_cookie() == "__Host-tinysesam_trust" and auth._trust_cookie() == "tinysesam_trust"
ok("granted at sign-in only: HttpOnly, SameSite=Lax, path /, 30 days, __Host- over HTTPS; the database keeps the "
   "peppered digest, never the token or its plain hash; label from the user agent")

# ── C ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
captured = io.StringIO()
handler = logging.StreamHandler(captured)
security.seclog.addHandler(handler)
level = security.seclog.level
security.seclog.setLevel(logging.INFO)
try:
    c2 = browser(app)
    c2.cookies.set(auth._trust_cookie(), raw)
    r = password(c2)
finally:
    security.seclog.removeHandler(handler)
    security.seclog.setLevel(level)
assert r.status_code == 303 and r.headers["location"] == "/done", r.headers.get("location")
line = [x for x in captured.getvalue().splitlines() if "second factor skipped" in x]
assert line and "user=tom" in line[0] and "method=trusted_browser" in line[0], captured.getvalue()
assert any(a["event"] == "trusted_browser_used" for a in auth.store.recent_audit(20))
s = auth.store.get_session(c2.cookies.get(auth.session_cookie_name))
assert s["mfa_ok"] and "trusted_browser" in s["factors_done"] and "totp" not in s["factors_done"]
assert c2.post("/auth/apikeys", json={"name": "x"}).status_code == 403, "a trusted sign-in counted as fresh"
assert rows(auth, tom)[0]["last_used"], "use not noted"
fails = auth.store._one("SELECT COUNT(*) AS n FROM login_attempt WHERE success=0")["n"]
c3 = browser(app)
c3.cookies.set(auth._trust_cookie(), raw)
assert password(c3, pw="wrong password 0000").status_code == 401
assert auth.store._one("SELECT COUNT(*) AS n FROM login_attempt WHERE success=0")["n"] == fails + 1, "not counted"
assert not skips(auth, app, None), "no cookie"
assert not skips(auth, app, raw[:-1] + ("A" if raw[-1] != "A" else "B")), "a changed cookie"
ann, ann_sec = person(auth, "ann")
assert not skips(auth, app, raw, "ann"), "another account's cookie"
assert skips(auth, app, raw), "the cookie stopped working"
auth.store._exec("UPDATE trusted_browser SET expires_at=? WHERE user_id=?", (int(time.time()) - 1, tom))
assert not skips(auth, app, raw), "expired"
ok("used: the password alone signs in (audit, INFO line 'second factor skipped'), not fresh for new access; a wrong "
   "password counts as always; no cookie, a changed one, another account's, an expired one → the code is asked")


# ── D ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
def ends(what, act):
    cookie, cl = trusted_cookie(auth, app, tom, sec)
    assert skips(auth, app, cookie), f"{what}: no trust to begin with"
    act(cl)
    assert not skips(auth, app, cookie) and not rows(auth, tom), f"{what}: the trust survived"
    ok(f"ends: {what}")


def change_own_password(cl):
    auth.set_password(tom, PW)


ends("password change (set_password)", change_own_password)
ends("PIN set", lambda cl: auth.set_pin(tom, "482913"))
ends("PIN removed", lambda cl: auth.disable_pin(tom))


def totp_reset(cl):
    auth.store.delete_totp(tom)
    auth.store.set_totp(tom, sec, confirmed=True)


ends("authenticator app reset or removed", totp_reset)


def everywhere(cl):
    cl.post("/auth/reauth", data={"password": PW})
    r = cl.post("/auth/sessions/revoke", json={"scope": "all"})
    assert r.status_code == 200, r.status_code


ends('"sign out everywhere"', everywhere)


def lock(cl):
    auth.set_disabled(tom, True)
    auth.set_disabled(tom, False)


ends("a lock by an administrator", lock)


def revoke_one(cl):
    other, _ = trusted_cookie(auth, app, tom, sec)
    tid = next(r["id"] for r in rows(auth, tom) if r["token_hash"] == auth.store.token_digest(other, "trusted"))
    mine = next(r["id"] for r in rows(auth, tom) if r["id"] != tid)
    r = cl.post("/auth/trusted-browsers/revoke", data={"id": str(mine)})
    assert r.status_code == 303 and r.headers["location"].endswith("/auth/account#trusted"), r.status_code
    assert skips(auth, app, other), "revoking one ended another"
    cl.post("/auth/trusted-browsers/revoke", data={"id": str(tid)})


ends("revoked one by one on the account page", revoke_one)
ends("revoked all on the account page", lambda cl: cl.post("/auth/trusted-browsers/revoke", data={"all": "1"}))
boss = auth.create_user("boss", password=PW, is_admin=True)


def panel(cl):
    pc = browser(app)
    tok = auth.store.create_session(boss, 3600, True, "password", factors=["password"])
    pc.cookies.set(auth.session_cookie_name, tok)
    assert pc.get(f"/auth/admin/api/users/{tom}/totp").json()["trusted"] == 1
    r = pc.post(f"/auth/admin/api/users/{tom}/trusted-browsers/revoke")
    assert r.status_code == 200 and r.json()["revoked"] == 1, (r.status_code, r.text)


ends("revoked all in the admin panel", panel)
trusted_cookie(auth, app, tom, sec)                 # a trust row of tom's for the next check
foreign = browser(app)
foreign.cookies.set(auth.session_cookie_name, auth.store.create_session(ann, 3600, True, "password",
                                                                       factors=["password", "totp"]))
tid = rows(auth, tom)[0]["id"]
assert foreign.post("/auth/trusted-browsers/revoke", data={"id": str(tid)}).status_code == 303
assert rows(auth, tom), "another account revoked tom's trust"
auth.delete_user(tom)
assert not auth.store._all("SELECT * FROM trusted_browser WHERE user_id=?", (tom,)), "deletion left trust"
ok("ends: the account's deletion; another account cannot revoke tom's browser")

# ── E ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
adm, adm_sec = person(auth, "ada", is_admin=True)
ca = browser(app)
password(ca, "ada")
assert "name=trust" not in ca.get("/auth/totp").text, "an administrator is offered the box"
ca.post("/auth/totp", data={"code": code(auth, adm, adm_sec), "next": "/done", "trust": "1"})
assert not rows(auth, adm), "an administrator was trusted"
dauth, dapp = make(available_roles=["docs-reader", "team-lead"],
                   admin_delegates={"team-lead": {"roles": ["docs-reader"], "can": ["disable"]}})
lead, lead_sec = person(dauth, "lead", roles=["team-lead"])
dc = browser(dapp)
password(dc, "lead")
assert "name=trust" not in dc.get("/auth/totp").text, "an area administrator is offered the box"
dc.post("/auth/totp", data={"code": code(dauth, lead, lead_sec), "next": "/done", "trust": "1"})
assert not rows(dauth, lead), "an area administrator was trusted"
# A row made while the account was no administrator does not count once it is one.
mia, mia_sec = person(dauth, "mia")
cookie_m, _ = trusted_cookie(dauth, dapp, mia, mia_sec, "mia")
assert skips(dauth, dapp, cookie_m, "mia")
dauth.set_roles(mia, ["team-lead"])
assert not skips(dauth, dapp, cookie_m, "mia"), "an administrator skipped with an older trust"
aauth, aapp = make(mfa_remember_admins=True)
own, own_sec = person(aauth, "olga", is_admin=True)
cookie_o, _ = trusted_cookie(aauth, aapp, own, own_sec, "olga")
assert skips(aauth, aapp, cookie_o, "olga"), "mfa_remember_admins=True did not trust an administrator"
ok("administration levels: administrator and area administrator not offered and never skipping (also with an older "
   "trust); mfa_remember_admins=True trusts them")

# ── F ───────────────────────────────────────────────────────────────────────────────────────────────────────────────


def check(**over):
    return config_check.check_config(TinySesamConfig(db_path=os.path.join(tempfile.mkdtemp(), "c.db"), **over))


assert any("mfa_remember_days" in e for e in check(mfa_remember_days=366)[0])
assert any("mfa_remember_days" in e for e in check(mfa_remember_days=-1)[0])
assert not any("mfa_remember_days" in e for e in check(mfa_remember_days=365)[0])
assert any("mfa_remember_days=30 without totp_enabled" in w for w in check(mfa_remember_days=30, totp_enabled=False)[1])
pauth, papp = make()
pu, psec = person(pauth, "pia")
cookie_p, pc = trusted_cookie(pauth, papp, pu, psec, "pia")
trusted_cookie(pauth, papp, pu, psec, "pia")
html = pc.get("/auth/account").text
assert "id=trusted" in html and html.count("name=id value=") == 2 and "this browser" in html and "id=tb_all" in html
assert "Firefox · Linux" in html
ok("configuration: 0..365, a warning without TOTP; the account page lists both browsers, this one marked, revoke all")

# ── G ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
path = os.path.join(tempfile.mkdtemp(), "old.db")
TinySesam(TinySesamConfig(db_path=path, lang="en")).store.db.close()
raw_db = sqlite3.connect(path)
raw_db.execute("DROP TABLE trusted_browser")
raw_db.execute("PRAGMA user_version = 29")
raw_db.commit()
raw_db.close()
gauth, gapp = make(db_path=path)
assert int(gauth.store.db.execute("PRAGMA user_version").fetchone()[0]) == 30
gu, gsec = person(gauth, "gil")
cookie_g, _ = trusted_cookie(gauth, gapp, gu, gsec, "gil")
assert skips(gauth, gapp, cookie_g, "gil")
ok("schema 29 → 30: a database of the state before opens, gets the table and trusts")

print("OK test_trusted_browser")
