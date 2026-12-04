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
  H. T-208, the browser's key: without a P-256 public key no trust is granted (unless `mfa_remember_without_webcrypto`);
     with one, the cookie alone (a copy) does not skip — only a signature by that key over a fresh challenge of THIS
     row does, once; a replayed proof, another row's challenge, another key's signature, a broken one: the code is
     asked. A cookie-only row counts only while the switch is on.

  I. T-213, own pages: `login_totp(…, trust=…)` grants only at the end of a sign-in — a key string binds it, `True`
     only with the switch, `False` nothing, never at a step-up — and the cookie goes out with `LoginResult.set_cookie`;
     `/auth/trusted-browsers.js` is the page script built for this configuration.

A–G run with `mfa_remember_without_webcrypto=True` (the cookie-only trust of T-209); H with the default.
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
    cfg = dict(
        db_path=os.path.join(tempfile.mkdtemp(), "tb.db"),
        passkey_enabled=False,
        cookie_secure=False,
        csrf_enabled=False,
        lang="en",
        base_url=BASE,
        totp_enabled=True,
        mfa_remember_days=30,
        pin_enabled=True,
        stepup_max_age_sec=900,
        apikey_enabled=True,
        mfa_remember_without_webcrypto=True,
    )
    cfg.update(kw)
    auth = TinySesam(TinySesamConfig(**cfg))
    auth.set_security(
        "rate_limit_max", 1000
    )  # this suite signs in often from one address; the throttle is not its topic
    app = FastAPI()
    app.include_router(auth.router())
    return auth, app


def person(auth, name="tom", **kw):
    uid = auth.create_user(name, password=PW, **kw)
    secret = pyotp.random_base32()
    auth.store.set_totp(uid, secret, confirmed=True)
    return uid, secret


def code(auth, uid, secret):
    auth.store._exec("UPDATE totp_cred SET last_step=NULL WHERE user_id=?", (uid,))  # one code per step, every time
    return pyotp.TOTP(secret).now()


def browser(app):
    return TestClient(app, base_url=BASE, follow_redirects=False, headers={"User-Agent": UA})


def password(c, name="tom", pw=PW):
    return c.post("/auth/login", data={"username": name, "password": pw, "next": "/done"})


def sign_in(auth, c, uid, secret, *, trust=False, name="tom"):
    r = password(c, name)
    assert r.status_code == 303 and r.headers["location"].startswith("/auth/totp"), r.headers.get("location")
    r = c.post(
        "/auth/totp", data={"code": code(auth, uid, secret), "next": "/done", **({"trust": "1"} if trust else {})}
    )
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
ok(
    "granted at sign-in only: HttpOnly, SameSite=Lax, path /, 30 days, __Host- over HTTPS; the database keeps the "
    "peppered digest, never the token or its plain hash; label from the user agent"
)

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
ok(
    "used: the password alone signs in (audit, INFO line 'second factor skipped'), not fresh for new access; a wrong "
    "password counts as always; no cookie, a changed one, another account's, an expired one → the code is asked"
)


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
trusted_cookie(auth, app, tom, sec)  # a trust row of tom's for the next check
foreign = browser(app)
foreign.cookies.set(
    auth.session_cookie_name, auth.store.create_session(ann, 3600, True, "password", factors=["password", "totp"])
)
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
dauth, dapp = make(
    available_roles=["docs-reader", "team-lead"],
    admin_delegates={"team-lead": {"roles": ["docs-reader"], "can": ["disable"]}},
)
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
ok(
    "administration levels: administrator and area administrator not offered and never skipping (also with an older "
    "trust); mfa_remember_admins=True trusts them"
)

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
# The start reaches the current schema (30, or later after a further step) in one go.
assert int(gauth.store.db.execute("PRAGMA user_version").fetchone()[0]) == gauth.store.SCHEMA_VERSION >= 30
gu, gsec = person(gauth, "gil")
cookie_g, _ = trusted_cookie(gauth, gapp, gu, gsec, "gil")
assert skips(gauth, gapp, cookie_g, "gil")
ok("schema 29 → 30: a database of the state before opens, gets the table and trusts")

# ── H ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
import base64  # noqa: E402

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def spki(key) -> str:
    """The public key as WebCrypto exports `spki`, base64url (from the PEM text)."""
    pem = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return b64u(base64.b64decode(b"".join(pem.splitlines()[1:-1])))


def p1363(key, message: bytes) -> str:
    """A signature as WebCrypto gives it: r ‖ s, 32 bytes each."""
    r, s_ = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
    return b64u(r.to_bytes(32, "big") + s_.to_bytes(32, "big"))


kauth, kapp = make(mfa_remember_without_webcrypto=False)
kim, ksec = person(kauth, "kim")


def grant(key_value):
    c = browser(kapp)
    password(c, "kim")
    r = c.post(
        "/auth/totp",
        data={
            "code": code(kauth, kim, ksec),
            "next": "/done",
            "trust": "1",
            **({"trust_key": key_value} if key_value is not None else {}),
        },
    )
    assert r.status_code == 303 and r.headers["location"] == "/done", r.status_code
    return c.cookies.get(kauth._trust_cookie())


assert grant(None) is None and not rows(kauth, kim), "trust without a key"
assert any(a["event"] == "trusted_browser_refused" for a in kauth.store.recent_audit(10))
assert (
    grant("not a key") is None and grant(spki(rsa.generate_private_key(public_exponent=65537, key_size=2048))) is None
)
assert grant(spki(ec.generate_private_key(ec.SECP384R1()))) is None and not rows(kauth, kim), "a key of another curve"
key = ec.generate_private_key(ec.SECP256R1())
cookie_k = grant(spki(key))
(row_k,) = rows(kauth, kim)
assert cookie_k and row_k["public_key"] == spki(key)
ok(
    "H the browser's key: no key, garbage, RSA or P-384 → no trust (audit trusted_browser_refused); a P-256 key is "
    "stored with the row"
)


def challenge(cookie) -> dict:
    c = browser(kapp)
    if cookie:
        c.cookies.set(kauth._trust_cookie(), cookie)
    r = c.post("/auth/trusted-browsers/challenge")
    assert r.status_code == 200 and r.headers.get("cache-control") == "no-store", r.status_code
    return r.json()


def proved(cookie, proof) -> bool:
    c = browser(kapp)
    c.cookies.set(kauth._trust_cookie(), cookie)
    if proof:
        c.cookies.set(kauth._trust_proof_cookie(), proof)
    r = password(c, "kim")
    return r.headers["location"] == "/done"


assert challenge(None) == {"challenge": None} and challenge("x" * 43) == {"challenge": None}
assert not proved(cookie_k, None), "a copied cookie without the key skipped the code"
assert any(a["event"] == "trusted_browser_unproven" for a in kauth.store.recent_audit(10))
nonce = challenge(cookie_k)["challenge"]
assert nonce and len(nonce) >= 43
proof = f"{nonce}.{p1363(key, b'tinysesam-trusted-browser:' + nonce.encode())}"
assert proved(cookie_k, proof), "the key's signature did not count"
assert not proved(cookie_k, proof), "a proof counted twice"
other = ec.generate_private_key(ec.SECP256R1())
nonce = challenge(cookie_k)["challenge"]
assert not proved(cookie_k, f"{nonce}.{p1363(other, b'tinysesam-trusted-browser:' + nonce.encode())}"), "another key"
nonce = challenge(cookie_k)["challenge"]
assert not proved(cookie_k, f"{nonce}.{p1363(key, b'tinysesam-trusted-browser:x' + nonce.encode())}"), "other bytes"
nonce = challenge(cookie_k)["challenge"]
assert not proved(cookie_k, f"{nonce}.AAAA"), "a broken signature"
# Another row's challenge: a second browser of kim with its own key.
key2 = ec.generate_private_key(ec.SECP256R1())
cookie_2 = grant(spki(key2))
nonce2 = challenge(cookie_2)["challenge"]
assert not proved(cookie_k, f"{nonce2}.{p1363(key, b'tinysesam-trusted-browser:' + nonce2.encode())}"), "another row"
nonce = challenge(cookie_2)["challenge"]
assert proved(cookie_2, f"{nonce}.{p1363(key2, b'tinysesam-trusted-browser:' + nonce.encode())}")
ok(
    "H a copied cookie alone asks for the code (audit trusted_browser_unproven); the key's signature over a fresh "
    "challenge skips it once; a replay, another key, other bytes, a broken signature, another row's challenge → asked"
)
kauth.cfg.mfa_remember_without_webcrypto = True
cookie_plain = grant(None)
assert cookie_plain and challenge(cookie_plain) == {"challenge": None} and proved(cookie_plain, None)
kauth.cfg.mfa_remember_without_webcrypto = False
assert not proved(cookie_plain, None), "a cookie-only trust counted with the switch off"
ok("H a cookie-only trust is granted and counts only while mfa_remember_without_webcrypto is on")

# ── I ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
from fastapi import Form, Request  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402

iauth, iapp = make(mfa_remember_without_webcrypto=False)
ivo, ivo_sec = person(iauth, "ivo")


@iapp.post("/own/totp")
def own_totp(
    request: Request, code_: str = Form("", alias="code"), mode: str = Form(""), key_: str = Form("", alias="key")
):
    trust = {"key": key_, "plain": True, "off": False}[mode]
    result = iauth.login_totp(request, code_, next="/done", trust=trust)
    response = JSONResponse({"ok": bool(result), "done": result.done})
    result.set_cookie(response)
    return response


def own_round(mode, key_value="", *, full=False):
    c = browser(iapp)
    if full:
        c.cookies.set(
            iauth.session_cookie_name,
            iauth.store.create_session(ivo, 3600, True, "password", factors=["password", "totp"]),
        )
    else:
        password(c, "ivo")
    r = c.post("/own/totp", data={"code": code(iauth, ivo, ivo_sec), "mode": mode, "key": key_value})
    assert r.status_code == 200 and r.json()["ok"], r.text
    return r, c.cookies.get(iauth._trust_cookie())


r, got = own_round("off")
assert got is None and not rows(iauth, ivo), "trust without being asked"
r, got = own_round("plain")
assert got is None and not rows(iauth, ivo), "a cookie-only trust with the switch off"
ikey = ec.generate_private_key(ec.SECP256R1())
r, got = own_round("key", spki(ikey))
(irow,) = rows(iauth, ivo)
assert got and irow["public_key"] == spki(ikey) and irow["token_hash"] == iauth.store.token_digest(got, "trusted")
assert any(
    v.startswith(iauth._trust_cookie() + "=") and "httponly" in v.lower() and "samesite=lax" in v.lower()
    for k, v in r.headers.multi_items()
    if k == "set-cookie"
), "LoginResult.set_cookie set no trust cookie"
r, got = own_round("key", spki(ec.generate_private_key(ec.SECP256R1())), full=True)
assert got is None and len(rows(iauth, ivo)) == 1, "a step-up granted trust"
iauth.cfg.mfa_remember_without_webcrypto = True
r, got = own_round("plain")
assert got and len(rows(iauth, ivo)) == 2, "trust=True with the switch on granted nothing"
iauth.cfg.mfa_remember_without_webcrypto = False
js = browser(iapp).get("/auth/trusted-browsers.js")
assert js.status_code == 200 and js.headers["content-type"].startswith("text/javascript"), js.status_code
assert (
    "tsTrust" in js.text and "dataset.tsTrust!=='prove'" in js.text and '"/auth/trusted-browsers/challenge"' in js.text
)
assert f'"{iauth._trust_proof_cookie()}"' in js.text and f'"{iauth.csrf_cookie_name}"' in js.text
assert "__" + "TS_P__" not in js.text and "__CSRF__" not in js.text, "a placeholder left in the script"
assert off_app is not None and browser(off_app).get("/auth/trusted-browsers.js").status_code == 404
ok(
    "I own pages: login_totp(trust=…) — off: nothing; True: only with the switch; a key: a key-bound trust whose cookie "
    "LoginResult.set_cookie sets (HttpOnly, Lax); never at a step-up; /auth/trusted-browsers.js filled for this "
    "configuration, absent with the feature off"
)

print("OK test_trusted_browser")
