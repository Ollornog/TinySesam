"""B-33: the reauth page (`/auth/reauth`) confirms the session with a passkey.

Found in the passkey acceptance T-261: the page offered TOTP, PIN and password only (`stepup_options`), so a passkey —
the strongest factor TinySesam has — could not refresh a session's step-up window, and an account with a passkey only
was told to sign out and in again (`err.stepup_relogin`). The pattern of the administration action pages (T-156): the
page's button fetches options from `POST /auth/reauth/passkey`, whose challenge is SHA-256(prefix ‖ nonce ‖ session ‖
account), the nonce kept for one request; the answer goes to `POST /auth/reauth` (field `webauthn`). Checked here:

  P1 the page offers the passkey next to the typed secrets; an account with a passkey only gets the passkey, not
     "sign in again" — on the page, at `require(mfa=True)` and at `_require_fresh` (X-TinySesam-Reauth, not
     `api.stepup_relogin`).
  P2 the options: CSRF, a full session (none: 401, an API key: 403), the account's passkeys only, the challenge bound to
     this session and account — an account without a passkey gets none.
  P3 the gesture makes the session fresh: a new token, `require(mfa=True)` lets it through, audit `stepup` with
     `amr=passkey`; the nonce is gone.
  P4 once: the same answer again confirms nothing.
  P5 purposes and sessions apart: an answer made for the sign-in or for an administration action does not confirm
     the session; an answer made here neither confirms an administration action nor signs anybody in; another
     session's answer and a nonce kept for another account do not count.
  P6 `stepup_methods`/`stepup_strict` know the name `passkey`: `["passkey"]` refuses the password, a barrier without a
     passkey offers none; the configuration check accepts the name and refuses it with passkeys off.

Skipped without the extra [passkey] or cbor2 (a skip is not a green — check.sh installs both).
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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

from voraussetzung import braucht_modul  # noqa: E402

braucht_modul("webauthn", extra="passkey")
braucht_modul("cbor2", extra="passkey")

import cbor2  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from fastapi import Depends, FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import TinySesam, TinySesamConfig, config_check  # noqa: E402
from tinysesam import webauthn_  # noqa: E402

BASE = "https://auth.example.com"
RP = "auth.example.com"
PW = "a long reauth password 4711"
JSON = {"accept": "application/json"}


def ok(name):
    print(f"  ✓ {name}")


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def make(**kw):
    cfg = dict(
        db_path=os.path.join(tempfile.mkdtemp(), "reauth.db"),
        passkey_enabled=True,
        rp_id=RP,
        rp_name="Probe",
        origin=BASE,
        base_url=BASE,
        cookie_secure=False,
        lang="en",
        admin_enabled=True,
        apikey_enabled=True,
    )
    cfg.update(kw)
    auth = TinySesam(TinySesamConfig(**cfg))
    app = FastAPI()
    app.include_router(auth.router())

    @app.get("/sensitive")
    def sensitive(u=Depends(auth.require(mfa=True))):
        return {"u": u["username"]}

    return auth, app


class Key:
    """A passkey: the private key here, the COSE public key in the store."""

    def __init__(self, auth, uid):
        self.key = ec.generate_private_key(ec.SECP256R1())
        n = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        self.cred_id = os.urandom(32)
        self.counter = 0
        auth.store.add_webauthn(uid, b64u(self.cred_id), b64u(cose), 0, ["internal"], "probe")

    def answer(self, challenge_b64u: str) -> str:
        """The assertion an authenticator gives for this challenge (user present and verified)."""
        self.counter += 1
        data = hashlib.sha256(RP.encode()).digest() + bytes([0x01 | 0x04]) + self.counter.to_bytes(4, "big")
        client = json.dumps(
            {"type": "webauthn.get", "challenge": challenge_b64u, "origin": BASE, "crossOrigin": False}
        ).encode()
        sig = self.key.sign(data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return json.dumps(
            {
                "id": b64u(self.cred_id),
                "rawId": b64u(self.cred_id),
                "type": "public-key",
                "response": {
                    "clientDataJSON": b64u(client),
                    "authenticatorData": b64u(data),
                    "signature": b64u(sig),
                    "userHandle": None,
                },
            }
        )


def session(auth, app, uid, *, stale=True):
    """A full browser session (password sign-in); `stale`: its last confirmation is long ago."""
    c = TestClient(app, base_url=BASE, follow_redirects=False)
    tok = auth.store.create_session(uid, 86400, True, "password", factors=["password"])
    if stale:
        then = int(time.time()) - 100000
        auth.store._exec(
            "UPDATE session SET mfa_at=?, created_at=? WHERE token_hash=?", (then, then, auth.store.session_hash(tok))
        )
    c.cookies.set(auth.session_cookie_name, tok)
    c.get("/auth/reauth")  # the CSRF cookie
    return c


def adopt(auth, c, r):
    """Take the renewed session cookie of a response (the step-up rotates the token)."""
    new = r.cookies.get(auth.session_cookie_name)
    assert new, "no renewed session cookie"
    csrf_ = csrf(auth, c)
    c.cookies.clear()
    c.cookies.set(auth.session_cookie_name, new)
    c.cookies.set(auth.csrf_cookie_name, csrf_)
    return new


def csrf(auth, c) -> str:
    return c.cookies.get(auth.csrf_cookie_name) or ""


def begin(auth, c, **headers):
    return c.post("/auth/reauth/passkey", headers={"X-CSRF-Token": csrf(auth, c), **headers})


def submit(auth, c, **data):
    return c.post("/auth/reauth", data={"_csrf": csrf(auth, c), "next": "/sensitive", **data})


def fresh(c) -> bool:
    return c.get("/sensitive", headers=JSON).status_code == 200


def stepups(auth):
    return [a for a in auth.store.recent_audit(500) if a["event"] == "stepup"]


def waiting(auth, c):
    s = auth.store.get_session(c.cookies.get(auth.session_cookie_name))
    row = auth.store._one("SELECT data FROM flow WHERE key=?", (webauthn_.reauth_flow_key(s),))
    return (json.loads(row["data"]) if row else None), s


auth, app = make()
pia = auth.create_user("pia", password=PW)
auth.store.set_admin(pia, True)
pk = Key(auth, pia)
only = auth.create_user("otto")  # a passkey only: no password, no TOTP, no PIN
otto_key = Key(auth, only)
plain = auth.create_user("paul", password=PW)  # no passkey
vic = auth.create_user("vic", password=PW)

# ── P1 ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
assert auth.stepup_options(auth.get_user(pia)) == ["password", "passkey"], auth.stepup_options(auth.get_user(pia))
assert auth.stepup_options(auth.get_user(only)) == ["passkey"]
assert auth.stepup_options(auth.get_user(plain)) == ["password"]
assert auth._confirm_options(auth.get_user(pia)).count("passkey") == 1, "the passkey twice in the action's options"
c = session(auth, app, pia)
page = c.get("/auth/reauth", params={"next": "/sensitive"}).text
assert "id=reauthpk" in page and "id=reauthwa" in page and "name=password" in page, page[-1500:]
assert "id=reauthform" in page and "/passkey'" in page
oc = session(auth, app, only)
page = oc.get("/auth/reauth", params={"next": "/sensitive"}).text
assert "id=reauthpk" in page and "name=password" not in page, page[-1500:]
assert auth.t("err.stepup_relogin") not in page, "a passkey-only account is still told to sign in again"
r = oc.get("/sensitive", headers=JSON)
assert r.status_code == 403 and r.headers.get("x-tinysesam-reauth"), (r.status_code, r.headers)
r = oc.post("/auth/apikeys", json={"name": "k"}, headers={"X-CSRF-Token": csrf(auth, oc)})
assert r.status_code == 403 and r.headers.get("x-tinysesam-reauth"), (r.status_code, r.text)
assert r.json()["detail"] != auth.t("api.stepup_relogin"), r.text
plain_page = session(auth, app, plain).get("/auth/reauth").text
assert "id=reauthpk" not in plain_page and "name=password" in plain_page
ok(
    "P1 the reauth page offers the passkey beside the password; a passkey-only account gets the passkey instead of "
    "'sign in again' (page, require(mfa=True), _require_fresh); an account without one sees no button"
)

# ── P2 ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
assert c.post("/auth/reauth/passkey").status_code == 403, "options without the CSRF token"
anon = TestClient(app, base_url=BASE, follow_redirects=False)
anon.get("/auth/login")
assert begin(auth, anon).status_code == 401, "options without a session"
raw_key = auth.create_api_key(pia, "probe")
r = begin(auth, anon, **{"X-API-Key": raw_key["key"]})
assert r.status_code == 403, ("options for an API key", r.status_code)
assert begin(auth, session(auth, app, plain)).status_code == 403, "options for an account without a passkey"
opts = begin(auth, c).json()
nonce_row, s = waiting(auth, c)
want = hashlib.sha256(
    b"tinysesam-reauth:" + unb64u(nonce_row["nonce"]) + s["token_hash"].encode() + f"|{pia}".encode()
).digest()
assert unb64u(opts["challenge"]) == want, "the challenge is not bound to nonce, session and account"
assert nonce_row["user_id"] == pia
assert [x["id"] for x in opts["allowCredentials"]] == [b64u(pk.cred_id)], opts["allowCredentials"]
assert begin(auth, c).headers.get("cache-control") == "no-store"
ok(
    "P2 options: CSRF, a full session (none 401, an API key 403), not for an account without a passkey; the challenge "
    "is SHA-256(prefix ‖ nonce ‖ session ‖ account), only the account's passkeys"
)

# ── P3 ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
c = session(auth, app, pia)
assert not fresh(c)
old_token = c.cookies.get(auth.session_cookie_name)
opts = begin(auth, c).json()
answer = pk.answer(opts["challenge"])
r = submit(auth, c, webauthn=answer)
assert r.status_code == 303 and r.headers["location"].endswith("/sensitive"), (r.status_code, r.text[-400:])
assert adopt(auth, c, r) != old_token, "no new token after the step-up"
assert fresh(c), "the passkey did not open the step-up window"
assert stepups(auth)[0]["username"] == "pia" and stepups(auth)[0]["detail"] == "amr=passkey", stepups(auth)[:1]
assert waiting(auth, c)[0] is None
oc = session(auth, app, only)
r = submit(auth, oc, webauthn=otto_key.answer(begin(auth, oc).json()["challenge"]))
assert r.status_code == 303, "the passkey-only account could not confirm"
adopt(auth, oc, r)
assert fresh(oc), "the passkey-only account's window did not open"
ok("P3 the gesture makes the session fresh (new token, require(mfa=True) passes), audit stepup amr=passkey")

# ── P4 ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
c = session(auth, app, pia)
opts = begin(auth, c).json()
answer = pk.answer(opts["challenge"])
r = submit(auth, c, webauthn=answer)
assert r.status_code == 303
adopt(auth, c, r)
auth.store._exec(
    "UPDATE session SET mfa_at=? WHERE token_hash=?",
    (int(time.time()) - 100000, auth.store.session_hash(c.cookies.get(auth.session_cookie_name))),
)
r = submit(auth, c, webauthn=answer)
assert r.status_code == 401 and not fresh(c), ("the same answer twice", r.status_code)
# The nonce is consumed whatever the outcome: a refused answer uses it up, a correct one for the same challenge then
# finds nothing waiting (the signature counter alone would not stop it — this answer is a new gesture).
c = session(auth, app, pia)
opts = begin(auth, c).json()
spoiled = json.loads(pk.answer(opts["challenge"]))
spoiled["response"]["signature"] = b64u(b"\x30\x06\x02\x01\x01\x02\x01\x01")
assert submit(auth, c, webauthn=json.dumps(spoiled)).status_code == 401
r = submit(auth, c, webauthn=pk.answer(opts["challenge"]))
assert r.status_code == 401 and not fresh(c), ("a challenge counted after a refused answer", r.status_code)
# The old cookie of a rotated session (still valid for `session_rotation_grace_sec`, without freshness) cannot use the
# challenge the step-up already consumed.
c = session(auth, app, pia)
old_cookie = c.cookies.get(auth.session_cookie_name)
opts = begin(auth, c).json()
r = submit(auth, c, webauthn=pk.answer(opts["challenge"]))
assert r.status_code == 303
adopt(auth, c, r)
thief = TestClient(app, base_url=BASE, follow_redirects=False)
thief.cookies.set(auth.session_cookie_name, old_cookie)
thief.cookies.set(auth.csrf_cookie_name, csrf(auth, c))
r = submit(auth, thief, webauthn=pk.answer(opts["challenge"]))
assert r.status_code == 401, "the old cookie confirmed itself with the consumed challenge"
ok("P4 an answer counts once; a refused answer consumes the challenge, the old cookie of the rotation cannot reuse it")

# ── P5 ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
before = len(stepups(auth))
# (a) an answer made for the sign-in
c = session(auth, app, pia)
login = TestClient(app, base_url=BASE, follow_redirects=False)
login.get("/auth/login")
lopts = login.post("/auth/passkey/login/begin", headers={"X-CSRF-Token": csrf(auth, login)}).json()
begin(auth, c)  # a reauth request is waiting — the sign-in answer must still not fit it
r = submit(auth, c, webauthn=pk.answer(lopts["challenge"]))
assert r.status_code == 401 and not fresh(c), ("a sign-in answer confirmed the session", r.status_code)
# (b) an answer made for an administration action
r = c.get("/auth/act/admin_lock", params={"target": vic})
form = re.search(r"action='(/auth/act/admin_lock/[^']+)'", r.text).group(1)
aopts = c.post(form + "/passkey", headers={"X-CSRF-Token": csrf(auth, c)}).json()
begin(auth, c)
r = submit(auth, c, webauthn=pk.answer(aopts["challenge"]))
assert r.status_code == 401 and not fresh(c), ("an admin action's answer confirmed the session", r.status_code)
# (c) an answer made here does not confirm an administration action …
r = c.get("/auth/act/admin_lock", params={"target": vic})
form = re.search(r"action='(/auth/act/admin_lock/[^']+)'", r.text).group(1)
c.post(form + "/passkey", headers={"X-CSRF-Token": csrf(auth, c)})
here = pk.answer(begin(auth, c).json()["challenge"])
r = c.post(form, data={"_csrf": csrf(auth, c), "webauthn": here})
assert r.status_code == 401 and not auth.store.get_user(vic)["disabled"], ("a reauth answer locked an account", r)
# … nor sign anybody in
login = TestClient(app, base_url=BASE, follow_redirects=False)
login.get("/auth/login")
login.post("/auth/passkey/login/begin", headers={"X-CSRF-Token": csrf(auth, login)})
here = pk.answer(begin(auth, c).json()["challenge"])
r = login.post("/auth/passkey/login/finish", content=here, headers={"X-CSRF-Token": csrf(auth, login)})
assert r.status_code == 400 and login.get("/auth/me").status_code == 401, ("a reauth answer signed in", r.status_code)
# (d) another session of the same account: its answer does not fit this one, in neither direction
c1, c2 = session(auth, app, pia), session(auth, app, pia)
other = pk.answer(begin(auth, c2).json()["challenge"])
begin(auth, c1)
assert submit(auth, c1, webauthn=other).status_code == 401 and not fresh(c1), "another session's answer"
mine = pk.answer(begin(auth, c1).json()["challenge"])
assert submit(auth, c2, webauthn=mine).status_code == 401 and not fresh(c2), "this session's answer in another"
# (e) a nonce kept under this session for another account (never made by the route)
c = session(auth, app, pia)
_, s = waiting(auth, c)
nonce = os.urandom(32)
auth.store.put_flow(webauthn_.reauth_flow_key(s), {"nonce": b64u(nonce), "user_id": vic}, ttl=300)
bound = webauthn_.reauth_challenge(nonce, s, pia)
assert submit(auth, c, webauthn=pk.answer(b64u(bound))).status_code == 401 and not fresh(c), "a foreign nonce"
assert len(stepups(auth)) == before, "a refused answer left a stepup line"
ok(
    "P5 purposes and sessions apart: a sign-in's or an admin action's answer does not confirm the session, an answer "
    "made here neither locks an account nor signs in; another session's answer and a foreign nonce do not count"
)

# ── P6 ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
sauth, sapp = make(stepup_methods=["passkey"], stepup_strict=True)
sam = sauth.create_user("sam", password=PW)
Key(sauth, sam)
sue = sauth.create_user("sue", password=PW)  # no passkey: the barrier stays closed
assert sauth.stepup_options(sauth.get_user(sam)) == ["passkey"]
assert sauth.stepup_options(sauth.get_user(sue)) == []
sc = session(sauth, sapp, sam)
r = submit(sauth, sc, password=PW)
assert r.status_code == 403 and not fresh(sc), ("stepup_methods=['passkey'] took the password", r.status_code)
uc = session(sauth, sapp, sue)
assert begin(sauth, uc).status_code == 403
assert sauth.t("err.stepup_none") in uc.get("/auth/reauth").text
wauth, wapp = make(stepup_methods=["totp"], stepup_strict=True)
wil = wauth.create_user("wil", password=PW)
Key(wauth, wil)
assert wauth.stepup_options(wauth.get_user(wil)) == [], "a barrier for TOTP let the passkey through"
assert begin(wauth, session(wauth, wapp, wil)).status_code == 403
errors, _ = config_check.check_config(
    TinySesamConfig(db_path=":memory:", passkey_enabled=True, rp_id=RP, origin=BASE, stepup_methods=["passkey"])
)
assert not [e for e in errors if "stepup_methods" in e], errors
errors, _ = config_check.check_config(TinySesamConfig(db_path=":memory:", stepup_methods=["passkey"]))
assert [e for e in errors if "passkey_enabled=False" in e], errors
ok(
    "P6 stepup_methods knows 'passkey': ['passkey'] refuses the password, a barrier without a passkey (or for TOTP) "
    "offers none; the configuration check accepts the name and refuses it with passkeys off"
)

for a in (auth, sauth, wauth):
    a.close()
print("test_reauth_passkey: all green")
