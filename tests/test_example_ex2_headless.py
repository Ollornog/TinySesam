"""T-108 acceptance: example Ex2, headless variant (`examples/ex2/headless.py`) — no built-in page except the consent
pages.

The application draws every form itself and hands it to the building blocks `login_password`, `login_totp`,
`register`, `request_password_reset`, `reset_password`, `magic_link_request`, `qr_start`, `totp_start`,
`totp_confirm_setup` and `setup_status`. Every HTML response is watched at the ASGI level: one rendered by TinySesam's own code may only be a
consent page (the confirmation of a sign-in link, the approval of a cross-device sign-in, the address confirmation).

 1. A protected page sends a stranger to the application's own sign-in page (`login_path`).
 2. Registration through the own form: refusals (password rule, taken name) on the own page, success signs in and
    reads the documents (the default role).
 3. Sign-in through the own form, a wrong password refused there.
 4. Setup status and the authenticator: `setup_status` as JSON, `totp_start` only with the CSRF token, confirmed on the
    own form through `totp_confirm_setup` (throttled), a second start refused (`active`).
 5. Sign-in with the authenticator: the own second page (`totp_path`, T-183), a wrong code refused there.
 6. Forgot password: one answer with and without an account, the reset link opens the application's own page, the
    password rule keeps the link, the reset ends the old session and the link is spent.
 7. Sign-in link: requested on the own form, confirmed on TinySesam's consent page.
 8. Cross-device sign-in: started on the own page, approved on TinySesam's consent page, finished.
 9. Registration with address confirmation: the neutral answer for a free and a taken address, the mail goes out after
    the response.
10. The switches: a building block of a feature that is off answers `method_disabled`.
11. Every HTML page TinySesam rendered was a consent page — and the watch saw pages of both kinds.
12. Tenants: `Tenants.app(factory)` gives each tenant the application with its own accounts.
"""
from __future__ import annotations

import html
import importlib.util
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from fastapi.testclient import TestClient  # noqa: E402

from _totp_clock import code as totp_code, previous_code  # noqa: E402
from tinysesam import Tenants, TinySesamConfig  # noqa: E402

spec = importlib.util.spec_from_file_location("example_ex2_headless", os.path.join(ROOT, "examples", "ex2", "headless.py"))
example = importlib.util.module_from_spec(spec)
spec.loader.exec_module(example)

PW = "a long probe password 4711"
NEW_PW = "another long password 0815"
MAILS: list = []
SEEN: list = []        # (path, module of the endpoint) of every HTML response
CONSENT = ("/auth/magic/", "/auth/qr/approve", "/auth/verify")


def ok(name):
    print(f"  ✓ {name}")


class Watch:
    """ASGI wrapper: notes the endpoint module of every HTML response (Starlette writes `endpoint` into the scope)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        kind = {}

        async def watched(message):
            if message["type"] == "http.response.start":
                kind["html"] = b"text/html" in dict(message.get("headers") or []).get(b"content-type", b"")
            await send(message)
        await self.app(scope, receive, watched)
        if scope["type"] == "http" and kind.get("html"):
            endpoint = scope.get("endpoint")
            SEEN.append((scope["path"], getattr(endpoint, "__module__", "") or ""))


def mailer(to, subject, text, html=None):
    MAILS.append((to, text))


def mail_link(auth, to, pattern):
    auth._outbox.wait()
    for addr, text in reversed(MAILS):
        if addr == to:
            found = re.search(pattern, text)
            if found:
                return found.group(0)
    raise AssertionError(f"no mail to {to} with {pattern}: {MAILS[-3:]}")


def client(app, base=example.DEMO_URL):
    return TestClient(Watch(app), base_url=base, follow_redirects=False)


def csrf(c, auth):
    return c.cookies.get(auth.csrf_cookie_name) or ""


def own_page(r):
    assert "data-page=ex2-headless" in r.text, (r.status_code, r.text[:300])
    return r


def sign_in(c, auth, name, pw=PW):
    own_page(c.get("/login"))
    return c.post("/login", data={"username": name, "password": pw, "next": "/", "_csrf": csrf(c, auth)})


app, auth = example.build(os.path.join(tempfile.mkdtemp(), "ex2h.db"))
auth.set_mailer(mailer)
ada = int(auth.create_user("ada", password=PW, roles=["docs-reader"], email="ada@example.com"))

# 1 ──────────────────────────────────────────────────────────────────────────────────────────────────
stranger = client(app)
r = stranger.get("/setup", headers={"Accept": "text/html"})
assert r.status_code == 307 and r.headers["location"].startswith("/login?next=/setup"), (r.status_code, r.headers)
ok("1. a protected page sends a stranger to the application's own sign-in page (login_path)")

# 2 ──────────────────────────────────────────────────────────────────────────────────────────────────
c = client(app)
own_page(c.get("/register"))
r = own_page(c.post("/register", data={"username": "rosa", "password": "short", "_csrf": csrf(c, auth)}))
assert r.status_code == 400 and "class=err" in r.text, r.status_code
r = own_page(c.post("/register", data={"username": "ada", "email": "other@example.com", "password": PW, "_csrf": csrf(c, auth)}))
assert r.status_code == 409, (r.status_code, re.findall(r"class=err[^>]*>([^<]*)", r.text))
assert c.post("/register", data={"username": "rosa", "password": PW}).status_code == 403, "registered without CSRF"
r = c.post("/register", data={"username": "rosa", "email": "rosa@example.com", "password": PW, "_csrf": csrf(c, auth)})
assert r.status_code == 303 and r.headers["location"] == "/", (r.status_code, r.text[:200])
page = c.get("/")
assert page.status_code == 200 and "Quarterly report" in page.text and "rosa" in page.text, page.status_code
rosa = auth.find_user("rosa")["id"]
rosa_client = c
ok("2. registration on the own form: the password rule and a taken name refused there, no CSRF no account, success "
   "signs in and reads with the default role")

# 3 ──────────────────────────────────────────────────────────────────────────────────────────────────
c = client(app)
r = own_page(sign_in(c, auth, "ada", "not the password"))
assert r.status_code == 401 and "class=err" in r.text, r.status_code
r = sign_in(c, auth, "ada")
assert r.status_code == 303 and r.headers["location"] == "/", (r.status_code, r.headers)
assert c.get("/").status_code == 200
ada_client = c
ok("3. sign-in on the own form; a wrong password refused on the same page")

# 4 ──────────────────────────────────────────────────────────────────────────────────────────────────
status = ada_client.get("/setup.json").json()
assert status["factors"] == {"password": True, "totp": False, "passkey": 0, "pin": False}, status
assert status["complete"] is True and status["missing"] == [] and "totp" in status["settable"], status
assert auth.setup_status(None) is None
assert ada_client.post("/setup/totp", data={}).status_code == 403, "the TOTP secret without the CSRF token"
# An API key never gets a TOTP secret; a session whose confirmation is stale gets none either (B-12).
key = auth.create_api_key(ada, name="probe", expires_days=1)["key"]
r = client(app).post("/setup/totp", data={}, headers={"Authorization": f"Bearer {key}"})
assert r.status_code == 403 and "id=secret" not in r.text, (r.status_code, r.text[:200])
auth.store._exec("UPDATE session SET mfa_at = mfa_at - 100000 WHERE user_id=?", (rosa,))
r = own_page(rosa_client.post("/setup/totp", data={"_csrf": csrf(rosa_client, auth)}))
assert r.status_code == 403 and "id=secret" not in r.text, ("a stale session got the TOTP secret", r.status_code)
r = own_page(ada_client.post("/setup/totp", data={"_csrf": csrf(ada_client, auth)}))
secret = re.search(r"<code id=secret>([A-Z2-7]+)</code>", r.text).group(1)
# T-182: the code goes to the own form and the building block `totp_confirm_setup` — CSRF, a wrong code refused on the
# own page, the throttle of the sign-in building blocks (its own `totp_setup` bucket, then 429), the codes shown once.
assert ada_client.post("/setup/totp/confirm", data={"code": previous_code(secret)}).status_code == 403, "no CSRF"
r = own_page(ada_client.post("/setup/totp/confirm", data={"code": "000000", "_csrf": csrf(ada_client, auth)}))
assert r.status_code == 400 and "id=codes" not in r.text, (r.status_code, r.text[:200])
r = own_page(ada_client.post("/setup/totp/confirm", data={"code": previous_code(secret), "_csrf": csrf(ada_client, auth)}))
assert r.status_code == 200 and r.text.count("<li><code>") >= 8, (r.status_code, r.text[:300])
assert ada_client.get("/setup.json").json()["factors"]["totp"] is True
# The throttle: another account, wrong codes until the bucket closes — the right code is then refused too.
ivy = int(auth.create_user("ivy", password=PW, email="ivy@example.com", roles=["docs-reader"]))
ivy_client = client(app)
assert sign_in(ivy_client, auth, "ivy").status_code == 303
r = own_page(ivy_client.post("/setup/totp", data={"_csrf": csrf(ivy_client, auth)}))
ivy_secret = re.search(r"<code id=secret>([A-Z2-7]+)</code>", r.text).group(1)
statuses = [ivy_client.post("/setup/totp/confirm", data={"code": "000000", "_csrf": csrf(ivy_client, auth)}).status_code
            for _ in range(auth._sec("totp_setup_max_attempts") + 1)]
assert statuses[-1] == 429 and set(statuses[:-1]) == {400}, statuses
r = ivy_client.post("/setup/totp/confirm", data={"code": totp_code(ivy_secret), "_csrf": csrf(ivy_client, auth)})
assert r.status_code == 429 and not auth.store.has_confirmed_totp(ivy), "the locked bucket let a code through"
# The rest of the route's checks, in the building block: the address throttle, the fresh confirmation, never an API key,
# never a second confirmation of an active TOTP.
una = int(auth.create_user("una", password=PW, email="una@example.com", roles=["docs-reader"]))
una_client = client(app)
assert sign_in(una_client, auth, "una").status_code == 303
r = own_page(una_client.post("/setup/totp", data={"_csrf": csrf(una_client, auth)}))
una_secret = re.search(r"<code id=secret>([A-Z2-7]+)</code>", r.text).group(1)
auth._rate_ok = lambda ip, login=True: False          # the address budget spent (shared with every sign-in)
try:
    r = una_client.post("/setup/totp/confirm", data={"code": totp_code(una_secret), "_csrf": csrf(una_client, auth)})
finally:
    del auth._rate_ok
assert r.status_code == 429 and not auth.store.has_confirmed_totp(una), "the address throttle was skipped"
una_key = auth.create_api_key(una, name="probe", expires_days=1)["key"]
r = client(app).post("/setup/totp/confirm", data={"code": totp_code(una_secret)},
                     headers={"Authorization": f"Bearer {una_key}"})
assert r.status_code == 403 and not auth.store.has_confirmed_totp(una), ("an API key confirmed a factor", r.status_code)
assert html.escape(auth.t("api.needs_session")) in r.text, "an API key was not refused as such (needs a session)"
auth.store._exec("UPDATE session SET mfa_at = mfa_at - 100000 WHERE user_id=?", (una,))
r = own_page(una_client.post("/setup/totp/confirm", data={"code": totp_code(una_secret), "_csrf": csrf(una_client, auth)}))
assert r.status_code == 403 and not auth.store.has_confirmed_totp(una), ("a stale session confirmed a factor", r.status_code)
r = own_page(ada_client.post("/setup/totp/confirm", data={"code": totp_code(secret), "_csrf": csrf(ada_client, auth)}))
assert r.status_code == 409, ("an active TOTP was confirmed again", r.status_code)
r = own_page(ada_client.post("/setup/totp", data={"_csrf": csrf(ada_client, auth)}))
assert r.status_code == 409, (r.status_code, re.findall(r"class=err[^>]*>([^<]*)", r.text))
ok("4. setup_status as JSON; totp_start only with the CSRF token, never for an API key or a stale confirmation; "
   "confirmed on the own form through totp_confirm_setup (CSRF, a wrong code refused there, throttled to 429, codes "
   "shown once), a second start refused (active)")

# 5 ──────────────────────────────────────────────────────────────────────────────────────────────────
c = client(app)
r = sign_in(c, auth, "ada")
assert r.status_code == 303 and r.headers["location"].startswith(example.TOTP_PAGE + "?next="), r.headers
own_page(c.get(r.headers["location"]))
r = own_page(c.post(example.TOTP_PAGE, data={"code": "000000", "next": "/", "_csrf": csrf(c, auth)}))
assert r.status_code == 401, r.status_code
r = c.post(example.TOTP_PAGE, data={"code": totp_code(secret), "next": "/", "_csrf": csrf(c, auth)})
assert r.status_code == 303 and c.get("/").status_code == 200, r.status_code
ada_client = c
ok("5. sign-in with the authenticator on the own second page; a wrong code refused there")

# 6 ──────────────────────────────────────────────────────────────────────────────────────────────────
rosa_old = client(app)
assert sign_in(rosa_old, auth, "rosa").status_code == 303 and rosa_old.get("/").status_code == 200
c = client(app)
own_page(c.get("/forgot"))
before = len(MAILS)
r1 = c.post("/forgot", data={"email": "nobody@example.com", "_csrf": csrf(c, auth)})
r2 = c.post("/forgot", data={"email": "rosa@example.com", "_csrf": csrf(c, auth)})
assert r1.status_code == r2.status_code == 303 and r1.headers["location"] == r2.headers["location"] == "/forgot?sent=1"
link = mail_link(auth, "rosa@example.com", r"http://127\.0\.0\.1:8003/password/reset\?token=[\w-]+")
assert len(MAILS) == before + 1, "a mail for an address without an account"
path = link.split("8003", 1)[1]
token = path.split("token=", 1)[1]
own_page(c.get(path))
r = own_page(c.post(example.RESET_PAGE, data={"token": token, "password": "short", "_csrf": csrf(c, auth)}))
assert r.status_code == 400 and token in r.text, "the password rule spent the link or lost it"
assert c.post(example.RESET_PAGE, data={"token": token, "password": NEW_PW}).status_code == 403, "a reset without CSRF"
assert c.post("/forgot", data={"email": "rosa@example.com"}).status_code == 403, "a reset mail without CSRF"
r = c.post(example.RESET_PAGE, data={"token": token, "password": NEW_PW, "_csrf": csrf(c, auth)})
assert r.status_code == 303 and r.headers["location"] == "/login", r.status_code
assert rosa_old.get("/", headers={"Accept": "application/json"}).status_code == 401, "the old session survived"
r = own_page(c.post(example.RESET_PAGE, data={"token": token, "password": NEW_PW, "_csrf": csrf(c, auth)}))
assert r.status_code == 400, "a reset link worked twice"
assert sign_in(client(app), auth, "rosa", NEW_PW).status_code == 303
ok("6. forgot password: one answer with and without an account, the link opens the own page, the rule keeps the link, "
   "the reset ends the old session, the link is spent, the new password signs in")

# 7 ──────────────────────────────────────────────────────────────────────────────────────────────────
c = client(app)
own_page(c.get("/magic"))
assert c.post("/magic", data={"email": "rosa@example.com"}).status_code == 403, "a sign-in link without CSRF"
r = c.post("/magic", data={"email": "rosa@example.com", "_csrf": csrf(c, auth)})
assert r.status_code == 303 and r.headers["location"] == "/magic?sent=1", r.status_code
link = mail_link(auth, "rosa@example.com", r"http://127\.0\.0\.1:8003/auth/magic/[\w-]+")
path = link.split("8003", 1)[1]
confirm = c.get(path)
assert confirm.status_code == 200 and "data-page=ex2-headless" not in confirm.text, "the consent page is TinySesam's"
r = c.post(path, data={"_csrf": csrf(c, auth)})
assert r.status_code == 303 and c.get("/").status_code == 200, r.status_code
ok("7. sign-in link: requested on the own form, confirmed on TinySesam's consent page, signed in")

# 8 ──────────────────────────────────────────────────────────────────────────────────────────────────
device = client(app)
own_page(device.get("/qr"))
r = own_page(device.post("/qr", data={"_csrf": csrf(device, auth)}))
code_ = re.search(r"<b id=code>([^<]+)</b>", r.text).group(1)
match = re.search(r"<b id=match>(\d+)</b>", r.text).group(1)
qr_secret = re.search(r"name=secret value='([^']+)'", r.text).group(1)
approve = ada_client.get(f"/auth/qr/approve?code={code_}")
assert approve.status_code == 200 and "data-page=ex2-headless" not in approve.text, approve.status_code
r = ada_client.post("/auth/qr/approve", data={"code": code_, "match": match, "_csrf": csrf(ada_client, auth)})
assert r.status_code == 200, (r.status_code, r.text[:200])
r = device.post("/auth/qr/finish", data={"code": code_, "secret": qr_secret, "_csrf": csrf(device, auth)})
# ada has an authenticator: the device's sign-in continues on the application's own second page (step 5 proved it).
assert r.status_code == 303 and r.headers["location"].startswith(example.TOTP_PAGE + "?next="), (r.status_code, r.headers)
own_page(device.get(r.headers["location"]))
assert device.get("/", headers={"Accept": "application/json"}).status_code == 401, "signed in without the second step"
assert device.post("/qr", data={}).status_code == 403, "qr_start without the CSRF token"
ok("8. cross-device sign-in: started on the own page (qr_start), approved on TinySesam's consent page, finished — the "
   "second factor follows on the own page")

# 9 ──────────────────────────────────────────────────────────────────────────────────────────────────
vapp, vauth = example.build(os.path.join(tempfile.mkdtemp(), "ex2v.db"), signup_verify_email=True)
vauth.set_mailer(mailer)
vauth.create_user("owner", password=PW, email="owner@example.com")
answers = []
for name, address in (("vera", "vera@example.com"), ("vito", "owner@example.com")):
    c = client(vapp)
    own_page(c.get("/register"))
    r = c.post("/register", data={"username": name, "email": address, "password": PW, "_csrf": csrf(c, vauth)})
    answers.append((r.status_code, r.headers.get("location")))
assert answers == [(303, "/register?sent=1")] * 2, answers
mail_link(vauth, "vera@example.com", r"/auth/verify/[\w-]+")
vauth._outbox.wait()
assert any(addr == "owner@example.com" for addr, _ in MAILS), "the holder of the taken address got no notice"
assert vauth.find_user("vera")["disabled"], "a registration waiting for its confirmation can sign in"
ok("9. registration with address confirmation: the same answer for a free and a taken address, the confirmation and "
   "the notice go out after the response, the account waits")

# 10 ─────────────────────────────────────────────────────────────────────────────────────────────────
oapp, oauth_ = example.build(os.path.join(tempfile.mkdtemp(), "ex2o.db"), allow_signup=False,
                             password_reset_enabled=False, magiclink_self_request=False, qr_login_enabled=False,
                             totp_enabled=False)
oauth_.create_user("olga", password=PW)
c = client(oapp)
for path, data in (("/register", {"username": "x", "email": "x@example.com", "password": PW}), ("/forgot", {"email": "a@example.com"}),
                   ("/magic", {"email": "a@example.com"}), ("/qr", {})):
    own_page(c.get(path))
    r = own_page(c.post(path, data={**data, "_csrf": csrf(c, oauth_)}))
    assert r.status_code == 404, (path, r.status_code)
assert sign_in(c, oauth_, "olga").status_code == 303
r = own_page(c.post("/setup/totp", data={"_csrf": csrf(c, oauth_)}))
assert r.status_code == 404, r.status_code
r = own_page(c.post(example.RESET_PAGE, data={"token": "x", "password": PW, "_csrf": csrf(c, oauth_)}))
assert r.status_code == 404, r.status_code
ok("10. a building block of a feature that is off answers method_disabled (404) — registration, reset, sign-in link, "
   "cross-device sign-in, authenticator")

# 11 ─────────────────────────────────────────────────────────────────────────────────────────────────
builtin = [(p, m) for p, m in SEEN if m.startswith("tinysesam")]
own = [(p, m) for p, m in SEEN if not m.startswith("tinysesam")]
foreign = [(p, m) for p, m in builtin if not p.startswith(CONSENT)]
assert not foreign, f"built-in pages besides the consent pages: {foreign}"
assert {p.split("?")[0] for p, _ in builtin} >= {"/auth/qr/approve"} and any(p.startswith("/auth/magic/") for p, _ in builtin)
assert len(own) >= 20, own
ok(f"11. {len(SEEN)} HTML pages: {len(own)} the application's own, {len(builtin)} TinySesam's — only consent pages")

# 12 ─────────────────────────────────────────────────────────────────────────────────────────────────
D = tempfile.mkdtemp()
tcfg = TinySesamConfig(**example.config(os.path.join(D, "main.db"), base_url="https://auth.example.com",
                                        tenants={"hoster_db": os.path.join(D, "hoster.db")}))
tenants = Tenants(tcfg)
tenants.create_tenant("acme", ["acme.example.com"], name="ACME")
asgi = tenants.app(example.factory)


def tclient(host):
    return TestClient(asgi, base_url=f"http://{host}", client=("127.0.0.1", 50000), follow_redirects=False)


with tenants.open("acme") as acme_auth:
    acme_csrf = acme_auth.csrf_cookie_name
c = tclient("acme.example.com")
assert "data-page=ex2-headless" in c.get("/register").text
r = c.post("/register", data={"username": "tess", "email": "tess@example.com", "password": PW, "_csrf": c.cookies.get(acme_csrf) or ""})
assert r.status_code == 303 and c.get("/setup.json").json()["factors"]["password"] is True, r.status_code
with tenants.open("acme") as acme_auth:
    assert acme_auth.find_user("tess") is not None
with tenants.open("main") as main_auth:
    assert main_auth.find_user("tess") is None, "a tenant's registration landed in another tenant"
m = tclient("auth.example.com")
m.get("/login")
r = m.post("/login", data={"username": "tess", "password": PW, "next": "/", "_csrf": m.cookies.get(acme_csrf) or ""})
assert r.status_code == 401, "an account of acme signed in at main"
tenants.close()
ok("12. tenants: Tenants.app(factory) — registration and setup status on acme's host land in acme only, main does "
   "not know the account")

# 13 ─────────────────────────────────────────────────────────────────────────────────────────────────
# T-183: the targets are the application's own pages — a path, or an absolute address on an own host; a foreign host,
# a query or a protocol-relative value stops the start (in German too).
from tinysesam import ConfigError  # noqa: E402

for slot, bad in (("reset_path", "https://evil.example.org/reset"), ("totp_path", "//evil.example.org/code"),
                  ("reset_path", "/password/reset?x=1"), ("totp_path", "sign-in/code")):
    for lang, word in (("en", "is no page of this application"), ("de", "ist keine Seite dieser Anwendung")):
        try:
            example.build(os.path.join(tempfile.mkdtemp(), "bad.db"), **{slot: bad, "lang": lang})
        except ConfigError as e:
            assert slot in str(e) and word in str(e), str(e)[:300]
        else:
            raise AssertionError(f"{slot}={bad!r} accepted")
own_app, own_auth = example.build(os.path.join(tempfile.mkdtemp(), "own.db"),
                                  trusted_redirect_hosts=["portal.example.com"],
                                  reset_path="https://portal.example.com/password/reset",
                                  totp_path="https://portal.example.com/sign-in/code")
link = own_auth.magic_url("tok", example.DEMO_URL, "reset_password")
assert link == "https://portal.example.com/password/reset?token=tok", link
assert own_auth._factor_entry("totp", "/docs") == "https://portal.example.com/sign-in/code?next=/docs"
own_auth.close()
ok("13. totp_path and reset_path: the own pages as paths or on an own host; a foreign host, a query, a "
   "protocol-relative or relative value stops the start (English and German)")

print("EXAMPLE EX2 HEADLESS OK")
