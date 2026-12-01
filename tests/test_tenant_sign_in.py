"""The sign-in of a tenant within what the hoster allows (T-174, ADR-20 point 7).

What it proves:
- nothing changes without it: `main` of an installation and a tenant without allowance or choice sign in exactly as
  configured (every sign-in field equal);
- the hoster's allowance (`set_tenant_sign_in_methods`, hoster API): a method left out is off whatever the tenant chose
  and the instance configures; `[]` restricts nothing; malformed lists refused; an event; `public()` carries it;
- the tenant's choice (`set_tenant_sign_in`, hoster API): only allowed methods (`not_allowed`), at least one first
  factor, TOTP only after a password, providers only with their method, unknown keys and types refused, checked like a
  configuration before anything is stored; `None` goes back to the configured sign-in;
- two tenants with different methods and providers: acme signs in only through its own OIDC provider (a real one on a
  loopback port: groups from the claim become roles, the account by `preferred_username`), its password form refused;
  beta with password + TOTP required and its own LDAP directory configured; the sign-in pages of each show its own;
- the provider's secret is stored in the tenant's database encrypted with the tenant's key — not in plain there, not in
  the hoster database, never shown (only `client_secret_set`), kept when a change leaves it out, and the encrypted
  value does not open in another tenant.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import sqlite3
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import Tenants, TinySesamConfig  # noqa: E402
from tinysesam import _tenant_sign_in as SI  # noqa: E402
from tinysesam._hoster_store import Refused  # noqa: E402

PW = "a long tenant password 4711"
PROXY = ("127.0.0.1", 50000)
CLIENT_PROBE = "acme-client-probe-4711"
FIELDS = ("passkey_enabled", "password_enabled", "totp_enabled", "login_chain", "allow_signup", "oidc_enabled",
          "ldap_enabled", "oidc_issuer", "oidc_client_id", "oidc_client_secret", "ldap_url")
HAS_IDP = all(importlib.util.find_spec(m) for m in ("joserfc", "httpx", "uvicorn", "cryptography"))


def ok(name):
    print(f"  ✓ {name}")


def refused(code, fn, *a, **kw):
    try:
        fn(*a, **kw)
    except Refused as e:
        assert e.code == code, (code, e.code, str(e))
        return str(e)
    raise AssertionError(f"not refused ({code}): {fn.__name__}{a}{kw}")


def factory(auth):
    app = FastAPI()
    app.include_router(auth.router())
    return app


def client(asgi, host):
    return TestClient(asgi, base_url=f"http://{host}", client=PROXY)


D = tempfile.mkdtemp()
CFG = TinySesamConfig(db_path=os.path.join(D, "main.db"), base_url="https://auth.example.com", cookie_secure=False,
                      csrf_enabled=False, passkey_enabled=False, lang="en", apikey_enabled=True,
                      tenants={"hoster_db": os.path.join(D, "hoster.db"), "hoster_host": "hoster.example.com"})
tenants = Tenants(CFG)
asgi = tenants.app(factory)
for tid in ("acme", "beta", "gamma"):
    tenants.create_tenant(tid, [f"{tid}.example.com"])

# ---------------------------------------------------------------- nothing changes without it
for tid in ("main", "gamma"):
    with tenants.open(tid) as auth:
        assert all(getattr(auth.cfg, f) == getattr(CFG, f) for f in FIELDS), tid
assert tenants.get_tenant("gamma")["sign_in_methods"] == []
assert tenants.get_tenant_sign_in("gamma") == {"allowed": [], "methods": None, "oidc": None, "ldap": None,
                                               "effective": SI.effective(CFG)}
assert SI.overrides(CFG, [], None) == {}
ok("without allowance and choice main and a tenant sign in exactly as configured (every sign-in field equal)")

# ---------------------------------------------------------------- the hoster's allowance
for bad in ("passkey", ["saml"], ["password", 3], None):
    refused("invalid", tenants.set_tenant_sign_in_methods, "acme", bad)
try:
    tenants.set_tenant_sign_in_methods("nope", ["password"])
except KeyError:
    pass
else:
    raise AssertionError("an unknown tenant took an allowance")
got = tenants.set_tenant_sign_in_methods("acme", ["oidc", "password", "oidc"], actor="probe")
assert got["sign_in_methods"] == ["password", "oidc"], got
tenants.set_tenant_sign_in_methods("beta", ["password", "totp", "ldap", "passkey"])
with tenants.open("acme") as auth:
    assert auth.cfg.password_enabled and not auth.cfg.passkey_enabled and not auth.cfg.totp_enabled
    assert not auth.cfg.allow_signup and not auth.cfg.oidc_enabled      # allowed is not switched on
ev = [e for e in tenants.tenant_events(after=0, limit=1000) if e["event"] == "tenant.sign_in_methods"]
assert ev[0]["tenant_id"] == "acme" and ev[0]["data"] == {"sign_in_methods": ["password", "oidc"]}, ev
ok("the hoster's allowance: a list of known methods (malformed refused), sorted without repeats, an event; a method "
   "left out is off (TOTP of the instance too), an allowed one is not switched on by being allowed")

# ---------------------------------------------------------------- the tenant's choice
refused("not_allowed", tenants.set_tenant_sign_in, "acme", ["passkey"])
refused("not_allowed", tenants.set_tenant_sign_in, "acme", ["password", "signup"])
refused("invalid", tenants.set_tenant_sign_in, "acme", [])
refused("invalid", tenants.set_tenant_sign_in, "beta", ["totp", "passkey"])
refused("invalid", tenants.set_tenant_sign_in, "acme", ["password"], oidc={"issuer": "https://idp.example.com"})
refused("invalid", tenants.set_tenant_sign_in, "acme", ["oidc"], oidc={"issuer": "https://idp.example.com",
                                                                      "tls_verify": False})
refused("invalid", tenants.set_tenant_sign_in, "acme", ["oidc"], oidc={"issuer": 5})
refused("invalid", tenants.set_tenant_sign_in, "acme", ["oidc"], oidc="https://idp.example.com")
refused("invalid", tenants.set_tenant_sign_in, "acme", None, oidc={"issuer": "https://idp.example.com"})
why = refused("invalid", tenants.set_tenant_sign_in, "acme", ["oidc"])   # OIDC without a provider anywhere
assert "oidc" in why.lower(), why
why = refused("invalid", tenants.set_tenant_sign_in, "gamma", ["password", "oidc"])   # a first factor beside it
assert "needs a provider" in why, why
with tenants.open("acme") as auth:
    assert SI.read(auth.cfg.db_path, "acme", auth.store.vault) is None, "a refused choice was stored"
ok("the tenant's choice: only allowed methods (not_allowed), at least one first factor, TOTP only after a password, "
   "a provider only with its method, unknown keys and types refused, checked like a configuration — nothing stored")

# ---------------------------------------------------------------- two tenants, two providers
if HAS_IDP:
    from _test_idp import TestIdP
    idp = TestIdP({"kim": {"email": "kim@acme.example", "email_verified": True, "groups": ["acme-staff"]}},
                  client_id="acme-client", client_secret=CLIENT_PROBE)
    issuer = idp.issuer
else:
    idp, issuer = None, "https://idp.acme.example"
acme_oidc = {"name": "ACME login", "issuer": issuer, "client_id": "acme-client", "client_secret": CLIENT_PROBE,
             "group_claim": "groups", "group_role_map": {"acme-staff": "staff"}, "scopes": "openid profile email groups"}
shown = tenants.set_tenant_sign_in("acme", ["oidc"], oidc=acme_oidc, actor="probe")
assert shown["methods"] == ["oidc"] and shown["oidc"]["client_secret_set"] is True, shown
assert CLIENT_PROBE not in json.dumps(shown) and "client_secret" not in shown["oidc"], shown
assert shown["effective"] == ["oidc"], shown
beta_ldap = {"url": "ldap://ldap.beta.example:389", "user_dn_template": "uid={username},ou=people,dc=beta,dc=example",
             "start_tls": True}
shown_b = tenants.set_tenant_sign_in("beta", ["password", "totp", "ldap"], ldap=beta_ldap)
assert shown_b["effective"] == ["password", "totp", "ldap"], shown_b
with tenants.open("acme") as a, tenants.open("beta") as b, tenants.open("main") as m:
    assert a.cfg.oidc_enabled and a.cfg.oidc_issuer == issuer and a.cfg.oidc_client_secret == CLIENT_PROBE
    assert not a.cfg.password_enabled and not a.cfg.totp_enabled and a.cfg.oidc_name == "ACME login"
    assert b.cfg.password_enabled and b.cfg.totp_enabled and b.cfg.login_chain == ["password", "totp"]
    assert b.cfg.login_chain_strict and not b.cfg.oidc_enabled
    assert b.cfg.ldap_enabled and b.cfg.ldap_url == beta_ldap["url"] and b.cfg.ldap_start_tls
    assert all(getattr(m.cfg, f) == getattr(CFG, f) for f in FIELDS), "main changed with the other tenants' choices"
    a.create_user("ann", password=PW)
    b.create_user("bob", password=PW)
acme_page = client(asgi, "acme.example.com").get("/auth/login").text
beta_page = client(asgi, "beta.example.com").get("/auth/login").text
assert "ACME login" in acme_page and "/auth/oidc/start" in acme_page and "name=password" not in acme_page
assert "/auth/oidc/start" not in beta_page and "name=password" in beta_page
r = client(asgi, "acme.example.com").post("/auth/login", data={"username": "ann", "password": PW},
                                          follow_redirects=False)
assert r.status_code != 303 and "set-cookie" not in {k.lower() for k in r.headers}, (r.status_code, r.headers)
ok("two tenants, two sign-ins: acme only its own OIDC provider (its button, no password form, a password sign-in "
   "refused), beta password + TOTP required and its own LDAP directory; main unchanged")

if idp is not None:
    c = client(asgi, "acme.example.com")
    start = c.get("/auth/oidc/start", follow_redirects=False)
    assert start.status_code in (302, 303, 307) and start.headers["location"].startswith(issuer), start.headers
    import httpx
    page = httpx.get(start.headers["location"], timeout=10)
    tx = re.search(r"name=tx value='([^']+)'", page.text).group(1)
    back = httpx.post(f"{issuer}/authorize", data={"tx": tx, "user": "kim"}, timeout=10)
    assert back.status_code == 303, back.status_code
    target = back.headers["location"]
    assert target.startswith("https://acme.example.com/auth/oidc/callback"), target      # acme's own base_url
    done = c.get(target.split("acme.example.com", 1)[1], follow_redirects=False)
    assert done.status_code in (302, 303), (done.status_code, done.text[:300])
    me = c.get("/auth/me").json()
    assert me["username"] == "kim" and me["roles"] == ["staff"], me
    with tenants.open("acme") as a, tenants.open("beta") as b, tenants.open("main") as m:
        assert a.find_user("kim") is not None and b.find_user("kim") is None and m.find_user("kim") is None
    idp.close()
    ok("acme's own provider: kim signs in through it (a real provider on a loopback port), the account by "
       "preferred_username, the group acme-staff a role; the account exists in acme only")
else:
    print("  · without joserfc/httpx/uvicorn the round through acme's provider is not driven (the [all] run drives it)")

# ---------------------------------------------------------------- the secret at rest
raw = sqlite3.connect(os.path.join(D, "tenants", "acme.db")).execute(
    "SELECT value FROM setting WHERE key='tenant_sign_in'").fetchone()[0]
assert CLIENT_PROBE not in raw and json.loads(raw)["oidc"]["client_secret"].startswith("v2:"), raw[:200]
for name in os.listdir(D):
    if name.startswith("hoster.db"):
        with open(os.path.join(D, name), "rb") as fh:
            assert CLIENT_PROBE.encode() not in fh.read(), name
tenants.set_tenant_sign_in("acme", ["oidc"], oidc={k: v for k, v in acme_oidc.items() if k != "client_secret"} |
                           {"name": "ACME SSO"})
with tenants.open("acme") as a:
    assert a.cfg.oidc_client_secret == CLIENT_PROBE and a.cfg.oidc_name == "ACME SSO", "the stored secret did not stay"
with tenants.open("gamma") as g:          # acme's encrypted value does not open under gamma's key
    try:
        g.store.vault.decrypt(json.loads(raw)["oidc"]["client_secret"], SI._context("acme", "oidc", "client_secret"))
    except Exception:  # noqa: BLE001 — InvalidTag or an unknown key ID: either way it does not open
        pass
    else:
        raise AssertionError("acme's secret opened under gamma's key")
ok("the provider's secret: encrypted with acme's key in acme's database (v2:), not in the hoster database, never "
   "shown, kept when a change leaves it out; it does not open under another tenant's key")

# ---------------------------------------------------------------- back to the configured sign-in; the allowance wins
tenants.set_tenant_sign_in("gamma", ["password"])
tenants.set_tenant_sign_in("gamma", None)
with tenants.open("gamma") as g:
    assert all(getattr(g.cfg, f) == getattr(CFG, f) for f in FIELDS)
why = refused("invalid", tenants.set_tenant_sign_in_methods, "acme", ["password"])   # OIDC was acme's only way in
assert "login method" in why, why
assert tenants.get_tenant("acme")["sign_in_methods"] == ["password", "oidc"], "a refused allowance was stored"
tenants.set_tenant_sign_in("acme", ["password", "oidc"])
tenants.set_tenant_sign_in_methods("acme", ["password"])        # the hoster takes OIDC away
with tenants.open("acme") as a:
    assert not a.cfg.oidc_enabled and a.cfg.password_enabled, "a method not allowed stayed on"
assert tenants.get_tenant_sign_in("acme")["effective"] == ["password"], tenants.get_tenant_sign_in("acme")
tenants.set_tenant_sign_in_methods("acme", [])
ok("None goes back to the configured sign-in; an allowance taken away switches the chosen method off at once — "
   "refused while it was the tenant's only way in (nothing stored)")

# ---------------------------------------------------------------- the hoster API
with tenants.open("hoster") as h:
    key = h.create_api_key(h.create_service("hoster-api"), name="automation")["key"]
hc = client(asgi, "hoster.example.com")
H = {"X-API-Key": key}
P = "/auth/hoster/api/tenants"
calls = [("put", P + "/gamma/sign_in_methods", {"sign_in_methods": ["password", "passkey"]}, 200, None),
         ("put", P + "/gamma/sign_in_methods", {"sign_in_methods": ["saml"]}, 400, "invalid"),
         ("put", P + "/gamma/sign_in_methods", {}, 400, "invalid"),
         ("get", P + "/gamma/sign_in", None, 200, None),
         ("put", P + "/gamma/sign_in", {"methods": ["password"]}, 200, None),
         ("put", P + "/gamma/sign_in", {"methods": ["oidc"]}, 409, "not_allowed"),
         ("put", P + "/gamma/sign_in", {"oidc": {}}, 400, "invalid"),
         ("put", P + "/nope/sign_in", {"methods": ["password"]}, 404, "not_found"),
         ("get", P + "/nope/sign_in", None, 404, "not_found")]
for method, url, body, status, code in calls:
    r = hc.request(method.upper(), url, headers=H, **({} if body is None else {"json": body}))
    assert r.status_code == status, (method, url, r.status_code, r.text[:300])
    assert code is None or r.json()["error"] == code, (url, r.json())
assert hc.get(P + "/acme/sign_in", headers=H).json()["oidc"]["client_secret_set"] is True
assert CLIENT_PROBE not in hc.get(P + "/acme/sign_in", headers=H).text
assert client(asgi, "acme.example.com").get(P + "/acme/sign_in", headers=H).status_code == 404
assert hc.get(P + "/acme/sign_in").status_code == 401
ok(f"the hoster API: {len(calls)} calls to sign_in_methods and sign_in with their codes; the secret never in an "
   "answer; only on the hoster host, only with the service key")

tenants.close()
print("test_tenant_sign_in: all green")
