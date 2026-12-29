"""ADR-21 / T-269: the identity token — a signed copy of the identity for every request `/auth/forward` lets through.

Header mode trusted `Remote-*` by the peer's network address alone; the gate token signs the identity only for a
browser session. With `identity_token_enabled` every 200 of `/auth/forward` — session, API key, OAuth access token, app
password — carries `X-TinySesam-Identity`: a JWS of type `tinysesam-identity+jwt`, signed with a key of its own
(purpose `identity`, `/auth/identity/jwks.json`), whose claims are exactly the slots of the `Remote-*` headers of the
same answer. It is never a cookie and never a gate token: the gate key does not verify it, and `_gate_token` still
issues nothing for an API key. The vectors of signed header mode (`spec/vectors/identity.json`) come from this path;
this suite also checks them against the generator.
"""

import base64
import importlib.util
import json
import logging
import os
import pathlib
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import ConfigError, TinySesam, TinySesamConfig, gate  # noqa: E402
from tinysesam import keys as K  # noqa: E402

BASE = "https://auth.example.com"
APP = "app.example.com"
DAV = "dav.example.com"
PW = "a long test password 4711"
TYP = gate.IDENTITY_TOKEN_TYPE


def ok(name):
    print(f"  ✓ {name}")


def build(**over):
    cfg = dict(
        lang="en",
        db_path=os.path.join(tempfile.mkdtemp(), "t.db"),
        passkey_enabled=False,
        oidc_enabled=False,
        cookie_secure=False,
        base_url=BASE,
        forward_auth_enabled=True,
        trusted_redirect_hosts=[APP, DAV],
        apikey_enabled=True,
        forward_apps={DAV: {"name": "Files", "app_passwords": True}},
        identity_token_enabled=True,
    )
    cfg.update(over)
    auth = TinySesam(TinySesamConfig(**cfg))
    app = FastAPI()
    app.include_router(auth.router())
    return auth, app


def forward(app, headers=None, host=APP, uri="/", cookie=None, auth=None, query=""):
    h = {"X-Forwarded-Proto": "https", "X-Forwarded-Host": host, "X-Forwarded-Uri": uri, "X-Forwarded-Method": "GET"}
    h.update(headers or {})
    c = TestClient(app, base_url="http://testserver")
    if cookie:
        c.cookies.set(auth.session_cookie_name, cookie)
    return c.get("/auth/forward" + query, headers=h)


def identity_key(app) -> bytes:
    doc = TestClient(app, base_url="http://testserver").get("/auth/identity/jwks.json").json()
    assert len(doc["keys"]) == 1, doc
    return gate._read_b64u(doc["keys"][0]["x"])


def check(app_or_key, token, aud=APP, typ=TYP):
    key = app_or_key if isinstance(app_or_key, bytes) else identity_key(app_or_key)
    return gate.check(key, token, aud=aud, iss=BASE, now=int(time.time()), typ=typ)


auth, app = build()
anna = auth.create_user("anna", password=PW, roles=["editors"], display_name="Anna Berg")
bot = auth.create_service("ci-bot", roles=["editors"])
key = auth.create_api_key(bot, name="ci")["key"]
secret = auth.create_app_password(anna, "Phone calendar", hosts=[DAV])["secret"]
session, _ = auth.start_session(anna, "password")
SLOTS = {"user": "Remote-User", "name": "Remote-Name", "email": "Remote-Email", "groups": "Remote-Groups"}
SLOTS.update({"id": "Remote-Id", "auth": "Remote-Auth", "kind": "Remote-Kind", "perms": "Remote-Permissions"})

# ══ I1: every kind of sign-in gets one, its claims are the headers ════════════════════════════════════════════════
basic = "Basic " + base64.b64encode(f"anna:{secret}".encode()).decode()
answers = {
    "session": forward(app, cookie=session, auth=auth),
    "apikey": forward(app, {"X-Api-Key": key}),
    "app-password": forward(app, {"Authorization": basic}, host=DAV),
}
for kind, r in answers.items():
    assert r.status_code == 200, (kind, r.status_code)
    token = r.headers["X-TinySesam-Identity"]
    claims = check(app, token, aud=DAV if kind == "app-password" else APP)
    assert claims, (kind, "the identity token does not pass the check")
    assert claims["ts_auth"] == kind == r.headers["Remote-Auth"], (kind, claims)
    for slot, header in SLOTS.items():
        assert claims["ts_" + slot] == r.headers[header], (kind, slot, claims["ts_" + slot], r.headers[header])
    assert claims["sub"] == r.headers["Remote-Id"] and claims["exp"] - claims["nbf"] == 60
    head = json.loads(gate._read_b64u(token.split(".")[0]))
    assert head == {"alg": "EdDSA", "typ": TYP, "kid": head["kid"]}, head
    assert "x-tinysesam-gate-cookie" not in {k.lower() for k in r.headers}, (kind, "a cookie went out")
assert check(app, answers["apikey"].headers["X-TinySesam-Identity"])["ts_kind"] == "service"
# OAuth: the route needs a whole authorization flow (test_remote_auth.py drives it); the token comes from the same
# function with the values of an OAuth sign-in.
u = dict(auth._as_dict(auth.store.get_user(anna)), _via="oauth")
values = auth._forward_values(u, APP)
claims = check(app, auth._identity_token(u, f"https://{APP}/mcp", [], values))
assert claims["ts_auth"] == "oauth" and claims["ts_user"] == "anna", claims
ok("I1: session, API key, app password and OAuth each get an identity token; its claims equal the Remote-* headers")

# ══ I2: never a gate token, never verified by the gate key ═══════════════════════════════════════════════════════
gate_key = base64.b64decode(auth.gate_public_key())
assert gate_key != identity_key(app), "the identity key is the gate key"
for r in answers.values():
    token = r.headers["X-TinySesam-Identity"]
    assert check(gate_key, token) is None, "the gate key verifies an identity token"
    assert check(gate_key, token, typ=gate.TOKEN_TYPE) is None, "an identity token passes as a gate token"
    assert check(app, token, typ=gate.TOKEN_TYPE) is None, "the identity token is taken for its own type's opposite"
# With the gate on, a session gets both — two different tokens of two types under two keys; an API key still no gate one.
auth_g, app_g = build(gate_token_enabled=True)
anna_g = auth_g.create_user("anna", password=PW)
tok_g, _ = auth_g.start_session(anna_g, "password")
r = forward(app_g, cookie=tok_g, auth=auth_g)
gate_token, ident = r.headers["X-TinySesam-Gate-Token"], r.headers["X-TinySesam-Identity"]
assert gate_token != ident and check(app_g, gate_token) is None and check(app_g, ident)
assert gate.check(base64.b64decode(auth_g.gate_public_key()), gate_token, aud=APP, iss=BASE, now=int(time.time()))
key_g = auth_g.create_api_key(anna_g, name="ci")["key"]
r = forward(app_g, {"X-Api-Key": key_g})
names = {k.lower() for k in r.headers}
assert (
    "x-tinysesam-identity" in names and "x-tinysesam-gate-cookie" not in names and "x-tinysesam-gate-token" not in names
)
ok("I2: the gate key verifies no identity token, the identity key no gate token; an API key still gets no gate token")

# ══ I3: bound to the host and the required roles ═════════════════════════════════════════════════════════════════
r = forward(app, {"X-Api-Key": key}, host="other.example.com")
assert "x-tinysesam-identity" not in {k.lower() for k in r.headers}, "a token for a host this installation protects not"
r = forward(app, {"X-Api-Key": key}, query="?roles=editors")
assert r.status_code == 200
token = r.headers["X-TinySesam-Identity"]
assert check(app, token, aud=APP + "|roles=editors") and check(app, token) is None
assert check(app, forward(app, {"X-Api-Key": key}).headers["X-TinySesam-Identity"], aud=APP + "|roles=editors") is None
ok("I3: no token for a foreign host; the required roles are in the audience, a token without them fits no such route")

# ══ I4: a changed claim, an expired token ═════════════════════════════════════════════════════════════════════════
token = answers["apikey"].headers["X-TinySesam-Identity"]
h, body, sig = token.split(".")
content = gate._read_b64u(body).decode().replace('"ts_groups":"editors"', '"ts_groups":"admin"')
assert '"ts_groups":"admin"' in content
assert check(app, h + "." + gate._b64u(content.encode()) + "." + sig) is None
claims = check(app, token)
assert gate.check(identity_key(app), token, aud=APP, iss=BASE, now=claims["exp"], typ=TYP) is None
ok("I4: a changed claim breaks the signature; at exp the token is over")

# ══ I5: off by default — no header, no key set, no key ════════════════════════════════════════════════════════════
auth_off, app_off = build(identity_token_enabled=False)
off_key = auth_off.create_api_key(auth_off.create_service("svc"), name="ci")["key"]
r = forward(app_off, {"X-Api-Key": off_key})
assert r.status_code == 200 and "x-tinysesam-identity" not in {k.lower() for k in r.headers}
assert TestClient(app_off, base_url="http://testserver").get("/auth/identity/jwks.json").status_code == 404
assert not auth_off.store.key_ring_rows(K.IDENTITY), "a key without identity tokens"
assert TinySesamConfig().identity_token_enabled is False
ok("I5: off by default: no header, the key set 404, no identity key created")

# ══ I6: renamed and omitted slots — the claims follow the headers ═════════════════════════════════════════════════
auth_r, app_r = build(forward_headers={"user": "X-User", "groups": "X-Groups"})
svc_r = auth_r.create_service("svc", roles=["editors"])
r = forward(app_r, {"X-Api-Key": auth_r.create_api_key(svc_r, name="ci")["key"]})
claims = check(app_r, r.headers["X-TinySesam-Identity"])
assert claims["ts_user"] == r.headers["X-User"] and claims["ts_groups"] == r.headers["X-Groups"] == "editors"
assert "ts_email" not in claims and "ts_name" not in claims and claims["ts_kind"] == "service", claims
ok("I6: renamed slots are signed as they are sent, omitted ones are not signed, ts_kind always is")

# ══ I7: the claim is what the application reads: spaces at both ends and control characters gone ═════════════════
auth.store._exec("UPDATE users SET display_name=? WHERE id=?", ("  Anna\x01 Berg ", anna))
r = forward(app, cookie=session, auth=auth)
assert check(app, r.headers["X-TinySesam-Identity"])["ts_name"] == "Anna Berg", "the claim keeps what HTTP trims"
auth.store._exec("UPDATE users SET display_name=? WHERE id=?", ("Anna Berg", anna))
ok("I7: control characters and surrounding spaces are not in the claim (an HTTP parser trims them from the header)")

# ══ I8: too large is not issued, and logged ═══════════════════════════════════════════════════════════════════════
records = []
handler = logging.Handler()
handler.emit = records.append
logging.getLogger("tinysesam.security").addHandler(handler)
saved = gate.MAX_TOKEN_BYTES
gate.MAX_TOKEN_BYTES = 200
try:
    r = forward(app, {"X-Api-Key": key})
finally:
    gate.MAX_TOKEN_BYTES = saved
    logging.getLogger("tinysesam.security").removeHandler(handler)
assert r.status_code == 200 and "x-tinysesam-identity" not in {k.lower() for k in r.headers}
assert any("identity token not issued" in rec.getMessage() for rec in records), [rec.getMessage() for rec in records]
ok("I8: a token above the client limit is not sent (the signed client then refuses), and the security log says why")

# ══ I9: configuration ═════════════════════════════════════════════════════════════════════════════════════════════
for ttl in (9, 301):
    try:
        build(identity_token_ttl_sec=ttl)
    except ConfigError as e:
        assert "identity_token_ttl_sec" in str(e), e
    else:
        raise AssertionError(f"identity_token_ttl_sec={ttl} starts")
try:
    build(forward_auth_enabled=False)
except ConfigError as e:
    assert "identity_token_enabled=True without forward_auth_enabled=True" in str(e), e
else:
    raise AssertionError("identity tokens without forward auth start")
auth_t, app_t = build(identity_token_ttl_sec=300)
svc_t = auth_t.create_service("svc")
claims = check(
    app_t, forward(app_t, {"X-Api-Key": auth_t.create_api_key(svc_t, name="ci")["key"]}).headers["X-TinySesam-Identity"]
)
assert claims["exp"] - claims["nbf"] == 300
ok("I9: lifetime 10–300 s, and no identity token without forward auth")

# ══ I10: its own key: a file, the environment, rotation in the key set ════════════════════════════════════════════
d = tempfile.mkdtemp()
seed = os.urandom(32)
key_file = os.path.join(d, "identity.key")
with open(key_file, "w", encoding="ascii") as f:
    f.write(base64.b64encode(seed).decode() + "\n")
os.chmod(key_file, 0o600)
auth_k, app_k = build(identity_key_file=key_file)
assert identity_key(app_k) == gate.public_raw(K.gate_private(seed))
os.environ[K.ENV[K.IDENTITY]] = base64.b64encode(seed).decode()
try:
    auth_e, app_e = build()
    assert identity_key(app_e) == gate.public_raw(K.gate_private(seed)), "TINYSESAM_IDENTITY_KEY is not used"
finally:
    del os.environ[K.ENV[K.IDENTITY]]
assert K.IDENTITY in K.PURPOSES and K.IDENTITY in K.SIGNING and K.FILE_FIELD[K.IDENTITY] == "identity_key_file"
assert K.OVERLAP_SEC[K.IDENTITY] >= gate.IDENTITY_TTL_MAX + 60
ok("I10: the identity key from identity_key_file or TINYSESAM_IDENTITY_KEY; a purpose of its own with an overlap")

# ══ I11: the gateway switches it on from the environment ══════════════════════════════════════════════════════════
from tinysesam import gateway  # noqa: E402

saved_env = dict(os.environ)
try:
    os.environ.update(
        {
            "TINYSESAM_OIDC_ISSUER": "https://idp.example.com",
            "TINYSESAM_OIDC_CLIENT_ID": "gate",
            "TINYSESAM_OIDC_CLIENT_SECRET": "s",
            "TINYSESAM_BASE_URL": BASE,
            "TINYSESAM_IDENTITY_TOKEN": "1",
            "TINYSESAM_IDENTITY_TTL_SEC": "30",
        }
    )
    os.environ.pop("TINYSESAM_CONFIG", None)
    g = gateway.config_from_env()
    assert g.identity_token_enabled is True and g.identity_token_ttl_sec == 30, g
    overlay = gateway.environment_overlay()
    assert overlay["identity_token_enabled"] is True and overlay["identity_token_ttl_sec"] == 30, overlay
finally:
    os.environ.clear()
    os.environ.update(saved_env)
ok("I11: TINYSESAM_IDENTITY_TOKEN and TINYSESAM_IDENTITY_TTL_SEC reach the gateway, with and without a file")

# ══ I12: the vectors of signed header mode are this path's output ═════════════════════════════════════════════════
spec = importlib.util.spec_from_file_location("_identity_vectors", ROOT / "scripts" / "_identity_vectors.py")
iv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(iv)
fresh = iv.build()["identity.json"]
assert (ROOT / "spec" / "vectors" / "identity.json").read_text(encoding="utf-8") == fresh, (
    "stale vectors — run: python scripts/_identity_vectors.py"
)
doc = json.loads(fresh)
assert doc["format"] == 1 and doc["kind"] == "identity"
key_i = gate._read_b64u(doc["keys"]["I"]["public_jwk"]["x"])
valid = 0
for v in doc["vectors"]:
    jws, inp, exp = v["input"]["identity_header"], v["input"], v["expect"]
    verdict = gate.check(key_i, jws, aud=inp["audience"], iss=inp["issuer"], now=inp["now"], typ=TYP) if jws else None
    if exp["ok"]:
        valid += 1
        # The proxy-side check without leeway: a valid vector holds at its moment (now + leeway covers the clock).
        assert gate.check(key_i, jws, aud=inp["audience"], iss=inp["issuer"], now=iv.NOW, typ=TYP), v["id"]
    # The header tripwire and the clock (with the client's leeway) and the lifetime cap are the client's checks, not
    # the proxy-side `gate.check`; every other attack is on the token, and TinySesam's own check refuses it too.
    elif exp["error"] not in ("header_mismatch", "unauthenticated", "expired", "not_yet_valid", "lifetime"):
        assert verdict is None, (v["id"], "TinySesam's own check accepts an attack on the token")
assert valid >= 6 and len(doc["vectors"]) >= 20
ok(f"I12: spec/vectors/identity.json current to the generator ({len(doc['vectors'])} vectors, {valid} valid)")

print("OK test_identity_token")
