"""DPoP for service tokens (T-68, RFC 9449, ADR-13 amendment): a service's access token bound to its key.

What it proves, one negative test per rule (the mutation that turns each red is listed in the PR):

- the token endpoint: a service that sends a valid proof gets `token_type: DPoP`, the token row holds the key's
  thumbprint (`cnf.jkt`); without a proof it stays `Bearer`; a bad proof (`htm`, `htu`, two headers) is refused with
  `invalid_dpop_proof` and issues nothing; the metadata (RFC 8414, RFC 9728) advertises the algorithms;
- forward auth with a bound token: passes only with `Authorization: DPoP` and a valid proof of the bound key for exactly
  this request — refused as a bearer token, without a proof, with another method or URL (query and fragment do not
  count, case of scheme and host and the default port neither), without or with a wrong `ath`, with an `iat` too old
  or ahead, with a `jti` used before, signed by another key, with an algorithm off the list or not of the key's type
  (`none`, `HS256`, `ES256` on an Ed25519 key), a wrong or missing `typ`, a private `jwk`, from a peer outside
  `trusted_proxies`, without `X-Forwarded-Method`; an unbound token in the `DPoP` scheme is refused too; a refusal
  answers `WWW-Authenticate: DPoP`;
- the `jti` is noted only after every other check passed — a refused proof neither fills the table nor burns its jti;
- the reference client: `pair(…, dpop=True)` binds every token, signs a proof per request (through a stand-in proxy
  into `/auth/forward`), refuses a token the server did not bind, and drops a token whose key another process rotated;
- housekeeping drops proofs too old to matter; a database of schema 30 opens and gets the two tables.
"""

from voraussetzung import braucht_modul  # noqa: E402

braucht_modul("joserfc", extra="services")

import base64
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import time
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI
from fastapi.testclient import TestClient
from joserfc import jws
from joserfc.jwk import OKPKey

from tinysesam import TinySesam, TinySesamConfig
from tinysesam import client as SC
from tinysesam import oauth_dpop as DP
from tinysesam import oauth_services as OS
from tinysesam.store import Store

BASE = "https://auth.example.com"
RESOURCE = "https://app.example.com/api"
TOKEN_URL = BASE + "/auth/oauth/token"
APP_URL = "https://app.example.com/api/things"


def ok(msg):
    print("  ✓", msg)


d = tempfile.mkdtemp()
auth = TinySesam(
    TinySesamConfig(
        db_path=os.path.join(d, "t.db"),
        base_url=BASE,
        cookie_secure=False,
        passkey_enabled=False,
        forward_auth_enabled=True,
        oauth_enabled=True,
        oauth_service_clients=True,
        oauth_resources=[RESOURCE],
        trusted_redirect_hosts=["app.example.com"],
        available_roles=["backup"],
        lang="en",
    )
)
app = FastAPI()
app.include_router(auth.router())
# The peer of every request is a trusted proxy (127.0.0.1, the default of `trusted_proxies`); `stranger` is not.
c = TestClient(app, base_url="http://testserver", client=("127.0.0.1", 50000), follow_redirects=False)
stranger = TestClient(app, base_url="http://testserver", client=("203.0.113.9", 50000), follow_redirects=False)
svc_uid = auth.create_service("backup", roles=["backup"])
KEYDIR = tempfile.mkdtemp()


def transport_for(client):
    """The reference client's HTTP into the test client; a request to the application goes to `/auth/forward` as a
    proxy would send it (X-Forwarded-*, the client's Authorization and DPoP headers)."""

    def transport(method, url, headers, body):
        u = urlsplit(url)
        if u.hostname == "app.example.com":
            h = {k: v for k, v in headers.items() if k.lower() in ("authorization", "dpop")}
            h.update(
                {
                    "X-Forwarded-Proto": u.scheme,
                    "X-Forwarded-Host": u.netloc,
                    "X-Forwarded-Uri": u.path + (("?" + u.query) if u.query else ""),
                    "X-Forwarded-Method": method,
                }
            )
            r = client.get("/auth/forward", headers=h)
        else:
            path = u.path + (("?" + u.query) if u.query else "")
            r = client.request(method, path, headers=headers, content=body or None)
        return SC.Response(r.status_code, {k.lower(): v for k, v in r.headers.items()}, r.content)

    return transport


T = transport_for(c)


def pair(name, dpop=True, transport=T):
    code = auth.create_service_pairing(svc_uid, name=name, resources=[RESOURCE])["code"]
    return SC.ServiceClient.pair(BASE, code, os.path.join(KEYDIR, name, "client.json"), transport=transport, dpop=dpop)


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def proof(key, method="GET", url=APP_URL, token=None, header=None, drop=(), **claims):
    """A proof signed with `key` (a client key dict), its claims and header changeable."""
    k = OKPKey.import_key(key["jwk"])
    c_ = {"jti": os.urandom(12).hex(), "htm": method, "htu": url, "iat": int(time.time())}
    if token is not None:
        c_["ath"] = DP.ath_of(token)
    c_.update(claims)
    for name in drop:
        c_.pop(name, None)
    h = {"alg": key["alg"], "typ": "dpop+jwt", "jwk": SC.public_jwk(key)}
    h.update(header or {})
    h = {n: v for n, v in h.items() if v is not None}
    return jws.serialize_compact(h, json.dumps(c_).encode(), k, algorithms=[h.get("alg", key["alg"])])


def raw_jws(header, claims, sign_with=None):
    h = b64u(json.dumps(header).encode())
    p = b64u(json.dumps(claims).encode())
    sig = sign_with(f"{h}.{p}".encode()) if sign_with else b""
    return f"{h}.{p}.{b64u(sig)}"


def forward(token, proofs=(), scheme="DPoP", method="GET", uri="/api/things", host="app.example.com", via=None):
    h = [
        ("X-Forwarded-Proto", "https"),
        ("X-Forwarded-Host", host),
        ("X-Forwarded-Uri", uri),
    ]
    if method:
        h.append(("X-Forwarded-Method", method))
    if token:
        h.append(("Authorization", f"{scheme} {token}"))
    for p in proofs:
        h.append(("DPoP", p))
    return (via or c).get("/auth/forward", headers=h)


def refused(r, error="invalid_dpop_proof"):
    assert r.status_code == 401, (r.status_code, dict(r.headers))
    challenge = r.headers.get("www-authenticate", "")
    assert challenge.startswith("DPoP ") and f'error="{error}"' in challenge, challenge
    assert "remote-user" not in r.headers


def proof_rows():
    return auth.store._one("SELECT COUNT(*) AS n FROM oauth_dpop_proof")["n"]


def token_request(sc, dpop_headers=()):
    form = {
        "grant_type": "client_credentials",
        "client_assertion_type": OS.ASSERTION_TYPE,
        "client_assertion": sc._assertion(sc._state["key"]),
    }
    return c.post("/auth/oauth/token", data=form, headers=[("DPoP", p) for p in dpop_headers])


# ---------------------------------------------------------------- metadata
m = c.get("/.well-known/oauth-authorization-server").json()
assert set(m["dpop_signing_alg_values_supported"]) == {"Ed25519", "EdDSA", "ES256"}, m
pr = c.get(
    "/.well-known/oauth-protected-resource/api",
    headers={"X-Forwarded-Host": "app.example.com", "X-Forwarded-Proto": "https"},
)
assert pr.status_code == 200 and pr.json()["resource"] == RESOURCE, (pr.status_code, pr.text)
assert pr.json()["dpop_bound_access_tokens_required"] is False, pr.json()
assert set(pr.json()["dpop_signing_alg_values_supported"]) == {"Ed25519", "EdDSA", "ES256"}
ok("metadata: the DPoP algorithms are advertised (RFC 8414 §2, RFC 9728 §2), DPoP not required")

# ---------------------------------------------------------------- the token endpoint
sc = pair("dpop-a")
key = sc._state["key"]
jkt = OKPKey.import_key(SC.public_jwk(key)).thumbprint()
r = token_request(sc, [proof(key, "POST", TOKEN_URL)])
assert r.status_code == 200 and r.json()["token_type"] == "DPoP", r.text
tok = r.json()["access_token"]
row = auth.store.oauth_token(auth._oauth.digest(tok))
assert row["dpop_jkt"] == jkt, (row["dpop_jkt"], jkt)
assert any(
    f"dpop={jkt}" in (e["detail"] or "") for e in auth.store.recent_audit(50) if e["event"] == "oauth_service_token"
)
r = token_request(sc)
assert r.status_code == 200 and r.json()["token_type"] == "Bearer", r.text
bearer = r.json()["access_token"]
assert auth.store.oauth_token(auth._oauth.digest(bearer))["dpop_jkt"] is None
ok("token endpoint: a valid proof → token_type DPoP, the row bound to the key's thumbprint; no proof → Bearer")

before = auth.store._one("SELECT COUNT(*) AS n FROM oauth_token")["n"]
for bad, why in (
    ([proof(key, "GET", TOKEN_URL)], "htm"),
    ([proof(key, "POST", BASE + "/auth/oauth/revoke")], "htu"),
    ([proof(key, "POST", TOKEN_URL), proof(key, "POST", TOKEN_URL)], "two headers"),
    (["not.a.jws"], "malformed"),
):
    r = token_request(sc, bad)
    assert r.status_code == 400 and r.json()["error"] == "invalid_dpop_proof", (why, r.text)
assert auth.store._one("SELECT COUNT(*) AS n FROM oauth_token")["n"] == before
ok(
    "token endpoint: a proof for another method or URL, two DPoP headers, a malformed proof → invalid_dpop_proof, no token"
)

# ---------------------------------------------------------------- forward auth with a bound token
r = forward(tok, [proof(key, token=tok)])
assert r.status_code == 200 and r.headers["remote-user"] == "backup", (r.status_code, dict(r.headers))
ok("forward auth: Authorization: DPoP + a proof of the bound key for this request → 200")

refused(forward(tok, [proof(key, token=tok)], scheme="Bearer"), "invalid_token")
refused(forward(tok, []))
ok("forward auth: the bound token as a Bearer token, or without a proof → refused (DPoP challenge)")

refused(forward(tok, [proof(key, "POST", token=tok)]))
refused(forward(tok, [proof(key, url="https://app.example.com/api/other", token=tok)]))
refused(forward(tok, [proof(key, url="https://evil.example.com/api/things", token=tok)]))
refused(forward(tok, [proof(key, url="http://app.example.com/api/things", token=tok)]))
assert forward(tok, [proof(key, url="HTTPS://App.Example.COM:443/api/things", token=tok)]).status_code == 200
assert forward(tok, [proof(key, url=APP_URL + "?q=1#f", token=tok)], uri="/api/things?q=2").status_code == 200
assert (
    forward(tok, [proof(key, url="https://app.example.com/api/%7ething", token=tok)], uri="/api/~thing").status_code
    == 200
)
ok(
    "htm/htu: another method, path, host or scheme → refused; case of scheme and host, the default port, query, "
    "fragment and an encoded unreserved character do not count (RFC 9449 §4.3, RFC 3986 §6.2.2/§6.2.3)"
)

refused(forward(tok, [proof(key, drop=("ath",))]))
refused(forward(tok, [proof(key, token=bearer)]))
ok("ath: missing, or the hash of another token → refused")

now = int(time.time())
refused(forward(tok, [proof(key, token=tok, iat=now - DP.MAX_AGE - OS.CLOCK_SKEW - 5)]))
refused(forward(tok, [proof(key, token=tok, iat=now + OS.CLOCK_SKEW + 5)]))
refused(forward(tok, [proof(key, token=tok, drop=("iat",))]))
assert forward(tok, [proof(key, token=tok, iat=now - DP.MAX_AGE + 5)]).status_code == 200
ok(f"iat: older than {DP.MAX_AGE} s (+ skew), ahead of the clock, or missing → refused; inside the window → 200")

p_once = proof(key, token=tok)
assert forward(tok, [p_once]).status_code == 200
refused(forward(tok, [p_once]))
refused(forward(tok, [proof(key, token=tok, drop=("jti",))]))
ok("jti: a proof used once is refused the second time; a proof without jti too")

other = SC.new_key()
refused(forward(tok, [proof(other, token=tok)]))
ok("a valid proof of another key → refused (the proof's key must be the token's cnf.jkt)")

assert forward(tok, [proof(key, token=tok, header={"alg": "EdDSA"})]).status_code == 200
none_proof = raw_jws(
    {"alg": "none", "typ": "dpop+jwt", "jwk": SC.public_jwk(key)},
    {"jti": "n" * 12, "htm": "GET", "htu": APP_URL, "iat": now, "ath": DP.ath_of(tok)},
)
refused(forward(tok, [none_proof]))
hs_proof = raw_jws(
    {"alg": "HS256", "typ": "dpop+jwt", "jwk": SC.public_jwk(key)},
    {"jti": "h" * 12, "htm": "GET", "htu": APP_URL, "iat": now, "ath": DP.ath_of(tok)},
    sign_with=lambda m: __import__("hmac").new(key["jwk"]["x"].encode(), m, hashlib.sha256).digest(),
)
refused(forward(tok, [hs_proof]))
es_on_ed = raw_jws(
    {"alg": "ES256", "typ": "dpop+jwt", "jwk": SC.public_jwk(key)},
    {"jti": "e" * 12, "htm": "GET", "htu": APP_URL, "iat": now, "ath": DP.ath_of(tok)},
    sign_with=lambda m: b"\x00" * 64,
)
refused(forward(tok, [es_on_ed]))
ok("alg: none, HS256 and ES256 on an Ed25519 key → refused; EdDSA (the older name of Ed25519) → 200")

refused(forward(tok, [proof(key, token=tok, header={"typ": "JWT"})]))
refused(forward(tok, [proof(key, token=tok, header={"typ": None})]))
refused(forward(tok, [proof(key, token=tok, header={"jwk": dict(key["jwk"])})]))
refused(forward(tok, [proof(key, token=tok, header={"jwk": None})]))
string_jwk = raw_jws(  # joserfc would not write it: assembled and signed by hand with the right key
    {"alg": "Ed25519", "typ": "dpop+jwt", "jwk": json.dumps(SC.public_jwk(key))},
    {"jti": "s" * 12, "htm": "GET", "htu": APP_URL, "iat": int(time.time()), "ath": DP.ath_of(tok)},
    sign_with=OKPKey.import_key(key["jwk"]).private_key.sign,
)
refused(forward(tok, [string_jwk]))
ok("typ JWT or none, a jwk with its private part, no jwk, a jwk as a string → refused")

refused(forward(tok, [proof(key, token=tok)], via=stranger))
refused(forward(tok, [proof(key, token=tok)], method=None))
ok("a peer outside trusted_proxies, or no X-Forwarded-Method → refused (the forwarded method and URL count only then)")

refused(forward(bearer, [proof(key, token=bearer)]), "invalid_token")
assert forward(bearer, [], scheme="Bearer").status_code == 200
ok("an unbound token in the DPoP scheme → refused; as a Bearer token it works as before")

# ---------------------------------------------------------------- the jti is noted last
n = proof_rows()
p_reused = proof(key, token=bearer, jti="reused-jti-1")  # ath of another token: refused before the jti is noted
refused(forward(tok, [p_reused]))
refused(forward(tok, [proof(other, token=tok, jti="reused-jti-2")]))
assert proof_rows() == n, "a refused proof wrote a jti"
assert forward(tok, [proof(key, token=tok, jti="reused-jti-1")]).status_code == 200
assert proof_rows() == n + 1
ok("a refused proof notes no jti (a stranger cannot fill the table) — the same jti in a valid proof still passes")

# ---------------------------------------------------------------- the reference client
r = sc.request("GET", APP_URL)
assert r.status == 200, (r.status, r.body)
r = sc.request("GET", APP_URL + "?page=2")
assert r.status == 200, (r.status, r.body)
assert sc.authorization("GET", APP_URL)["Authorization"].startswith("DPoP ")
with open(sc.key_file, encoding="utf-8") as fh:
    stored_state = json.load(fh)
assert sc.info()["dpop"] is True and stored_state["dpop"] is True
cached = sc.token()
assert (
    auth.store.oauth_token(auth._oauth.digest(cached))["dpop_jkt"]
    == OKPKey.import_key(SC.public_jwk(sc._state["key"])).thumbprint()
)
ok("reference client: pair(dpop=True) binds the token, a proof per request passes forward auth, kept in the key file")

plain = pair("plain", dpop=False)
assert plain.authorization("GET", APP_URL)["Authorization"].startswith("Bearer ")
assert plain.request("GET", APP_URL).status == 200
ok("reference client without DPoP: bearer tokens as before")


def stripping(method, url, headers, body):
    """A proxy in front of the token endpoint that drops the DPoP header."""
    return T(method, url, {k: v for k, v in headers.items() if k.lower() != "dpop"}, body)


downgraded = SC.ServiceClient(sc.key_file, transport=stripping)
try:
    downgraded.token()
    raise AssertionError("the client accepted a bearer token although it asked for DPoP")
except SC.ServiceError as e:
    assert e.error == "dpop_not_bound", e
ok("reference client: a server answer without token_type DPoP is refused, never used as a bearer token")

seen = []


def recording(method, url, headers, body):
    r = T(method, url, headers, body)
    seen.append((urlsplit(url).hostname, r.status))
    return r


twin = SC.ServiceClient(sc.key_file, transport=recording)
old = twin.token()
sc.rotate_key()
seen.clear()
assert twin.request("GET", APP_URL).status == 200
assert twin.token() != old
assert ("app.example.com", 401) not in seen, f"the old token went out with a proof of the new key: {seen}"
ok("reference client: after another process rotated the key, its DPoP token is fetched anew for the new key")

# ---------------------------------------------------------------- housekeeping and schema
auth.store._exec("UPDATE oauth_dpop_proof SET expires_at = 1")
auth.gc()
assert proof_rows() == 0
ok("housekeeping: proofs past their window are deleted")

old_db = os.path.join(tempfile.mkdtemp(), "old.db")
Store(old_db).close()
raw = sqlite3.connect(old_db)
raw.execute("DROP TABLE oauth_dpop_proof")
raw.execute("DROP TABLE oauth_token_dpop")
raw.execute("PRAGMA user_version = 30")
raw.commit()
raw.close()
s31 = Store(old_db)
tables = {r[0] for r in s31.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
assert {"oauth_dpop_proof", "oauth_token_dpop"} <= tables and s31.db.execute("PRAGMA user_version").fetchone()[0] == 31
s31.close()
ok("schema 30 → 31: a database of the state before opens and gets the two tables")

# ---------------------------------------------------------------- htu normalisation
assert DP.htu_normal("HTTPS://A.Example.com:443/x%7e%2f?q#f") == "https://a.example.com/x~%2F"
assert DP.htu_normal("http://a.example.com:8080") == "http://a.example.com:8080/"
assert DP.htu_normal("https://user@a.example.com/") is None and DP.htu_normal("ftp://a.example.com/") is None
assert DP.htu_normal("https://[2001:db8::1]:443/p") == "https://[2001:db8::1]/p"
assert DP.htu_normal(None) is None and DP.htu_normal("https://a.example.com:99999/") is None
ok("htu_normal: scheme/host case, default port, empty path, escapes; no userinfo, no other scheme, no bad port")

print("test_oauth_dpop: all green")
