"""The tenant in the gate (T-176, ADR-20 point 9): `Remote-Tenant`, the claim `ts_tenant`, one gate key per instance.

What it proves:
- forward auth of a tenant sends `Remote-Tenant: <tenant ID>` and the gate token carries `ts_tenant` — the tenant of the
  application's host (X-Forwarded-Host, as nginx's auth_request and Traefik's forwardAuth send it to TinySesam's own
  address), never one the request names: a client's `Remote-Tenant` changes nothing, a session of another tenant is
  unknown there;
- `main` in tenant mode says `main`; without tenants neither header nor claim exist (the single-tenant mode unchanged),
  and `forward_headers["tenant"]` without tenants is a configuration error; with tenants it renames, never drops;
- one gate key per instance: every tenant signs with `main`'s keyring and serves the same JWKS; the tenants stay apart
  by `iss` (each tenant's base URL), `aud` (its host) and `ts_tenant`;
- a tenant issues gate tokens only for its own host names (aliases included), never for a host of `main`'s lists;
- the token checks with the Python gate client and its tenant mapping: acme's token on acme's host passes, on beta's
  host it fails (audience, then tenant), a forged `Remote-Tenant` in header mode fails;
- `tinysesam keys rotate --purpose gate --tenant` is refused: the key belongs to the instance;
- the identity token (ADR-21) the same way: signed with `main`'s identity key on every tenant host (one JWKS for all),
  `iss` the tenant's base URL, `aud` its host, `ts_tenant` its ID; `keys rotate --purpose identity --tenant` is refused.
"""

from __future__ import annotations

import base64
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import ConfigError, Tenants, TinySesam, TinySesamConfig, gate  # noqa: E402
from tinysesam import gate_client as gc  # noqa: E402

PW = "a long tenant password 4711"
PROXY = ("127.0.0.1", 50000)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def ok(name):
    print(f"  ✓ {name}")


def factory(auth):
    app = FastAPI()
    app.include_router(auth.router())
    return app


def config(folder, **kw):
    base = dict(
        db_path=os.path.join(folder, "main.db"),
        base_url="https://auth.example.com",
        cookie_secure=False,
        csrf_enabled=False,
        passkey_enabled=False,
        lang="en",
        forward_auth_enabled=True,
        gate_token_enabled=True,
        identity_token_enabled=True,
        trusted_proxies=["127.0.0.1/32"],
        trusted_redirect_hosts=["app.example.com"],
    )
    base.update(kw)
    return TinySesamConfig(**base, tenants={"hoster_db": os.path.join(folder, "hoster.db")})


def proxy(asgi):
    """TinySesam behind the proxy: the forward-auth sub-request arrives at TinySesam's own address (nginx, Traefik)."""
    return TestClient(asgi, base_url="http://tinysesam.example.net:8000", client=PROXY)


def sign_in(asgi, host):
    c = TestClient(asgi, base_url=f"http://{host}", client=PROXY)
    r = c.post("/auth/login", data={"username": "ann", "password": PW}, follow_redirects=False)
    assert r.status_code == 303, (host, r.status_code, r.text[:200])
    return {k: v for k, v in c.cookies.items()}


def forward(asgi, host, cookies, **headers):
    return proxy(asgi).get(
        "/auth/forward",
        cookies=cookies,
        headers={"X-Forwarded-Host": host, "X-Forwarded-Proto": "https", "X-Forwarded-Uri": "/", **headers},
    )


def token_of(r):
    raw = r.headers.get("X-TinySesam-Gate-Cookie") or ""
    return raw.split(";", 1)[0].split("=", 1)[1] if raw else ""


D = tempfile.mkdtemp()
tenants = Tenants(config(D))
asgi = tenants.app(factory)
tenants.create_tenant("acme", ["acme.example.com", "docs.acme.example.com"])
tenants.create_tenant("beta", ["beta.example.com"])
for tid in ("main", "acme", "beta"):
    with tenants.open(tid) as auth:
        auth.create_user("ann", password=PW)

# ---------------------------------------------------------------- Remote-Tenant and ts_tenant
acme = sign_in(asgi, "acme.example.com")
r = forward(asgi, "acme.example.com", acme)
assert r.status_code == 200, (r.status_code, r.text[:200])
assert r.headers.get("Remote-Tenant") == "acme", dict(r.headers)
assert r.headers.get("Remote-User") == "ann"
tok = token_of(r)
assert tok, "no gate token for acme's own host"
with tenants.open("main") as main:
    instance_key = base64.b64decode(main.gate_public_key())
    main_jwks = main.gate_jwks()
claims = gate.check(instance_key, tok, aud="acme.example.com", iss="https://acme.example.com", now=int(time.time()))
assert claims and claims["ts_tenant"] == "acme", claims
ok(
    "forward auth of a tenant: Remote-Tenant and ts_tenant name it, the token is signed with the instance key and "
    "says iss = the tenant's base URL"
)

r = forward(asgi, "acme.example.com", acme, **{"Remote-Tenant": "beta"})
assert r.headers.get("Remote-Tenant") == "acme", "a client's Remote-Tenant changed the answer"
r = forward(asgi, "beta.example.com", acme)
assert r.status_code == 401 and "Remote-Tenant" not in r.headers, (r.status_code, dict(r.headers))
ok(
    "the tenant comes from the application's host, never from the request: a client's Remote-Tenant changes nothing, "
    "acme's session is unknown at beta"
)

r = forward(asgi, "docs.acme.example.com", acme)
assert r.status_code == 200 and r.headers["Remote-Tenant"] == "acme"
r_alias_tok = token_of(r)
assert r_alias_tok and gate.check(
    instance_key, r_alias_tok, aud="docs.acme.example.com", iss="https://acme.example.com", now=int(time.time())
)
ok("an alias host of the tenant gets the tenant and a gate token for itself")

# ---------------------------------------------------------------- the identity token (ADR-21) per tenant
with tenants.open("main") as main:
    identity_jwks = main.identity_jwks()
assert len(identity_jwks["keys"]) == 1, identity_jwks
identity_key = gate._read_b64u(identity_jwks["keys"][0]["x"])
for tid, host in (("acme", "acme.example.com"), ("acme", "docs.acme.example.com"), ("beta", "beta.example.com")):
    r = forward(asgi, host, sign_in(asgi, host), **{"Remote-Tenant": "main"})
    jws = r.headers.get("X-TinySesam-Identity", "")
    iss = "https://" + host.removeprefix("docs.")
    c = gate.check(identity_key, jws, aud=host, iss=iss, now=int(time.time()), typ=gate.IDENTITY_TOKEN_TYPE)
    assert c and c["ts_tenant"] == tid and c["ts_user"] == "ann", (host, c)
    assert gate.check(instance_key, jws, aud=host, iss=iss, now=int(time.time()), typ=gate.IDENTITY_TOKEN_TYPE) is None
    with tenants.open(tid) as t:
        assert t.identity_jwks() == identity_jwks, (tid, "a tenant with an identity key of its own")
ok(
    "identity token per tenant: signed with the instance's identity key (one JWKS on every tenant), iss the tenant's "
    "base URL, aud its host, ts_tenant its ID — never the gate key"
)

# A request that names another host in X-Forwarded-Host than its Host: the tenant of X-Forwarded-Host decides.
r = TestClient(asgi, base_url="http://beta.example.com", client=PROXY).get(
    "/auth/forward", cookies=acme, headers={"X-Forwarded-Host": "acme.example.com", "X-Forwarded-Uri": "/"}
)
assert r.status_code == 200 and r.headers["Remote-Tenant"] == "acme", (r.status_code, dict(r.headers))
r = TestClient(asgi, base_url="http://acme.example.com", client=PROXY).get(
    "/auth/forward", cookies=acme, headers={"X-Forwarded-Host": "unknown.example.com", "X-Forwarded-Uri": "/"}
)
assert r.status_code == 404, ("an unknown application host fell back to the Host's tenant", r.status_code)
r = TestClient(asgi, base_url="http://acme.example.com", client=PROXY).get("/auth/forward", cookies=acme)
assert r.status_code == 200 and r.headers["Remote-Tenant"] == "acme", "without X-Forwarded-Host: the Host's tenant"
ok("forward auth picks the tenant of X-Forwarded-Host (unknown → 404, no fallback); without it the Host's")

# A tenant issues only for its own hosts: never for a host of main's trusted_redirect_hosts.
r = TestClient(asgi, base_url="http://acme.example.com", client=PROXY).get(
    "/auth/forward",
    cookies=acme,
    headers={"X-Forwarded-Host": "acme.example.com", "X-Original-URL": "https://app.example.com/"},
)
assert r.status_code in (200, 401, 403, 400) and not token_of(r), (r.status_code, dict(r.headers))
with tenants.open("acme") as a:
    assert a._gate_hosts() == {"acme.example.com", "docs.acme.example.com"}, a._gate_hosts()
with tenants.open("main") as m:
    assert {"auth.example.com", "app.example.com"} <= m._gate_hosts(), m._gate_hosts()
ok("a tenant issues gate tokens only for its own host names; main keeps the configured hosts")

main_cookies = sign_in(asgi, "auth.example.com")
r = forward(asgi, "auth.example.com", main_cookies)
assert r.status_code == 200 and r.headers["Remote-Tenant"] == "main", dict(r.headers)
ok("main in tenant mode says Remote-Tenant: main")

# ---------------------------------------------------------------- one gate key per instance
for tid in ("acme", "beta"):
    with tenants.open(tid) as a:
        assert a.gate_jwks() == main_jwks and a._gate_keyring is not None
        assert a.store.key_ring_rows("gate") == [], f"{tid} made a gate key of its own"
assert (
    TestClient(asgi, base_url="http://beta.example.com", client=PROXY).get("/auth/gate/jwks.json").json() == main_jwks
)
ok("one gate key per instance: every tenant signs with main's keyring, serves the same JWKS, keeps no key of its own")

# T-202: the proxy fetches the key set from TinySesam's service address (`jwk_url http://tinysesam:8000/…`), which
# names no tenant host — it gets the instance's key set there too, and from an unknown or archived host, never more.
tenants.create_tenant("gone", ["gone.example.com"])
tenants.set_tenant_state("gone", "archived")
tenants._drop("gone")  # creating it opened it
for base in ("http://tinysesam.example.net:8000", "http://unknown.example.org", "http://gone.example.com"):
    r = TestClient(asgi, base_url=base, client=PROXY).get("/auth/gate/jwks.json")
    assert r.status_code == 200 and r.json() == main_jwks, (base, r.status_code, r.text[:200])
    assert r.headers["cache-control"] == "public, max-age=300" and r.headers["x-content-type-options"] == "nosniff"
    assert all(set(k) <= {"kty", "crv", "x", "kid", "use", "alg"} for k in r.json()["keys"]), r.json()
r = TestClient(asgi, base_url="http://elsewhere.example.org", client=("203.0.113.9", 5000)).get("/auth/gate/jwks.json")
assert r.status_code == 200 and r.json() == main_jwks, "the key set is public: any peer, like /healthz"
for path in ("/auth/login", "/auth/gate/jwks.json/x", "/auth/approvals/jwks.json"):
    assert proxy(asgi).get(path).status_code == 404, path
assert proxy(asgi).post("/auth/gate/jwks.json").status_code == 404
assert "gone" not in {e.tenant_id for e in tenants._cache.values()}, "the archived tenant was opened for its key set"
off = Tenants(
    config(tempfile.mkdtemp(), forward_auth_enabled=False, gate_token_enabled=False, identity_token_enabled=False)
)
assert proxy(off.app(factory)).get("/auth/gate/jwks.json").status_code == 404, "forward auth off: no key set"
off.close()
ok(
    "the gate key set on every host (T-202): the service address, an unknown and an archived host get the instance's "
    "public keys from any peer, no tenant opened; nothing else answers there, and nothing at all with forward auth off"
)

# ---------------------------------------------------------------- the Python gate client with a tenant mapping
mapping = {"acme.example.com": "acme", "beta.example.com": "beta"}
pub = base64.b64encode(instance_key).decode()
acme_client = gc.GateClient(
    mode="token", issuer="https://acme.example.com", audience="acme.example.com", gate_keys=[pub], tenants=mapping
)
ident = acme_client.identify({"Cookie": f"{gc.DEFAULT_GATE_COOKIE}={tok}"}, host="acme.example.com")
assert ident.tenant == "acme" and ident.user == "ann", ident
for host, error in (("beta.example.com", gc.TenantError), ("other.example.com", gc.TenantError)):
    try:
        acme_client.identify({"Cookie": f"{gc.DEFAULT_GATE_COOKIE}={tok}"}, host=host)
    except error:
        pass
    else:
        raise AssertionError(f"acme's token passed with host {host}")
beta_client = gc.GateClient(
    mode="token", issuer="https://beta.example.com", audience="beta.example.com", gate_keys=[pub], tenants=mapping
)
try:
    beta_client.identify({"Cookie": f"{gc.DEFAULT_GATE_COOKIE}={tok}"}, host="beta.example.com")
except gc.IssuerError:
    pass
else:
    raise AssertionError("acme's token passed at beta")
plain = gc.GateClient(mode="token", issuer="https://acme.example.com", audience="acme.example.com", gate_keys=[pub])
assert plain.identify({"Cookie": f"{gc.DEFAULT_GATE_COOKIE}={tok}"}).tenant == ""
header = gc.GateClient(mode="header", tenants=mapping)
r = forward(asgi, "acme.example.com", acme)
pairs = [(k, v) for k, v in r.headers.items() if k.lower().startswith("remote-")]
assert header.identify(pairs, host="acme.example.com").tenant == "acme"
try:
    header.identify(pairs, host="beta.example.com")
except gc.TenantError:
    pass
else:
    raise AssertionError("acme's headers passed on beta's host")
ok(
    "the gate client with a tenant mapping: acme's token and headers pass on acme's host, fail on beta's (issuer, "
    "tenant); without a mapping the tenant is ignored"
)

tenants.close()

# ---------------------------------------------------------------- without tenants nothing changes
S = tempfile.mkdtemp()
single = TinySesam(
    TinySesamConfig(
        db_path=os.path.join(S, "s.db"),
        base_url="https://auth.example.com",
        cookie_secure=False,
        csrf_enabled=False,
        forward_auth_enabled=True,
        gate_token_enabled=True,
        trusted_proxies=["127.0.0.1/32"],
        lang="en",
    )
)
assert "tenant" not in single._forward_header_map(), single._forward_header_map()
app = FastAPI()
app.include_router(single.router())
single.create_user("ann", password=PW)
c = TestClient(app, base_url="http://auth.example.com", client=PROXY)
assert c.post("/auth/login", data={"username": "ann", "password": PW}, follow_redirects=False).status_code == 303
r = c.get("/auth/forward", headers={"X-Forwarded-Host": "auth.example.com", "X-Forwarded-Uri": "/"})
assert r.status_code == 200 and "remote-tenant" not in {k.lower() for k in r.headers}, dict(r.headers)
assert "ts_tenant" not in gate.check(
    base64.b64decode(single.gate_public_key()),
    token_of(r),
    aud="auth.example.com",
    iss="https://auth.example.com",
    now=int(time.time()),
)
# Config fields are read at request time: a mapping changed afterwards to name the slot still sends no tenant.
single.cfg.forward_headers = {"user": "Remote-User", "tenant": "Remote-Tenant"}
r = c.get("/auth/forward", headers={"X-Forwarded-Host": "auth.example.com", "X-Forwarded-Uri": "/"})
assert r.status_code == 200 and "remote-tenant" not in {k.lower() for k in r.headers}, dict(r.headers)
single.cfg.forward_headers = {}
single.close()
try:
    TinySesam(
        TinySesamConfig(
            db_path=os.path.join(tempfile.mkdtemp(), "x.db"),
            forward_headers={"user": "Remote-User", "tenant": "Remote-Tenant"},
        )
    )
except ConfigError as e:
    assert "forward_headers['tenant']" in str(e), e
else:
    raise AssertionError("forward_headers['tenant'] without tenants accepted")
ok("without tenants: no Remote-Tenant, no ts_tenant; forward_headers['tenant'] is a configuration error")

R = tempfile.mkdtemp()
renamed = Tenants(config(R, forward_headers={"user": "Remote-User", "kind": "Remote-Kind", "tenant": "X-Tenant"}))
ra = renamed.app(factory)
renamed.create_tenant("acme", ["acme.example.com"])
with renamed.open("acme") as a:
    a.create_user("ann", password=PW)
r = forward(ra, "acme.example.com", sign_in(ra, "acme.example.com"))
assert r.headers.get("X-Tenant") == "acme" and "Remote-Tenant" not in r.headers, dict(r.headers)
renamed.close()
for value in ("", []):
    try:
        Tenants(config(tempfile.mkdtemp(), forward_headers={"user": "Remote-User", "tenant": value}))
    except ConfigError as e:
        assert "forward_headers['tenant']" in str(e), e
    else:
        raise AssertionError(f"forward_headers['tenant']={value!r} dropped the tenant")
reduced = Tenants(config(tempfile.mkdtemp(), forward_headers={"user": "Remote-User"}))
with reduced.open("main") as m:
    assert m._forward_header_map().get("tenant") == "Remote-Tenant"
reduced.close()
ok("with tenants: forward_headers renames the tenant slot, never drops it; a reduced mapping still sends it")

# ---------------------------------------------------------------- the command line
env = dict(os.environ, PYTHONPATH=ROOT)
toml = os.path.join(D, "t.toml")
with open(toml, "w", encoding="utf-8") as f:
    f.write(
        f'db_path = "{os.path.join(D, "main.db")}"\nbase_url = "https://auth.example.com"\n'
        f'[tenants]\nhoster_db = "{os.path.join(D, "hoster.db")}"\n'
    )
p = subprocess.run(
    [sys.executable, "-m", "tinysesam", "keys", "rotate", "--purpose", "gate", "--tenant", "acme", "--config", toml],
    capture_output=True,
    text=True,
    env=env,
    timeout=60,
)
assert p.returncode == 1 and "belongs to the instance" in p.stderr, (p.returncode, p.stdout, p.stderr)
p = subprocess.run(
    [
        sys.executable,
        "-m",
        "tinysesam",
        "keys",
        "rotate",
        "--purpose",
        "identity",
        "--tenant",
        "acme",
        "--config",
        toml,
    ],
    capture_output=True,
    text=True,
    env=env,
    timeout=60,
)
assert p.returncode == 1 and "identity key belongs to the instance" in p.stderr, (p.returncode, p.stdout, p.stderr)
ok("tinysesam keys rotate --purpose gate|identity --tenant is refused: the key belongs to the instance")

print("test_tenant_gate: all green")
