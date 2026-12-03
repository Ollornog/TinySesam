"""Tenants (T-170, ADR-20): the hoster database and the store of a tenant chosen by host name.

What it proves:
- without tenants nothing changes: no hoster database, the tenant modules are never imported;
- switching tenants on keeps an existing installation as it was: its file becomes the tenant `main` with the host of
  `base_url` — account, session, API key and TOTP still hold, same file, same base_url and passkey RP ID;
- a second tenant is separate: its own file, base_url and RP ID from its host name; a session or API key of `main`
  opens nothing there;
- the tenant of a request: the host name only from a peer in `trusted_proxies`, exact match; an unknown host gets 404
  and opens no tenant file;
- a bounded set of open tenants (a tenant in use stays open), a missing tenant file is refused, not recreated;
- switching off: back to the same file while only `main` exists, refused with other tenants;
- the configuration's shape, and the server (`gateway.build_app` from a TOML file with `[tenants]`): two tenants on two
  hosts in one process, `/healthz` for any host.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import Depends, FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import ConfigError, Tenants, TinySesam, TinySesamConfig  # noqa: E402
from tinysesam import tenants as T  # noqa: E402
from tinysesam._hoster_store import HosterStore  # noqa: E402
from tinysesam.config_check import tenant_findings  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PW = "a long tenant password 4711"
PROXY = ("127.0.0.1", 50000)


def ok(name):
    print(f"  ✓ {name}")


def base(folder, **kw):
    return dict(
        db_path=os.path.join(folder, "main.db"),
        base_url="https://auth.example.com",
        cookie_secure=False,
        csrf_enabled=False,
        passkey_enabled=False,
        lang="en",
        **kw,
    )


def tenant_config(folder, **kw):
    tenants = {"hoster_db": os.path.join(folder, "hoster.db"), **kw.pop("tenants", {})}
    return TinySesamConfig(**base(folder, **kw), tenants=tenants)


def factory(auth):
    app = FastAPI()
    app.include_router(auth.router())

    @app.get("/who")
    def who(u=Depends(auth.require_user)):
        return {"user": u["username"], "db": auth.cfg.db_path}

    @app.get("/where")
    def where():
        return {"db": auth.cfg.db_path, "base_url": auth.cfg.base_url}

    return app


def client(asgi, host, peer=PROXY):
    return TestClient(asgi, base_url=f"http://{host}", client=peer)


# ---------------------------------------------------------------- without tenants nothing changes
PROBE = r"""
import os, sys, tempfile
from fastapi import FastAPI
from fastapi.testclient import TestClient
from tinysesam import TinySesam, TinySesamConfig
d = tempfile.mkdtemp()
auth = TinySesam(TinySesamConfig(db_path=os.path.join(d, "t.db"), cookie_secure=False, passkey_enabled=False))
app = FastAPI()
app.include_router(auth.router())
TestClient(app).get("/auth/login")
auth.close()
print(sorted(m for m in sys.modules if m in ("tinysesam.tenants", "tinysesam._hoster_store", "tinysesam._hoster_api")),
      sorted(os.listdir(d)))
"""
out = subprocess.run(
    [sys.executable, "-c", PROBE],
    capture_output=True,
    text=True,
    timeout=120,
    cwd=ROOT,
    env={**os.environ, "PYTHONPATH": ROOT},
)
assert out.returncode == 0, out.stderr[-800:]
line = out.stdout.strip().splitlines()[-1]
assert line.startswith("[] ") and "hoster" not in line and "tenants" not in line, line
ok("without tenants: neither tenants nor the hoster database module is imported, no hoster database, no tenants folder")

# ---------------------------------------------------------------- switching on an existing installation
D = tempfile.mkdtemp()
single = TinySesam(TinySesamConfig(**base(D)))
alice = single.create_user("alice", password=PW)
api_key = single.create_api_key(alice, name="probe")["key"]
single_app = factory(single)
login = client(single_app, "auth.example.com").post(
    "/auth/login", data={"username": "alice", "password": PW}, follow_redirects=False
)
assert login.status_code in (200, 303), login.text[:300]
session = dict(login.cookies)
assert session, login.headers
secret = single.totp_begin(alice)["secret"]  # after the sign-in: TOTP would ask for a second factor
single.store.confirm_totp(alice)
assert client(single_app, "auth.example.com").get("/who", cookies=session).json()["user"] == "alice"
single.close()
inode = os.stat(os.path.join(D, "main.db")).st_ino
assert not os.path.exists(os.path.join(D, "hoster.db"))

cfg = tenant_config(D)
try:
    TinySesam(cfg)
except ConfigError as e:
    assert "Tenants(config)" in str(e), e
else:
    raise AssertionError("TinySesam accepted a configuration with tenants")
ok("TinySesam refuses a configuration with tenants and names Tenants(config)")

tenants = Tenants(cfg)
asgi = tenants.app(factory)
main_c = client(asgi, "auth.example.com")
assert os.path.exists(os.path.join(D, "hoster.db")) and os.stat(os.path.join(D, "main.db")).st_ino == inode
assert not os.path.exists(os.path.join(D, "tenants", "main.db"))
assert main_c.get("/where").json() == {"db": os.path.join(D, "main.db"), "base_url": "https://auth.example.com"}
assert main_c.get("/who", cookies=session).json() == {"user": "alice", "db": os.path.join(D, "main.db")}
assert main_c.get("/who", headers={"X-API-Key": api_key}).json()["user"] == "alice"
with tenants.open("main") as m:
    assert m.store.get_totp(alice)["secret"] == secret and m.store.has_confirmed_totp(alice)
    assert m.cfg.rp_id == cfg.rp_id and m.cfg.origin == cfg.origin and m.cfg.base_url == cfg.base_url
    assert m.store.get_setting(T.MARKER_SETTING) == os.path.abspath(os.path.join(D, "hoster.db"))
assert tenants._hoster.hosts("main") == ["auth.example.com"]
ok(
    "switching tenants on: the existing file (same inode) is the tenant main on the host of base_url — account, "
    "session, API key and TOTP hold, base_url and passkey RP ID unchanged; the hoster database comes into being now"
)

# ---------------------------------------------------------------- a second tenant is separate
tenants.create_tenant("acme", ["acme.example.com", "login.acme.example"], name="ACME")
acme_c = client(asgi, "acme.example.com")
where = acme_c.get("/where").json()
assert where == {"db": os.path.join(D, "tenants", "acme.db"), "base_url": "https://acme.example.com"}, where
assert client(asgi, "login.acme.example").get("/where").json() == where
assert acme_c.get("/who", cookies=session).status_code == 401
assert acme_c.get("/who", headers={"X-API-Key": api_key}).status_code == 401
with tenants.open("acme") as a:
    assert a.store.user_count() == 0 and a.cfg.rp_id == "acme.example.com"
    # T-175: an alias of another domain is no passkey origin (the browser refuses the RP ID there).
    assert a.cfg.origin == "https://acme.example.com", a.cfg.origin
    bob = a.create_user("bob", password=PW)
    assert a.get_user(bob)["username"] == "bob"
    assert a.rl is not None
with tenants.open("main") as m:
    # one limiter for the instance: each tenant a view of it (T-175), the per-address budget shared
    assert m.find_user("bob") is None and m.rl is not a.rl and m.rl.address is a.rl.address
bob_login = acme_c.post("/auth/login", data={"username": "bob", "password": PW}, follow_redirects=False)
bob_session = dict(bob_login.cookies)
assert acme_c.get("/who", cookies=bob_session).json()["user"] == "bob"
assert main_c.get("/who", cookies=bob_session).status_code == 401
assert main_c.post("/auth/login", data={"username": "bob", "password": PW}, follow_redirects=False).status_code != 303
ok(
    "a second tenant: its own file, base_url, RP ID and origins from its host names; sessions, API keys and accounts "
    "of one tenant open nothing in the other; one in-memory rate limiter spans the tenants"
)

# ---------------------------------------------------------------- the tenant of a request
builds = []
real_build = tenants._build


def counting_build(tenant_id, create=False):
    builds.append(tenant_id)
    return real_build(tenant_id, create)


tenants._build = counting_build
listing = sorted(os.listdir(D)), sorted(os.listdir(os.path.join(D, "tenants")))
with tenants._lock:
    tenants._cache.clear()  # nothing open: an unknown host must not open anything
for host in ("nope.example.com", "xacme.example.com", "acme.example.com.evil.example", "example.com", "127.0.0.1"):
    r = client(asgi, host).get("/where")
    assert r.status_code == 404 and r.json() == {"detail": "Not Found"}, (host, r.status_code)
assert builds == [] and (sorted(os.listdir(D)), sorted(os.listdir(os.path.join(D, "tenants")))) == listing, builds
ok("an unknown host gets 404 and opens no tenant file (no TinySesam built, the folders unchanged)")

for host in ("ACME.example.com", "acme.example.com:8443", "acme.example.com."):
    assert client(asgi, host).get("/where").json()["db"].endswith("acme.db"), host
ok("host names match exactly on their stored form (case, port and the trailing dot do not make another host)")

foreign = client(asgi, "acme.example.com", peer=("203.0.113.9", 4711))
assert foreign.get("/where").status_code == 404
assert client(asgi, "auth.example.com", peer=("203.0.113.9", 4711)).get("/where").status_code == 404
wide = Tenants(tenant_config(D, trusted_proxies=["203.0.113.0/24"]))
assert client(wide.app(factory), "acme.example.com", peer=("203.0.113.9", 4711)).get("/where").status_code == 200
wide.close()
ok("the host name only from a peer in trusted_proxies: the same request from another peer gets 404")
tenants._build = real_build

# ---------------------------------------------------------------- a bounded set of open tenants
tenants.close()
small = Tenants(tenant_config(D, tenants={"open_max": 2}))
small.create_tenant("beta", ["beta.example.com"])
small.create_tenant("gamma", ["gamma.example.com"])
small_app = small.app(factory)
assert client(small_app, "auth.example.com").get("/where").status_code == 200
first_main = small._cache["main"].auth
for host in ("acme.example.com", "beta.example.com", "gamma.example.com"):
    assert client(small_app, host).get("/where").status_code == 200, host
assert list(small._cache) == ["beta", "gamma"] and first_main._closed, list(small._cache)
with small.open("acme") as held:
    for host in ("auth.example.com", "beta.example.com", "gamma.example.com"):
        client(small_app, host).get("/where")
    # acme is the one used longest ago, but in use: the others made way
    assert list(small._cache) == ["acme", "gamma"] and not held._closed and held.find_user("bob")
client(small_app, "auth.example.com").get("/where")
assert list(small._cache) == ["gamma", "main"] and held._closed
ok("at most open_max tenants stay open; the idle one used longest ago closes, a tenant in use is never closed")

# ---------------------------------------------------------------- a missing tenant file is refused
small.close()
os.rename(os.path.join(D, "tenants", "gamma.db"), os.path.join(D, "gamma.away"))
small = Tenants(tenant_config(D, tenants={"open_max": 2}))
r = client(small.app(factory), "gamma.example.com").get("/where")
assert r.status_code == 503 and not os.path.exists(os.path.join(D, "tenants", "gamma.db")), r.status_code
try:
    with small.open("gamma"):
        pass
except ConfigError as e:
    assert "is missing" in str(e)
else:
    raise AssertionError("a missing tenant file was opened")
os.rename(os.path.join(D, "gamma.away"), os.path.join(D, "tenants", "gamma.db"))
assert client(small.app(factory), "gamma.example.com").get("/where").status_code == 200
ok("a registered tenant whose file is missing gets 503 and is not recreated empty; back in place it serves again")

# ---------------------------------------------------------------- switching off
small.close()
try:
    TinySesam(TinySesamConfig(**base(D)))
except ConfigError as e:
    assert "acme" in str(e) and "Switching tenants on" in str(e), e
else:
    raise AssertionError("switched off with other tenants")
again = Tenants(tenant_config(D))
for t in ("acme", "beta", "gamma"):
    again.set_tenant_state(t, "archived")
    again.delete_tenant(t, confirm=t)
assert not os.path.exists(os.path.join(D, "tenants", "acme.db")) and again._hoster.tenant_ids() == ["main"]
again.close()
off = TinySesam(TinySesamConfig(**base(D)))
assert off.find_user("alice") and os.stat(os.path.join(D, "main.db")).st_ino == inode
off_c = client(factory(off), "auth.example.com")
assert off_c.get("/who", cookies=session).json()["user"] == "alice"
off.close()
os.remove(os.path.join(D, "hoster.db"))
for suffix in ("-wal", "-shm"):
    if os.path.exists(os.path.join(D, "hoster.db" + suffix)):
        os.remove(os.path.join(D, "hoster.db" + suffix))
TinySesam(TinySesamConfig(**base(D))).close()
assert not os.path.exists(os.path.join(D, "hoster.db"))
ok(
    "switching off: refused while other tenants exist; with only main the same file runs single-tenant again (the "
    "session still holds); a hoster database that is gone is not created by the single-tenant start"
)

# ---------------------------------------------------------------- base_url follows its host; main follows base_url
E = tempfile.mkdtemp()
moved = Tenants(
    TinySesamConfig(
        **{**base(E), "base_url": "https://auth.example.com:8443/sso"},
        tenants={"hoster_db": os.path.join(E, "hoster.db")},
    )
)
moved.create_tenant("acme", ["acme.example.com"])
with moved.open("acme") as a:
    assert a.cfg.base_url == "https://acme.example.com:8443/sso" and a.cfg.origin == "https://acme.example.com:8443"
moved.close()
moved = Tenants(
    TinySesamConfig(
        **{**base(E), "base_url": "https://sso.example.com"}, tenants={"hoster_db": os.path.join(E, "hoster.db")}
    )
)
assert moved._hoster.hosts("main") == ["sso.example.com"]
moved.close()
try:
    Tenants(
        TinySesamConfig(
            **{**base(E), "base_url": "https://acme.example.com"}, tenants={"hoster_db": os.path.join(E, "hoster.db")}
        )
    )
except ConfigError as e:
    assert "acme" in str(e)
else:
    raise AssertionError("main took the host of another tenant")
ok(
    "a tenant's base_url keeps scheme, port and path of base_url; main follows a changed base_url, never onto the host "
    "of another tenant"
)

# ---------------------------------------------------------------- the registry refuses what is not a tenant
probe = Tenants(TinySesamConfig(**base(E), tenants={"hoster_db": os.path.join(E, "hoster.db")}))
for bad_id, hosts in (
    ("../x", ["x.example.com"]),
    ("Main", ["x.example.com"]),
    ("main", ["x.example.com"]),
    ("hoster", ["x.example.com"]),
    ("x", []),
    ("x", ["https://x.example.com"]),
    ("x", ["x.example.com:8443"]),
    ("x", ["192.0.2.1"]),
    ("x", ["auth.example.com"]),
    ("x", ["acme.example.com"]),
    ("acme", ["new.example.com"]),
):
    try:
        probe.create_tenant(bad_id, hosts)
    except ValueError:
        continue
    raise AssertionError(f"accepted {bad_id!r} {hosts!r}")
probe.close()
try:
    HosterStore(os.path.join(E, "main.db"))
except ConfigError as e:
    assert "not a hoster database" in str(e)
else:
    raise AssertionError("a tenant database opened as the hoster database")
ok(
    "tenant IDs are file-safe and reserved ones are refused; host names are bare names, never taken twice; a tenant "
    "database is never opened as the hoster database"
)

# ---------------------------------------------------------------- the configuration's shape
F = tempfile.mkdtemp()


def findings(**kw):
    return tenant_findings(TinySesamConfig(**{**base(F), **kw}))


assert findings() == [] and findings(tenants={}) == []
assert any("unknown key" in z for z in findings(tenants={"hoster_db": "/x/h.db", "dir": "/x"}))
assert any("tenants.hoster_db" in z for z in findings(tenants={"directory": "/x"}))
assert any("is db_path" in z for z in findings(tenants={"hoster_db": os.path.join(F, "main.db")}))
assert any("open_max" in z for z in findings(tenants={"hoster_db": "/x/h.db", "open_max": 0}))
assert any("open_max" in z for z in findings(tenants={"hoster_db": "/x/h.db", "open_max": True}))
# The hoster API's budgets (T-207): whole numbers from 1, the key's at most the address's.
assert (
    findings(tenants={"hoster_db": "/x/h.db", "hoster_api_per_address_minute": 600, "hoster_api_per_key_minute": 600})
    == []
)
for _key in ("hoster_api_per_address_minute", "hoster_api_per_key_minute"):
    for _bad in (0, -1, True, "120", 1.5, 100001):
        assert any(f"tenants.{_key}" in z for z in findings(tenants={"hoster_db": "/x/h.db", _key: _bad})), (_key, _bad)
assert any(
    "never gets more than its address" in z
    for z in findings(
        tenants={"hoster_db": "/x/h.db", "hoster_api_per_address_minute": 10, "hoster_api_per_key_minute": 11}
    )
)
# The transfer limits of the hoster API (T-190): whole numbers in their ranges.
assert (
    findings(tenants={"hoster_db": "/x/h.db", "hoster_api_transfer_per_key_hour": 5, "hoster_api_restore_max_mib": 64})
    == []
)
for _key, _top in (("hoster_api_transfer_per_key_hour", 1000), ("hoster_api_restore_max_mib", 65536)):
    for _bad in (0, -1, True, "10", 2.5, _top + 1):
        assert any(f"tenants.{_key}" in z for z in findings(tenants={"hoster_db": "/x/h.db", _key: _bad})), (_key, _bad)
assert any(
    "eine ganze Zahl von 1 bis" in z
    for z in findings(tenants={"hoster_db": "/x/h.db", "hoster_api_restore_max_mib": 0}, lang="de")
)
assert any(
    "Anfragen je Minute" in z
    for z in findings(tenants={"hoster_db": "/x/h.db", "hoster_api_per_key_minute": 0}, lang="de")
)
assert any("base_url" in z for z in findings(tenants={"hoster_db": "/x/h.db"}, base_url=""))
assert any("db_path" in z for z in findings(tenants={"hoster_db": "/x/h.db"}, db_path=":memory:"))
assert any("Mandanten main" in z for z in findings(tenants={"hoster_db": "/x/h.db"}, db_path=":memory:", lang="de"))
try:
    Tenants(TinySesamConfig(**base(F)))
except ConfigError:
    pass
else:
    raise AssertionError("Tenants without tenants")
ok(
    "the shape of tenants: unknown keys, hoster_db, open_max, the hoster API budgets, base_url and db_path checked "
    "(German too); Tenants "
    "without tenants refused"
)

# ---------------------------------------------------------------- the server
from tinysesam import gateway  # noqa: E402

S = tempfile.mkdtemp()
toml = os.path.join(S, "server.toml")
with open(toml, "w", encoding="utf-8") as fh:
    fh.write(
        f'db_path = "{os.path.join(S, "main.db")}"\nbase_url = "https://auth.example.com"\n'
        "cookie_secure = false\ncsrf_enabled = false\npasskey_enabled = false\naccount_enabled = true\n"
        f'[tenants]\nhoster_db = "{os.path.join(S, "hoster.db")}"\nopen_max = 8\n'
    )
saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("TINYSESAM_")}
os.environ["TINYSESAM_CONFIG"] = toml
try:
    server = gateway.build_app()
finally:
    os.environ.pop("TINYSESAM_CONFIG")
    os.environ.update(saved)
server.tenants.create_tenant("acme", ["acme.example.com"])
with server.tenants.open("acme") as a:
    a.create_user("bob", password=PW)
with TestClient(server, base_url="http://localhost", client=PROXY) as health:
    assert health.get("/healthz").json() == {"status": "ok"}
    assert health.get("/").status_code == 404
    for host in ("auth.example.com", "acme.example.com"):
        page = client(server, host).get("/auth/login")
        assert page.status_code == 200 and "<form" in page.text, (host, page.status_code)
    s_acme = client(server, "acme.example.com")
    r = s_acme.post("/auth/login", data={"username": "bob", "password": PW}, follow_redirects=False)
    assert r.status_code == 303, r.status_code
    cookies = dict(r.cookies)
    assert s_acme.get("/", cookies=cookies, follow_redirects=False).status_code == 200
    assert client(server, "auth.example.com").get("/", cookies=cookies, follow_redirects=False).status_code == 303
    assert client(server, "nope.example.com").get("/auth/login").status_code == 404
assert server.tenants._closed  # the shutdown of the lifespan closed every tenant
ok(
    "the server from a TOML file with [tenants]: two tenants on two hosts in one process, a sign-in in one is none in "
    "the other, an unknown host 404, /healthz for any host"
)

print("test_tenants: all green")
