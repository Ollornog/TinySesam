"""The hoster methods and the hoster API (T-172, ADR-20 points 4 and 5): TinySesam is the source of the tenant list.

What it proves:
- the methods of `Tenants`: create, list, get, rename, state, host names, quotas, delete, events — each a vector of
  accepted and refused calls; delete only an archived tenant with its typed ID, never a reserved one or one in use;
- every change is an event an application follows with `tenant_events(after=…)`, with the actor;
- the quota `max_accounts` holds on every path that creates an account (service accounts do not count);
- new host names take effect at once: the old host gets 404, the tenant is rebuilt with its new base_url;
- deleting destroys file and key, frees ID and host names; a new tenant of the same ID starts empty;
- `tenants.hoster_host`: the reserved tenant `hoster` comes into being with its own file and key, nobody registers
  into it; the configuration check refuses a bad or shared host;
- the hoster API as the library serves it (`Tenants.app`) and as the server serves it (TOML with `[tenants]`): only on
  the hoster host, only for an automation key of a service account of the tenant `hoster` — no session, no person's
  key, no key of another tenant, never on a tenant's host; every route with its codes; the answers carry names and
  numbers only;
- the hoster API's own limiter (T-186): per key and per address, 429 beyond either, another key or address unaffected.
"""

from __future__ import annotations

import itertools
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import ConfigError, Tenants, TinySesamConfig  # noqa: E402
from tinysesam._hoster_store import Refused  # noqa: E402
from tinysesam.config_check import tenant_findings  # noqa: E402

PW = "a long hoster password 4711"
PROXY = ("127.0.0.1", 50000)
FIELDS = {"id", "name", "state", "hosts", "quotas", "sign_in_methods", "created_at", "changed_at"}
#: The two numbers the hoster API adds when it reads a tenant (T-189).
NUMBERS = {"accounts", "services"}


def ok(name):
    print(f"  ✓ {name}")


def base(folder, **kw):
    return {
        **dict(
            db_path=os.path.join(folder, "main.db"),
            base_url="https://auth.example.com",
            cookie_secure=False,
            csrf_enabled=False,
            passkey_enabled=False,
            lang="en",
            apikey_enabled=True,
        ),
        **kw,
    }


def config(folder, hoster_host="hoster.example.com", **kw):
    t = {
        "hoster_db": os.path.join(folder, "hoster.db"),
        **({"hoster_host": hoster_host} if hoster_host else {}),
        **kw.pop("tenants", {}),
    }
    return TinySesamConfig(**base(folder, **kw), tenants=t)


def factory(auth):
    app = FastAPI()
    app.include_router(auth.router())

    @app.get("/where")
    def where():
        return {"db": auth.cfg.db_path, "base_url": auth.cfg.base_url}

    return app


def client(asgi, host):
    return TestClient(asgi, base_url=f"http://{host}", client=PROXY)


def refused(code, fn, *a, **kw):
    try:
        fn(*a, **kw)
    except Refused as e:
        assert e.code == code, (code, e.code, str(e))
        return str(e)
    raise AssertionError(f"not refused ({code}): {fn.__name__}{a}{kw}")


# ---------------------------------------------------------------- the methods
D = tempfile.mkdtemp()
tenants = Tenants(config(D))
assert [t["id"] for t in tenants.list_tenants()] == ["hoster", "main"]
assert tenants.get_tenant("hoster")["hosts"] == ["hoster.example.com"] and tenants.get_tenant("nope") is None
assert os.path.exists(os.path.join(D, "tenants", "hoster.db"))
with tenants.open("hoster") as h:
    assert h.cfg.allow_signup is False and h.cfg.apikey_enabled is True and h.store.vault.active_kid
    assert h.cfg.base_url == "https://hoster.example.com"
ok("hoster_host: the reserved tenant hoster comes into being with its own file and key; nobody registers into it")

acme = tenants.create_tenant(
    "acme", ["acme.example.com", "login.acme.example"], name="ACME", quotas={"max_accounts": 2}, actor="probe"
)
assert set(acme) == FIELDS and acme["state"] == "active" and acme["hosts"] == ["acme.example.com", "login.acme.example"]
assert acme["quotas"] == {"max_accounts": 2} and acme["name"] == "ACME"
assert tenants.get_tenant("acme") == acme and [t["id"] for t in tenants.list_tenants()] == ["acme", "hoster", "main"]
for bad_id, hosts, code in (
    ("main", ["x.example.com"], "reserved"),
    ("hoster", ["x.example.com"], "reserved"),
    ("acme", ["x.example.com"], "taken"),
    ("x", ["acme.example.com"], "taken"),
    ("x", ["auth.example.com"], "taken"),
    ("x", ["hoster.example.com"], "taken"),
    ("../x", ["x.example.com"], "invalid"),
    ("X", ["x.example.com"], "invalid"),
    ("x", [], "invalid"),
    ("x", "x.example.com", "invalid"),
    ("x", ["x.example.com:1"], "invalid"),
    ("x", ["x.example.com", "X.example.com"], "invalid"),
    ("x", None, "invalid"),
):
    refused(code, tenants.create_tenant, bad_id, hosts)
refused("invalid", tenants.create_tenant, "x", ["x.example.com"], quotas={"max_users": 3})
refused("invalid", tenants.create_tenant, "x", ["x.example.com"], quotas={"max_accounts": 0})
refused("invalid", tenants.create_tenant, "x", ["x.example.com"], quotas={"max_accounts": True})
refused("invalid", tenants.create_tenant, "x", ["x.example.com"], name="a\nb")
assert tenants.get_tenant("x") is None and not os.path.exists(os.path.join(D, "tenants", "x.db"))
ok("create_tenant: ID, host names, name and quotas — reserved, taken and malformed ones refused, nothing left behind")

assert tenants.rename_tenant("acme", "ACME Corp")["name"] == "ACME Corp"
assert tenants.rename_tenant("main", "The installation")["name"] == "The installation"
refused("invalid", tenants.rename_tenant, "acme", "x" * 101)
try:
    tenants.rename_tenant("nope", "x")
except KeyError:
    pass
else:
    raise AssertionError("renamed an unknown tenant")
for state in ("locked", "archived", "active", "archived", "locked", "active"):
    assert tenants.set_tenant_state("acme", state)["state"] == state
for tid in ("main", "hoster"):
    refused("reserved", tenants.set_tenant_state, tid, "locked")
refused("invalid", tenants.set_tenant_state, "acme", "deleted")
ok("rename_tenant and set_tenant_state: active, locked, archived both ways; the reserved tenants stay active")

refused("invalid", tenants.set_tenant_quotas, "acme", {"max_accounts": -1})
assert tenants.set_tenant_quotas("acme", {})["quotas"] == {}
assert tenants.set_tenant_quotas("acme", {"max_accounts": 2})["quotas"] == {"max_accounts": 2}
with tenants.open("acme") as a:
    a.create_user("ann", password=PW)
    a.create_service("svc-acme")
    a.create_user("bob", password=PW)
    try:
        a.create_user("cat", password=PW)
    except ConfigError as e:
        assert e.field == "quota", e
    else:
        raise AssertionError("the quota max_accounts did not hold")
    a.create_service("svc-acme-2")  # service accounts do not count
    tenants.set_tenant_quotas("acme", {"max_accounts": 3})
    a.create_user("cat", password=PW)  # read fresh: no reopen needed
with tenants.open("main") as m:  # another tenant's quota is not this one's
    for i in range(4):
        m.create_user(f"main{i}", password=PW)
ok(
    "set_tenant_quotas: max_accounts refuses the next person on every path (read fresh), service accounts do not count, "
    "the quota of one tenant binds no other"
)

asgi = tenants.app(factory)
assert client(asgi, "login.acme.example").get("/where").json()["base_url"] == "https://acme.example.com"
with tenants.open("acme") as held:
    moved = tenants.set_tenant_hosts("acme", ["sso.acme.example", "acme.example.com"])
    assert moved["hosts"] == ["sso.acme.example", "acme.example.com"] and not held._closed  # in use: stays open
    tenants.set_tenant_state("acme", "archived")
    refused("in_use", tenants.delete_tenant, "acme", confirm="acme")  # out of the set, still in use
    tenants.set_tenant_state("acme", "active")
assert held._closed  # closed after its use
assert client(asgi, "login.acme.example").get("/where").status_code == 404
assert client(asgi, "sso.acme.example").get("/where").json()["base_url"] == "https://sso.acme.example"
assert client(asgi, "acme.example.com").get("/where").json()["base_url"] == "https://sso.acme.example"
refused("taken", tenants.set_tenant_hosts, "acme", ["auth.example.com"])
refused("taken", tenants.set_tenant_hosts, "acme", ["sso.acme.example", "hoster.example.com"])
refused("reserved", tenants.set_tenant_hosts, "main", ["other.example.com"])
refused("reserved", tenants.set_tenant_hosts, "hoster", ["other.example.com"])
refused("invalid", tenants.set_tenant_hosts, "acme", [])
assert tenants.set_tenant_hosts("main", ["auth.example.com", "www.example.com"])["hosts"][1] == "www.example.com"
assert client(asgi, "www.example.com").get("/where").json()["db"] == os.path.join(D, "main.db")
assert tenants.get_tenant("acme")["hosts"] == ["sso.acme.example", "acme.example.com"]
ok(
    "set_tenant_hosts: the old host 404 at once, the tenant rebuilt on its new primary host (an open one after its last "
    "request); taken hosts refused; main and hoster keep their configured primary host, aliases may change"
)

refused("not_archived", tenants.delete_tenant, "acme", confirm="acme")
tenants.set_tenant_state("acme", "archived")
refused("confirm", tenants.delete_tenant, "acme", confirm="ACME")
refused("confirm", tenants.delete_tenant, "acme", confirm="")
refused("reserved", tenants.delete_tenant, "main", confirm="main")
refused("reserved", tenants.delete_tenant, "hoster", confirm="hoster")
with tenants.open("acme"):
    refused("in_use", tenants.delete_tenant, "acme", confirm="acme")
try:
    tenants.delete_tenant("nope", confirm="nope")
except KeyError:
    pass
else:
    raise AssertionError("deleted an unknown tenant")
assert os.path.exists(os.path.join(D, "tenants", "acme.db"))
tenants.delete_tenant("acme", confirm="acme", actor="probe")
assert tenants.get_tenant("acme") is None and not os.path.exists(os.path.join(D, "tenants", "acme.db"))
assert [r for r in tenants._hoster.all_wrapped_keys() if r[0] == "acme"] == []
assert client(asgi, "sso.acme.example").get("/where").status_code == 404
again = tenants.create_tenant("acme", ["sso.acme.example"])
with tenants.open("acme") as a:
    assert a.find_user("ann") is None
ok(
    "delete_tenant: only archived, only with the typed ID, never reserved or in use; file and key destroyed, ID and "
    "host free — a new tenant of the same ID starts empty"
)

events = tenants.tenant_events()
kinds = [e["event"] for e in events]
assert kinds[0] == "tenant.created" and events[0]["tenant_id"] == "acme" and events[0]["actor"] == "probe"
assert {"tenant.renamed", "tenant.state", "tenant.hosts", "tenant.quotas", "tenant.deleted"} <= set(kinds), kinds
assert all(e["id"] < f["id"] for e, f in itertools.pairwise(events))
deleted = next(e for e in events if e["event"] == "tenant.deleted")
assert (
    deleted["actor"] == "probe"
    and kinds[-1] == "tenant.created"
    and events[-1]["data"]["hosts"] == ["sso.acme.example"]
)
assert tenants.tenant_events(after=deleted["id"]) == events[-1:]
assert len(tenants.tenant_events(limit=2)) == 2 and tenants.tenant_events(after=events[-1]["id"]) == []
state_events = [e["data"] for e in events if e["event"] == "tenant.state"]
assert state_events[0] == {"state": "locked", "before": "active"}, state_events
for bad in ({"after": -1}, {"limit": 0}, {"limit": 1001}, {"after": True}):
    refused("invalid", tenants.tenant_events, **bad)
assert again["id"] == "acme"
ok(f"tenant_events: {len(events)} changes in order with actor and data; an application follows with after=<last id>")
tenants.close()

# ---------------------------------------------------------------- the configuration
F = tempfile.mkdtemp()
assert tenant_findings(config(F)) == []
assert any("hoster_host" in z for z in tenant_findings(config(F, hoster_host="https://hoster.example.com")))
assert any("hoster_host" in z for z in tenant_findings(config(F, hoster_host="hoster.example.com:8443")))
assert any("hoster_host" in z for z in tenant_findings(config(F, hoster_host=["hoster.example.com"])))
assert any("host of base_url" in z for z in tenant_findings(config(F, hoster_host="auth.example.com")))
assert any("Hoster-API" in z for z in tenant_findings(config(F, hoster_host="x:1", lang="de")))
G = tempfile.mkdtemp()
plain = Tenants(config(G, hoster_host=""))
assert [t["id"] for t in plain.list_tenants()] == ["main"]
plain.create_tenant("acme", ["hoster.example.com"])
assert client(plain.app(factory), "auth.example.com").get("/auth/hoster/api/tenants").status_code == 404
plain.close()
try:
    Tenants(config(G))
except ConfigError as e:
    assert "hoster_host" in str(e) and "taken" in str(e), e
else:
    raise AssertionError("the tenant hoster took the host of another tenant")
ok(
    "tenants.hoster_host: a bare host name, not the host of base_url, not one of another tenant; without it no tenant "
    "hoster and no hoster API"
)


# ---------------------------------------------------------------- the hoster API
def api_vectors(asgi, tenants, label):
    """The hoster API through `asgi` (library or server) — callers first, then every route."""
    with tenants.open("hoster") as h:
        svc = h.create_service("hoster-api")
        key = h.create_api_key(svc, name="api")["key"]
        human_key = h.create_api_key(svc, name="human", kind="human")["key"]
        person = h.create_user("hanna", password=PW)
        person_key = h.create_api_key(person, name="person")["key"]
        old = h.create_api_key(svc, name="old")
        old_key = old["key"]
        h.revoke_api_key(old["id"])
    with tenants.open("main") as m:
        msvc = m.create_service("main-svc")
        main_key = m.create_api_key(msvc, name="main")["key"]
    hc = client(asgi, "hoster.example.com")
    path = "/auth/hoster/api/tenants"
    session = hc.post("/auth/login", data={"username": "hanna", "password": PW}, follow_redirects=False)
    assert session.status_code == 303, session.status_code
    callers = {
        "no key": ({}, 401, "unauthenticated"),
        "garbage": ({"X-API-Key": "tsk_nope"}, 401, "unauthenticated"),
        "revoked key": ({"X-API-Key": old_key}, 401, "unauthenticated"),
        "key of tenant main": ({"X-API-Key": main_key}, 401, "unauthenticated"),
        "person's key": ({"X-API-Key": person_key}, 403, "not_hoster"),
        "human key": ({"X-API-Key": human_key}, 403, "not_hoster"),
    }
    for what, (headers, status, code) in callers.items():
        r = hc.get(path, headers=headers)
        assert r.status_code == status and r.json()["error"] == code, (label, what, r.status_code, r.text[:200])
        assert r.headers.get("cache-control") == "no-store", (what, r.headers)
    r = client(asgi, "hoster.example.com").get(path, cookies=dict(session.cookies))
    assert r.status_code == 401, (label, "session", r.status_code)
    auth = {"X-API-Key": key}
    for host in ("auth.example.com", "acme.example.com"):
        assert client(asgi, host).get(path, headers=auth).status_code == 404, (label, host)
        assert client(asgi, host).get(path, headers={"X-API-Key": main_key}).status_code == 404, (label, host)
    r = hc.get(path, headers=auth)
    assert r.status_code == 200 and [t["id"] for t in r.json()["tenants"]] == ["acme", "hoster", "main"], r.text
    assert all(set(t) == FIELDS | NUMBERS for t in r.json()["tenants"])
    numbers = {t["id"]: (t["accounts"], t["services"]) for t in r.json()["tenants"]}
    assert numbers == {"acme": (0, 0), "hoster": (1, 1), "main": (0, 1)}, (label, numbers)
    assert hc.get(path, headers={"Authorization": f"Bearer {key}"}).status_code == 200
    ok(
        f"{label}: callers — no key, unknown, revoked, a key of tenant main, a person's key, a human key and a session "
        "refused (401/403, no-store); on a tenant's host the hoster API does not exist (404)"
    )

    calls = [
        ("post", path, {"id": "beta", "hosts": ["beta.example.com"], "name": "Beta"}, 200, None),
        ("post", path, {"id": "beta", "hosts": ["beta2.example.com"]}, 409, "taken"),
        ("post", path, {"id": "main", "hosts": ["m.example.com"]}, 409, "reserved"),
        ("post", path, {"id": "Bad!", "hosts": ["b.example.com"]}, 400, "invalid"),
        ("post", path, {"id": "c", "hosts": ["c.example.com"], "quotas": {"x": 1}}, 400, "invalid"),
        ("post", path, ["not", "an", "object"], 400, "invalid"),
        ("get", path + "/beta", None, 200, None),
        ("get", path + "/nope", None, 404, "not_found"),
        ("put", path + "/beta/name", {"name": "Beta GmbH"}, 200, None),
        ("put", path + "/beta/name", {}, 400, "invalid"),
        ("put", path + "/nope/name", {"name": "x"}, 404, "not_found"),
        ("put", path + "/beta/state", {"state": "locked"}, 200, None),
        ("put", path + "/beta/state", {"state": "gone"}, 400, "invalid"),
        ("put", path + "/main/state", {"state": "archived"}, 409, "reserved"),
        ("put", path + "/beta/hosts", {"hosts": ["beta.example.com", "b.example.org"]}, 200, None),
        ("put", path + "/beta/hosts", {"hosts": ["acme.example.com"]}, 409, "taken"),
        ("put", path + "/beta/quotas", {"quotas": {"max_accounts": 5}}, 200, None),
        ("put", path + "/beta/quotas", {"quotas": {"max_accounts": "5"}}, 400, "invalid"),
        ("delete", path + "/beta?confirm=beta", None, 409, "not_archived"),
        ("put", path + "/beta/state", {"state": "archived"}, 200, None),
        ("delete", path + "/beta?confirm=Beta", None, 409, "confirm"),
        ("delete", path + "/beta", None, 409, "confirm"),
        ("delete", path + "/hoster?confirm=hoster", None, 409, "reserved"),
        ("delete", path + "/beta?confirm=beta", None, 200, None),
        ("get", path + "/beta", None, 404, "not_found"),
        ("get", "/auth/hoster/api/events?after=x", None, 400, "invalid"),
        ("get", "/auth/hoster/api/events?limit=5000", None, 400, "invalid"),
    ]
    for method, url, body, status, code in calls:
        r = hc.request(method.upper(), url, headers=auth, **({} if body is None else {"json": body}))
        assert r.status_code == status, (label, method, url, r.status_code, r.text[:300])
        assert code is None or r.json()["error"] == code, (label, url, r.json())
        assert r.headers.get("cache-control") == "no-store"
        if status == 200 and method != "delete":
            assert set(r.json()) == (FIELDS | NUMBERS if method == "get" else FIELDS), (method, url, r.json())
    assert not os.path.exists(os.path.join(tenants._directory, "beta.db"))
    ev = hc.get("/auth/hoster/api/events", headers=auth).json()["events"]
    mine = [e for e in ev if e["tenant_id"] == "beta"]
    assert [e["event"] for e in mine] == [
        "tenant.created",
        "tenant.renamed",
        "tenant.state",
        "tenant.hosts",
        "tenant.quotas",
        "tenant.state",
        "tenant.deleted",
    ], mine
    assert {e["actor"] for e in mine} == {"api:hoster-api"}
    last = ev[-1]["id"]
    assert hc.get(f"/auth/hoster/api/events?after={last}", headers=auth).json() == {"events": []}
    with tenants.open("hoster") as h:
        denied = [a for a in h.store.recent_audit(50) if a["event"] == "hoster_api_denied"]
        assert len(denied) >= 2, denied
    ok(
        f"{label}: {len(calls)} calls — create, get, rename, state, hosts, quotas, delete, events with their codes; the "
        "events name the calling service account; answers carry the tenant fields only"
    )

    # The numbers (T-189): accounts of people and service accounts, as the hoster panel shows them — counted from the
    # tenant's file, nothing else of it; a file that cannot be read gives None, not zero.
    with tenants.open("acme") as a:
        a.create_user(f"count-{len(label)}", password=PW)
        a.create_service(f"count-svc-{len(label)}")
    one = hc.get(path + "/acme", headers=auth).json()
    listed = {t["id"]: t for t in hc.get(path, headers=auth).json()["tenants"]}["acme"]
    assert (one["accounts"], one["services"]) == (1, 1) and listed == one, (label, one, listed)
    acme_db = tenants._path("acme")
    os.rename(acme_db, acme_db + ".away")
    try:
        gone = hc.get(path + "/acme", headers=auth).json()
    finally:
        os.rename(acme_db + ".away", acme_db)
    assert (gone["accounts"], gone["services"]) == (None, None), (label, gone)
    ok(f"{label}: tenants carry their numbers (T-189) — accounts and services, None when the file cannot be read")

    # The key rotation (T-206): the library's rotate_tenant_key over HTTP — a new key, the secret still reads, the old
    # key retired, the event names the caller; never a key in the answer.
    rotate = path + "/acme/key/rotate"
    with tenants.open("acme") as a:
        uid = a.create_user(f"rot-{len(label)}", password=PW)
        secret = a.totp_begin(uid)["secret"]
        before = a.store.vault.active_kid
    for what, (headers, status, code) in callers.items():
        r = hc.post(rotate, headers=headers)
        assert r.status_code == status and r.json()["error"] == code, (label, "rotate", what, r.status_code, r.text)
    with tenants.open("acme"):
        r = hc.post(rotate, headers=auth)
    assert r.status_code == 409 and r.json()["error"] == "in_use", (label, r.status_code, r.text)
    for tenant, status, code in (("main", 409, "reserved"), ("nope", 404, "not_found"), ("hoster", 409, "in_use")):
        r = hc.post(f"{path}/{tenant}/key/rotate", headers=auth)
        assert r.status_code == status and r.json()["error"] == code, (label, tenant, r.status_code, r.text)
    with tenants.open("acme") as a:
        assert a.store.vault.active_kid == before, "a refused call rotated the key"
    r = hc.post(rotate, headers=auth)
    assert r.status_code == 200 and r.headers.get("cache-control") == "no-store", (label, r.status_code, r.text)
    out = r.json()
    assert (
        set(out) == {"kid", "reencrypted", "retired", "kept"}
        and out["kid"] != before
        and out["retired"] == [before]
        and out["kept"] == []
        and out["reencrypted"] >= 1
    ), out
    with tenants.open("acme") as a:
        assert a.store.vault.active_kid == out["kid"] and a.store.get_totp(uid)["secret"] == secret
    ev = hc.get("/auth/hoster/api/events", headers=auth).json()["events"]
    rotated = [e for e in ev if e["event"] == "tenant.key_rotated"]
    assert (
        rotated
        and rotated[-1]["tenant_id"] == "acme"
        and rotated[-1]["actor"] == "api:hoster-api"
        and rotated[-1]["data"]["kid"] == out["kid"]
    ), rotated
    ok(
        f"{label}: key rotation (T-206) — a new key, the TOTP secret still reads, the old key retired, event with the "
        "caller; callers refused as on every route; a tenant in use, main, hoster and an unknown tenant refused without "
        "a change"
    )


E = tempfile.mkdtemp()
lib = Tenants(config(E))
lib.create_tenant("acme", ["acme.example.com"])
api_vectors(lib.app(factory), lib, "library (Tenants.app)")
lib.close()

# ---------------------------------------------------------------- the limiter of the hoster API (T-186)
from tinysesam import _hoster_api  # noqa: E402

assert 60 <= _hoster_api.PER_KEY_MINUTE <= _hoster_api.PER_ADDRESS_MINUTE, "a budget a tool cannot work with"
production = (_hoster_api.PER_ADDRESS_MINUTE, _hoster_api.PER_KEY_MINUTE)


def limiter(budgets: dict, label: str) -> None:
    """Address budget 8, key budget 4 — from the module's defaults or from `tenants` (T-207)."""
    L = tempfile.mkdtemp()
    limited = Tenants(config(L, tenants=budgets))
    with limited.open("hoster") as h:
        tool = h.create_service("tool")
        k1, k2 = (h.create_api_key(tool, name=n)["key"] for n in ("one", "two"))
    lasgi = limited.app(factory)

    def at(address):
        return TestClient(
            lasgi, base_url="http://hoster.example.com", client=PROXY, headers={"X-Forwarded-For": address}
        )

    path = "/auth/hoster/api/tenants"
    first = at("203.0.113.10")
    codes = [first.get(path, headers={"X-API-Key": k1}).status_code for _ in range(5)]
    assert codes == [200] * 4 + [429], (label, codes)
    r = first.get(path, headers={"X-API-Key": k1})
    assert (
        r.status_code == 429
        and r.json()["error"] == "too_many"
        and r.headers.get("retry-after") == "60"
        and r.headers.get("cache-control") == "no-store"
    ), (r.status_code, r.text, dict(r.headers))
    assert first.get(path, headers={"X-API-Key": k2}).status_code == 200, "another key shares the spent key's budget"
    assert at("203.0.113.11").get(path, headers={"X-API-Key": k1}).status_code == 429, "the key budget is per key"
    spray = at("203.0.113.20")
    codes = [spray.get(path, headers={"X-API-Key": "tsk_guess"}).status_code for _ in range(8)]
    assert codes == [401] * 8, codes
    r = spray.get(path, headers={"X-API-Key": k2})
    assert r.status_code == 429 and r.json()["error"] == "too_many", (r.status_code, r.text)
    assert at("203.0.113.21").get(path, headers={"X-API-Key": k2}).status_code == 200, "another address is held back"
    limited.close()


_hoster_api.PER_ADDRESS_MINUTE, _hoster_api.PER_KEY_MINUTE = 8, 4  # read per request: small budgets, quick test
try:
    limiter({}, "defaults")
finally:
    _hoster_api.PER_ADDRESS_MINUTE, _hoster_api.PER_KEY_MINUTE = production
limiter({"hoster_api_per_address_minute": 8, "hoster_api_per_key_minute": 4}, "configured")  # T-207
ok(
    "hoster API limiter (T-186): beyond the budget of a key 429 too_many with Retry-After — from any address, another "
    "key unaffected; beyond the budget of an address 429 before the key is checked (guessed keys count), another "
    "address unaffected — with the defaults and with budgets set in tenants (T-207)"
)

from tinysesam import gateway  # noqa: E402

S = tempfile.mkdtemp()
toml = os.path.join(S, "server.toml")
with open(toml, "w", encoding="utf-8") as fh:
    fh.write(
        f'db_path = "{os.path.join(S, "main.db")}"\nbase_url = "https://auth.example.com"\n'
        "cookie_secure = false\ncsrf_enabled = false\npasskey_enabled = false\napikey_enabled = true\n"
        "allow_signup = true\n"
        f'[tenants]\nhoster_db = "{os.path.join(S, "hoster.db")}"\nhoster_host = "hoster.example.com"\n'
        "hoster_api_per_address_minute = 6000\nhoster_api_per_key_minute = 3000\n"
    )
saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("TINYSESAM_")}
os.environ["TINYSESAM_CONFIG"] = toml
try:
    server = gateway.build_app()
finally:
    os.environ.pop("TINYSESAM_CONFIG")
    os.environ.update(saved)
server.tenants.create_tenant("acme", ["acme.example.com"])
assert server.tenants.cfg.tenants["hoster_api_per_key_minute"] == 3000, "the TOML's budget did not reach the hoster API"
with TestClient(server, base_url="http://localhost", client=PROXY):
    api_vectors(server, server.tenants, "server (TOML with [tenants])")
    form = {"username": "eve", "password": PW, "email": "eve@example.com"}
    r = client(server, "hoster.example.com").post("/auth/register", data=form, follow_redirects=False)
    with server.tenants.open("hoster") as h:
        assert h.find_user("eve") is None, r.status_code
    r = client(server, "acme.example.com").post("/auth/register", data=form, follow_redirects=False)
    with server.tenants.open("acme") as a:  # counter-probe: the tenants keep the configured registration
        assert a.find_user("eve") is not None, (r.status_code, r.text[:300])
ok("server: allow_signup of the configuration does not reach the tenant hoster — nobody registers a hoster account")

print("test_hoster: all green")
