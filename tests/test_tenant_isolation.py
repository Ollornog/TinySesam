"""Isolation by construction (T-175, ADR-20 points 10 and 11): cookies, passkey RP ID, limits and the OAuth issuer per
tenant — each guard with a test that fails without it.

What it proves:
- session cookies are host-only per tenant host: a sign-in on a tenant's host sets no `Domain`; a `cookie_domain` with
  tenants is a configuration error (it would carry one cookie across tenants);
- the passkey RP ID of a tenant is its primary host on every one of its hosts; its passkey origins are the primary host
  and the aliases under its domain — an alias of another domain is none (and no longer stops the tenant's start);
  another tenant's RP ID is its own;
- in-memory limits: every key of a tenant lives in its own namespace (an account ID or a name of one tenant never
  shares a bucket with another's), the per-address sign-in budget is one for the whole instance — measured with two
  tenants: an address that spent its budget on one tenant is refused on the other at once; lockouts live in the
  tenant's file (a name locked in one tenant signs in in another);
- OAuth: one issuer per tenant (its base URL, also in the metadata), a client registered in one tenant is unknown in
  another; a tenant's resources are the configured paths on its alias hosts (T-193); a tenant without an alias has
  OAuth off — no metadata, no authorize, no token — and the start, creating it and setting its hosts warn (T-203).
"""

from __future__ import annotations

import importlib.util
import logging
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import ConfigError, Tenants, TinySesamConfig  # noqa: E402

PW = "a long tenant password 4711"
PROXY = ("127.0.0.1", 50000)
HAS_PASSKEY = importlib.util.find_spec("webauthn") is not None


def ok(name):
    print(f"  ✓ {name}")


def factory(auth):
    app = FastAPI()
    app.include_router(auth.router())
    return app


def client(asgi, host):
    return TestClient(asgi, base_url=f"http://{host}", client=PROXY)


def at(asgi, host, address):
    """A client on `host` whose address is `address` — behind the trusted proxy, as X-Forwarded-For."""
    return TestClient(asgi, base_url=f"http://{host}", client=PROXY, headers={"X-Forwarded-For": address})


class Warnings(logging.Handler):
    """The warnings of the security log while it is attached."""

    def __init__(self):
        super().__init__(logging.WARNING)
        self.lines: list = []

    def emit(self, record):
        self.lines.append(record.getMessage())

    def about(self, text):
        return [line for line in self.lines if text in line]


def config(folder, **kw):
    return TinySesamConfig(
        **{
            **dict(
                db_path=os.path.join(folder, "main.db"),
                base_url="https://auth.example.com",
                cookie_secure=False,
                csrf_enabled=False,
                passkey_enabled=HAS_PASSKEY,
                lang="en",
            ),
            **kw,
        },
        tenants={"hoster_db": os.path.join(folder, "hoster.db")},
    )


# ---------------------------------------------------------------- cookies
D = tempfile.mkdtemp()
for domain in (".example.com", "acme.example.com"):
    try:
        Tenants(config(tempfile.mkdtemp(), cookie_domain=domain))
    except ConfigError as e:
        assert "cookie_domain" in str(e) and "host-only" in str(e), e
    else:
        raise AssertionError(f"cookie_domain={domain!r} accepted with tenants")
tenants = Tenants(config(D))
asgi = tenants.app(factory)
tenants.create_tenant("acme", ["acme.example.com", "login.acme.example", "sso.acme.example.com"])
tenants.create_tenant("beta", ["beta.example.com"])
for tid in ("acme", "beta"):
    with tenants.open(tid) as auth:
        auth.create_user("ann", password=PW)
        cookie_name = auth.session_cookie_name
r = client(asgi, "acme.example.com").post(
    "/auth/login", data={"username": "ann", "password": PW}, follow_redirects=False
)
assert r.status_code == 303, r.status_code
session = [v for k, v in r.headers.multi_items() if k == "set-cookie" and v.startswith(cookie_name + "=")]
assert session and all("domain=" not in v.lower() for v in session), session
ok(
    "session cookies host-only per tenant host: no Domain on a tenant's sign-in; cookie_domain with tenants is a "
    "configuration error (also one that names a tenant's host)"
)

# ---------------------------------------------------------------- passkey RP ID on alias hosts
with tenants.open("acme") as a, tenants.open("beta") as b:
    assert a.cfg.rp_id == "acme.example.com" and b.cfg.rp_id == "beta.example.com", (a.cfg.rp_id, b.cfg.rp_id)
    assert a.cfg.origin == ["https://acme.example.com", "https://sso.acme.example.com"], a.cfg.origin
    assert b.cfg.origin == "https://beta.example.com"
if HAS_PASSKEY:
    for host in ("acme.example.com", "sso.acme.example.com", "login.acme.example"):
        r = client(asgi, host).post("/auth/passkey/login/begin", json={})
        assert r.status_code == 200 and r.json()["rpId"] == "acme.example.com", (host, r.status_code, r.text[:200])
    r = client(asgi, "beta.example.com").post("/auth/passkey/login/begin", json={})
    assert r.json()["rpId"] == "beta.example.com"
    ok(
        "passkey RP ID: the tenant's primary host on every one of its hosts; passkey origins the primary host and its "
        "aliases under the primary's domain — an alias of another domain is no passkey origin (the browser would refuse "
        "the RP ID there) and the tenant still starts with it; another tenant's RP ID is its own"
    )
else:
    print("  · without the extra [passkey] the passkey routes are not served (the [all] run drives them)")

# ---------------------------------------------------------------- limits
with tenants.open("acme") as a, tenants.open("beta") as b:
    assert a.rl.allow("change-account:1", 1, 60) and not a.rl.allow("change-account:1", 1, 60)
    assert b.rl.allow("change-account:1", 1, 60), "account 1 of beta shares a bucket with account 1 of acme"
    assert a.rl.allow("lockout_notice:ann", 1, 60) and b.rl.allow("lockout_notice:ann", 1, 60)
    for auth in (a, b):
        auth.set_security("rate_limit_max", 3)
ok("in-memory keys per tenant: an account ID or a name of one tenant never shares a bucket with another's")

spray = {"username": "nobody", "password": "wrong password 1234"}
answers = []
for host in ("acme.example.com",) * 3 + ("beta.example.com",) * 2:
    r = at(asgi, host, "203.0.113.5").post("/auth/login", data=spray, follow_redirects=False)
    answers.append(r.status_code)
assert 429 not in answers[:3] and answers[3:] == [429, 429], answers
with tenants.open("main") as m:
    m.set_security("rate_limit_max", 3)
other = at(asgi, "beta.example.com", "203.0.113.6")
assert other.post("/auth/login", data=spray, follow_redirects=False).status_code == 401, "another address was refused"
ok(
    f"one sign-in budget per address across tenants, measured with two: 3 attempts on acme ({answers[:3]}), then beta "
    f"refuses the same address at once ({answers[3:]}); another address is not touched"
)

for tid in ("main", "acme", "beta"):
    with tenants.open(tid) as auth:
        auth.set_security("rate_limit_max", 1000)
        auth.set_security("max_login_attempts", 3)
locked = at(asgi, "acme.example.com", "203.0.113.7")
for i in range(3):
    locked.post("/auth/login", data={"username": "ann", "password": f"wrong {i} password"}, follow_redirects=False)
r = locked.post("/auth/login", data={"username": "ann", "password": PW}, follow_redirects=False)
assert r.status_code == 429, ("the lockout of acme's ann did not hold", r.status_code)
r = at(asgi, "beta.example.com", "203.0.113.7").post(
    "/auth/login", data={"username": "ann", "password": PW}, follow_redirects=False
)
assert r.status_code == 303, ("beta's ann is locked by acme's lockout", r.status_code)
ok("lockouts live in the tenant's file: ann locked in acme signs in in beta")

# ---------------------------------------------------------------- OAuth issuer and clients
tenants.close()
E = tempfile.mkdtemp()
tenants = Tenants(
    config(
        E,
        oauth_enabled=True,
        forward_auth_enabled=True,
        csrf_enabled=True,
        oauth_resources=["https://app.example.com/mcp"],
    )
)
asgi = tenants.app(factory)
tenants.create_tenant("acme", ["acme.example.com", "app.acme.example.com"])  # an alias: a resource (T-203)
tenants.create_tenant("beta", ["beta.example.com", "app.beta.example.com"])
meta = {
    h: client(asgi, h).get("/.well-known/oauth-authorization-server").json()
    for h in ("acme.example.com", "beta.example.com", "auth.example.com")
}
assert meta["acme.example.com"]["issuer"] == "https://acme.example.com", meta["acme.example.com"]
assert meta["beta.example.com"]["issuer"] == "https://beta.example.com"
assert meta["auth.example.com"]["issuer"] == "https://auth.example.com"
assert meta["acme.example.com"]["token_endpoint"] == "https://acme.example.com/auth/oauth/token"
reg = at(asgi, "acme.example.com", "203.0.113.9").post(
    "/auth/oauth/register",
    json={
        "redirect_uris": ["http://127.0.0.1:8765/callback"],
        "client_name": "probe",
        "token_endpoint_auth_method": "none",
    },
)
assert reg.status_code in (200, 201), (reg.status_code, reg.text[:300])
cid = reg.json()["client_id"]
with tenants.open("acme") as a, tenants.open("beta") as b:
    assert a.store.oauth_client(cid) is not None, "the client is not in acme"
    assert b.store.oauth_client(cid) is None, "acme's client is known in beta"
q = {
    "response_type": "code",
    "client_id": cid,
    "redirect_uri": "http://127.0.0.1:8765/callback",
    "code_challenge": "x" * 43,
    "code_challenge_method": "S256",
    "state": "s",
    "resource": "https://app.acme.example.com/mcp",
}
in_acme = client(asgi, "acme.example.com").get("/auth/oauth/authorize", params=q, follow_redirects=False)
in_beta = client(asgi, "beta.example.com").get("/auth/oauth/authorize", params=q, follow_redirects=False)
assert in_acme.status_code in (302, 303, 307) and in_beta.status_code == 400, (in_acme.status_code, in_beta.status_code)
ok(
    "OAuth: one issuer per tenant (its base URL, endpoints under it); a client registered in acme is unknown in beta "
    "(not in its database, its authorize refuses it)"
)

# ---------------------------------------------------------------- redirect hosts per tenant (T-192)
tenants.close()
F = tempfile.mkdtemp()
apps = {"app.example.com": {"name": "Main app", "home": "/"}, "app.acme.example.com": {"name": "Acme app", "home": "/"}}
for bad in (
    {"totp_path": "https://app.example.com/sign-in/code"},
    {"topbar_links": [("Wiki", "https://app.example.com/wiki")]},
):
    try:
        Tenants(config(tempfile.mkdtemp(), trusted_redirect_hosts=["app.example.com"], **bad))
    except ConfigError as e:
        assert "with tenants an absolute target lies on the host of base_url" in str(e), e
    else:
        raise AssertionError(f"{bad} accepted with tenants: no tenant but main could follow it")
tenants = Tenants(
    config(
        F,
        trusted_redirect_hosts=["app.example.com"],
        forward_auth_enabled=True,
        forward_apps=apps,
        forward_frame_default="app.example.com",
        reset_path="https://auth.example.com/app/reset",
        topbar_links=[("Help", "https://auth.example.com/help")],
    )
)
asgi = tenants.app(factory)
tenants.create_tenant("acme", ["acme.example.com", "app.acme.example.com"])
tenants.set_tenant_hosts("main", ["auth.example.com", "alias.example.com"])
with tenants.open("acme") as a, tenants.open("main") as m:
    a.create_user("ann", password=PW)
    m.create_user("ann", password=PW)
    for target in ("https://app.example.com/x", "https://auth.example.com/x", "https://alias.example.com/x"):
        assert a.safe_next(target) == "/", ("acme trusts a host of main", target)
        assert m.safe_next(target) == target, ("main lost a host of its own", target)
    for target in ("https://app.acme.example.com/x", "https://acme.example.com/x"):
        assert a.safe_next(target) == target, ("acme does not trust its own host", target)
        assert m.safe_next(target) == "/", ("main trusts a host of acme", target)
    from tinysesam import config_check

    assert not config_check.link_next_ok(a.cfg, "https://app.example.com/welcome")
    assert config_check.link_next_ok(a.cfg, "https://app.acme.example.com/welcome")
    assert a.cfg.reset_path == "https://acme.example.com/app/reset", a.cfg.reset_path
    assert m.cfg.reset_path == "https://auth.example.com/app/reset", m.cfg.reset_path
    assert a.cfg.topbar_links == [("Help", "https://acme.example.com/help")], a.cfg.topbar_links
    assert set(a.cfg.forward_apps) == {"app.acme.example.com"} and a.cfg.forward_frame_default == "", a.cfg.forward_apps
    assert set(m.cfg.forward_apps) == set(apps) and m.cfg.forward_frame_default == "app.example.com"
from tinysesam import _tenant_hosts  # noqa: E402

clients = {"app.example.com:8443": {"client_id": "main-app"}, "app.acme.example.com": {"client_id": "acme-app"}}
derived = _tenant_hosts.overrides(
    TinySesamConfig(base_url="https://auth.example.com", oidc_clients=clients),
    "acme",
    ["acme.example.com", "app.acme.example.com"],
    "main",
)
assert derived["oidc_clients"] == {"app.acme.example.com": {"client_id": "acme-app"}}, derived["oidc_clients"]
for host, target, lands in (
    ("acme.example.com", "https://app.example.com/x", False),
    ("acme.example.com", "https://app.acme.example.com/x", True),
    ("auth.example.com", "https://app.example.com/x", True),
    ("auth.example.com", "https://app.acme.example.com/x", False),
):
    r = client(asgi, host).post(
        "/auth/login", data={"username": "ann", "password": PW, "next": target}, follow_redirects=False
    )
    assert r.status_code == 303, (host, r.status_code, r.text[:200])
    assert (r.headers["location"] == target) is lands, (host, target, r.headers["location"])
ok(
    "redirect hosts per tenant (T-192): a tenant trusts its own host names only — next= to a host of main (configured "
    "or alias) falls back on acme, to acme's alias it lands; main keeps its list and gains its aliases, a host of acme "
    "is foreign to it; account-API targets alike; an absolute reset_path and top bar link on the host of base_url "
    "follow acme to its primary host; forward_apps and oidc_clients keep only acme's hosts; an absolute target on "
    "another host is refused at start with tenants"
)

# ---------------------------------------------------------------- OAuth resources per tenant (T-193)
tenants.close()
G = tempfile.mkdtemp()
tenants = Tenants(
    config(
        G,
        oauth_enabled=True,
        forward_auth_enabled=True,
        csrf_enabled=True,
        oauth_resources=["https://app.example.com/mcp", "https://docs.example.com:8443/api/"],
    )
)
tenants.create_tenant("acme", ["acme.example.com"])
with tenants.open("acme") as a, tenants.open("main") as m:
    configured = ["https://app.example.com/mcp", "https://docs.example.com:8443/api"]
    assert a.cfg.oauth_enabled is False and a.cfg.oauth_resources == [], (
        "acme without an alias",
        a.cfg.oauth_enabled,
        a.cfg.oauth_resources,
    )
    assert m._oauth_server().resources() == configured
tenants.set_tenant_hosts("acme", ["acme.example.com", "mcp.acme.example.com", "tools.acme.example"])
tenants.set_tenant_hosts("main", ["auth.example.com", "alias.example.com"])
with tenants.open("acme") as a, tenants.open("main") as m:
    assert a._oauth_server().resources() == [
        "https://mcp.acme.example.com/mcp",
        "https://tools.acme.example/mcp",
        "https://mcp.acme.example.com:8443/api",
        "https://tools.acme.example:8443/api",
    ], a.cfg.oauth_resources
    assert m._oauth_server().resources() == configured, ("main keeps its configured list", m.cfg.oauth_resources)
    assert (
        a._oauth_server().resource_for("https://mcp.acme.example.com/mcp/tools") == "https://mcp.acme.example.com/mcp"
    )
    assert a._oauth_server().resource_for("https://app.example.com/mcp") is None, "acme kept a resource of main"
    assert a._oauth_server().resource_for("https://acme.example.com/mcp") is None, "the primary host is no resource"
asgi = tenants.app(factory)
doc = client(asgi, "mcp.acme.example.com").get(
    "/.well-known/oauth-protected-resource/mcp", headers={"X-Forwarded-Proto": "https"}
)
assert (
    doc.status_code == 200
    and doc.json()["resource"] == "https://mcp.acme.example.com/mcp"
    and doc.json()["authorization_servers"] == ["https://acme.example.com"]
), (doc.status_code, doc.text[:300])
gone = client(asgi, "acme.example.com").get(
    "/.well-known/oauth-protected-resource/mcp", headers={"X-Forwarded-Proto": "https"}
)
assert gone.status_code == 404, gone.status_code
assert _tenant_hosts.resources(["https://app.example.com/mcp", "https://other.example.com/mcp"], ["a.example"]) == [
    "https://a.example/mcp"
], "the same path twice on one alias"
assert _tenant_hosts.resources(["https://app.example.com/mcp"], []) == [], "no alias, no resource (T-203)"
ok(
    "OAuth resources per tenant (T-193): a tenant's resources are the configured paths on each of its alias hosts "
    "(scheme and port kept, the primary host never, no resource of main); main keeps its configured list; "
    "set_tenant_hosts takes effect at once; the resource document (RFC 9728) on an alias names the tenant's issuer"
)

# ---------------------------------------------------------------- a tenant without an alias (T-203)
# OAuth is off for it: no authorization server, so no token that no resource would accept; an alias switches it on.
seen = Warnings()
logging.getLogger("tinysesam.security").addHandler(seen)
try:
    tenants.create_tenant("solo", ["solo.example.com"])
    assert any("1 tenant(s) have no alias host: solo" in line for line in seen.lines), seen.lines
    seen.lines.clear()
    tenants.create_tenant("duo", ["duo.example.com", "app.duo.example.com"])
    assert not seen.about("alias host"), ("a tenant with an alias warned", seen.lines)
    solo = client(asgi, "solo.example.com")
    assert solo.get("/.well-known/oauth-authorization-server").status_code == 404
    assert (
        solo.get(
            "/auth/oauth/authorize", params={"response_type": "code", "client_id": "x"}, follow_redirects=False
        ).status_code
        == 404
    )
    assert solo.post("/auth/oauth/token", data={"grant_type": "authorization_code"}).status_code == 404
    assert solo.post("/auth/oauth/register", json={"redirect_uris": ["http://127.0.0.1:1/cb"]}).status_code == 404
    duo = client(asgi, "duo.example.com").get("/.well-known/oauth-authorization-server")
    assert duo.status_code == 200 and duo.json()["issuer"] == "https://duo.example.com", duo.status_code
    assert client(asgi, "auth.example.com").get("/.well-known/oauth-authorization-server").status_code == 200
    tenants.set_tenant_hosts("duo", ["duo.example.com"])
    assert any("have no alias host: duo" in line for line in seen.lines), seen.lines
    assert client(asgi, "duo.example.com").get("/.well-known/oauth-authorization-server").status_code == 404
    seen.lines.clear()
    tenants.set_tenant_hosts("solo", ["solo.example.com", "mcp.solo.example.com"])
    assert not seen.about("alias host"), seen.lines
    meta = client(asgi, "solo.example.com").get("/.well-known/oauth-authorization-server")
    assert meta.status_code == 200 and meta.json()["issuer"] == "https://solo.example.com"
    with tenants.open("solo") as s:
        assert s._oauth_server().resources() == [
            "https://mcp.solo.example.com/mcp",
            "https://mcp.solo.example.com:8443/api",
        ]
    # The start names every tenant in service without an alias — not main, not an archived one; more than ten counted.
    tenants.set_tenant_state("duo", "archived")
    for i in range(11):
        tenants.create_tenant(f"t{i:02d}", [f"t{i:02d}.example.com"])
    tenants.close()
    seen.lines.clear()
    tenants = Tenants(
        config(
            G,
            oauth_enabled=True,
            forward_auth_enabled=True,
            csrf_enabled=True,
            oauth_resources=["https://app.example.com/mcp"],
        )
    )
    starts = seen.about("have no alias host")
    assert (
        len(starts) == 1
        and "11 tenant(s) have no alias host: t00, t01" in starts[0]
        and "t09 (+1)" in starts[0]
        and "t10" not in starts[0]
        and "duo" not in starts[0]
        and "solo" not in starts[0]
    ), starts
    tenants.close()
    seen.lines.clear()
    tenants = Tenants(
        config(
            G,
            oauth_enabled=True,
            forward_auth_enabled=True,
            csrf_enabled=True,
            oauth_resources=["https://app.example.com/mcp"],
            lang="de",
        )
    )
    assert any("11 Mandant(en) haben keinen Alias-Host" in line for line in seen.lines), seen.lines
    tenants.close()
    seen.lines.clear()
    tenants = Tenants(config(G))
    assert not seen.about("alias host"), ("OAuth off, still a warning", seen.lines)
finally:
    logging.getLogger("tinysesam.security").removeHandler(seen)
ok(
    "a tenant without an alias (T-203): OAuth off for it — no metadata, authorize, token or registration (404), no "
    "token that no resource accepts; an alias switches it on, removing the last one off; creating it, setting its "
    "hosts and the start warn (the start once, ten IDs named and the rest counted, archived ones and main left out, "
    "in German with lang=de, nothing with OAuth off)"
)

tenants.close()
print("test_tenant_isolation: all green")
