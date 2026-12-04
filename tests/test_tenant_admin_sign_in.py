"""T-187: a tenant's administrators choose its sign-in in their own admin panel, within what the hoster allows.

What it proves (library `Tenants.app` and the server's tenant application `gateway._app_for` alike):
- the tab exists only on a tenant's instance: `GET/POST <admin>/api/sign_in` answer 404 on an instance without tenants,
  and the panel page carries the tab's script only on a tenant;
- only an administrator of the tenant, with a session: no session 401, a person 403, an API key 403 (no fresh
  confirmation by key), no CSRF 403, a confirmation older than `stepup_max_age_sec` 403 with `X-TinySesam-Reauth`;
- the answer: the methods the hoster allows (all known when it restricts nothing), the tenant's choice, what its pages
  offer now, whether it has an own provider — never the provider's address or secret;
- a choice outside the hoster's allowance → 409 `not_allowed`, a malformed one → 400, a body with `oidc`/`ldap` → 400
  (own providers stay the hoster's), nothing stored on a refusal;
- a choice inside it takes effect at the next request (the sign-in page offers what was chosen), `null` goes back to the
  configured sign-in; the event `tenant.sign_in` names `admin:<name>`, the tenant's audit log `sign_in_changed`;
- choosing `ldap` keeps the directory the hoster set, its password included — also after `ldap` was switched off in
  between; going back to the configured sign-in (`null`) is refused while the hoster's provider would be dropped;
- the hoster's way back (T-242): an only administrator who switched to a method she cannot use is locked out, and
  `set_tenant_sign_in(id, None)` as well as the hoster API's `PUT …/sign_in {"methods": null}` let her in again
  (needs the extra [passkey]; without it — the CI job `minimal` — this part says it did not check).
"""

from __future__ import annotations

import importlib.util
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import Tenants, TinySesam, TinySesamConfig  # noqa: E402
from tinysesam import _tenant_sign_in  # noqa: E402

PW = "a long tenant password 4711"
PROXY = ("127.0.0.1", 50000)
API = "/auth/admin/api/sign_in"
LDAP = {"url": "ldaps://ldap.acme.example.com", "bind_dn": "cn=svc", "bind_password": "probe-bind-secret-4711",
        "user_base": "ou=people,dc=acme"}  # fmt: skip


def ok(name):
    print(f"  ✓ {name}")


def config(folder, **kw):
    return TinySesamConfig(
        db_path=os.path.join(folder, "main.db"),
        base_url="https://auth.example.com",
        cookie_secure=False,
        csrf_enabled=True,
        passkey_enabled=False,
        lang="en",
        apikey_enabled=True,
        totp_enabled=True,
        trusted_proxies=["127.0.0.1/32"],
        **kw,
    )


def factory(auth):
    app = FastAPI()
    app.include_router(auth.router())  # the panel at admin_path with it
    return app


def client(asgi, host):
    return TestClient(asgi, base_url=f"http://{host}", client=PROXY)


def signed_in(asgi, host, username):
    c = client(asgi, host)
    page = c.get("/auth/login")
    token = re.search(r"name=_csrf value='([^']+)'", page.text)
    form = {"username": username, "password": PW, **({"_csrf": token.group(1)} if token else {})}
    r = c.post("/auth/login", data=form, follow_redirects=False)
    assert r.status_code == 303, (host, username, r.status_code, r.text[:300])
    return c


def vectors(asgi, tenants, label):
    tenants.create_tenant("acme", ["acme.example.com"])
    with tenants.open("acme") as a:
        a.create_user("ann", password=PW, is_admin=True)
        a.create_user("bob", password=PW)
        key = a.create_api_key(a.find_user("ann")["id"], name="mine")["key"]
        csrf_name = a.csrf_cookie_name
    ann = signed_in(asgi, "acme.example.com", "ann")
    csrf = {"X-CSRF-Token": ann.cookies.get(csrf_name) or ""}
    assert csrf["X-CSRF-Token"], "no CSRF cookie"

    # --- who
    assert client(asgi, "acme.example.com").get(API).status_code == 401
    bob = signed_in(asgi, "acme.example.com", "bob")
    assert bob.get(API).status_code == 403
    bob_csrf = {"X-CSRF-Token": bob.cookies.get(csrf_name) or ""}
    assert bob.post(API, json={"methods": ["password"]}, headers=bob_csrf).status_code == 403
    r = client(asgi, "acme.example.com").post(API, json={"methods": ["password"]}, headers={"X-API-Key": key})
    assert r.status_code == 403, (label, "key", r.status_code, r.text[:200])
    assert ann.post(API, json={"methods": ["password"]}).status_code == 403, "no CSRF"
    assert tenants.get_tenant_sign_in("acme")["methods"] is None, "a refused caller changed the sign-in"
    page = ann.get("/auth/admin", headers={"Accept": "text/html"})
    assert page.status_code == 200 and "window.tsSignInTab=(" in page.text, (label, page.status_code)
    ok(
        f"{label}: only the tenant's administrator with a session — no session 401, a person 403, a key 403, no CSRF 403"
    )

    # --- what it shows
    view = ann.get(API).json()
    assert view["allowed"] == list(_tenant_sign_in.SIGN_IN_METHODS) and view["methods"] is None, view
    assert "password" in view["effective"] and "totp" in view["effective"], view
    assert view["providers"] == {"oidc": False, "ldap": False}, view
    tenants.set_tenant_sign_in_methods("acme", ["password", "totp", "ldap"])
    tenants.set_tenant_sign_in("acme", ["password", "ldap"], ldap=LDAP)
    view = ann.get(API).json()
    assert view["allowed"] == ["password", "totp", "ldap"] and view["methods"] == ["password", "ldap"], view
    assert view["providers"] == {"oidc": False, "ldap": True}, view
    raw = ann.get(API).text
    assert "ldaps://" not in raw and LDAP["bind_password"] not in raw and "bind_dn" not in raw, raw
    ok(f"{label}: the hoster's allowance, the choice, what is offered; an own provider only as yes/no")

    # --- refusals: nothing stored
    for body, status in (
        ({"methods": ["passkey"]}, 409),
        ({"methods": ["password", "signup"]}, 409),
        ({"methods": []}, 400),
        ({"methods": ["totp"]}, 400),
        ({"methods": "password"}, 400),
        ({}, 400),
        ({"methods": ["password", "ldap"], "ldap": {"url": "ldap://127.0.0.1"}}, 400),
        ({"methods": ["password"], "oidc": {"issuer": "https://idp.example.com"}}, 400),
    ):
        r = ann.post(API, json=body, headers=csrf)
        assert r.status_code == status, (label, body, r.status_code, r.text[:300])
        assert r.json().get("detail"), r.text
    after = tenants.get_tenant_sign_in("acme")
    assert after["methods"] == ["password", "ldap"] and after["ldap"]["url"] == LDAP["url"], after
    ok(f"{label}: outside the allowance 409, malformed 400, an own provider in the body 400 — nothing stored")

    # --- a choice inside it
    r = ann.post(API, json={"methods": ["totp", "password"]}, headers=csrf)
    assert r.status_code == 200 and r.json()["methods"] == ["password", "totp"], (label, r.status_code, r.text)
    assert "ldap" not in r.json()["effective"], r.json()
    login = client(asgi, "acme.example.com").get("/auth/login").text
    assert 'name="password"' in login or "name=password" in login, "the sign-in page lost the password"
    r = ann.post(API, json={"methods": ["password", "ldap"]}, headers=csrf)
    assert r.status_code == 200 and r.json()["providers"]["ldap"] is True, r.text
    with tenants.open("acme") as a:
        assert a.cfg.ldap_enabled and a.cfg.ldap_bind_password == LDAP["bind_password"], "the hoster's LDAP was lost"
        events = [e for e in a.store.recent_audit(50) if e["event"] == "sign_in_changed"]
    assert events and events[0]["username"] == "ann" and "methods=password,ldap" in events[0]["detail"], events
    assert LDAP["bind_password"] not in str(events), "a secret in the audit log"
    r = ann.post(API, json={"methods": None}, headers=csrf)
    assert r.status_code == 409 and r.json()["detail"], ("null would drop the hoster's directory", r.text)
    assert tenants.get_tenant_sign_in("acme")["ldap"]["url"] == LDAP["url"]
    tenants.set_tenant_sign_in("acme", None)  # the hoster takes its directory back
    r = ann.post(API, json={"methods": ["password"]}, headers=csrf)
    assert r.status_code == 200 and r.json()["methods"] == ["password"], r.text
    r = ann.post(API, json={"methods": None}, headers=csrf)
    assert r.status_code == 200 and r.json()["methods"] is None, r.text
    assert tenants.get_tenant_sign_in("acme")["methods"] is None
    mine = [e for e in tenants.tenant_events(after=0, limit=1000) if e["event"] == "tenant.sign_in"]
    assert [e["actor"] for e in mine[-2:]] == ["admin:ann"] * 2 and mine[-3]["actor"] == "", mine
    ok(
        f"{label}: a choice inside the allowance takes effect at the next request; ldap keeps the hoster's directory and "
        "its password (also after it was off); null refused while it would drop the hoster's provider, else back to the "
        "configured sign-in; events admin:<name> and sign_in_changed, no secret"
    )

    # --- a stale confirmation: the bolt `_require_fresh` decides (its freshness rules are tested in test_h2_hardening)
    real = TinySesam._fresh_enough
    TinySesam._fresh_enough = lambda self, request, u: "stepup"
    try:
        r = ann.post(API, json={"methods": ["password"]}, headers=csrf)
    finally:
        TinySesam._fresh_enough = real
    assert r.status_code == 403 and r.headers.get("x-tinysesam-reauth"), (label, "stale", r.status_code, r.text[:200])
    assert tenants.get_tenant_sign_in("acme")["methods"] is None, "changed without a fresh confirmation"
    ok(f"{label}: a change needs a fresh confirmation (403 with X-TinySesam-Reauth, nothing stored)")


D = tempfile.mkdtemp()
lib = Tenants(config(D, tenants={"hoster_db": os.path.join(D, "hoster.db")}))
vectors(lib.app(factory), lib, "library")
lib.close()

from tinysesam import gateway  # noqa: E402

E = tempfile.mkdtemp()
srv = Tenants(config(E, tenants={"hoster_db": os.path.join(E, "hoster.db")}))
vectors(srv.app(lambda auth: gateway._app_for(auth, tenant=True)), srv, "server application")
srv.close()


# --- T-242: the hoster's way back. A tenant's administrators who choose methods none of them signs in with are only
# warned in the panel's dialog (`tsi.confirm`: "only the hoster can then set the sign-in back"); this is that way, end
# to end: through the library and through the hoster API, and afterwards the administrator signs in as configured.
# (Mutation probes: `_tenant_sign_in.write` keeps the stored choice on `None`, or `set_tenant_sign_in` does not drop the
# open tenant → red.)
# The lockout switches to passkeys only — the one first factor that needs no outside service and that ann cannot use
# without a key; it needs the extra [passkey] (webauthn). Without it (the CI job `minimal`) this part is left out, named.
if importlib.util.find_spec("webauthn") is not None:
    H = tempfile.mkdtemp()
    ht = Tenants(config(H, tenants={"hoster_db": os.path.join(H, "hoster.db"), "hoster_host": "hoster.example.com"}))
    h_asgi = ht.app(factory)
    ht.create_tenant("acme", ["acme.example.com"])
    with ht.open("acme") as a:
        a.create_user("ann", password=PW, is_admin=True)
        h_csrf = a.csrf_cookie_name
    with ht.open("hoster") as h:
        h_key = {"X-API-Key": h.create_api_key(h.create_service("tool"), name="api")["key"]}

    def locked_out() -> None:
        """ann, the tenant's only administrator, switches the sign-in to passkeys only — she has none — and her session
        ends: the sign-in page has no password field, a password sign-in is refused."""
        ann = signed_in(h_asgi, "acme.example.com", "ann")
        r = ann.post(API, json={"methods": ["passkey"]}, headers={"X-CSRF-Token": ann.cookies.get(h_csrf) or ""})
        assert r.status_code == 200 and r.json()["effective"] == ["passkey"], (r.status_code, r.text[:300])
        c = client(h_asgi, "acme.example.com")
        page = c.get("/auth/login").text
        assert "name=password" not in page and 'name="password"' not in page, (
            "the sign-in page still asks for a password"
        )
        form = {"username": "ann", "password": PW, "_csrf": c.cookies.get(h_csrf) or ""}
        r = c.post("/auth/login", data=form, follow_redirects=False)
        assert r.status_code == 404 and "disabled" in r.text, ("ann is not locked out", r.status_code, r.text[:200])

    def back_in(how: str) -> None:
        """ann signs in with her password again and reaches the tab, the tenant signs in as the instance configures."""
        ann = signed_in(h_asgi, "acme.example.com", "ann")
        view = ann.get(API)
        assert view.status_code == 200 and view.json()["methods"] is None, (how, view.status_code, view.text[:200])
        assert "password" in view.json()["effective"] and "passkey" not in view.json()["effective"], (how, view.json())

    locked_out()
    ht.set_tenant_sign_in("acme", None, actor="hoster:test")
    back_in("library")
    locked_out()
    r = client(h_asgi, "hoster.example.com").put(
        "/auth/hoster/api/tenants/acme/sign_in", json={"methods": None}, headers=h_key
    )
    assert r.status_code == 200 and r.json()["methods"] is None, (r.status_code, r.text[:300])
    back_in("hoster API")
    mine = [e for e in ht.tenant_events(after=0, limit=1000) if e["event"] == "tenant.sign_in"]
    assert [e["actor"] for e in mine] == ["admin:ann", "hoster:test", "admin:ann", "api:tool"], mine
    ht.close()
    ok(
        "the hoster's way back: after the only administrator switched to a method she cannot use and was locked out, "
        "set_tenant_sign_in(id, None) and PUT /auth/hoster/api/tenants/<id>/sign_in {methods: null} each let her sign in "
        "with her password again; the events name who changed it"
    )
else:
    print(
        "  ⚠ the hoster's way back (T-242) NOT checked: the extra [passkey] (webauthn) is missing — the full suite runs it"
    )

# Without tenants: neither the routes nor the tab.
P = tempfile.mkdtemp()
plain = TinySesam(config(P))
plain.create_user("ann", password=PW, is_admin=True)
pc = signed_in(factory(plain), "auth.example.com", "ann")
assert pc.get(API).status_code == 404
assert "window.tsSignInTab=(" not in pc.get("/auth/admin", headers={"Accept": "text/html"}).text
plain.close()
ok("without tenants: no route and no tab")

print("test_tenant_admin_sign_in: all green")
