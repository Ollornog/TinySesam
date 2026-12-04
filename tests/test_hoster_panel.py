"""The hoster administrators and the hoster panel (T-173, ADR-20 point 6).

What it proves:
- the panel `/auth/hoster` exists only on the hosts of the reserved tenant `hoster` (404 on `main` and a tenant's host)
  and only for a signed-in administrator of that tenant: no session → sign-in (page) or 401 (JSON), a person who is no
  administrator → 403, an API key (also an administrator's or a service key) → 403, a change without CSRF → 403;
- what a hoster administrator sees of a tenant: the tenant fields plus two numbers (accounts of people, service
  accounts), counted right — never a username, address or audit row of a tenant;
- create, rename, state, host names, quotas, the allowed sign-in methods (T-188, the hoster API's check) and delete
  through the panel, with their refusals; the events name the administrator (`panel:<name>`);
- the switch for a tenant's own providers (T-245): allowing them wants a fresh confirmation, taking them back none;
  only a boolean; event `tenant.own_providers` with `panel:<name>`; the list carries `own_providers`;
- a tenant's own sign-in choice (T-243): shown (its provider without the secret) and set back to the configured sign-in
  only by a hoster administrator with CSRF and a fresh confirmation (a stale session: 403 with the way to the
  confirmation page, nothing changed); event `tenant.sign_in` with `panel:<name>`;
- a session of the tenant `hoster` is refused on every route of a tenant (each route answers it exactly as it answers no
  cookie at all) — while the tenant's own session is accepted there (the self-probe);
- switching tenants off: the reserved `hoster` does not count — allowed with `main` and `hoster`, refused with a
  customer tenant;
- `tinysesam tenants admin`: the first hoster administrator on the server (owner of the tenant `hoster`, password with
  the rules of `passwd`), who then signs in on the hoster host and opens the panel.
Library (`Tenants.app`) and server (TOML with `[tenants]`) alike.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import ConfigError, Tenants, TinySesam, TinySesamConfig  # noqa: E402

PW = "a long hoster password 4711"
PROXY = ("127.0.0.1", 50000)
FIELDS = {"id", "name", "state", "hosts", "quotas", "sign_in_methods", "created_at", "changed_at"}
PANEL = "/auth/hoster"
API = PANEL + "/panel/tenants"


def ok(name):
    print(f"  ✓ {name}")


def base(folder, **kw):
    return {
        **dict(
            db_path=os.path.join(folder, "main.db"),
            base_url="https://auth.example.com",
            cookie_secure=False,
            csrf_enabled=True,
            passkey_enabled=False,
            lang="en",
            apikey_enabled=True,
        ),
        **kw,
    }


def config(folder, hoster_host="hoster.example.com", **kw):
    t = {"hoster_db": os.path.join(folder, "hoster.db"), **({"hoster_host": hoster_host} if hoster_host else {})}
    return TinySesamConfig(**base(folder, **kw), tenants=t)


def factory(auth):
    app = FastAPI()
    app.include_router(auth.router())
    return app


def client(asgi, host):
    return TestClient(asgi, base_url=f"http://{host}", client=PROXY)


def signed_in(asgi, host, username):
    """A client on `host` signed in as `username` through the tenant's own sign-in page, with its CSRF token."""
    c = client(asgi, host)
    page = c.get("/auth/login")
    token = re.search(r"name=_csrf value='([^']+)'", page.text)
    form = {"username": username, "password": PW, **({"_csrf": token.group(1)} if token else {})}
    r = c.post("/auth/login", data=form, follow_redirects=False)
    assert r.status_code == 303, (host, username, r.status_code, r.text[:300])
    return c


def walk(routes, prefix=""):
    """(methods, path) of every route — FastAPI from 0.14x keeps an included router as one entry (as
    `tests/test_api_surface.py` walks it)."""
    for route in routes:
        inner = getattr(route, "original_router", None)
        if inner is not None:
            context = getattr(route, "include_context", None)
            yield from walk(inner.routes, prefix + (getattr(context, "prefix", "") or ""))
            continue
        if getattr(route, "path", None) is not None:
            yield sorted(getattr(route, "methods", None) or {"GET"}), prefix + route.path


def csrf_of(c, auth_name):
    return c.cookies.get(auth_name) or ""


def seed(tenants):
    """acme with two people and a service account (names that must never reach the panel); the hoster's accounts."""
    tenants.create_tenant("acme", ["acme.example.com", "login.acme.example"], name="ACME", quotas={"max_accounts": 9})
    with tenants.open("acme") as a:
        a.create_user("ann-secret", password=PW, email="ann-secret@acme.example", is_admin=True)
        a.create_user("bob-secret", password=PW)
        a.create_service("svc-secret")
        a.audit("probe_row_secret", "ann-secret", None, "detail-secret")
    with tenants.open("hoster") as h:
        h.create_user("hana", password=PW, is_admin=True)
        h.create_user("nils", password=PW)
        svc = h.create_service("hoster-api")
        service_key = h.create_api_key(svc, name="automation")["key"]
        admin_key = h.create_api_key(h.find_user("hana")["id"], name="mine")["key"]
        csrf_name = h.csrf_cookie_name
        cookie_name = h.session_cookie_name
    return service_key, admin_key, csrf_name, cookie_name


def panel_vectors(asgi, tenants, label, make=factory):
    service_key, admin_key, csrf_name, cookie_name = seed(tenants)

    # --- where and for whom
    acme_admin = signed_in(asgi, "acme.example.com", "ann-secret")
    for c in (client(asgi, "auth.example.com"), acme_admin, client(asgi, "login.acme.example")):
        for path in (PANEL, API):
            assert c.get(path, headers={"Accept": "text/html"}).status_code == 404, (label, c.base_url, path)
    hc = client(asgi, "hoster.example.com")
    r = hc.get(PANEL, headers={"Accept": "text/html"}, follow_redirects=False)
    assert r.status_code == 307 and r.headers["location"].startswith("/auth/login?next=/auth/hoster"), (
        label,
        r.status_code,
    )
    assert hc.get(API).status_code == 401
    nils = signed_in(asgi, "hoster.example.com", "nils")
    assert nils.get(API).status_code == 403 and nils.get(PANEL).status_code == 403
    for key in (service_key, admin_key):
        r = client(asgi, "hoster.example.com").get(API, headers={"X-API-Key": key})
        assert r.status_code == 403, (label, r.status_code, r.text[:200])
    hana = signed_in(asgi, "hoster.example.com", "hana")
    page = hana.get(PANEL)
    assert page.status_code == 200 and "text/html" in page.headers["content-type"], (label, page.status_code)
    csp = page.headers["content-security-policy"]
    nonce = re.search(r"'nonce-([^']+)'", csp).group(1)
    assert all(
        f'nonce="{nonce}"' in tag or f"nonce={nonce}" in tag
        for tag in re.findall(r"<(?:script|style)\b[^>]*>", page.text, flags=re.I)
    ), "a tag without the nonce"
    assert not re.search(r"<[^>]+\son[a-z]+\s*=", page.text, flags=re.I) and " style=" not in page.text.lower(), (
        "an inline handler or style"
    )
    for banned in ("alert(", "confirm(", "prompt("):
        assert not re.search(r"(?<![A-Za-z.])" + re.escape(banned), page.text), f"a system dialog: {banned}"
    csrf = {"X-CSRF-Token": csrf_of(hana, csrf_name)}
    assert csrf["X-CSRF-Token"], "the panel page sets no CSRF cookie"
    r = hana.put(API + "/acme/name", json={"name": "x"})
    assert r.status_code == 403, (label, "no CSRF", r.status_code)
    ok(
        f"{label}: the panel only on the hoster host, only for its administrator with a session — no session (sign-in, "
        "401), a person (403), keys (403), no CSRF (403); on main and a tenant's hosts 404; strict CSP, no system dialog"
    )

    # --- what it shows
    listing = hana.get(API)
    assert listing.status_code == 200 and listing.headers["cache-control"] == "no-store"
    rows = {t["id"]: t for t in listing.json()["tenants"]}
    assert set(rows) == {"acme", "hoster", "main"} and listing.json()["total"] == 3, rows
    assert all(set(t) == FIELDS | {"accounts", "services", "own_providers"} for t in rows.values()), rows
    assert rows["acme"]["own_providers"] is False, rows["acme"]
    assert (rows["acme"]["accounts"], rows["acme"]["services"]) == (2, 1), rows["acme"]
    assert (rows["hoster"]["accounts"], rows["hoster"]["services"]) == (2, 1), rows["hoster"]
    for secret in ("ann-secret", "bob-secret", "svc-secret", "probe_row_secret", "detail-secret", "nils"):
        assert secret not in listing.text and secret not in page.text, (label, secret)
    assert hana.get(API + "?offset=1&limit=1").json()["tenants"][0]["id"] == "hoster"
    paths = sorted({path for _m, path in walk(tenants._hoster_panel(_open_auth(tenants)).routes)})
    assert paths == [
        PANEL,
        API,
        API + "/{tenant_id}",
        API + "/{tenant_id}/hosts",
        API + "/{tenant_id}/name",
        API + "/{tenant_id}/own_providers",
        API + "/{tenant_id}/quotas",
        API + "/{tenant_id}/sign_in",
        API + "/{tenant_id}/sign_in_methods",
        API + "/{tenant_id}/state",
    ], paths
    ok(
        f"{label}: the list carries the tenant fields and the numbers (people, service accounts) — no username, address "
        "or audit row of a tenant; the panel has no route into a tenant's accounts"
    )

    # --- what it does
    calls = [
        ("post", API, {"id": "beta", "hosts": ["beta.example.com"], "name": "Beta"}, 200),
        ("post", API, {"id": "beta", "hosts": ["beta2.example.com"]}, 409),
        ("post", API, {"id": "hoster", "hosts": ["h2.example.com"]}, 409),
        ("post", API, ["no"], 400),
        ("put", API + "/beta/name", {"name": "Beta GmbH"}, 200),
        ("put", API + "/beta/name", {}, 400),
        ("put", API + "/nope/name", {"name": "x"}, 404),
        ("put", API + "/beta/state", {"state": "locked"}, 200),
        ("put", API + "/hoster/state", {"state": "locked"}, 409),
        ("put", API + "/beta/hosts", {"hosts": ["beta.example.com", "b.example.org"]}, 200),
        ("put", API + "/beta/hosts", {"hosts": ["acme.example.com"]}, 409),
        ("put", API + "/beta/quotas", {"quotas": {"max_accounts": 3}}, 200),
        ("put", API + "/beta/sign_in_methods", {"sign_in_methods": ["totp", "password"]}, 200),
        ("put", API + "/beta/sign_in_methods", {"sign_in_methods": ["password", "fax"]}, 400),
        ("put", API + "/beta/sign_in_methods", {"sign_in_methods": "password"}, 400),
        ("put", API + "/beta/sign_in_methods", {}, 400),
        ("put", API + "/nope/sign_in_methods", {"sign_in_methods": []}, 404),
        ("delete", API + "/beta?confirm=beta", None, 409),
        ("put", API + "/beta/state", {"state": "archived"}, 200),
        ("delete", API + "/beta?confirm=Beta", None, 409),
        ("delete", API + "/main?confirm=main", None, 409),
        ("delete", API + "/beta?confirm=beta", None, 200),
    ]
    for method, url, body, status in calls:
        r = hana.request(method.upper(), url, headers=csrf, **({} if body is None else {"json": body}))
        assert r.status_code == status, (label, method, url, r.status_code, r.text[:300])
        if status == 200 and method != "delete":
            assert set(r.json()) == FIELDS, r.json()
        if status >= 400 and status != 400:
            assert r.json().get("detail"), (url, r.text)
        if url.endswith("/sign_in_methods") and status == 200:
            # T-188: stored as the library and the hoster API store it — known methods, sorted, no repeats.
            assert r.json()["sign_in_methods"] == ["password", "totp"], r.json()
            assert tenants.get_tenant("beta")["sign_in_methods"] == ["password", "totp"]
        if url.endswith("/sign_in_methods") and status == 400 and body and "fax" in str(body):
            # The hoster API's check and its reason (the library's text), not a bare "did not work".
            assert "unknown 'fax'" in r.json()["detail"], r.text
            assert tenants.get_tenant("beta")["sign_in_methods"] == ["password", "totp"], "a refused list was stored"
    assert tenants.get_tenant("beta") is None
    mine = [e for e in tenants.tenant_events(after=0, limit=1000) if e["tenant_id"] == "beta"]
    assert [e["event"] for e in mine] == [
        "tenant.created",
        "tenant.renamed",
        "tenant.state",
        "tenant.hosts",
        "tenant.quotas",
        "tenant.sign_in_methods",
        "tenant.state",
        "tenant.deleted",
    ], mine
    assert {e["actor"] for e in mine} == {"panel:hana"}, mine
    ok(
        f"{label}: {len(calls)} panel calls — create, rename, state, host names, quotas, sign-in methods (T-188), "
        "delete with their refusals; "
        "the events name the hoster administrator"
    )

    # --- T-243: the tenant's own sign-in choice, and the hoster's way back
    tenants.set_tenant_sign_in(
        "acme", ["password", "ldap"], ldap={"url": "ldaps://dir.example.com", "user_dn_template": "uid={u},dc=x"}
    )
    shown = hana.get(API + "/acme/sign_in")
    assert shown.status_code == 200 and shown.headers["cache-control"] == "no-store", (label, shown.text[:300])
    assert shown.json()["methods"] == ["password", "ldap"] and shown.json()["ldap"]["url"] == "ldaps://dir.example.com"
    assert hana.get(API + "/nope/sign_in").status_code == 404
    assert nils.get(API + "/acme/sign_in").status_code == 403
    for who, headers, status in (
        (hana, {}, 403),  # no CSRF
        (nils, {"X-CSRF-Token": csrf_of(nils, csrf_name)}, 403),  # no administrator
        (client(asgi, "hoster.example.com"), {"X-API-Key": admin_key}, 403),  # a key is no panel session
    ):
        r = who.delete(API + "/acme/sign_in", headers=headers)
        assert r.status_code == status, (label, r.status_code, r.text[:200])
    with tenants.open("hoster") as h:  # hana's session ten hours old: her confirmation is stale
        h.store._exec(
            "UPDATE session SET mfa_at = mfa_at - 36000, created_at = created_at - 36000 WHERE user_id = ?",
            (h.find_user("hana")["id"],),
        )
    r = hana.delete(API + "/acme/sign_in", headers=csrf)
    assert r.status_code == 403 and r.headers.get("x-tinysesam-reauth"), (label, r.status_code, dict(r.headers))
    assert tenants.get_tenant_sign_in("acme")["methods"] == ["password", "ldap"], "reset without a fresh confirmation"
    r = hana.delete(API + "/nope/sign_in", headers=csrf)
    assert r.status_code == 403, "the bolt before the lookup"
    hana = signed_in(asgi, "hoster.example.com", "hana")
    hana.get(PANEL)
    csrf = {"X-CSRF-Token": csrf_of(hana, csrf_name)}
    r = hana.delete(API + "/acme/sign_in", headers=csrf)
    assert r.status_code == 200 and r.json()["methods"] is None and r.json()["ldap"] is None, (label, r.text[:300])
    assert tenants.get_tenant_sign_in("acme")["methods"] is None
    r = hana.delete(API + "/nope/sign_in", headers=csrf)
    assert r.status_code == 404, (label, r.status_code)
    last = [e for e in tenants.tenant_events(after=0, limit=1000) if e["tenant_id"] == "acme"][-1]
    assert last["event"] == "tenant.sign_in" and last["actor"] == "panel:hana", last
    ok(
        f"{label}: a tenant's own sign-in choice (T-243) — shown with its directory, set back to the configured "
        "sign-in only by the hoster administrator with CSRF and a fresh confirmation (stale: 403 to the confirmation "
        "page, nothing changed; a person, a key: 403); event tenant.sign_in by panel:hana"
    )

    # --- T-245: the switch for a tenant's own providers
    own = API + "/acme/own_providers"
    for body, status in (({"own_providers": "yes"}, 400), ({}, 400), ({"own_providers": True}, 200)):
        r = hana.put(own, json=body, headers=csrf)
        assert r.status_code == status, (label, body, r.status_code, r.text[:200])
    assert r.json()["own_providers"] is True and tenants.get_tenant_sign_in("acme")["own_providers"] is True
    assert hana.get(API).json()["tenants"][0]["own_providers"] is True
    r = hana.put(API + "/nope/own_providers", json={"own_providers": False}, headers=csrf)
    assert r.status_code == 404, (label, r.status_code)
    r = nils.put(own, json={"own_providers": False}, headers={"X-CSRF-Token": csrf_of(nils, csrf_name)})
    assert r.status_code == 403 and tenants.get_tenant_sign_in("acme")["own_providers"] is True, r.status_code
    with tenants.open("hoster") as h:  # stale again: taking back needs no confirmation, allowing does
        h.store._exec(
            "UPDATE session SET mfa_at = mfa_at - 36000, created_at = created_at - 36000 WHERE user_id = ?",
            (h.find_user("hana")["id"],),
        )
    r = hana.put(own, json={"own_providers": False}, headers=csrf)
    if label.startswith("library"):  # no step-up in front of the panel there: only the switch's own bolt decides
        assert r.status_code == 200 and r.json()["own_providers"] is False, (label, r.status_code, r.text[:200])
        r = hana.put(own, json={"own_providers": True}, headers=csrf)
        assert r.status_code == 403 and r.headers.get("x-tinysesam-reauth"), (label, r.status_code)
        assert tenants.get_tenant_sign_in("acme")["own_providers"] is False, "allowed without a fresh confirmation"
    hana = signed_in(asgi, "hoster.example.com", "hana")
    hana.get(PANEL)
    csrf = {"X-CSRF-Token": csrf_of(hana, csrf_name)}
    r = hana.put(own, json={"own_providers": False}, headers=csrf)
    assert r.status_code == 200 and r.json()["own_providers"] is False, (label, r.status_code)
    switched = [e for e in tenants.tenant_events(after=0, limit=1000) if e["event"] == "tenant.own_providers"]
    assert switched and {e["actor"] for e in switched} == {"panel:hana"}, switched
    ok(
        f"{label}: the switch for acme's own providers (T-245) — only a boolean, allowing wants a fresh confirmation, "
        "taking back none, a person 403; listed as own_providers; events by panel:hana"
    )

    # --- a hoster session on every route of a tenant
    hoster_cookie = hana.cookies.get(cookie_name)
    assert hoster_cookie, "no session cookie of the tenant hoster"
    acme_own = signed_in(asgi, "acme.example.com", "ann-secret").cookies.get(cookie_name)
    with tenants.open("acme") as a:
        routes = [(m, path) for m, path in walk(make(a).routes) if path.startswith(("/auth", "/.well-known"))]
    swept = 0
    for methods, path in routes:
        url = re.sub(r"\{[^}]+\}", "1", path)
        for method in methods:
            if method in ("HEAD", "OPTIONS"):
                continue
            answers = []
            for cookie in (None, hoster_cookie):
                c = client(asgi, "acme.example.com")
                if cookie:
                    c.cookies.set(cookie_name, cookie)
                r = c.request(
                    method,
                    url,
                    headers={"Accept": "application/json"},
                    follow_redirects=False,
                    **({"json": {}} if method in ("POST", "PUT", "PATCH") else {}),
                )
                answers.append((r.status_code, r.headers.get("location", "")))
            assert answers[0] == answers[1], (label, method, path, answers)
            swept += 1
    me_none = client(asgi, "acme.example.com").get("/auth/me")
    own = client(asgi, "acme.example.com")
    own.cookies.set(cookie_name, acme_own)
    assert own.get("/auth/me").status_code == 200 and me_none.status_code != 200, "self-probe: acme's own session"
    assert swept > 40, swept
    ok(
        f"{label}: a session of the tenant hoster on {swept} route/method pairs of a tenant answers exactly as no "
        "cookie; the tenant's own session is accepted there (self-probe)"
    )


def _open_auth(tenants):
    entry = tenants._acquire("hoster")
    tenants._release(entry)
    return entry.auth


# ---------------------------------------------------------------- library
L = tempfile.mkdtemp()
lib = Tenants(config(L, admin_require_mfa=False))  # no step-up in front: an administrator's key alone is refused
panel_vectors(lib.app(factory), lib, "library (Tenants.app)")
lib.close()

# ---------------------------------------------------------------- switching off: hoster does not count
OFF_DIR = tempfile.mkdtemp()
t = Tenants(config(OFF_DIR))
assert [x["id"] for x in t.list_tenants()] == ["hoster", "main"]
with t.open("main") as m:
    m.create_user("alice", password=PW)
t.close()
off = TinySesam(TinySesamConfig(**base(OFF_DIR)))
assert off.find_user("alice") is not None
off.close()
assert os.path.exists(os.path.join(OFF_DIR, "hoster.db"))
assert os.path.exists(os.path.join(OFF_DIR, "tenants", "hoster.db"))
again = Tenants(config(OFF_DIR))  # on again: the tenant hoster is still there, with its file
assert [x["id"] for x in again.list_tenants()] == ["hoster", "main"]
again.create_tenant("acme", ["acme.example.com"])
again.close()
try:
    TinySesam(TinySesamConfig(**base(OFF_DIR)))
except ConfigError as e:
    assert "acme" in str(e) and "hoster" not in str(e).split("other tenant(s)")[1], e
else:
    raise AssertionError("switched off with a customer tenant")
ok(
    "switching off: the reserved tenant hoster does not count — allowed with main and hoster (its database stays and "
    "comes back on again), refused with a customer tenant, which alone is named"
)

# ---------------------------------------------------------------- server, and `tinysesam tenants admin`
from tinysesam import gateway  # noqa: E402

S = tempfile.mkdtemp()
toml = os.path.join(S, "server.toml")
with open(toml, "w", encoding="utf-8") as fh:
    fh.write(
        f'db_path = "{os.path.join(S, "main.db")}"\nbase_url = "https://auth.example.com"\n'
        "cookie_secure = false\ncsrf_enabled = true\npasskey_enabled = false\napikey_enabled = true\n"
        f'[tenants]\nhoster_db = "{os.path.join(S, "hoster.db")}"\nhoster_host = "hoster.example.com"\n'
    )
saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("TINYSESAM_")}
os.environ["TINYSESAM_CONFIG"] = toml
try:
    server = gateway.build_app()
finally:
    os.environ.pop("TINYSESAM_CONFIG")
    os.environ.update(saved)
with TestClient(server, base_url="http://localhost", client=PROXY):
    panel_vectors(
        server, server.tenants, "server (TOML with [tenants])", make=lambda auth: gateway._app_for(auth, tenant=True)
    )

    def cli(*args, stdin="", code=0):
        env = {k: v for k, v in os.environ.items() if not k.startswith("TINYSESAM_")}
        r = subprocess.run(
            [sys.executable, "-m", "tinysesam", *args],
            input=stdin,
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        assert r.returncode == code, (args, r.returncode, r.stdout, r.stderr)
        return r.stdout + r.stderr

    out = cli("tenants", "admin", "--config", toml, "olga", "--stdin", stdin=PW + "\n")
    assert "hoster administrator" in out and "Password for 'olga' set" in out, out
    with server.tenants.open("hoster") as h:
        olga = h.find_user("olga")
        assert olga["is_owner"] and olga["is_admin"] and not olga["is_service"], dict(olga)
    with server.tenants.open("main") as m:
        assert m.find_user("olga") is None
    assert "too short" in cli("tenants", "admin", "--config", toml, "pia", "--stdin", stdin="short\n", code=1)
    assert "service account or locked" in cli(
        "tenants", "admin", "--config", toml, "hoster-api", "--stdin", stdin=PW + "\n", code=1
    )
    olga_c = signed_in(server, "hoster.example.com", "olga")
    assert olga_c.get(PANEL).status_code == 200 and olga_c.get(API).status_code == 200
ok(
    "tinysesam tenants admin: the first hoster administrator on the server — an owner of the tenant hoster (not of "
    "main) with a password under the rules of passwd; a weak password and a service account are refused; she signs in "
    "on the hoster host and opens the panel"
)

print("test_hoster_panel: all green")
