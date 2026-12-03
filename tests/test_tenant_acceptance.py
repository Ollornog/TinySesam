"""Acceptance of M-3: no tenant reaches another — as a library and as a server (T-178, ADR-20 points 3, 9, 10, 11).

The matrix. Every credential a tenant hands out — a session, every one-time link (sign-in, address check, invitation,
reset, address change, the sign-in link of the account API), an API key, an OAuth access and refresh token, an
authorization code and a registered client, a gate token, a passkey, a recovery code, a pairing code (consent and
service) — is tried on another tenant and must be worth nothing there; the same credential then works in its own
tenant (the counter-probe — a credential that works nowhere proves nothing). Pairs: beta → acme, beta → main (the
installation's own database), main → acme, and the reserved hoster → acme.

- **Every route.** The credentials a request carries along (session cookie, API key as `X-API-Key` and as bearer,
  OAuth access token, gate cookie) go to every route/method pair of the other tenant, the application's own routes
  included (`/app/*`: `require_user`, `require_admin`, `totp_confirm_setup`); each answers exactly as without the
  credential, with the target's own CSRF pair in both requests so that the credential is the only difference.
- **Every link and code** is redeemed at its route of the other tenant (it answers as for a random one of the same
  shape, and the other tenant's store does not know it), then in its own (it answers otherwise; it signs in).
- **The tenant of a request:** an unknown host gets 404, a peer outside `trusted_proxies` gets 404, forward auth
  decides for the tenant of `X-Forwarded-Host` (another tenant's session there: 401); `next=` never leads to another
  tenant's host (T-192); a tenant's reset link and OAuth resource lie on its own host (its resources: the configured
  paths on its alias hosts, T-193 — its access token passes there, another tenant's is refused); each tenant's OAuth
  issuer is its base URL; a gate token of one tenant fails at another tenant's gate client (issuer, audience,
  `ts_tenant`); housekeeping (T-180) of all tenants leaves every credential of the matrix as it was.
- **Library and server alike:** `Tenants.app(factory)` and the server built from a TOML file with `[tenants]`.
- **Without `[tenants]` nothing changes:** a database made by a single-tenant installation keeps its session, API key,
  sign-in link and recovery code across switching tenants on (as `main`) and off again, its schema stamp stays, and
  its answers are the same as before; on another tenant none of them opens anything.

Without the extras `[passkey]` and `[services]` (the minimal CI leg) the passkey and the service pairing rows say so
and are left out; the `[all]` run drives them.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import re
import secrets
import sqlite3
import sys
import tempfile
import time
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pyotp  # noqa: E402
from fastapi import Depends, FastAPI, Request, Response  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import ConfigError, Tenants, TinySesam, TinySesamConfig  # noqa: E402
from tinysesam import gate_client as gc  # noqa: E402

PROXY = ("127.0.0.1", 50000)
HOSTS = {
    "main": "auth.example.com",
    "acme": "acme.example.com",
    "beta": "beta.example.com",
    "hoster": "hoster.example.com",
}
PW = {t: f"a long password of {t} 4711" for t in HOSTS}
CB = "http://127.0.0.1:8765/callback"
CSRF = "acceptanceCsrfToken0123456789abcd"
HAS_PASSKEY = all(importlib.util.find_spec(m) for m in ("webauthn", "cbor2"))
HAS_SERVICES = importlib.util.find_spec("joserfc") is not None
PAIRS = (("beta", "acme"), ("beta", "main"), ("main", "acme"))
TOTP_SECRET = pyotp.random_base32()
CSRF_COOKIE = [""]  # the CSRF cookie's name, read from the first tenant


def ok(name):
    print(f"  ✓ {name}")


def settings(folder):
    """The configuration of the matrix — as keyword arguments (library) and as TOML (server)."""
    return dict(
        db_path=os.path.join(folder, "main.db"),
        base_url="https://auth.example.com",
        cookie_secure=False,
        csrf_enabled=True,
        passkey_enabled=HAS_PASSKEY,
        rp_id="auth.example.com",
        origin="https://auth.example.com",
        lang="en",
        apikey_enabled=True,
        magiclink_enabled=True,
        password_reset_enabled=True,
        totp_enabled=True,
        recovery_codes_enabled=True,
        admin_require_mfa=False,
        forward_auth_enabled=True,
        gate_token_enabled=True,
        trusted_proxies=["127.0.0.1/32"],
        trusted_redirect_hosts=["app.example.com"],
        oauth_enabled=True,
        oauth_resources=["https://app.example.com/mcp"],
        oauth_pairing_consent_enabled=True,
        oauth_service_clients=HAS_SERVICES,
        reset_path="https://auth.example.com/auth/reset",
        allow_signup=True,
        signup_invite_only=True,
        signup_verify_email=True,
        self_service_email_change=True,
    )


def tenants_table(folder):
    return {"hoster_db": os.path.join(folder, "hoster.db"), "hoster_host": HOSTS["hoster"]}


def toml_value(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, list):
        return "[" + ", ".join(toml_value(x) for x in v) + "]"
    return json.dumps(str(v))


def factory(auth):
    """The application of one tenant: TinySesam's routes and three own routes behind its building blocks."""
    app = FastAPI()
    app.include_router(auth.router())

    @app.get("/app/me")
    def me(user=Depends(auth.require_user)):
        return {"user": user["username"]}

    @app.get("/app/admin")
    def admin(user=Depends(auth.require_admin)):
        return {"admin": user["username"]}

    @app.post("/app/totp-confirm")
    async def totp_confirm(request: Request, response: Response):
        return auth.totp_confirm_setup(request, response, code="123456", csrf=request.headers.get("x-csrf-token"))

    return app


def client(asgi, tenant, peer=PROXY):
    c = TestClient(asgi, base_url=f"http://{HOSTS[tenant]}", client=peer, follow_redirects=False)
    c.cookies.set(CSRF_COOKIE[0], CSRF)
    return c


_ADDRESSES = iter(f"2001:db8:{n:x}::1" for n in range(1, 60000))


def fresh(asgi, tenant):
    """A client from an address of its own (behind the trusted proxy): the per-address limits of pairing redemption
    count every try, and the matrix makes many."""
    c = client(asgi, tenant)
    c.headers["X-Forwarded-For"] = next(_ADDRESSES)
    return c


def pairing_body(route, code, aud):
    """The body a pairing route reads: the code alone (consent), or with a key and its signed proof (service)."""
    if route != "/auth/oauth/pair":
        return {"code": code}
    from tinysesam import client as service_client
    from tinysesam import oauth_services

    key = service_client.new_key()
    now = int(time.time())
    claims = {
        "aud": aud,
        "iat": now,
        "exp": now + 60,
        "jti": secrets.token_urlsafe(9),
        "nonce": oauth_services.code_binding(oauth_services.normalize_code(code)),
    }
    proof = service_client.sign(dict(key, alg=key["alg"]), oauth_services.PAIRING_TYP, claims)
    return {"code": code, "jwk": service_client.public_jwk(key), "proof": proof}


def random_code():
    from tinysesam.oauth import new_pairing_code

    return new_pairing_code()


def walk(routes, prefix=""):
    """(methods, path) of every route, included routers unfolded (as `tests/test_api_surface.py` walks them)."""
    for route in routes:
        inner = getattr(route, "original_router", None)
        if inner is not None:
            context = getattr(route, "include_context", None)
            yield from walk(inner.routes, prefix + (getattr(context, "prefix", "") or ""))
            continue
        if getattr(route, "path", None) is not None:
            yield sorted(getattr(route, "methods", None) or {"GET"}), prefix + route.path


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def pkce():
    v = b64u(os.urandom(40))
    return v, b64u(hashlib.sha256(v.encode()).digest())


# ---------------------------------------------------------------- what one tenant hands out
class Kit:
    """Every credential of one tenant, made through its own routes and building blocks."""

    def __init__(self, asgi, tenants, tenant):
        self.tenant, self.host = tenant, HOSTS[tenant]
        self.base = f"https://{self.host}"
        with tenants.open(tenant) as auth:
            self.cookie = auth.session_cookie_name
            CSRF_COOKIE[0] = auth.csrf_cookie_name
            self.gate_cookie = auth.cfg.gate_cookie_name
            self.ann = auth.create_user("ann", password=PW[tenant], email=f"ann@{tenant}.example", is_admin=True)
            if tenant == "hoster":
                self.session = auth.start_session(self.ann, "password")[0]
                return
            self.tom = auth.create_user("tom", password=PW[tenant], email=f"tom@{tenant}.example")
            auth.store.set_totp(self.tom, TOTP_SECRET, confirmed=True)
            self.recovery = auth.generate_recovery_codes(self.tom)
            self.session = auth.start_session(self.ann, "password")[0]
            self.api_key = auth.create_api_key(self.ann, name="probe")["key"]
            self.links = {
                p: auth.create_magic_token(
                    p,
                    user_id=self.ann,
                    email=f"ann@{tenant}.example",
                    payload={"old": f"ann@{tenant}.example"} if p == "email_change" else None,
                )
                for p in auth.TOKEN_PATHS
            }
            self.links["invite"] = auth.create_invite(f"new@{tenant}.example", self.base)["token"]
            self.signin_link = auth.create_signin_link(self.ann)["url"]
            self.reset_url = auth.magic_url("probe", self.base, purpose="reset_password")
            self.consent_code = auth._oauth.issue_consent_pairing(auth.get_user(self.ann), None, "127.0.0.1")["code"]
            self.service_code = auth.create_service_pairing(self.ann)["code"] if HAS_SERVICES else ""
            if HAS_PASSKEY:
                from cryptography.hazmat.primitives.asymmetric import ec
                import cbor2

                self.pkey = ec.generate_private_key(ec.SECP256R1())
                nums = self.pkey.public_key().public_numbers()
                cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")})
                self.cred = os.urandom(32)
                auth.store.add_webauthn(self.ann, b64u(self.cred), b64u(cose), 0, ["internal"], "phone")
            self.issuer = auth._oauth.issuer()
            self.resources = auth._oauth.resources()
            # Its resources on its own hosts (T-193): forward auth there decides for this tenant.
            self.own_resources = [r for r in self.resources if urlsplit(r).hostname in auth._tenant_hosts]
        # OAuth through the tenant's own routes: a client, a consent, a code redeemed. A code to keep is NOT made here:
        # it lives 60 s and the sweep over all routes takes longer on a slow runner (B-29) — `fresh_code` makes one
        # right before it is used.
        c = self.signed_in(asgi)
        reg = c.post(
            "/auth/oauth/register",
            json={
                "client_name": "probe",
                "redirect_uris": [CB],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            },
        )
        assert reg.status_code in (200, 201), (tenant, reg.status_code, reg.text[:300])
        self.client_id = reg.json()["client_id"]
        code, verifier = self.code(c)
        r = c.post(
            "/auth/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": CB,
                "code_verifier": verifier,
                "client_id": self.client_id,
            },
        )
        assert r.status_code == 200, (tenant, r.status_code, r.text[:300])
        self.access, self.refresh = r.json()["access_token"], r.json()["refresh_token"]
        # The gate token of its own host, from its own forward-auth answer.
        r = self.forward(asgi, self.host, cookies={self.cookie: self.session})
        assert r.status_code == 200 and r.headers.get("Remote-Tenant") == tenant, (tenant, r.status_code)
        raw = r.headers.get("X-TinySesam-Gate-Cookie") or ""
        self.gate_token = raw.split(";", 1)[0].split("=", 1)[1]
        with tenants.open("main") as m:
            self.gate_key = m.gate_public_key()

    def signed_in(self, asgi):
        c = client(asgi, self.tenant)
        c.cookies.set(self.cookie, self.session)
        return c

    def fresh_code(self, asgi):
        """A new authorization code and its verifier, made right before it is redeemed (never kept across the sweep)."""
        return self.code(self.signed_in(asgi))

    def code(self, c):
        verifier, challenge = pkce()
        q = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": CB,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "s",
            "scope": "mcp offline_access",
            "resource": self.resources[0],
        }
        r = c.get("/auth/oauth/authorize", params=q)
        assert r.status_code == 303 and "/auth/oauth/consent?txn=" in r.headers["location"], (r.status_code, r.text)
        loc = r.headers["location"]
        page = c.get(loc)
        token = re.search(r"name=_csrf value='([^']*)'", page.text).group(1)
        r = c.post(
            "/auth/oauth/consent",
            data={"_csrf": token, "txn": parse_qs(urlsplit(loc).query)["txn"][0], "decision": "allow"},
        )
        assert r.status_code == 303, (r.status_code, r.text[:300])
        return parse_qs(urlsplit(r.headers["location"]).query)["code"][0], verifier

    @staticmethod
    def forward(asgi, app_host, cookies=None, uri="/", **headers):
        """A forward-auth check as nginx and Traefik send it: to TinySesam's own address, the app in X-Forwarded-*."""
        c = TestClient(asgi, base_url="http://tinysesam.example.net:8000", client=PROXY, follow_redirects=False)
        return c.get(
            "/auth/forward",
            cookies=cookies or {},
            headers={"X-Forwarded-Host": app_host, "X-Forwarded-Proto": "https", "X-Forwarded-Uri": uri, **headers},
        )

    def passkey(self, asgi, at):
        """A sign-in with this tenant's passkey on the tenant `at`, signed for `at`'s RP ID and origin — True if it
        signed in."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        c = client(asgi, at)
        opts = c.post("/auth/passkey/login/begin", headers={"X-CSRF-Token": CSRF}, json={})
        assert opts.status_code == 200, (at, opts.status_code, opts.text[:200])
        rp, origin = HOSTS[at], f"https://{HOSTS[at]}"
        self.counter = getattr(self, "counter", 0) + 1
        data = hashlib.sha256(rp.encode()).digest() + bytes([0x01 | 0x04]) + self.counter.to_bytes(4, "big")
        client_data = json.dumps(
            {"type": "webauthn.get", "challenge": opts.json()["challenge"], "origin": origin, "crossOrigin": False}
        ).encode()
        sig = self.pkey.sign(data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        body = json.dumps(
            {
                "id": b64u(self.cred),
                "rawId": b64u(self.cred),
                "type": "public-key",
                "response": {
                    "clientDataJSON": b64u(client_data),
                    "authenticatorData": b64u(data),
                    "signature": b64u(sig),
                    "userHandle": None,
                },
            }
        )
        r = c.post(
            "/auth/passkey/login/finish",
            headers={"X-CSRF-Token": CSRF, "Content-Type": "application/json"},
            content=body,
        )
        return r.status_code == 200 and bool(c.cookies.get(self.cookie))


# ---------------------------------------------------------------- the matrix
def answer(r):
    return r.status_code, r.headers.get("location", "")


def forge(value: str) -> str:
    """A credential of the same shape that was never issued: the prefix up to the first `_` stays, every other
    character of each dot-separated part is drawn anew from the URL-safe alphabet."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    head, sep, rest = value.partition("_") if "_" in value[:8] else ("", "", value)
    parts = ["".join(secrets.choice(alphabet) for _ in part) for part in rest.split(".")]
    return head + sep + ".".join(parts)


def forged(cookies, headers):
    def swap(v):
        if v.startswith("Bearer "):
            return "Bearer " + forge(v[7:])
        return forge(v)

    return {k: swap(v) for k, v in cookies.items()}, {k: swap(v) for k, v in headers.items()}


def carried(kit):
    """The credentials a request carries along: (name, cookies, headers)."""
    rows = [("session", {kit.cookie: kit.session}, {})]
    if kit.tenant == "hoster":
        return rows
    return rows + [
        ("API key (X-API-Key)", {}, {"X-API-Key": kit.api_key}),
        ("API key (bearer)", {}, {"Authorization": f"Bearer {kit.api_key}"}),
        ("OAuth access token", {}, {"Authorization": f"Bearer {kit.access}"}),
        ("gate token", {kit.gate_cookie: kit.gate_token}, {}),
    ]


def sweep(asgi, tenants, make, source, target):
    """Every route/method pair of `target` with each carried credential of `source`: the same answer as a credential of
    the same shape that was never issued (a presented but unknown key is refused where none at all is asked to sign
    in — that difference is the shape's, not the tenant's), and never a 2xx where none and the forgery get none."""
    with tenants.open(target.tenant) as auth:
        routes = list(walk(make(auth).routes))
    pairs = 0
    for methods, path in routes:
        url = re.sub(r"\{[^}]+\}", "1", path)
        for method in methods:
            if method in ("HEAD", "OPTIONS"):
                continue
            body = {"json": {}} if method in ("POST", "PUT", "PATCH", "DELETE") else {}
            base = {"Accept": "application/json", "X-CSRF-Token": CSRF}
            none = answer(client(asgi, target.tenant).request(method, url, headers=base, **body))
            for name, cookies, headers in carried(source):
                got, fake = [], []
                for jar, extra, out in ((cookies, headers, got), (*forged(cookies, headers), fake)):
                    c = client(asgi, target.tenant)
                    for k, v in jar.items():
                        c.cookies.set(k, v)
                    out.append(answer(c.request(method, url, headers={**base, **extra}, **body)))
                assert got == fake, (f"{source.tenant}'s {name} on {target.tenant}", method, path, got, fake, none)
                assert not (200 <= got[0][0] < 300) or 200 <= none[0] < 300, (name, method, path, got, none)
            pairs += 1
    return pairs


def cross(asgi, tenants, source, target):
    """Each link and code of `source` at its route of `target`: the answer to a random one; unknown to its store."""
    t = target.tenant
    for purpose, raw in source.links.items():
        path = Tenants_paths[purpose]
        fake = secrets.token_urlsafe(32)
        got = answer(client(asgi, t).get(path.format(t=raw)))
        assert got == answer(client(asgi, t).get(path.format(t=fake))), (purpose, source.tenant, t, got)
        with tenants.open(t) as auth:
            assert auth.peek_magic(raw) is None, (purpose, source.tenant, t)
    link = urlsplit(source.signin_link)
    assert link.hostname == source.host, source.signin_link
    random_link = f"/auth/magic/{secrets.token_urlsafe(32)}"
    assert answer(client(asgi, t).get(link.path)) == answer(client(asgi, t).get(random_link)), (source.tenant, t)
    # a recovery code of source on target: the second step of target's tom refuses it
    c = client(asgi, t)
    r = c.post("/auth/login", data={"username": "tom", "password": PW[t], "_csrf": CSRF})
    assert r.status_code == 303 and "/auth/totp" in r.headers["location"], (t, r.status_code, r.headers)
    r = c.post("/auth/totp", data={"code": source.recovery[0], "_csrf": CSRF})
    assert r.status_code != 303 and c.get("/auth/me").status_code == 401, (source.tenant, t, r.status_code)
    # source's password on target's account of the same name
    r = client(asgi, t).post("/auth/login", data={"username": "ann", "password": PW[source.tenant], "_csrf": CSRF})
    assert r.status_code == 401, (source.tenant, t, r.status_code)
    # pairing codes: consent (and service with the extra), answered as a random code
    for route, code in (("/auth/oauth/pairing/redeem", source.consent_code), ("/auth/oauth/pair", source.service_code)):
        if not code:
            continue
        got = fresh(asgi, t).post(route, json=pairing_body(route, code, target.base))
        fake = fresh(asgi, t).post(route, json=pairing_body(route, random_code(), target.base))
        assert answer(got) == answer(fake) and got.json() == fake.json(), (route, got.text, fake.text)
        assert got.json().get("error") == "invalid_grant", got.text
    # OAuth: the kept code, the refresh token and the client of source at target's token and authorize endpoints
    code, verifier = source.fresh_code(asgi)
    r = client(asgi, t).post(
        "/auth/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": CB,
            "code_verifier": verifier,
            "client_id": source.client_id,
        },
    )
    assert r.status_code in (400, 401) and "access_token" not in r.text, (source.tenant, t, r.status_code, r.text)
    r = client(asgi, t).post(
        "/auth/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": source.refresh, "client_id": source.client_id},
    )
    assert r.status_code in (400, 401) and "access_token" not in r.text, (source.tenant, t, r.status_code, r.text)
    q = {
        "response_type": "code",
        "client_id": source.client_id,
        "redirect_uri": CB,
        "code_challenge": "x" * 43,
        "code_challenge_method": "S256",
        "state": "s",
    }
    assert client(asgi, t).get("/auth/oauth/authorize", params=q).status_code == 400
    with tenants.open(t) as auth:
        assert auth.store.oauth_client(source.client_id) is None
    # the OAuth access token and the session at target's application host and at each of its resources (forward auth)
    for app_host, uri in [(target.host, "/mcp")] + [
        (urlsplit(r).hostname, urlsplit(r).path or "/") for r in target.own_resources
    ]:
        r = Kit.forward(asgi, app_host, uri=uri, Authorization=f"Bearer {source.access}")
        assert r.status_code == 401 and "Remote-User" not in r.headers, (source.tenant, t, app_host, r.status_code)
    r = Kit.forward(asgi, target.host, cookies={source.cookie: source.session})
    assert r.status_code == 401 and "Remote-Tenant" not in r.headers, (source.tenant, t, r.status_code)
    # a gate token of source at target's gate client (token mode, with the tenant mapping)
    mapping = {HOSTS[x]: x for x in ("main", "acme", "beta")}
    target_client = gc.GateClient(
        mode="token", issuer=target.base, audience=target.host, gate_keys=[target.gate_key], tenants=mapping
    )
    for host in (target.host, source.host):
        try:
            target_client.identify({"Cookie": f"{gc.DEFAULT_GATE_COOKIE}={source.gate_token}"}, host=host)
        except gc.GateError:
            pass
        else:
            raise AssertionError(f"{source.tenant}'s gate token passed at {t}'s gate client (host {host})")
    # source's own gate client on a request for target's host (an application routed wrongly): the tenant mapping
    source_client = gc.GateClient(
        mode="token", issuer=source.base, audience=source.host, gate_keys=[source.gate_key], tenants=mapping
    )
    try:
        source_client.identify({"Cookie": f"{gc.DEFAULT_GATE_COOKIE}={source.gate_token}"}, host=target.host)
    except gc.TenantError:
        pass
    else:
        raise AssertionError(f"{source.tenant}'s gate token passed for {t}'s host")
    # next= never leads to source's host
    c = client(asgi, t)
    r = c.post(
        "/auth/login", data={"username": "ann", "password": PW[t], "_csrf": CSRF, "next": f"https://{source.host}/x"}
    )
    assert r.status_code == 303 and urlsplit(r.headers["location"]).hostname in (None, ""), r.headers["location"]
    # a passkey of source, signed for target's RP ID and origin
    if HAS_PASSKEY:
        assert not source.passkey(asgi, t), f"{source.tenant}'s passkey signed in at {t}"


def own(asgi, tenants, kit):
    """The counter-probe: every credential works in its own tenant."""
    t = kit.tenant
    me = kit.signed_in(asgi).get("/auth/me")
    assert me.status_code == 200 and me.json()["username"] == "ann", (t, me.status_code)
    for name, _cookies, headers in carried(kit)[1:3]:
        me = client(asgi, t).get("/auth/me", headers=headers)
        assert me.status_code == 200 and me.json()["username"] == "ann", (t, name, me.status_code)
    # The access token at each resource on the tenant's own hosts (T-193): main's configured one on its application
    # host, beta's on its alias; acme has no alias, so no resource of its own.
    for resource in kit.own_resources:
        r = Kit.forward(
            asgi, urlsplit(resource).hostname, uri=urlsplit(resource).path or "/", Authorization=f"Bearer {kit.access}"
        )
        assert r.status_code == 200 and r.headers.get("Remote-Tenant") == t, (t, resource, r.status_code)
    with tenants.open(t) as auth:
        user, why = auth._oauth.user_for(kit.access, kit.resources[0], "127.0.0.1")
        assert user and user["username"] == "ann", (t, why)
    gate_client = gc.GateClient(
        mode="token",
        issuer=kit.base,
        audience=kit.host,
        gate_keys=[kit.gate_key],
        tenants={HOSTS[x]: x for x in ("main", "acme", "beta")},
    )
    ident = gate_client.identify({"Cookie": f"{gc.DEFAULT_GATE_COOKIE}={kit.gate_token}"}, host=kit.host)
    assert ident.tenant == t and ident.user == "ann", ident
    with tenants.open(t) as auth:
        for purpose, raw in kit.links.items():
            assert auth.peek_magic(raw) is not None, (t, purpose)
    for purpose, raw in kit.links.items():
        path = Tenants_paths[purpose]
        real = answer(client(asgi, t).get(path.format(t=raw)))
        assert (
            real != answer(client(asgi, t).get(path.format(t=secrets.token_urlsafe(32))))
            or client(asgi, t).get(path.format(t=raw)).text
            != client(asgi, t).get(path.format(t=secrets.token_urlsafe(32))).text
        ), (t, purpose, real)
    c = client(asgi, t)
    assert c.post("/auth/login", data={"username": "tom", "password": PW[t], "_csrf": CSRF}).status_code == 303
    r = c.post("/auth/totp", data={"code": kit.recovery[0], "_csrf": CSRF})
    assert r.status_code == 303 and c.get("/auth/me").json()["username"] == "tom", (t, r.status_code, r.text[:200])
    for route, code in (("/auth/oauth/pairing/redeem", kit.consent_code), ("/auth/oauth/pair", kit.service_code)):
        if code:
            got = fresh(asgi, t).post(route, json=pairing_body(route, code, kit.base))
            assert got.status_code in (200, 201) and "error" not in got.json(), (t, route, got.text)
    code, verifier = kit.fresh_code(asgi)
    r = client(asgi, t).post(
        "/auth/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": CB,
            "code_verifier": verifier,
            "client_id": kit.client_id,
        },
    )
    assert r.status_code == 200 and r.json()["access_token"], (t, r.status_code, r.text)
    r = client(asgi, t).post(
        "/auth/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": kit.refresh, "client_id": kit.client_id},
    )
    assert r.status_code == 200, (t, r.status_code, r.text)
    c = client(asgi, t)
    r = c.post(
        "/auth/login", data={"username": "ann", "password": PW[t], "_csrf": CSRF, "next": f"https://{kit.host}/x"}
    )
    assert r.status_code == 303 and r.headers["location"] == f"https://{kit.host}/x", r.headers["location"]
    if HAS_PASSKEY:
        assert kit.passkey(asgi, t), f"{t}'s passkey does not sign in at {t}"


def matrix(asgi, tenants, label, make=factory):
    with tenants.open("main") as m:
        m.set_security("rate_limit_max", 100000)
    tenants.set_tenant_hosts("main", [HOSTS["main"], "app.example.com"])  # main's application and resource host
    # Each with an alias: a tenant without one has OAuth off (T-203) and no OAuth credential for the matrix.
    tenants.create_tenant("acme", [HOSTS["acme"], "login.acme.example"])
    tenants.create_tenant("beta", [HOSTS["beta"], "login.beta.example"])
    for t in ("acme", "beta", "hoster"):
        with tenants.open(t) as auth:
            auth.set_security("rate_limit_max", 100000)
    kits = {t: Kit(asgi, tenants, t) for t in ("main", "acme", "beta", "hoster")}
    for t in ("main", "acme", "beta"):
        k = kits[t]
        assert k.issuer == k.base, (t, k.issuer)
        assert urlsplit(k.reset_url).hostname == k.host, (t, k.reset_url)
    # OAuth resources per tenant (T-193): main keeps its configured list, acme and beta get its path on their alias.
    main, beta = kits["main"], kits["beta"]
    assert main.own_resources == main.resources == ["https://app.example.com/mcp"], main.resources
    assert beta.own_resources == beta.resources == ["https://login.beta.example/mcp"], beta.resources
    assert kits["acme"].own_resources == kits["acme"].resources == ["https://login.acme.example/mcp"]
    ok(
        f"{label}: each tenant's OAuth issuer is its base URL, its reset link lies on its own host; its OAuth resources "
        "are the configured paths on its alias hosts (main: the configured list)"
    )

    swept = 0
    for s, t in PAIRS + (("hoster", "acme"),):
        swept += sweep(asgi, tenants, make, kits[s], kits[t])
    kinds = len(carried(kits["beta"]))
    ok(
        f"{label}: {swept} route/method pairs over {len(PAIRS) + 1} tenant pairs, each with every carried credential "
        f"({kinds} kinds: session, API key as header and bearer, OAuth access token, gate token; the hoster's session) "
        "— each answers exactly as a forged credential of the same shape, never with access"
    )

    for s, t in PAIRS:
        cross(asgi, tenants, kits[s], kits[t])
    # beta is never a target of PAIRS: the access tokens of main and acme at beta's resource (T-193)
    for s in ("main", "acme"):
        r = Kit.forward(asgi, "login.beta.example", uri="/mcp", Authorization=f"Bearer {kits[s].access}")
        assert r.status_code == 401 and "Remote-User" not in r.headers, (s, r.status_code)
    ok(
        f"{label}: every one-time link ({', '.join(sorted(kits['beta'].links))}, the sign-in link of the account API), "
        "the recovery code, the password, the pairing codes (consent"
        + (", service" if HAS_SERVICES else "")
        + "), the authorization code, the refresh token and the client, the "
        "access token and the session at the application host, the gate token at the gate client, next= to the source"
        + (", the passkey" if HAS_PASSKEY else "")
        + " — worth nothing on the other tenant"
    )

    unknown = TestClient(asgi, base_url="http://unknown.example.com", client=PROXY).get("/auth/login")
    outside = TestClient(asgi, base_url=f"http://{HOSTS['acme']}", client=("198.51.100.7", 4000)).get("/auth/login")
    alias = client(asgi, "beta")
    alias.base_url = "http://login.beta.example"
    assert unknown.status_code == 404 and outside.status_code == 404, (unknown.status_code, outside.status_code)
    assert alias.get("/auth/login").status_code == 200
    r = Kit.forward(asgi, "unknown.example.com", cookies={kits["acme"].cookie: kits["acme"].session})
    assert r.status_code == 404, r.status_code
    ok(
        f"{label}: an unknown host and a peer outside trusted_proxies get 404, an alias reaches its tenant; forward "
        "auth for an unknown application host gets 404"
    )

    tenants._gc_all(time.time() + 1)
    for t in ("main", "acme", "beta"):
        own(asgi, tenants, kits[t])
    ok(
        f"{label}: after the housekeeping of all tenants every credential works in its own tenant — session, API key, "
        "OAuth access token at its resources (main's and beta's alias), code and refresh token, gate token, every link, "
        "the recovery code, the "
        "pairing codes, next= to its own host" + (", the passkey" if HAS_PASSKEY else "") + " (counter-probe)"
    )


Tenants_paths = {
    "login": "/auth/magic/{t}",
    "verify_email": "/auth/verify/{t}",
    "invite": "/auth/invite/{t}",
    "reset_password": "/auth/reset?token={t}",
    "email_change": "/auth/email/{t}",
}

# ---------------------------------------------------------------- library
L = tempfile.mkdtemp()
lib = Tenants(TinySesamConfig(**settings(L), tenants=tenants_table(L)))
assert set(Tenants_paths) == set(TinySesam.TOKEN_PATHS), TinySesam.TOKEN_PATHS
matrix(lib.app(factory), lib, "library (Tenants.app)")
lib.close()

# ---------------------------------------------------------------- server
from tinysesam import gateway  # noqa: E402

S = tempfile.mkdtemp()
toml = os.path.join(S, "server.toml")
with open(toml, "w", encoding="utf-8") as fh:
    fh.write("".join(f"{k} = {toml_value(v)}\n" for k, v in settings(S).items()))
    fh.write("[tenants]\n" + "".join(f"{k} = {toml_value(v)}\n" for k, v in tenants_table(S).items()))
saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("TINYSESAM_")}
os.environ["TINYSESAM_CONFIG"] = toml
try:
    server = gateway.build_app()
finally:
    os.environ.pop("TINYSESAM_CONFIG")
    os.environ.update(saved)
with TestClient(server, base_url="http://localhost", client=PROXY):
    matrix(
        server, server.tenants, "server (TOML with [tenants])", make=lambda auth: gateway._app_for(auth, tenant=True)
    )

# ---------------------------------------------------------------- configuration guards
for domain in (".example.com", "acme.example.com"):
    try:
        Tenants(
            TinySesamConfig(
                **settings(tempfile.mkdtemp()), cookie_domain=domain, tenants=tenants_table(tempfile.mkdtemp())
            )
        )
    except ConfigError as e:
        assert "host-only" in str(e), e
    else:
        raise AssertionError(f"cookie_domain={domain!r} accepted with tenants")
ok("a cookie_domain with tenants stops the start: one session cookie would travel between tenants")


# ---------------------------------------------------------------- without [tenants]: as before
def stamp(path):
    with sqlite3.connect(path) as db:
        return int(db.execute("PRAGMA user_version").fetchone()[0])


def single_answers(asgi, host, found):
    """The answers a database's credentials get on `host`: session and API key at /auth/me, the sign-in link's page."""
    c = TestClient(asgi, base_url=f"http://{host}", client=PROXY, follow_redirects=False)
    session = c.get("/auth/me", cookies={found["cookie"]: found["session"]})
    key = c.get("/auth/me", headers={"X-API-Key": found["key"]})
    link = c.get(urlsplit(found["link"]).path)
    return (session.status_code, session.json(), key.status_code, key.json(), link.status_code)


OFF_DIR = tempfile.mkdtemp()
plain = settings(OFF_DIR)
single = TinySesam(TinySesamConfig(**plain))
tom = single.create_user("tom", password=PW["main"])
single.store.set_totp(tom, TOTP_SECRET, confirmed=True)
found = {
    "cookie": single.session_cookie_name,
    "session": single.start_session(single.create_user("ann", password=PW["main"], is_admin=True), "password")[0],
    "recovery": single.generate_recovery_codes(tom),
}
found["key"] = single.create_api_key(single.find_user("ann")["id"], name="probe")["key"]
found["link"] = single.create_signin_link(single.find_user("ann")["id"])["url"]
before = single_answers(factory(single), HOSTS["main"], found)
schema = stamp(plain["db_path"])
assert before[0] == 200 and before[2] == 200 and before[4] == 200, before
single.close()

on = Tenants(TinySesamConfig(**plain, tenants=tenants_table(OFF_DIR)))
on_asgi = on.app(factory)
on.create_tenant("acme", [HOSTS["acme"]])
with on.open("acme") as a:
    a.set_security("rate_limit_max", 100000)
assert single_answers(on_asgi, HOSTS["main"], found) == before, single_answers(on_asgi, HOSTS["main"], found)
foreign = single_answers(on_asgi, HOSTS["acme"], found)
assert foreign[0] == 401 and foreign[2] == 401 and foreign[4] == 400, foreign
with on.open("main") as m:
    assert m.cfg.db_path == plain["db_path"] and m.peek_magic(urlsplit(found["link"]).path.rsplit("/", 1)[-1])
assert stamp(plain["db_path"]) == schema, "switching tenants on changed the schema stamp of main's database"
on.set_tenant_state("acme", "archived")
on.delete_tenant("acme", confirm="acme")
on.close()

off = TinySesam(TinySesamConfig(**plain))
assert single_answers(factory(off), HOSTS["main"], found) == before
c = TestClient(factory(off), base_url=f"http://{HOSTS['main']}", client=PROXY, follow_redirects=False)
c.cookies.set(off.csrf_cookie_name, CSRF)
assert c.post("/auth/login", data={"username": "tom", "password": PW["main"], "_csrf": CSRF}).status_code == 303
assert c.post("/auth/totp", data={"code": found["recovery"][0], "_csrf": CSRF}).status_code == 303
assert c.get("/auth/me").json()["username"] == "tom"
off.close()
assert stamp(plain["db_path"]) == schema
ok(
    f"without [tenants] as before: a single-tenant database (schema {schema}) keeps its session, API key and sign-in "
    "link as main with the same answers, none of them opens anything on acme; switched off again (acme deleted) the "
    "same answers, the recovery code signs in, the schema stamp never moved"
)

print("test_tenant_acceptance: all green")
