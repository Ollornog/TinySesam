"""T-191: related origin requests (WebAuthn Level 3) — passkeys of the RP ID on an origin of another domain.

What it proves:
- `GET /.well-known/webauthn` on the RP ID's host answers `{"origins": passkey_related_origins}` as
  `application/json` (status 200); without related origins it is 404, and with passkeys off the route does not exist;
- a passkey sign-in whose `clientDataJSON.origin` is a related origin is accepted; one from an origin of another domain
  that is not listed is refused — the RP ID stays the configured one (its hash in the authenticator data);
- the configuration check: an http origin, one under `rp_id`, one twice or also in `origin`, a non-list are errors;
  more than five origins a warning (a browser takes at most five registrable domains);
- tenants: an alias host of another domain is the tenant's related origin (https only), an alias under the primary
  host stays an origin; the tenant's primary host serves the document and the alias signs in with the tenant's passkey.

No browser test: a browser fetches the document only over https and refuses WebAuthn on a page with a certificate
error, so the ceremony is driven here as a browser would sign it (the software authenticator of
tests/test_tenant_acceptance.py). Skipped without the `[passkey]` extra.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from voraussetzung import braucht  # noqa: E402

braucht(all(importlib.util.find_spec(m) for m in ("webauthn", "cbor2")), "the [passkey] extra (webauthn, cbor2)")

import cbor2  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import Tenants, TinySesam, TinySesamConfig  # noqa: E402
from tinysesam.config_check import check_config  # noqa: E402

PROXY = ("127.0.0.1", 50000)
PW = "a long passkey password 4711"
CSRF = "relatedOriginsCsrfToken0123456789"


def ok(name):
    print(f"  ✓ {name}")


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def factory(auth):
    app = FastAPI()
    app.include_router(auth.router())
    return app


class Authenticator:
    """A passkey as a browser's authenticator signs: P-256, the RP ID's hash, user presence and verification."""

    def __init__(self, auth, uid):
        self.key = ec.generate_private_key(ec.SECP256R1())
        n = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        self.cred = os.urandom(32)
        self.counter = 0
        auth.store.add_webauthn(uid, b64u(self.cred), b64u(cose), 0, ["internal"], "phone")

    def sign_in(self, client, rp_id: str, origin: str) -> int:
        client.cookies.set(client.app_csrf_name, CSRF)
        opts = client.post("/auth/passkey/login/begin", headers={"X-CSRF-Token": CSRF}, json={})
        assert opts.status_code == 200, (opts.status_code, opts.text[:200])
        self.counter += 1
        data = hashlib.sha256(rp_id.encode()).digest() + bytes([0x01 | 0x04]) + self.counter.to_bytes(4, "big")
        cdata = json.dumps(
            {"type": "webauthn.get", "challenge": opts.json()["challenge"], "origin": origin, "crossOrigin": False}
        ).encode()
        sig = self.key.sign(data + hashlib.sha256(cdata).digest(), ec.ECDSA(hashes.SHA256()))
        body = {
            "id": b64u(self.cred),
            "rawId": b64u(self.cred),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64u(cdata),
                "authenticatorData": b64u(data),
                "signature": b64u(sig),
                "userHandle": None,
            },
        }
        r = client.post("/auth/passkey/login/finish", headers={"X-CSRF-Token": CSRF}, json=body)
        return r.status_code


def client_for(asgi, host, csrf_name):
    c = TestClient(asgi, base_url=f"https://{host}", client=PROXY)
    c.app_csrf_name = csrf_name
    return c


def base(folder, **kw):
    return dict(
        db_path=os.path.join(folder, "a.db"),
        base_url="https://auth.example.com",
        rp_id="auth.example.com",
        origin="https://auth.example.com",
        passkey_enabled=True,
        passkey_user_verification="required",
        lang="en",
        trusted_proxies=["127.0.0.1/32"],
        **kw,
    )


# --- the document and the ceremony (library)
D = tempfile.mkdtemp()
RELATED = ["https://login.example.org", "https://signin.example.net:8443"]
auth = TinySesam(TinySesamConfig(**base(D, passkey_related_origins=RELATED)))
uid = auth.create_user("ann", password=PW)
asgi = factory(auth)
c = client_for(asgi, "auth.example.com", auth.csrf_cookie_name)
r = c.get("/.well-known/webauthn")
assert r.status_code == 200 and r.headers["content-type"].startswith("application/json"), (r.status_code, r.headers)
assert r.json() == {"origins": RELATED}, r.json()
auth.cfg.passkey_related_origins = []  # read per request
assert c.get("/.well-known/webauthn").status_code == 404
auth.cfg.passkey_related_origins = list(RELATED)
ok("GET /.well-known/webauthn: {origins: passkey_related_origins} as application/json, 404 without any")

key = Authenticator(auth, uid)
assert key.sign_in(client_for(asgi, "auth.example.com", auth.csrf_cookie_name), "auth.example.com",
                   "https://auth.example.com") == 200  # fmt: skip
for origin in RELATED:
    status = key.sign_in(client_for(asgi, "auth.example.com", auth.csrf_cookie_name), "auth.example.com", origin)
    assert status == 200, (origin, status)
for origin in ("https://evil.example.org", "http://login.example.org", "https://login.example.org:444"):
    status = key.sign_in(client_for(asgi, "auth.example.com", auth.csrf_cookie_name), "auth.example.com", origin)
    assert status == 400, ("an unlisted origin signed in", origin, status)
status = key.sign_in(client_for(asgi, "auth.example.com", auth.csrf_cookie_name), "login.example.org", RELATED[0])
assert status == 400, ("the related origin's own domain as RP ID", status)
auth.close()
ok(
    "a passkey signs in from a related origin (RP ID unchanged); an unlisted origin, another scheme or port, and the "
    "related origin's own domain as RP ID are refused"
)

P = tempfile.mkdtemp()
plain = TinySesam(TinySesamConfig(**base(P)))
pc = client_for(factory(plain), "auth.example.com", plain.csrf_cookie_name)
assert pc.get("/.well-known/webauthn").status_code == 404
plain.close()
off = TinySesam(TinySesamConfig(**dict(base(tempfile.mkdtemp()), passkey_enabled=False)))
assert not [rt for rt in factory(off).routes if getattr(rt, "path", "") == "/.well-known/webauthn"]
off.close()
ok("without related origins 404; with passkeys off the route does not exist")


# --- the configuration check
def findings(related, **kw):
    cfg = TinySesamConfig(**dict(base(tempfile.mkdtemp()), passkey_related_origins=related, **kw))
    return check_config(cfg)


assert findings(["https://login.example.org"]) == ([], []), findings(["https://login.example.org"])
for bad in (
    ["http://login.example.org"],
    ["https://login.example.org/path"],
    ["https://login.example.org/"],
    ["https://sso.auth.example.com"],
    ["https://auth.example.com"],
    ["https://login.example.org", "https://LOGIN.example.org"],
    "https://login.example.org",
    [7],
):
    errors, _ = findings(bad)
    assert any("passkey_related_origins" in str(e) for e in errors), (bad, errors)
six = [f"https://login{i}.example{i}.org" for i in range(6)]
errors, warnings = findings(six)
assert errors == [] and any("at most 5" in str(w) for w in warnings), (errors, warnings)
errors, _ = findings(["http://login.example.org"], lang="de")
assert any("kein https-Origin" in str(e) for e in errors), errors
ok("configuration: http, a path, under rp_id, twice or in origin, not a list → errors; six origins → a warning")

# --- tenants
T = tempfile.mkdtemp()
tenants = Tenants(TinySesamConfig(**dict(base(T), tenants={"hoster_db": os.path.join(T, "hoster.db")})))
tenants.create_tenant("acme", ["acme.example.com", "sso.acme.example.com", "login.acme-corp.example.org"])
with tenants.open("acme") as a:
    assert a.cfg.passkey_related_origins == ["https://login.acme-corp.example.org"], a.cfg.passkey_related_origins
    assert sorted(a.cfg.origin) == ["https://acme.example.com", "https://sso.acme.example.com"], a.cfg.origin
    ann = a.create_user("ann", password=PW)
    tkey = Authenticator(a, ann)
    csrf_name = a.csrf_cookie_name
tasgi = tenants.app(factory)
r = client_for(tasgi, "acme.example.com", csrf_name).get("/.well-known/webauthn")
assert r.status_code == 200 and r.json() == {"origins": ["https://login.acme-corp.example.org"]}, (
    r.status_code,
    r.text,
)
alias = client_for(tasgi, "login.acme-corp.example.org", csrf_name)
assert tkey.sign_in(alias, "acme.example.com", "https://login.acme-corp.example.org") == 200
with tenants.open("main") as m:
    assert m.cfg.passkey_related_origins == [], m.cfg.passkey_related_origins
H = tempfile.mkdtemp()
http_tenants = Tenants(
    TinySesamConfig(
        **dict(
            base(H),
            base_url="http://auth.example.com",
            origin="http://auth.example.com",
            tenants={"hoster_db": os.path.join(H, "hoster.db")},
        )
    )
)
http_tenants.create_tenant("beta", ["beta.example.com", "login.beta.example.org"])
with http_tenants.open("beta") as b:
    assert b.cfg.passkey_related_origins == [], "a related origin over http"
http_tenants.close()
tenants.close()
ok(
    "tenants: an alias of another domain is the tenant's related origin (https only), its primary host serves the "
    "document and the alias signs in with the tenant's passkey; an alias under the primary host stays an origin"
)

print("test_passkey_related_origins: all green")
