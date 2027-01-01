"""B-39: an OIDC session must not end with the provider's own browser session.

Pocket ID (and Keycloak) bind a refresh token that was issued without the scope `offline_access` to the sign-in
session at the provider: when that session ends — Pocket ID's "session duration", one hour in older installations,
fixed from the sign-in and not renewed by use — the grant is revoked, and the next refresh exchange of the re-check
(4a) is answered with `invalid_grant`. TinySesam has to read that as a revocation, so its session ended about an hour
after the sign-in, whatever `session_ttl_hours` said. The fix asks for `offline_access` where the provider offers it.

The provider here is a stand-in for the HTTP side of such a provider (discovery, key set, token endpoint, user info)
with its rules: a non-offline grant dies with the provider session, rotation of the refresh token, a blocked account
and "sign out everywhere" end every grant, a withdrawn group is a 403. TinySesam's real `OIDCClient` talks to it —
authorization request, code exchange with a signed ID token, refresh exchange — so the scope the client asks for is
what decides. The provider's clock is moved forward; TinySesam's re-check is made due by moving its row back.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from voraussetzung import braucht_modul  # noqa: E402

braucht_modul("joserfc", extra="oidc")
braucht_modul("cryptography")

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import TinySesam, TinySesamConfig  # noqa: E402
from _kit.report import Report  # noqa: E402

r = Report("B-39 OIDC offline_access: the session outlives the provider's own session")
ISSUER = "https://id.example.com"
HOUR = 3600


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class _Answer:
    """What `httpx` returns, as far as `OIDCClient` reads it."""

    def __init__(self, status_code: int, body):
        self.status_code = status_code
        self._body = body

    def json(self):
        return self._body


class Provider:
    """A stand-in for a provider with Pocket ID's rules (v3.1.0, `internal/oidc/token_handler.go`,
    `internal/oidc/store.go`, `internal/session/actor.go`):

    * a browser session lasts `session_minutes` from the sign-in; use does not renew it;
    * a grant without `offline_access` lives only as long as the browser session it was issued in
      (`validateGrantSession`: `invalid_grant` once the session has ended);
    * every refresh exchange rotates the refresh token and renews its lifetime (30 days);
    * a blocked account and "sign out everywhere" end every grant, offline ones included (`invalid_grant`);
    * an account no longer in the client's allowed group gets `access_denied` with status 403.
    """

    def __init__(self, session_minutes: int = 60, offer_offline: bool = True):
        self.session_minutes = session_minutes
        self.offer_offline = offer_offline
        self.offset = 0  # seconds the provider's clock is ahead of the wall clock
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = _b64u(secrets.token_bytes(8))
        self.users = {"kim": {"sub": "kim-sub", "groups": ["family"], "disabled": False}}
        self.allowed_groups = {"family"}
        self.sessions: dict = {}  # browser session id → end (provider clock)
        self.grants: dict = {}  # refresh token → grant
        self.codes: dict = {}
        self.access: dict = {}
        self.requested_scopes: list = []  # the scope of every authorization request, in order
        self.refreshes: list = []  # (status, error) of every refresh exchange

    def now(self) -> float:
        return time.time() + self.offset

    def advance(self, seconds: int) -> None:
        self.offset += seconds

    # -- the provider's own actions --
    def sign_in(self, query: dict, name: str = "kim") -> str:
        """The person signs in at the provider's page for the authorization request `query`; returns the code."""
        self.requested_scopes.append(query["scope"])
        sid = secrets.token_hex(8)
        self.sessions[sid] = self.now() + self.session_minutes * 60
        code = secrets.token_urlsafe(16)
        self.codes[code] = {"user": name, "sid": sid, "nonce": query.get("nonce", ""), "scope": query["scope"].split()}
        return code

    def sign_out_everywhere(self, name: str = "kim") -> None:
        self.sessions.clear()
        for token, grant in list(self.grants.items()):
            if grant["user"] == name:
                del self.grants[token]

    # -- HTTP --
    def get(self, url, **_):  # noqa: C901 — one branch per endpoint
        path = urlsplit(url).path
        if path == "/.well-known/openid-configuration":
            meta = {
                "issuer": ISSUER,
                "authorization_endpoint": ISSUER + "/authorize",
                "token_endpoint": ISSUER + "/api/oidc/token",
                "userinfo_endpoint": ISSUER + "/api/oidc/userinfo",
                "jwks_uri": ISSUER + "/.well-known/jwks.json",
                "response_types_supported": ["code"],
                "id_token_signing_alg_values_supported": ["RS256"],
                "scopes_supported": ["openid", "profile", "email", "groups"]
                + (["offline_access"] if self.offer_offline else []),
            }
            return _Answer(200, meta)
        if path == "/.well-known/jwks.json":
            n = self.key.public_key().public_numbers()
            as_b64 = lambda i: _b64u(i.to_bytes((i.bit_length() + 7) // 8, "big"))  # noqa: E731
            return _Answer(200, {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.kid,
                                           "n": as_b64(n.n), "e": as_b64(n.e)}]})  # fmt: skip
        if path == "/api/oidc/userinfo":
            bearer = str((_.get("headers") or {}).get("Authorization", "")).removeprefix("Bearer ")
            name = self.access.get(bearer)
            if name is None:
                return _Answer(401, {"error": "invalid_token"})
            return _Answer(200, {"sub": self.users[name]["sub"], "groups": list(self.users[name]["groups"])})
        return _Answer(404, {})

    def post(self, url, data=None, **_):
        data = dict(data or {})
        if data.get("grant_type") == "authorization_code":
            code = self.codes.pop(data.get("code"), None)
            if code is None:
                return _Answer(400, {"error": "invalid_grant"})
            return _Answer(
                200, self._tokens(code["user"], code["sid"], code["scope"], data["client_id"], code["nonce"])
            )
        if data.get("grant_type") == "refresh_token":
            answer = self._refresh(data)
            self.refreshes.append((answer.status_code, answer.json().get("error", "")))
            return answer
        return _Answer(400, {"error": "unsupported_grant_type"})

    def _refresh(self, data) -> _Answer:
        grant = self.grants.pop(data.get("refresh_token"), None)
        if grant is None or grant["expires"] < self.now():
            return _Answer(400, {"error": "invalid_grant"})
        user = self.users[grant["user"]]
        if user["disabled"]:
            return _Answer(400, {"error": "invalid_grant", "error_hint": "The user account is disabled."})
        if not (set(user["groups"]) & self.allowed_groups):
            return _Answer(403, {"error": "access_denied"})
        if "offline_access" not in grant["scope"] and self.sessions.get(grant["sid"], 0) < self.now():
            return _Answer(
                400, {"error": "invalid_grant", "error_hint": "The session the grant was issued in has ended."}
            )
        return _Answer(200, self._tokens(grant["user"], grant["sid"], grant["scope"], data["client_id"], ""))

    def _tokens(self, name, sid, scope, client_id, nonce) -> dict:
        user = self.users[name]
        now = int(time.time())  # the ID token is checked against TinySesam's clock
        claims = {"iss": ISSUER, "aud": client_id, "sub": user["sub"], "iat": now, "exp": now + HOUR,
                  "preferred_username": name, "groups": list(user["groups"])}  # fmt: skip
        if nonce:
            claims["nonce"] = nonce
        refresh = secrets.token_urlsafe(24)
        self.grants[refresh] = {"user": name, "sid": sid, "scope": list(scope), "expires": self.now() + 30 * 24 * HOUR}
        access = secrets.token_urlsafe(24)
        self.access[access] = name
        return {"access_token": access, "token_type": "Bearer", "expires_in": HOUR, "refresh_token": refresh,
                "id_token": self._sign(claims)}  # fmt: skip

    def _sign(self, claims: dict) -> str:
        head = _b64u(json.dumps({"alg": "RS256", "typ": "JWT", "kid": self.kid}).encode())
        body = _b64u(json.dumps(claims).encode())
        signature = self.key.sign(f"{head}.{body}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        return f"{head}.{body}.{_b64u(signature)}"


def gateway(provider: Provider, **cfg):
    """A TinySesam in front of the provider: OIDC only, one client plus one per application host."""
    base = dict(
        db_path=str(Path(tempfile.mkdtemp()) / "t.db"),
        cookie_secure=False,
        csrf_enabled=False,
        base_url="http://testserver",
        password_enabled=False,
        passkey_enabled=False,
        oidc_enabled=True,
        oidc_issuer=ISSUER,
        oidc_client_id="gate",
        oidc_client_secret="gate-secret",
        oidc_scopes="openid profile email groups",
        oidc_clients={"photos.example.com": {"client_id": "photos", "client_secret": "photos-secret"}},
        session_ttl_hours=30 * 24,
        session_ttl_sliding=True,
        forward_auth_enabled=True,
        admin_enabled=False,
    )
    base.update(cfg)
    auth = TinySesam(TinySesamConfig(**base))
    for name in ["*", *auth.oidc_clients.names()]:  # "*": the single client (`oidc.DEFAULT_CLIENT`)
        auth.oidc_clients[name].http = provider
    app = FastAPI()
    app.include_router(auth.router())
    return auth, TestClient(app, raise_server_exceptions=os.environ.get("B39_RAISE") == "1")


def sign_in(provider: Provider, c: TestClient) -> dict:
    """Through TinySesam's OIDC start, the provider's page and the callback. Returns the authorization request."""
    start = c.get("/auth/oidc/start", follow_redirects=False)
    assert start.status_code in (302, 303), start.status_code
    query = {k: v[0] for k, v in parse_qs(urlsplit(start.headers["location"]).query).items()}
    code = provider.sign_in(query)
    back = c.get(f"/auth/oidc/callback?code={code}&state={query['state']}", follow_redirects=False)
    assert back.status_code in (302, 303), (back.status_code, back.text[:300])
    return query


def later(auth, provider: Provider, seconds: int) -> None:
    """`seconds` pass: the provider's clock moves on, TinySesam's re-check rows and the session age with it."""
    provider.advance(seconds)
    auth.store._exec(
        "UPDATE oidc_session SET checked_at = checked_at - ?, success_at = COALESCE(success_at, checked_at) - ?",
        (seconds, seconds),
    )
    auth.store._exec("UPDATE session SET last_seen = last_seen - ?", (seconds,))


def recheck(auth, c: TestClient) -> int:
    """A request triggers the due re-check (in the background); the status of the request after it."""
    c.get("/auth/me")
    auth._oidc_outcome.wait()
    return c.get("/auth/me").status_code


def audit_events(auth) -> list:
    return [z["event"] for z in auth.store.recent_audit(50)]


# ── 1) The authorization request asks for offline_access ───────────────────────────────────────────────────
p1 = Provider()
a1, c1 = gateway(p1)
q1 = sign_in(p1, c1)
r.check(
    "the authorization request asks for offline_access when the provider offers it",
    "offline_access" in q1["scope"].split() and q1["scope"].startswith("openid profile email groups"),
    q1["scope"],
)
r.check(
    "… for the client of an application host too (oidc_clients)",
    "offline_access" in a1.oidc_clients["photos.example.com"].requested_scopes().split(),
    a1.oidc_clients["photos.example.com"].requested_scopes(),
)
r.check("… signed in", c1.get("/auth/me").status_code == 200)

# ── 2) The 60-minute case: the provider's session ends, TinySesam's does not ─────────────────────────────────
later(a1, p1, 61 * 60)
r.check(
    "after 61 minutes (the provider's session is over) the re-check gets a yes, the session stays",
    recheck(a1, c1) == 200 and p1.refreshes[-1] == (200, ""),
    str(p1.refreshes),
)


def keep_using(auth, provider: Provider, c: TestClient, hours: int) -> None:
    """The person keeps using the session: one request an hour, each one after the provider's session is over."""
    for _ in range(hours):
        later(auth, provider, 61 * 60)
        recheck(auth, c)


keep_using(a1, p1, c1, 4)
r.check(
    "… and hour after hour while the person keeps using it (five hours, every exchange a yes)",
    c1.get("/auth/me").status_code == 200 and all(s == 200 for s, _ in p1.refreshes) and len(p1.refreshes) == 5,
    str(p1.refreshes),
)
r.check(
    "… with a rotated refresh token each time (the provider accepts each token once)",
    len(p1.grants) == 1,
    str(len(p1.grants)),
)

# ── 3) The control: without offline_access the stand-in reproduces the fault ────────────────────────────────
p3 = Provider()
a3, c3 = gateway(p3, oidc_offline_access=False)
q3 = sign_in(p3, c3)
r.check("oidc_offline_access=False asks as before", q3["scope"] == "openid profile email groups", q3["scope"])
later(a3, p3, 30 * 60)
r.check("… within the provider's session the re-check says yes", recheck(a3, c3) == 200)
later(a3, p3, 31 * 60)
r.check(
    "… after 61 minutes the provider says invalid_grant, and the session ends (the fault of B-39)",
    recheck(a3, c3) == 401 and p3.refreshes[-1] == (400, "invalid_grant") and "oidc_revoked" in audit_events(a3),
    str(p3.refreshes),
)

# ── 4) The end of a session still works ──────────────────────────────────────────────────────────────────
p4 = Provider()
a4, c4 = gateway(p4)
sign_in(p4, c4)
later(a4, p4, 2 * HOUR)
r.check("blocked account: still signed in before the provider says so", recheck(a4, c4) == 200)
p4.users["kim"]["disabled"] = True
later(a4, p4, 16 * 60)
r.check(
    "… blocked at the provider → the next re-check ends the session (offline grant or not)",
    recheck(a4, c4) == 401 and p4.refreshes[-1] == (400, "invalid_grant") and "oidc_revoked" in audit_events(a4),
    str(p4.refreshes),
)

p5 = Provider()
a5, c5 = gateway(p5)
sign_in(p5, c5)
later(a5, p5, 2 * HOUR)
recheck(a5, c5)
p5.sign_out_everywhere()
later(a5, p5, 16 * 60)
r.check(
    '"sign out everywhere" at the provider ends the session at the next re-check',
    recheck(a5, c5) == 401 and p5.refreshes[-1] == (400, "invalid_grant") and "oidc_revoked" in audit_events(a5),
    str(p5.refreshes),
)

p6 = Provider()
a6, c6 = gateway(p6)
sign_in(p6, c6)
later(a6, p6, 2 * HOUR)
recheck(a6, c6)
p6.users["kim"]["groups"] = ["guests"]
later(a6, p6, 16 * 60)
r.check(
    "a group withdrawn at the provider (403 access_denied) ends the session",
    recheck(a6, c6) == 401 and p6.refreshes[-1] == (403, "access_denied"),
    str(p6.refreshes),
)

# ── 5) A passing failure does not end it ──────────────────────────────────────────────────────────────────
p7 = Provider()
a7, c7 = gateway(p7)
sign_in(p7, c7)
later(a7, p7, 2 * HOUR)
_post = p7.post
p7.post = lambda url, data=None, **k: _Answer(503, {"error": "temporarily_unavailable"})
r.check("the provider answers 503 two hours in: the session stays", recheck(a7, c7) == 200)
p7.post = _post
later(a7, p7, 16 * 60)
r.check(
    "… and the next exchange, with the same refresh token, is a yes",
    recheck(a7, c7) == 200 and p7.refreshes[-1] == (200, ""),
)

# ── 6) When the scope is not added ───────────────────────────────────────────────────────────────────────
p8 = Provider(offer_offline=False)
a8, c8 = gateway(p8)
q8 = sign_in(p8, c8)
r.check(
    "a provider that does not list offline_access is not asked for it (it might refuse the request)",
    q8["scope"] == "openid profile email groups",
    q8["scope"],
)
later(a8, p8, 61 * 60)
r.check(
    "… and once its session is over, its invalid_grant ends the session cleanly (a no, in the audit log)",
    recheck(a8, c8) == 401 and p8.refreshes[-1] == (400, "invalid_grant") and "oidc_revoked" in audit_events(a8),
    str(p8.refreshes),
)
p9 = Provider()
a9, c9 = gateway(p9, oidc_session_refresh_minutes=0)
r.check(
    "without the re-check (oidc_session_refresh_minutes=0) nothing is added: no refresh token is kept",
    sign_in(p9, c9)["scope"] == "openid profile email groups",
)
p10 = Provider()
a10, c10 = gateway(p10, oidc_scopes="openid email offline_access groups")
r.check(
    "a scope already configured is not added twice",
    sign_in(p10, c10)["scope"].split().count("offline_access") == 1,
)
a1.cfg.oidc_offline_access = False
r.check(
    "the switch is read per request, like every field",
    "offline_access" not in a1.oidc_clients["photos.example.com"].requested_scopes().split(),
)

# ── 7) The gateway asks for it unless told otherwise ─────────────────────────────────────────────────────
from tinysesam import gateway as _gateway  # noqa: E402

_env = {
    "TINYSESAM_OIDC_ISSUER": ISSUER,
    "TINYSESAM_OIDC_CLIENT_ID": "gate",
    "TINYSESAM_OIDC_CLIENT_SECRET": "gate-secret",
    "TINYSESAM_BASE_URL": "https://auth.example.com",
    "TINYSESAM_DB": str(Path(tempfile.mkdtemp()) / "g.db"),
}
_saved = {k: os.environ.get(k) for k in [*_env, "TINYSESAM_OIDC_OFFLINE_ACCESS", "TINYSESAM_CONFIG"]}
try:
    os.environ.update(_env)
    os.environ.pop("TINYSESAM_CONFIG", None)
    os.environ.pop("TINYSESAM_OIDC_OFFLINE_ACCESS", None)
    _on = _gateway.config_from_env().oidc_offline_access
    os.environ["TINYSESAM_OIDC_OFFLINE_ACCESS"] = "0"
    _off = _gateway.config_from_env().oidc_offline_access
finally:
    for k, v in _saved.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
r.check(
    "the gateway asks for offline_access by default, TINYSESAM_OIDC_OFFLINE_ACCESS=0 switches it off", _on and not _off
)

# (Mutation probes, B-39: drop the `scopes.append` in `OIDCClient.requested_scopes` → 1) and 2) red; invert the
#  `scopes_supported` condition → 1), 2) red; make `rejected` an `error` in `OIDCClient.refresh` → 3), 4) red; leave
#  `_config` unset in `OIDCClients` → 1), 2) red. All four measured on 2027-01-01.)
sys.exit(r.done())
