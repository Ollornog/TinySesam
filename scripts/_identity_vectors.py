#!/usr/bin/env python3
"""Generate the language-neutral vectors of signed header mode `spec/vectors/identity.json` from the real TinySesam code.

    python scripts/_identity_vectors.py           # write spec/vectors/identity.json
    python scripts/_identity_vectors.py --check   # exit 1 when the file differs from what the code generates now

The valid identity tokens and their `Remote-*` headers come from TinySesam's own path (ADR-21): a probe installation
with the identity key `I` from its key file answers `/auth/forward` under a fixed clock and a fixed `jti` for a browser
session, an API key of a service account and an app password; the OAuth one comes from `_identity_token` with the
values `_forward_values` gives for an OAuth sign-in (the route needs a whole authorization flow for the same call).
The headers are those of the answer with the empty ones left out, as the proxy templates pass them on. The attacks are
built here from those tokens and headers and signed with fixed test keys; the expected verdict of every vector is
written down here by hand, never computed by a verifier. `tests/test_identity_vectors.py` checks the file against this
generator and against TinySesam's own check (`gate.check`), and the Go client runs every vector.

The keys are TEST MATERIAL: derived from a public label, printed in the file, worthless as a secret.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
OUT = os.path.join(ROOT, "spec", "vectors", "identity.json")

FORMAT = 1  # spec/gate-client.md section 4a, version 1
NOW = 1767225600  # 2026-01-01T00:00:00Z
ISSUER = "https://auth.example.com"
AUDIENCE = "app.example.com"
DAV = "dav.example.com"
TTL = 60
LEEWAY = 10  # the default leeway of signed header mode
TYP = "tinysesam-identity+jwt"
HEADERS = ("Remote-User", "Remote-Name", "Remote-Email", "Remote-Groups", "Remote-Id", "Remote-Auth", "Remote-Kind")

_spec = importlib.util.spec_from_file_location("_gate_vectors", os.path.join(ROOT, "scripts", "_gate_vectors.py"))
gv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gv)


# ---------- test keys ----------


def _seed(label: str) -> bytes:
    return hashlib.sha256(b"tinysesam identity test vector key " + label.encode("ascii")).digest()


def _private(label: str):
    """`I` the identity key of the probe, `X` the attacker's; `A` is the GATE test key of spec/vectors/keys.json."""
    if label == "A":
        return gv._private("A")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return Ed25519PrivateKey.from_private_bytes(_seed(label))


def _public(label: str) -> bytes:
    from tinysesam import gate

    return gate.public_raw(_private(label))


def kid(label: str) -> str:
    from tinysesam import gate

    return gate.key_name_id(_public(label))


def jwk(label: str) -> dict:
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": gv.b64u(_public(label)),
        "kid": kid(label),
        "alg": "EdDSA",
        "use": "sig",
    }


def signed(head: dict, payload: dict, signer: str) -> str:
    hs = gv.b64u(gv.enc(head))
    ps = gv.b64u(gv.enc(payload))
    return f"{hs}.{ps}." + gv.b64u(_private(signer).sign(f"{hs}.{ps}".encode("ascii")))


def claims_of(jws: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(jws.split(".")[1] + "==="))


# ---------- the probe installation ----------


class Probe:
    """A throwaway TinySesam with `I` as its identity key, the person `anna` (with a session, a role and an app
    password) and the service account `ci-bot` with an API key."""

    def __init__(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        from tinysesam import TinySesam, TinySesamConfig

        self.dir = tempfile.mkdtemp(prefix="tinysesam-identity-vectors-")
        key_file = os.path.join(self.dir, "identity.key")
        with open(key_file, "w", encoding="ascii") as f:
            f.write(base64.b64encode(_seed("I")).decode("ascii") + "\n")
        os.chmod(key_file, 0o600)
        with open(os.devnull, "w") as quiet, contextlib.redirect_stderr(quiet):
            self.auth = TinySesam(
                TinySesamConfig(
                    lang="en",
                    db_path=os.path.join(self.dir, "probe.db"),
                    base_url=ISSUER,
                    passkey_enabled=False,
                    oidc_enabled=False,
                    cookie_secure=False,
                    forward_auth_enabled=True,
                    trusted_redirect_hosts=[AUDIENCE, DAV],
                    apikey_enabled=True,
                    forward_apps={DAV: {"name": "Files", "app_passwords": True}},
                    identity_token_enabled=True,
                    identity_token_ttl_sec=TTL,
                    identity_key_file=key_file,
                )
            )
            a = self.auth
            self.anna = a.create_user("anna", "a long test password 4711", roles=["editors"], display_name="Anna Berg")
            a.store._exec("UPDATE users SET email=? WHERE id=?", ("anna@example.com", self.anna))
            self.bot = a.create_service("ci-bot", roles=["editors"], display_name="CI bot")
            self.key = a.create_api_key(self.bot, name="ci")["key"]
            self.app_password = a.create_app_password(self.anna, "Phone calendar", hosts=[DAV])["secret"]
        app = FastAPI()
        app.include_router(a.router())
        self.client = TestClient(app, base_url="http://testserver")
        assert a.identity_jwks()["keys"][0]["kid"] == kid("I"), "the probe does not sign with key I"

    def close(self) -> None:
        import shutil

        self.auth.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    @contextlib.contextmanager
    def fixed(self, jti: str):
        """The clock at NOW and the token's jti fixed, so the vectors are reproducible (Ed25519 is deterministic)."""
        from tinysesam import gate
        from tinysesam import manager

        saved_now, saved_secrets = manager._wall_now, gate.secrets
        manager._wall_now = lambda: NOW
        gate.secrets = types.SimpleNamespace(token_urlsafe=lambda n: jti)
        try:
            yield
        finally:
            manager._wall_now, gate.secrets = saved_now, saved_secrets

    def forward(self, jti: str, host: str = AUDIENCE, headers=None, session_of=None) -> tuple:
        """(token, headers) of a real answer of `/auth/forward`: the empty headers left out, as the templates do."""
        h = {
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": host,
            "X-Forwarded-Uri": "/",
            "X-Forwarded-Method": "GET",
        }
        h.update(headers or {})
        cookies = {}
        if session_of is not None:
            tok, _ = self.auth.start_session(session_of, "password")
            cookies[self.auth.session_cookie_name] = tok
        self.client.cookies.clear()
        for name, value in cookies.items():
            self.client.cookies.set(name, value)
        with self.fixed(jti):
            r = self.client.get("/auth/forward", headers=h)
        self.client.cookies.clear()
        assert r.status_code == 200, (r.status_code, dict(r.headers))
        token = r.headers["X-TinySesam-Identity"]
        sent = {k: [r.headers[k]] for k in HEADERS + ("Remote-Permissions",) if r.headers.get(k)}
        return token, sent

    def oauth(self, jti: str) -> tuple:
        """The token and headers TinySesam gives an OAuth sign-in of anna (the values of `_forward_values`)."""
        a = self.auth
        u = dict(a._as_dict(a.store.get_user(self.anna)))
        u["_via"] = "oauth"
        values = a._forward_values(u, AUDIENCE)
        head = a._forward_response_headers(u, AUDIENCE, values=values)
        with self.fixed(jti):
            token = a._identity_token(u, f"https://{AUDIENCE}/mcp", [], values)
        sent = {k: [v.encode("latin-1").decode("utf-8")] for k, v in head.items() if v}
        return token, sent


# ---------- vectors ----------


def identity(claims: dict) -> dict:
    """The identity as spec §1 lists it, written out by the rules, not by a client."""
    auth = claims.get("ts_auth", "")
    known = auth in ("session", "oauth", "apikey", "app-password")

    def parts(s):
        out = []
        for p in s.split(","):
            p = p.strip(" ")
            if p and p not in out:
                out.append(p)
        return out

    return {
        "user": claims.get("ts_user", ""),
        "name": claims.get("ts_name", ""),
        "email": claims.get("ts_email", ""),
        "groups": parts(claims.get("ts_groups", "")),
        "id": claims["sub"],
        "auth": auth if known else "",
        "kind": "session" if auth == "session" else "token",
        "account_kind": claims["ts_kind"],
        "permissions": parts(claims.get("ts_perms", "")),
    }


def vectors(p: Probe) -> list:
    out = []

    def add(
        id_, reason, jws, headers, expected, *, attack=None, now=NOW, leeway=LEEWAY, keys=("I",), audience=AUDIENCE
    ):
        out.append(
            {
                "id": id_,
                "reason": reason,
                "attack": attack,
                "input": {
                    "identity_header": jws,
                    "headers": headers,
                    "now": now,
                    "leeway": leeway,
                    "issuer": ISSUER,
                    "audience": audience,
                    "jwks": {"keys": [jwk(lb) for lb in keys]},
                },
                "expect": expected,
            }
        )

    def ok(jws):
        return {"ok": True, "identity": identity(claims_of(jws))}

    def err(cls):
        return {"ok": False, "error": cls}

    session, h_session = p.forward("vec-session", session_of=p.anna)
    apikey, h_apikey = p.forward("vec-apikey", headers={"X-Api-Key": p.key})
    basic = "Basic " + base64.b64encode(f"anna:{p.app_password}".encode()).decode()
    app_pw, h_app_pw = p.forward("vec-app-password", host=DAV, headers={"Authorization": basic})
    oauth, h_oauth = p.oauth("vec-oauth")
    assert claims_of(session)["ts_auth"] == "session" and claims_of(apikey)["ts_auth"] == "apikey"
    assert claims_of(app_pw)["ts_auth"] == "app-password" and claims_of(oauth)["ts_auth"] == "oauth"
    assert claims_of(apikey)["ts_kind"] == "service" and "Remote-Email" not in h_apikey

    add("valid-session", "A browser session, exactly as /auth/forward answers it.", session, h_session, ok(session))
    add(
        "valid-apikey",
        "An API key of a service account — no gate token exists for it, the identity token does. The empty "
        "Remote-Email is left out by the proxy and equals the empty claim.",
        apikey,
        h_apikey,
        ok(apikey),
    )
    add("valid-app-password", "An app password by Basic auth at its host.", app_pw, h_app_pw, ok(app_pw), audience=DAV)
    add("valid-oauth", "An OAuth access token at its resource.", oauth, h_oauth, ok(oauth))
    with_empty = dict(h_apikey, **{"Remote-Email": [""]})
    add("valid-empty-header", "An empty header for an empty claim is the same as none.", apikey, with_empty, ok(apikey))
    add(
        "valid-leeway",
        "A client clock five seconds behind TinySesam's: within the default leeway of 10 s.",
        apikey,
        h_apikey,
        ok(apikey),
        now=NOW - 5,
    )

    # The tripwire: a header that says something else than the token.
    add(
        "header-group-added",
        "Remote-Groups claims admin, the token says editors.",
        apikey,
        dict(h_apikey, **{"Remote-Groups": ["editors,admin"]}),
        err("header_mismatch"),
        attack="header-mismatch",
    )
    add(
        "header-other-user",
        "Remote-User names another account than the token.",
        session,
        dict(h_session, **{"Remote-User": ["boss"]}),
        err("header_mismatch"),
        attack="header-mismatch",
    )
    add(
        "header-without-claim",
        "A Remote-Tenant the token does not carry.",
        apikey,
        dict(h_apikey, **{"Remote-Tenant": ["acme"]}),
        err("header_mismatch"),
        attack="header-mismatch",
    )
    missing = {k: v for k, v in h_session.items() if k != "Remote-Email"}
    add(
        "claim-without-header",
        "The token carries an e-mail address, the request no Remote-Email.",
        session,
        missing,
        err("header_mismatch"),
        attack="header-mismatch",
    )
    add(
        "header-twice",
        "Remote-Groups twice, once with the token's value.",
        apikey,
        dict(h_apikey, **{"Remote-Groups": ["editors", "admin"]}),
        err("header_mismatch"),
        attack="header-duplicate",
    )
    add(
        "header-twice-empty-claim",
        "Remote-Email twice where the token has no e-mail address: an empty first copy proves nothing about the second.",
        apikey,
        dict(h_apikey, **{"Remote-Email": ["", "boss@example.com"]}),
        err("header_mismatch"),
        attack="header-duplicate",
    )
    add(
        "headers-without-token",
        "Remote-* without an identity token: refused, never read as in header mode.",
        None,
        dict(h_session, **{"Remote-Groups": ["admin"]}),
        err("header_mismatch"),
        attack="header-without-token",
    )
    add("nothing", "Neither a token nor a header: anonymous.", None, {}, err("unauthenticated"))

    # The token itself.
    c = claims_of(apikey)
    head = {"alg": "EdDSA", "typ": TYP, "kid": kid("I")}
    add(
        "gate-type",
        "The same claims as a gate token, signed with the identity key: another type.",
        signed(dict(head, typ="tinysesam-gate+jwt"), c, "I"),
        h_apikey,
        err("header"),
        attack="typ-wrong",
    )
    add(
        "gate-key",
        "An identity token signed with the GATE key A — never in the identity key set.",
        signed(dict(head, kid=kid("A")), c, "A"),
        h_apikey,
        err("kid"),
        attack="foreign-key",
    )
    add(
        "kid-swap",
        "The kid of the identity key over the attacker's signature.",
        signed(head, c, "X"),
        h_apikey,
        err("signature"),
        attack="kid-manipulated",
    )
    hs = gv.b64u(gv.enc({"alg": "none", "typ": TYP, "kid": kid("I")}))
    add(
        "alg-none",
        "alg none with an empty signature.",
        f"{hs}.{gv.b64u(gv.enc(c))}.",
        h_apikey,
        err("header"),
        attack="alg-none",
    )
    import hmac

    hs = gv.b64u(gv.enc({"alg": "HS256", "typ": TYP, "kid": kid("I")}))
    body = gv.b64u(gv.enc(c))
    mac = hmac.new(_public("I"), f"{hs}.{body}".encode("ascii"), hashlib.sha256).digest()
    add(
        "alg-confusion-hs256",
        "HS256 with the public identity key as the secret.",
        f"{hs}.{body}.{gv.b64u(mac)}",
        h_apikey,
        err("header"),
        attack="alg-confusion-hs256",
    )
    forged = dict(c, ts_groups="admin")
    tok = apikey.split(".")
    add(
        "claim-changed",
        "ts_groups changed to admin under the original signature, the header to match.",
        f"{tok[0]}.{gv.b64u(gv.enc(forged))}.{tok[2]}",
        dict(h_apikey, **{"Remote-Groups": ["admin"]}),
        err("signature"),
        attack="bad-signature",
    )
    add(
        "expired",
        "At exp plus the leeway the token is over.",
        apikey,
        h_apikey,
        err("expired"),
        attack="expired",
        now=NOW + TTL + LEEWAY,
    )
    add(
        "not-yet-valid",
        "A client clock eleven seconds ahead of the token's nbf beyond the leeway — seen from the client the token "
        "comes from the future.",
        apikey,
        h_apikey,
        err("not_yet_valid"),
        attack="not-yet-valid",
        now=NOW - LEEWAY - 1,
    )
    add(
        "lifetime",
        "exp - nbf above 300 s: no identity token lives that long.",
        signed(head, dict(c, exp=NOW + 301), "I"),
        h_apikey,
        err("lifetime"),
        attack="lifetime",
    )
    add(
        "other-host",
        "A token for app.example.com at another application.",
        apikey,
        h_apikey,
        err("audience"),
        attack="audience",
        audience="other.example.com",
    )
    add(
        "issuer",
        "Another issuer, signed with the identity key.",
        signed(head, dict(c, iss="https://evil.example.com"), "I"),
        h_apikey,
        err("issuer"),
        attack="issuer",
    )
    return out


def build() -> dict:
    p = Probe()
    keys = {
        "_test_material": "TEST KEYS ONLY. The private seeds are derived from a public label and printed here so "
        "that client authors can mint further test tokens. Never use them anywhere else.",
        "keys": {
            label: {"role": role, "seed_label": seed_label, "d": gv.b64u(seed), "public_jwk": jwk(label)}
            for label, role, seed_label, seed in (
                ("I", "identity key of the probe installation", "tinysesam identity test vector key I", _seed("I")),
                (
                    "A",
                    "the GATE key of spec/vectors/keys.json — never in an identity key set",
                    "tinysesam gate-client test vector key A",
                    gv._seed("A"),
                ),
                ("X", "the attacker's key, in no key set", "tinysesam identity test vector key X", _seed("X")),
            )
        },
    }
    try:
        doc = {
            "format": FORMAT,
            "kind": "identity",
            "spec": "spec/gate-client.md",
            "generated_by": "scripts/_identity_vectors.py — do not edit by hand",
            "defaults": {
                "issuer": ISSUER,
                "audience": AUDIENCE,
                "now": NOW,
                "identity_header": "X-TinySesam-Identity",
                "max_lifetime": 300,
                "default_leeway": LEEWAY,
            },
            **keys,
            "vectors": vectors(p),
        }
        return {"identity.json": json.dumps(doc, indent=2, ensure_ascii=False) + "\n"}
    finally:
        p.close()


def main(argv) -> int:
    text = build()["identity.json"]
    if "--check" in argv:
        if not os.path.exists(OUT) or gv._read(OUT) != text:
            print("stale identity vectors — run python scripts/_identity_vectors.py", file=sys.stderr)
            return 1
        print("identity vectors current")
        return 0
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("wrote spec/vectors/identity.json")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
