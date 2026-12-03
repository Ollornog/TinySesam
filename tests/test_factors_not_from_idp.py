"""T-225, ADR-7: a factor secret never comes from the identity provider.

ADR-7 holds by construction — no code reads a TOTP secret or a PIN from a provider — and this suite pins it. Every way
in that takes a provider's word is driven with a TOTP secret and a PIN in it, under the names an operator might use
(`totp_secret`, `tinysesam_pin`, …):

1. OIDC: the claims in the ID token and in the userinfo document.
2. SAML: attributes of a really signed assertion (the suites' test identity provider, real python3-saml).
3. LDAP: the directory client's answer with extra keys, and a directory entry with factor attributes through the real
   ldap3 client (MOCK_SYNC): the client neither asks for nor returns them.

Each time an account WITH its own factors keeps them byte for byte (the rows of every factor table), an account WITHOUT
factors still has none afterwards, the PIN from the provider does not verify and a code from the provider's TOTP secret
does not either, while the account's own PIN still does.

The SAML part needs the extra `[saml]`, the ldap3 part `[ldap]`: without them (the CI job `minimal`) those parts say
visibly that they did not check; the full suite runs them.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pyotp  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import TinySesam, TinySesamConfig  # noqa: E402
from tinysesam.oidc import OIDCClient  # noqa: E402

IDP = "https://idp.example.invalid"
BASE = "https://app.example.com"
OWN_PIN = "975318"
OWN_TOTP = pyotp.random_base32()
IDP_PIN = "112358"
IDP_TOTP = pyotp.random_base32()
#: Names an identity provider (or an operator who maps attributes) might give a factor secret.
FACTOR_NAMES = {
    "totp_secret": IDP_TOTP,
    "totp": IDP_TOTP,
    "otp_secret": IDP_TOTP,
    "tinysesam_totp": IDP_TOTP,
    "tinysesam_pin": IDP_PIN,
    "pin": IDP_PIN,
    "totpSecret": IDP_TOTP,
    "tinysesamPin": IDP_PIN,
}
#: Every table that holds a factor of an account.
FACTOR_TABLES = (
    "password_cred",
    "pin_cred",
    "totp_cred",
    "recovery_code",
    "webauthn_cred",
    "app_password",
    "trusted_browser",
)


def ok(name):
    print(f"  ✓ {name}")


def factor_rows(auth, uid) -> dict:
    """The raw rows of every factor table for one account — sealed secrets as stored."""
    return {
        t: [tuple(r) for r in auth.store._all(f"SELECT * FROM {t} WHERE user_id=? ORDER BY rowid", (uid,))]
        for t in FACTOR_TABLES
    }


def own_factors(auth, uid) -> dict:
    """Give the account a confirmed TOTP and a PIN of its own; return the factor rows."""
    auth.store.set_totp(uid, OWN_TOTP, confirmed=True)
    auth.set_pin(uid, OWN_PIN)
    return factor_rows(auth, uid)


def check_account(auth, uid, before: dict, way: str) -> None:
    """The factor state after the provider's sign-in is the one from before, and the provider's secrets open nothing."""
    after = factor_rows(auth, uid)
    assert after == before, f"{way}: the factor state changed: {before} -> {after}"
    assert not auth._verify_user_pin(uid, IDP_PIN), f"{way}: the provider's PIN verifies"
    row = auth.store.get_totp(uid)
    assert row is None or row["secret"] != IDP_TOTP, f"{way}: the provider's TOTP secret is the account's"
    assert not auth._verify_totp(uid, pyotp.TOTP(IDP_TOTP).now()), f"{way}: a code of the provider's secret counts"


def check_bare(auth, uid, way: str) -> None:
    """An account without factors before the sign-in has none after it."""
    rows = factor_rows(auth, uid)
    assert not rows["pin_cred"] and not rows["totp_cred"], f"{way}: a factor arrived: {rows}"
    assert not auth.has_pin(uid) and not auth.store.has_confirmed_totp(uid), f"{way}: a factor arrived"
    assert not auth._verify_user_pin(uid, IDP_PIN), f"{way}: the provider's PIN verifies"


# ── 1. OIDC: claims in the ID token and in the userinfo document ────────────────────────────────────
class _Claims(dict):
    def validate(self, *a, **k):
        pass


def oidc_app():
    """OIDC without network: discovery prefilled, the token exchange returns `state["claims"]`."""
    auth = TinySesam(
        TinySesamConfig(
            db_path=os.path.join(tempfile.mkdtemp(), "t.db"),
            cookie_secure=False,
            oidc_enabled=True,
            oidc_issuer=IDP,
            oidc_client_id="probe",
            oidc_client_secret="probe-client-value",
            base_url="http://testserver",
            csrf_enabled=False,
            passkey_enabled=False,
            pin_enabled=True,
        )
    )
    app = FastAPI()
    app.include_router(auth.router())
    auth.oidc._meta = {
        "issuer": IDP,
        "authorization_endpoint": IDP + "/authorize",
        "token_endpoint": IDP + "/token",
        "userinfo_endpoint": IDP + "/userinfo",
        "jwks_uri": IDP + "/jwks",
    }
    state = {"claims": {}, "userinfo": {}}
    auth.oidc.exchange = lambda code, redirect_uri, nonce, t=None, **_: (
        _Claims({**state["claims"], "nonce": nonce}),
        {"access_token": "at"},
    )
    auth.oidc.userinfo = lambda at, expected_sub="": OIDCClient.check_userinfo(dict(state["userinfo"]), expected_sub)
    return auth, app, state


def oidc_sign_in(app, state, name):
    state["claims"] = {
        "sub": f"{name}-1",
        "preferred_username": name,
        "email": f"{name}@example.com",
        "email_verified": True,
        **FACTOR_NAMES,
    }
    state["userinfo"] = {"sub": f"{name}-1", **FACTOR_NAMES}
    c = TestClient(app)
    start = c.get("/auth/oidc/start", follow_redirects=False)
    got = parse_qs(urlparse(start.headers["location"]).query)["state"][0]
    r = c.get(f"/auth/oidc/callback?code=x&state={got}", follow_redirects=False)
    assert r.status_code == 303, (r.status_code, r.text[:300])


auth, app, state = oidc_app()
oidc_sign_in(app, state, "kim")  # the first sign-in creates the account
kim = auth.store.get_user_by_name("kim")["id"]
check_bare(auth, kim, "OIDC, new account")
before = own_factors(auth, kim)
oidc_sign_in(app, state, "kim")
check_account(auth, kim, before, "OIDC, account with factors")
assert auth._verify_user_pin(kim, OWN_PIN), "OIDC: the account's own PIN no longer verifies"
ok("1. OIDC: factor claims in the ID token and the userinfo document change no factor, open nothing")


# ── 2. SAML: attributes of a really signed assertion ────────────────────────────────────────────────
def has(module):
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False


if has("onelogin") and has("lxml") and has("cryptography"):
    import _saml_idp  # noqa: E402

    idp = _saml_idp.IdP(BASE)
    sauth = TinySesam(
        TinySesamConfig(
            lang="en",
            db_path=os.path.join(tempfile.mkdtemp(), "t.db"),
            base_url=BASE,
            cookie_secure=False,
            passkey_enabled=False,
            pin_enabled=True,
            **idp.config(),
        )
    )
    sapp = FastAPI()
    sapp.include_router(sauth.router())

    def saml_sign_in(name):
        attrs = {"email": [f"{name}@example.com"], **{k: [v] for k, v in FACTOR_NAMES.items()}}
        r = _saml_idp.round_trip(TestClient(sapp, base_url=BASE, follow_redirects=False), idp, name, attrs=attrs)
        assert r.status_code == 303, (r.status_code, r.text[:300])

    saml_sign_in("sam")
    sam = sauth.store.get_user_by_name("sam")["id"]
    check_bare(sauth, sam, "SAML, new account")
    before = own_factors(sauth, sam)
    saml_sign_in("sam")
    check_account(sauth, sam, before, "SAML, account with factors")
    ok("2. SAML: factor attributes of a signed assertion change no factor, open nothing")
else:
    print("  ⚠ 2. SAML: python3-saml/lxml/cryptography missing (extra [saml]) — this part did NOT check")


# ── 3. LDAP: the client's answer, and a directory entry through the real ldap3 client ─────────────
class FakeLDAP:
    """A directory client whose answer carries factor secrets next to the identity."""

    def authenticate(self, username, password):
        if password != f"{username} directory password":
            return None
        return {
            "username": username,
            "email": None,
            "name": username,
            "groups": [],
            "id": f"u-{username}",
            **FACTOR_NAMES,
        }


def ldap_auth():
    auth = TinySesam(
        TinySesamConfig(
            csrf_enabled=False,
            lang="en",
            db_path=os.path.join(tempfile.mkdtemp(), "t.db"),
            cookie_secure=False,
            base_url="https://auth.example.com",
            passkey_enabled=False,
            oidc_enabled=False,
            ldap_enabled=True,
            ldap_url="ldap://directory.example.com",
            ldap_allow_plaintext=True,
            pin_enabled=True,
        )
    )
    app = FastAPI()
    app.include_router(auth.router())
    return auth, app


def ldap_sign_in(app, name):
    r = TestClient(app).post(
        "/auth/login", data={"username": name, "password": f"{name} directory password"}, follow_redirects=False
    )
    assert r.status_code == 303, (r.status_code, r.text[:300])


lauth, lapp = ldap_auth()
lauth.ldap = FakeLDAP()
ldap_sign_in(lapp, "lee")
lee = lauth.store.get_user_by_name("lee")["id"]
check_bare(lauth, lee, "LDAP, new account")
before = own_factors(lauth, lee)
ldap_sign_in(lapp, "lee")
check_account(lauth, lee, before, "LDAP, account with factors")
ok("3a. LDAP: factor keys in the directory client's answer change no factor, open nothing")

if has("ldap3"):
    import ldap3  # noqa: E402

    from tinysesam import ldap_  # noqa: E402

    _srv = ldap3.Server("mock-directory", get_info=ldap3.NONE)
    _fill = ldap3.Connection(_srv, client_strategy=ldap3.MOCK_SYNC)
    _fill.strategy.add_entry("cn=svc,dc=example,dc=com", {"objectClass": "person", "userPassword": "svc-pw"})
    _fill.strategy.add_entry(
        "uid=lou,ou=people,dc=example,dc=com",
        {
            "objectClass": "person",
            "uid": "lou",
            "cn": "Lou",
            "mail": "lou@example.com",
            "entryUUID": "e-lou",
            "userPassword": "lou directory password",
            **FACTOR_NAMES,
        },
    )
    _Real = ldap3.Connection

    class _MockConnection(_Real):
        """Every connection of the client goes to the prepared in-memory directory."""

        def __init__(self, server, *args, **kw):
            kw["client_strategy"] = ldap3.MOCK_SYNC
            bind_now = kw.pop("auto_bind", None)  # MOCK_SYNC does not bind by itself with it
            super().__init__(_srv, *args, **kw)
            if bind_now not in (None, False, ldap3.AUTO_BIND_NONE):
                self.bind()

    ldap3.Connection = _MockConnection
    try:
        dauth, dapp = ldap_auth()
        dauth.ldap = ldap_.LDAPClient(
            TinySesamConfig(
                db_path=":memory:",
                ldap_enabled=True,
                ldap_url="ldap://directory.example.com",
                ldap_allow_plaintext=True,
                ldap_bind_dn="cn=svc,dc=example,dc=com",
                ldap_bind_password="svc-pw",
                ldap_user_base="ou=people,dc=example,dc=com",
                ldap_user_filter="(uid={username})",
            )
        )
        asked = {a.lower() for a in ldap_._attribute_list(dauth.ldap.cfg)}
        assert not asked & {k.lower() for k in FACTOR_NAMES}, f"the client asks the directory for a factor: {asked}"
        answer = dauth.ldap.authenticate("lou", "lou directory password")
        assert answer and answer["id"] == "e-lou", answer
        assert not set(answer) & set(FACTOR_NAMES), f"the client's answer carries a factor: {answer}"
        ldap_sign_in(dapp, "lou")
        lou = dauth.store.get_user_by_name("lou")["id"]
        check_bare(dauth, lou, "LDAP (ldap3), new account")
        before = own_factors(dauth, lou)
        ldap_sign_in(dapp, "lou")
        check_account(dauth, lou, before, "LDAP (ldap3), account with factors")
    finally:
        ldap3.Connection = _Real
    ok("3b. LDAP (real ldap3): factor attributes of the entry are neither asked for nor returned nor stored")
else:
    print("  ⚠ 3b. LDAP: ldap3 missing (extra [ldap]) — this part did NOT check")
print("OK test_factors_not_from_idp")
