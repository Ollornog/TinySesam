"""OIDC (authorization code flow) for a generic provider (PocketID, Keycloak, …).

httpx for discovery/token, joserfc for ID-token verification (signature against JWKS +
iss/aud/exp). state, nonce and the PKCE verifier (S256) are kept short-lived in the store (flow),
not in the client → CSRF/replay-proof, an intercepted code cannot be redeemed without the verifier.
Both libs are the optional extra `[oidc]`.
"""

from __future__ import annotations

import hashlib
import logging
import sqlite3
import time
import secrets
import warnings
from urllib.parse import urlencode

from fastapi import Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from . import security
from .messages import translate


from . import errors
from .store import now, name_invalid, norm_email, norm_identifier

_log = logging.getLogger("tinysesam")


def _missing_extra(e: ModuleNotFoundError) -> "errors.MissingExtra":
    """Turn a bare import error into a message that says what to do.

    The extras are deliberately imported LAZILY here (only on use). The price for that was,
    until 0.18.0, a `ModuleNotFoundError` in the middle of the sign-in process — for the
    operator a defect, although only one line was missing in the install command."""
    return errors.MissingExtra(
        f"The extra [oidc] is not installed (pip install 'tinysesam[oidc]') — missing: {e.name or 'joserfc'}.",
        extra="oidc",
    )


def _import_jwks(doc, where: str):
    """The provider's key set, without the entries joserfc cannot load (T-220).

    joserfc skips an entry of an unknown key type (`AKP`, …), but an `OKP`/`EC` entry with a curve it does not know, or
    a malformed one, fails the whole import — and with it every sign-in at that provider, until the provider removes the
    entry. A provider that publishes a new curve next to its RSA key must not take the sign-in down: such an entry is
    skipped and logged, the others stay usable (the gate clients do the same, spec/gate-client.md §4.3). A set with no
    usable key is an error and not cached — the next sign-in asks again."""
    try:
        from joserfc.jwk import KeySet
    except ModuleNotFoundError as e:
        raise _missing_extra(e) from e
    try:
        found = KeySet.import_key_set(doc)
    except Exception:  # noqa: BLE001 — whatever one entry breaks, the entries are tried one by one below
        entries = doc.get("keys") if isinstance(doc, dict) else None
        if not isinstance(entries, list):
            raise errors.ConfigError(
                f"OIDC: JWKS at {where} is not a key set (no `keys` list) — nothing cached, the next login asks again."
            ) from None
        usable = []
        for entry in entries:
            try:
                usable.extend(KeySet.import_key_set({"keys": [entry]}).keys)
            except Exception as e:  # noqa: BLE001 — skip exactly this entry, whatever joserfc refuses in it
                about = entry if isinstance(entry, dict) else {}
                _log.warning(
                    "OIDC: JWKS at %s: entry skipped (kid=%s kty=%s crv=%s): %s",
                    security.for_log(where),
                    security.for_log(str(about.get("kid", "-"))),
                    security.for_log(str(about.get("kty", "-"))),
                    security.for_log(str(about.get("crv", "-"))),
                    type(e).__name__,
                )
        found = KeySet(usable)
    if isinstance(found, KeySet) and not found.keys:
        raise errors.ConfigError(
            f"OIDC: JWKS at {where} holds no key TinySesam can use — nothing cached, the next login asks again."
        )
    return found


def _hash(value: str) -> str:
    """Flow secrets are kept in memory only as a hash — like session tokens."""
    import hashlib

    return hashlib.sha256((value or "").encode()).hexdigest()


def pkce_pair() -> tuple[str, str]:
    """(code_verifier, code_challenge) per RFC 7636 with S256.

    PKCE binds the authorization code to THE flow that requested it (F-20/H-12): whoever
    intercepts a code (referer, proxy log, browser history, an eavesdropper on the redirect URI)
    cannot exchange it without the verifier — that one lives only in the flow record on the server.
    RFC 9700 (OAuth 2.0 Security BCP, 2.1.1) expressly recommends it also for confidential
    clients with a client secret, because it additionally catches code injection into a
    foreign flow. 48 random bytes yield 64 characters, RFC 7636 requires 43 to 128."""
    import base64
    import hashlib

    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge.rstrip(b"=").decode("ascii")


def _flag_true(value) -> bool:
    """`email_verified` as yes/no — for a value that **is there**. Whether it is missing is decided
    by the caller (`_email_with_proof`): a missing claim means something different from a claim
    that says `false`.

    Measured against what real providers send: `True` (JSON boolean, the standard),
    `"true"`/`"True"` (as a string — a common deviation) and `1`/`"1"`. Everything else
    is **no**, explicitly also `"false"` as a string: it is not empty and would be a yes for
    any truthiness check on the raw value (`bool("false")`) — exactly the mix-up
    with which an unconfirmed address would become first-admin-capable again."""
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in ("true", "1")


def _email_with_proof(claims, userinfo, default_if_claim_missing: bool = False) -> tuple:
    """Address AND evidence always from the same document. Returns
    `(address, confirmed, explicit)` — `explicit` says whether the provider **spoke** about
    the address or whether only the operator's default applies (silence).

    OpenID Connect Core 5.1 knows the claim `email_verified` for the address ("True if the
    End-User's e-mail address has been verified"). **If it is missing, the answer is no** —
    not "maybe": without evidence, `email` is a text field that the person signing in filled
    at the IdP themselves (self-registration, second tenant, public provider).

    Because the claim is optional, the operator may flip this no for their IdP
    (`oidc_email_verified_default`, here `default_if_claim_missing`) — they then answer for the
    addresses themselves. This applies only to the **missing** claim: if it is there and says
    `false`, the answer stays no, otherwise the switch would be a circumvention of the
    provider's statement.

    The decisive word is *same*: the callback merges the userinfo document and the ID token
    into one dictionary, and when mixing, the evidence of one can end up with the address
    of the other — if the ID token supplies only `email` and the userinfo document a
    DIFFERENT address with `email_verified=true`, the unchecked address would carry the foreign evidence.
    That is why the pair is formed here at the source, with priority for the signed ID token
    (which also wins when mixing).
    """
    for source in (claims, userinfo):
        mail = (source or {}).get("email")
        if mail:
            # `in` instead of `.get()`: the missing claim is a case of its own (then the
            # operator's default applies), an existing one is always measured — also `"false"`.
            if "email_verified" in (source or {}):
                return mail, _flag_true((source or {}).get("email_verified")), True
            return mail, bool(default_if_claim_missing), False
    return None, False, False


class OIDCClient:
    def __init__(self, issuer, client_id, client_secret, scopes):
        self.issuer = issuer.rstrip("/")
        self.client_id = client_id
        self.client_secret = client_secret
        self.scopes = scopes
        #: Ask for `offline_access` where the provider offers it (B-39): a client of the registry follows the
        #: configuration it was built from (`oidc_offline_access` and the re-check `oidc_session_refresh_minutes`, read
        #: per request like every field), a client built alone asks when this is True. See `requested_scopes()`.
        self.offline = False
        self._config = None
        self._meta = None
        self._meta_when = 0.0
        self._jwks = None
        self._jwks_when = 0.0
        #: The HTTP client of every request to the provider: the `httpx` module, or for a provider under the outbound
        #: guard (T-239, `oidc_outbound_guard`) a client of `_outbound.http_client()` — the discovery, the JWKS, the
        #: token, the refresh and the userinfo request all go through it.
        self.http = None

    def _http(self):
        http = getattr(self, "http", None)  # a client built without `__init__` (a test's stand-in) has none
        if http is not None:
            return http
        import httpx

        return httpx

    #: Maximum age of the cached metadata. A provider occasionally moves endpoints;
    #: a day is long enough not to ask on every login, and short enough not to sit out a
    #: change until the next restart.
    META_TTL = 24 * 3600
    #: Maximum age of the JWKS. Providers rotate their signing keys regularly (Keycloak,
    #: Entra, Auth0); until 0.18.0 the set was fetched ONCE and never again — after a
    #: rotation every login failed on the signature until someone restarted the process.
    JWKS_TTL = 3600
    #: Shortest interval between two unscheduled JWKS fetches. Without this brake
    #: every broken id_token triggers a fetch at the provider — a convenient way to put load
    #: on it from here.
    JWKS_MIN_GAP = 60
    #: Signature algorithms valid for an ID token — deliberately ONLY asymmetric ones.
    #: Verification is against the provider's **public** JWKS; an HMAC algorithm would never
    #: make sense here, since the secret would be a public key. This is exactly what the
    #: algorithm confusion aims at: the attacker sets `alg: HS256`, signs with the public
    #: key from the JWKS as the HMAC secret and writes whatever `sub` they want.
    #: Whoever extends the list must stay with asymmetric algorithms — `_registry()` rejects
    #: everything else.
    ID_TOKEN_ALGS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA")

    def meta(self, enforce: bool = False):
        # `self._meta_when and …`: whoever sets the metadata from outside (tests without network, or a
        # setup that takes it from a file) leaves no timestamp. Without this
        # condition such a set would be "older than the lifetime" at once and would be overwritten on first
        # access — including the network access that one wanted to avoid in the first place.
        stale = self._meta_when and (time.time() - self._meta_when) > self.META_TTL
        if self._meta is None or enforce or stale:
            try:
                http = self._http()
            except ModuleNotFoundError as e:
                raise _missing_extra(e) from e
            # No redirect: a 3xx on the well-known path would fetch the document from elsewhere —
            # and this document supplies token_endpoint, jwks_uri and the issuer against which every
            # ID token is checked. Whoever can redirect the path would thereby own the whole login.
            response = http.get(self.issuer + "/.well-known/openid-configuration", timeout=10, follow_redirects=False)
            if response.status_code != 200:
                raise errors.ConfigError(
                    f"OIDC discovery at {self.issuer}/.well-known/openid-configuration answers with "
                    f"{response.status_code} instead of 200 (redirects are not followed — oidc_issuer must be "
                    "the final address, e.g. https instead of http, without a path redirect)."
                )
            meta = response.json()
            self._check_issuer(meta)
            self._meta = meta
            self._meta_when = time.time()
        return self._meta

    def _check_issuer(self, meta: dict) -> None:
        """The discovery document must name the configured issuer (RFC 8414 §3.3, OIDC
        Discovery §4.3). Everything else — token endpoint, JWKS, the key under which accounts are
        stored in the database — comes from this document; if the issuer does not match, none of it
        is trustworthy. Until 0.18.0 this was never compared."""
        found = str(meta.get("issuer") or "").rstrip("/")
        if found != self.issuer:
            raise errors.ConfigError(
                f"OIDC discovery: the document names issuer={found or '?'}, configured is "
                f"oidc_issuer={self.issuer}. The two must match — otherwise TinySesam checks tokens "
                "against a provider nobody configured."
            )

    def _jwkset(self, enforce: bool = False):
        old_enough = self._jwks_when and (time.time() - self._jwks_when) > self.JWKS_TTL
        if self._jwks is None or old_enough or enforce:
            try:
                http = self._http()
            except ModuleNotFoundError as e:
                raise _missing_extra(e) from e
            response = http.get(self.meta()["jwks_uri"], timeout=10, follow_redirects=False)
            # An error response is not a key set. Without this check a
            # `{"keys": []}` behind a 5xx (or a maintenance proxy) landed in the cache for JWKS_TTL,
            # and until then every login failed on the signature (F-24, the same rule as for
            # the discovery above: only a 200 is remembered).
            status = getattr(response, "status_code", 200)
            if status != 200:
                raise errors.ConfigError(
                    f"OIDC: JWKS at {self.meta()['jwks_uri']} answers with {status} instead of 200 "
                    "— nothing cached, the next login asks again."
                )
            self._jwks = _import_jwks(response.json(), self.meta()["jwks_uri"])
            self._jwks_when = time.time()
        return self._jwks

    def _registry(self):
        """The JWS registry for the ID token — with a **fixed** algorithm list.

        A decoder without a named list lets the **token's header** pick how verification is done — the decision
        then lies with the sender. Up to authlib 1.3.0 (the library before joserfc, T-110) a valid ID token could be
        forged this way with the public key as HMAC secret (GHSA-5357-c2jx-v7qh). joserfc's default would be its
        "recommended" set, which holds HS256 as well. The installed version must not be the question: here the set
        is named explicitly. `strict_check_header=False`: a provider may put header fields joserfc does not know
        (`x5t#S256`, vendor fields) — they carry no meaning here, and refusing them would break sign-ins that
        worked; `crit` with an unknown name is still refused.
        """
        try:
            from joserfc.jws import JWSRegistry
        except ModuleNotFoundError as e:
            raise _missing_extra(e) from e
        # Fail-closed against a later extension (also from a subclass): anything
        # that is not an RSA, PSS, ECDSA or EdDSA algorithm would manage without a private key.
        foreign = [a for a in self.ID_TOKEN_ALGS if not str(a).startswith(("RS", "PS", "ES", "Ed"))]
        if foreign or not self.ID_TOKEN_ALGS:
            raise errors.ConfigError(
                f"OIDC: ID_TOKEN_ALGS names {foreign or 'nothing'}. The ID token is checked against the provider's "
                "public JWKS — an HMAC algorithm (HS*) or 'none' would thereby turn the "
                "public key into the signing secret. Asymmetric algorithms only."
            )
        return JWSRegistry(algorithms=list(self.ID_TOKEN_ALGS), strict_check_header=False)

    def _verify(self, id_token: str, keys, registry=None) -> dict:
        """Signature, algorithm, `iss`, `aud`, `exp` (required) and `iat`/`nbf` of an ID token — its claims or an
        exception. `azp` and the nonce are the caller's (`_check_audience`, `exchange`).

        `exp` is mandatory (F-25): a JWT library checks expiry only if the claim is THERE — an ID token without
        `exp` would be valid forever. OIDC Core 2 requires it ("REQUIRED"), a provider that omits it is defective
        or the token is not from it. `exp`, `iat` and `nbf` are measured with `CLOCK_TOLERANCE` (F-26)."""
        try:
            from joserfc import jwt
            from joserfc.errors import SecurityWarning
        except ModuleNotFoundError as e:
            raise _missing_extra(e) from e
        with warnings.catch_warnings():
            # joserfc warns on `EdDSA` (deprecated by RFC 9864) — accepted on purpose for older providers.
            warnings.filterwarnings("ignore", message="EdDSA is deprecated", category=SecurityWarning)
            token = jwt.decode(id_token, keys, registry=registry or self._registry())
        jwt.JWTClaimsRegistry(
            leeway=self.CLOCK_TOLERANCE,
            iss={"essential": True, "value": self.meta()["issuer"]},
            aud={"essential": True, "value": self.client_id},
            exp={"essential": True},
        ).validate(token.claims)
        return token.claims

    def _jwks_refreshable(self) -> bool:
        """May an unscheduled re-fetch happen now? (Throttling against foreign load.)"""
        return (time.time() - self._jwks_when) > self.JWKS_MIN_GAP

    #: How many seconds the clocks of provider and TinySesam may differ when
    #: `exp`, `iat` and `nbf` are checked (F-26). Without tolerance, EVERY login failed as soon as
    #: the provider's clock ran a few seconds ahead: the fresh token carried an `iat` in the
    #: future. 60 s is the usual value (Keycloak adapter, Spring Security, PyJWT examples) —
    #: well below any sensible token lifetime.
    CLOCK_TOLERANCE = 60

    def requested_scopes(self) -> str:
        """The scopes of the authorization request: the configured ones, plus `offline_access` (B-39) when this client
        should ask for it (`offline`) and the provider lists it in `scopes_supported` — a provider that does not know
        the scope may refuse the whole request (RFC 6749 4.1.2.1 `invalid_scope`). Without the scope Pocket ID and
        Keycloak bind the refresh token to their own browser session, and its end reads as a revocation at the next
        re-check."""
        scopes = str(self.scopes or "").split()
        # `getattr`: a client built without `__init__` (a test's stand-in) has neither.
        cfg = getattr(self, "_config", None)
        offline = bool(getattr(self, "offline", False))
        if cfg is not None:
            offline = bool(getattr(cfg, "oidc_offline_access", True)) and int(cfg.oidc_session_refresh_minutes or 0) > 0
        if offline and "offline_access" not in scopes:
            supported = self.meta().get("scopes_supported")
            if isinstance(supported, list) and "offline_access" in supported:
                scopes.append("offline_access")
        return " ".join(scopes)

    def auth_url(self, redirect_uri, state, nonce, code_challenge: str = "", reauth: bool = False):
        """The address of the authorization request. With `code_challenge` (from `pkce_pair()`)
        it requires PKCE with S256; the caller must then pass the same verifier to
        `exchange()`.

        `reauth` (T-49) asks the provider for an ACTIVE sign-in instead of its running session: `prompt=login`
        and `max_age=0` (OIDC Core §3.1.2.1 — with `max_age` the ID token MUST carry `auth_time`, which the
        callback then checks)."""
        fields = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": redirect_uri,
            "scope": self.requested_scopes(),
            "state": state,
            "nonce": nonce,
        }
        if code_challenge:
            fields.update(code_challenge=code_challenge, code_challenge_method="S256")
        if reauth:
            fields.update(prompt="login", max_age="0")
        return self.meta()["authorization_endpoint"] + "?" + urlencode(fields)

    def exchange(self, code, redirect_uri, nonce, t=None, code_verifier: str = ""):
        """Exchange the code for tokens and verify the ID token.

        `t` is the caller's translation function (`auth.t`). The client itself knows no
        language — it speaks the protocol, not to the user. Without `t` the two
        messages stay English, instead of foisting German on a caller with `lang="en"`.

        `code_verifier` belongs to the `code_challenge` from `auth_url()` (PKCE, F-20). The
        own callback always passes it along.
        """
        t = t or (lambda key_name, **fmt: translate("en", key_name, None, **fmt))
        try:
            http = self._http()
        except ModuleNotFoundError as e:
            raise _missing_extra(e) from e
        registry = self._registry()
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
        }
        if code_verifier:
            data["code_verifier"] = code_verifier
        tok = http.post(self.meta()["token_endpoint"], timeout=15, data=data).json()
        if "id_token" not in tok:
            raise HTTPException(502, t("api.oidc_token", reason=tok.get("error", "?")))
        try:
            claims = self._verify(tok["id_token"], self._jwkset(), registry)
        except Exception:
            # If the signature fails, the most likely reason is a key rotation
            # at the provider: the token names a `kid` that our set does not know yet. Fetch
            # anew once and try again — throttled, so that a stream of forged tokens
            # does not load the provider via us. If it fails again, the error stands.
            if not self._jwks_refreshable():
                raise
            security.seclog.warning("OIDC: ID token not verifiable — fetching JWKS again (key rotation?).")
            claims = self._verify(tok["id_token"], self._jwkset(enforce=True), registry)
        self._check_audience(claims, t)
        if nonce and claims.get("nonce") != nonce:
            raise HTTPException(400, t("api.oidc_nonce"))
        return claims, tok

    def refresh(self, refresh_token: str, expected_sub: str) -> tuple:
        """Exchange a refresh token at the provider (4a, "revocation follows the IdP").

        Returns `(status, info, tok)`: `"ok"` with the fresh data (ID-token claims, otherwise
        UserInfo) · `"declined"` — the provider refuses (RFC 6749 5.2: `invalid_grant` etc.;
        the user is blocked, deleted, withdrawn from the application or the token was revoked) ·
        `"error"` — the provider is unreachable or answers nonsense. Only `"declined"`
        ends the session; an outage of the provider must not sign anybody out."""
        try:
            http = self._http()
        except ModuleNotFoundError as e:
            raise _missing_extra(e) from e
        data = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
        }
        try:
            response = http.post(self.meta()["token_endpoint"], timeout=10, data=data)
            tok = response.json()
        except Exception as e:  # noqa: BLE001 — network, JSON: the provider does not answer usably
            return "error", {}, {"error": type(e).__name__}
        if not isinstance(tok, dict):
            return "error", {}, {"error": "response"}
        # An error of the CLIENT says nothing about the person: `invalid_client` after a
        # secret rotation (RFC 6749 5.2: the 401 stands for that, too), `unauthorized_client`, a
        # disabled grant. It counts like an unreachable provider — otherwise
        # a misconfiguration ended all sessions and, since finding 8, silenced the API keys of all
        # those affected (attack on the third round). Every other 4xx is a no: the
        # request is well-formed, so the provider means the token — Dex reports a revoked
        # or expired one as `400 invalid_request` (counter-check of the fixes), others send
        # no code at all. A list of the no-codes would let every such provider through.
        error_code = str(tok.get("error") or "")
        if (
            response.status_code >= 500
            or response.status_code == 401
            or error_code in ("invalid_client", "unauthorized_client", "unsupported_grant_type")
        ):
            return "error", {}, {**tok, "error": error_code or f"http_{response.status_code}"}
        if 400 <= response.status_code < 500:
            return "rejected", {}, {**tok, "error": error_code or f"http_{response.status_code}"}
        if response.status_code >= 300 or "error" in tok:
            return "error", {}, {**tok, "error": error_code or f"http_{response.status_code}"}
        claims: dict = {}
        if tok.get("id_token"):
            try:
                checked = self._verify(tok["id_token"], self._jwkset())
                self._check_audience(checked, lambda key_name, **fmt: key_name)
            except Exception:  # noqa: BLE001 — a token we cannot verify does not count
                return "error", {}, {"error": "id_token"}
            claims = dict(checked)
            if str(claims.get("sub") or "") != str(expected_sub):
                # A different subject than at sign-in: not the same person.
                return "rejected", {}, {"error": "sub"}
        info: dict = {}
        if tok.get("access_token"):
            try:
                info = self.userinfo(tok["access_token"], expected_sub=expected_sub) or {}
            except Exception:  # noqa: BLE001 — without UserInfo the ID token alone counts
                info = {}
        return "ok", {**info, **claims}, tok

    def _check_audience(self, claims, t) -> None:
        """`aud` and `azp` per OIDC Core 3.1.3.7, points 3 to 5 (F-15).

        `_verify` only checks that the own `client_id` **occurs** in `aud`. A token may,
        however, name several recipients, and then only `azp` (authorized party) says whom it was
        issued for. Without this check TinySesam accepts a token made for a **different**
        application of the same provider that merely names us as well — token substitution.
        Whoever gets a token at any client of this provider would thereby get in here, too.

        Exactly three rules, and all three were missing:
        * several `aud` → `azp` is mandatory,
        * `azp` present → it must be the own `client_id`,
        * the own `client_id` must be in `aud` (`_verify` covers that, here once more
          as a floor — a subclass may change `_verify`).

        Since T-14 this weighs heavier: with several clients of the **same** installation, the
        token of app A would otherwise also be good for app B, and the approval per client would be bypassed.
        """
        aud = claims.get("aud")
        audience = [str(a) for a in (aud if isinstance(aud, (list, tuple)) else [aud] if aud else [])]
        azp = claims.get("azp")
        if self.client_id not in audience:
            security.seclog.warning(
                "OIDC: ID token names aud=%s, expected %s",
                security.for_log(",".join(audience)),
                security.for_log(self.client_id),
            )
            raise HTTPException(400, t("api.oidc_audience"))
        if len(audience) > 1 and not azp:
            security.seclog.warning(
                "OIDC: ID token names %d audiences but no azp — cannot be decided for whom "
                "it was issued (OIDC Core 3.1.3.7).",
                len(audience),
            )
            raise HTTPException(400, t("api.oidc_audience"))
        if azp and str(azp) != self.client_id:
            security.seclog.warning(
                "OIDC: ID token was issued for azp=%s, not for %s — rejected.",
                security.for_log(str(azp)),
                security.for_log(self.client_id),
            )
            raise HTTPException(400, t("api.oidc_audience"))

    def end_session_url(self, post_logout_redirect_uri=None, id_token_hint=None):
        """RP-initiated logout URL at the provider (or None if not supported).

        `id_token_hint` (stored since T-22, `Store.get_oidc_id_token`): PocketID does not end its
        session without it, but shows a confirmation prompt and does not redirect back afterwards.
        An expired ID token is valid for this (OIDC RP-Initiated Logout 1.0, section 2)."""
        try:
            ep = self.meta().get("end_session_endpoint")
        except Exception:
            ep = None
        if not ep:
            return None
        params = {"client_id": self.client_id}
        if id_token_hint:
            params["id_token_hint"] = id_token_hint
        if post_logout_redirect_uri:
            params["post_logout_redirect_uri"] = post_logout_redirect_uri
        return ep + ("&" if "?" in ep else "?") + urlencode(params)

    def userinfo(self, access_token, expected_sub: str = ""):
        """The provider's UserInfo response — **only** if its `sub` matches the ID token (F-18).

        OIDC Core 5.3.2 expressly requires the comparison: "The sub Claim in the UserInfo
        Response MUST be verified to exactly match the sub Claim in the ID Token; if they do not
        match, the UserInfo Response values MUST NOT be used."

        Why it matters: in the callback the response is laid **over** the claims of the ID token and
        supplies groups, e-mail and thereby indirectly roles and the admin flag. The ID token is
        signed, the UserInfo response is not — it is an ordinary HTTPS response to
        a bearer token. Whoever presents an access token of a **different** account (or whoever the
        provider confuses with several tenants) thus pushed the attributes of a foreign person
        into their own session.

        Leaving `expected_sub` empty is the legacy call and **then discards every response**
        with a non-empty `sub` — a caller that cannot do the comparison should not
        get the data. Fail-closed instead of "better than nothing".
        """
        try:
            http = self._http()
            ep = self.meta().get("userinfo_endpoint")
            if not ep or not access_token:
                return {}
            response = http.get(ep, headers={"Authorization": f"Bearer {access_token}"}, timeout=10).json()
        except Exception:
            return {}
        return self.check_userinfo(response, expected_sub)

    @staticmethod
    def check_userinfo(response, expected_sub: str = "") -> dict:
        """The `sub` comparison from OIDC Core 5.3.2 — as a function of its own, so that whoever
        replaces the HTTP part with a dummy can measure it too. A dummy that
        rebuilds the comparison otherwise tests only the rebuild."""
        if not isinstance(response, dict):
            return {}
        reported = str(response.get("sub") or "")
        if reported != str(expected_sub or ""):
            security.seclog.warning(
                "OIDC: UserInfo reports sub=%s, the ID token names sub=%s — response discarded "
                "(OIDC Core 5.3.2). Groups, e-mail and admin flag thus come solely from the "
                "signed token.",
                security.for_log(reported or "<empty>"),
                security.for_log(str(expected_sub or "<empty>")),
            )
            return {}
        return response


#: Key of the single client in `oidc_grant` and in the flow. A star, because it applies to **every**
#: host for which `oidc_clients` says nothing of its own — and because no hostname can be called that.
DEFAULT_CLIENT = "*"


class OIDCClients:
    """All OIDC clients of an installation: host → client at the same provider (T-14).

    Why a registry and not simply a second field: who may enter which application is
    decided by the provider per **client** (with PocketID via the group approval). With a
    single client there is therefore only one answer for all applications. The registry holds
    the mapping at exactly one place, so that flow, callback and forward-auth answer the same question
    the same way.

    **One issuer for all.** Discovery document and JWKS hang on the provider, not on the client;
    they are therefore shared instead of being fetched anew per client. Several providers in one instance
    are not intended — `config_check` rejects an `issuer` in the client entry.
    """

    def __init__(self, cfg):
        self.cfg = cfg
        self._clients: dict = {}
        default = OIDCClient(cfg.oidc_issuer, cfg.oidc_client_id, cfg.oidc_client_secret, cfg.oidc_scopes)
        self._clients[DEFAULT_CLIENT] = default
        for host, entry in (cfg.oidc_clients or {}).items():
            e = dict(entry or {})
            c = OIDCClient(
                cfg.oidc_issuer, e.get("client_id", ""), e.get("client_secret", ""), e.get("scopes") or cfg.oidc_scopes
            )
            # Metadata and JWKS come from the same provider — fetching once is enough. Without that
            # every client asked separately for the same document, i.e. three times with three applications,
            # and a key rotation would have to be noticed three times instead of once.
            c._meta, c._meta_when = default._meta, default._meta_when
            self._clients[str(host).strip().lower()] = c
        # B-39: the re-check (4a) needs a refresh token that outlives the provider's own session.
        for c in self._clients.values():
            c._config = cfg
        if getattr(cfg, "oidc_outbound_guard", False):
            # T-239: a provider a tenant's administrators set — every request of every client passes the guard.
            from . import _outbound

            guarded = _outbound.http_client(getattr(cfg, "outbound_guard_hosts", None) or ())
            for c in self._clients.values():
                c.http = guarded
        self._parts_meta()

    def _parts_meta(self):
        """Pass the metadata cache of the default client on to all the others.

        Called after every fetch: `meta()` sets `_meta` on the client that is currently asking.
        Without this catching up, every client would have its own state, and a test that sets the
        metadata from outside (the OIDC dummy does) would reach only one of them.
        """
        default = self._clients[DEFAULT_CLIENT]
        for key_name, c in self._clients.items():
            if key_name == DEFAULT_CLIENT:
                continue
            c._meta, c._meta_when = default._meta, default._meta_when
            c._jwks, c._jwks_when = default._jwks, default._jwks_when

    @property
    def several(self) -> bool:
        return len(self._clients) > 1

    def key_name_for_host(self, host: str) -> str:
        """Which client key applies to this host? Unknown → the default client.

        An unknown host deliberately gets the default client and no rejection: that is exactly how
        an installation without `oidc_clients` behaves, and the transition should not be one.
        Which hosts are protected at all is decided by the proxy — not by this mapping.
        """
        h = str(host or "").strip().lower()
        if h and ":" in h and not h.startswith("["):
            h = h.split(":", 1)[0]  # the port is not part of the application's name
        return h if h in self._clients else DEFAULT_CLIENT

    def __getitem__(self, key_name: str) -> OIDCClient:
        return self._clients.get(key_name) or self._clients[DEFAULT_CLIENT]

    def for_host(self, host: str) -> OIDCClient:
        return self[self.key_name_for_host(host)]

    def known(self, key_name: str) -> bool:
        """Is this client (still) set up? `__getitem__` otherwise falls back to the default client
        — for a row from `oidc_session` that would mean exchanging a foreign refresh token with
        the wrong credentials."""
        return key_name in self._clients

    def entry(self, key_name: str) -> dict:
        """The additional settings of a client (`allowed_groups`, `group_role_map`) — with the
        values of the single client as fallback. This way a globally set group rule also applies
        to an application that names none itself."""
        e = dict((self.cfg.oidc_clients or {}).get(key_name) or {})
        return {
            "allowed_groups": list(e.get("allowed_groups") or self.cfg.oidc_allowed_groups or []),
            "group_role_map": dict(e.get("group_role_map") or self.cfg.oidc_group_role_map or {}),
        }

    def names(self) -> list:
        return [k for k in self._clients if k != DEFAULT_CLIENT]


def _auth_time(claims) -> "int | None":
    """`auth_time` of an ID token as whole seconds, at most now — or None if it is missing or no number (T-49).

    OIDC Core §2: "Time when the End-User authentication occurred", a JSON number of seconds. A value from the
    future (clock skew at the provider) counts as now, never later: it must not make a sign-in look younger
    than the request that asked for it."""
    value = claims.get("auth_time") if claims else None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return min(int(value), now())


def register_oidc_routes(router, auth):
    cfg = auth.cfg
    clients: OIDCClients = auth.oidc_clients
    if cfg.base_url:
        # Make visible what the IdP must know as redirect URI. If it does not match,
        # the provider reports the error only later — after the login, with no hint at the cause.
        security.seclog.info("OIDC-Redirect-URI: %s", cfg.base_url.rstrip("/") + cfg.oidc_callback_path)

    def _redirect_uri(request: Request):
        # The redirect URI decides where the IdP sends the authorization code. Derived from the
        # host header, it would be determinable by the requester; an IdP with loosely
        # maintained redirect URIs would then deliver the code to a foreign host
        # (R4-01). Without a checked base the flow aborts instead of guessing.
        # `require_public_base`: a 500 in the middle of a sign-in attempt was the wrong place for
        # a configuration gap — `/auth/oidc/start` is the entry point to which a gateway sends
        # every visitor. Since this version `config_check` requires a `base_url` when
        # `oidc_enabled` is set, and setup fails beforehand.
        return auth.require_public_base(request) + cfg.oidc_callback_path

    # The flow is bound to the BROWSER, not only to the `state`. Without that an
    # attacker can start the flow at their side, sign in at the IdP as themselves and then lure
    # the victim onto the callback URL — the victim silently lands in the attacker's account and
    # keeps working there. An ordinary top-level GET suffices for that; SameSite does not help,
    # because no cookie is needed at all. webauthn_.py already uses the same pattern
    # (`_set_flow_cookie`) — it was missing here.
    # The actual name carries `__Host-` where possible (A-1): otherwise a
    # neighboring subdomain sets its own flow cookie via `Domain=.example.com`, and the binding
    # to the browser holds nothing any more.
    _OIDCFLOW = "tinysesam_oidc_flow"

    def _set_flow_cookie(resp, value):
        auth._set_flow_cookie(resp, _OIDCFLOW, value, max_age=600)

    @router.get("/auth/oidc/start")
    def oidc_start(
        request: Request, next: str = "", app: str = "", reauth: str = "", approval: str = "", act: str = ""
    ):
        # Every call leaves a `flow` row (600 s), which is deleted only on the
        # successful return path or by `gc`. In gateway operation this is exactly the entry point
        # to which the proxy sends every non-signed-in visitor — every abort, every
        # scanner, every bot made the database grow, and as the only flow-creating route
        # it was not rate-limited.
        if not auth._rate_ok(auth.client_ip(request)):
            raise HTTPException(429, auth.t("err.rate"))
        state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        # Which application is meant is decided HERE and travels into the flow record —
        # not into the redirect URI (which is the same for all clients, so that a single
        # address must be registered at the provider) and not into the `state` (which everyone
        # reads from the address bar). `?app=` comes from forward-auth or from the application
        # itself; an unknown name ends up at the default client, exactly as before (T-14).
        # Without `app` the host of `next` decides (B-2): an entry that loses the information
        # (a bookmark, a login page of its own) would otherwise begin with the default client, and the
        # approval for the application it returns to would never come about.
        if not app and "://" in str(next or ""):
            from urllib.parse import urlsplit

            app = urlsplit(str(next)).hostname or ""
        destination = clients.key_name_for_host(app)
        client = clients[destination]
        # The secret goes to the browser as an httponly cookie, only its hash into the flow record.
        # Whoever reads the `state` from the redirect URL has gained nothing with that.
        flow_key = secrets.token_urlsafe(24)
        # PKCE (F-20): the verifier stays in the flow record on the server, only the challenge goes
        # into the address bar. An intercepted code is worthless without it.
        verifier, challenge = pkce_pair()
        # T-49: `reauth=1` (the confirmation page's provider button) asks the provider for an active sign-in.
        # `asked` is the moment of the request: an `auth_time` before it means the provider answered from a
        # session it already had — the callback measures freshness against it.
        again = bool(reauth) and bool(cfg.oidc_reauth_check)
        # Approvals (stage A): the provider button of an approval page — always an active sign-in (`max_age=0`),
        # and its `auth_time` becomes the step-up of THAT approval only (the callback leaves a one-time grant).
        from .approvals import valid_id as _approval_id

        bound = (
            approval
            if (getattr(cfg, "approvals_enabled", False) and cfg.oidc_reauth_check and _approval_id(approval))
            else ""
        )
        # T-156: the provider button of an administration action page — the same, for THAT page's ticket only.
        act_bound = ""
        if act and cfg.oidc_reauth_check and cfg.admin_enabled:
            from ._admin_actions import bound as _act_bound

            act_bound = _act_bound(auth, request, act)
        if bound or act_bound:
            again = True
        auth.store.put_flow(
            "oidc:" + state,
            {
                "nonce": nonce,
                "next": next,
                "fk": _hash(flow_key),
                "app": destination,
                "pkce": verifier,
                "reauth": again,
                "asked": now(),
                "approval": bound,
                "act": act_bound,
            },
            ttl=600,
        )
        resp = RedirectResponse(
            client.auth_url(_redirect_uri(request), state, nonce, code_challenge=challenge, reauth=again), 303
        )
        _set_flow_cookie(resp, flow_key)
        return resp

    @router.post("/auth/oidc/link")
    def oidc_link_start(request: Request, csrf_tok: str = Form("", alias="_csrf")):
        """Link the signed-in account with an identity at the provider (T-99, ADR-18) — a step-up on both sides: a
        fresh confirmation here (`_require_fresh`), an active sign-in there (`prompt=login`, checked by `auth_time` in
        the callback). A POST with the CSRF token from the account page: a link started by a foreign page (or a GET)
        could bind the identity of whoever the browser is signed in as at the provider — login CSRF there would be a
        takeover here. The flow remembers the account and THIS session; the callback binds only for both."""
        auth.require_csrf(request, csrf_tok or request.headers.get("x-csrf-token"))
        if not auth._rate_ok(auth.client_ip(request)):
            raise HTTPException(429, auth.t("err.rate"))
        u = auth.session_user(request)
        if u is None:
            raise HTTPException(401, auth.t("api.not_signed_in"))
        u = auth._require_fresh(request, u)
        if auth.store.is_oidc_account(u["id"]):
            raise HTTPException(409, auth.t("api.oidc_link_exists"))
        s = auth._session_from_request(request)
        state, nonce, flow_key = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        verifier, challenge = pkce_pair()
        auth.store.put_flow(
            "oidc:" + state,
            {
                "nonce": nonce,
                "next": "/auth/account",
                "fk": _hash(flow_key),
                "app": DEFAULT_CLIENT,
                "pkce": verifier,
                "reauth": True,
                "asked": now(),
                "approval": "",
                "link": int(u["id"]),
                "link_session": s["token_hash"] if s else "",
            },
            ttl=600,
        )
        resp = RedirectResponse(
            clients[DEFAULT_CLIENT].auth_url(
                _redirect_uri(request), state, nonce, code_challenge=challenge, reauth=True
            ),
            303,
        )
        _set_flow_cookie(resp, flow_key)
        return resp

    def _finish_link(request: Request, flow: dict, issuer: str, sub: str, claims: dict):
        """The callback of a link flow (`oidc_link_start`): bind (issuer, sub) to the flow's account — only in the
        session that started it, still full, after an active sign-in at the provider, and only when the identity
        belongs to nobody else and the account has no identity there yet. Never by an address."""
        ip = auth.client_ip(request)
        uid = int(flow["link"])
        s = auth._session_from_request(request)
        account = auth.store.get_user(uid)
        name = str(account["username"]) if account else "?"
        if (
            not s
            or s["user_id"] != uid
            or not s["mfa_ok"]
            or not flow.get("link_session")
            or not secrets.compare_digest(str(s["token_hash"]), str(flow["link_session"]))
        ):
            auth.audit("oidc_link_refused", name, ip, "reason=session")
            raise HTTPException(403, auth.t("api.oidc_link_session"))
        authenticated = _auth_time(claims)
        if authenticated is None or authenticated < int(flow.get("asked") or 0) - OIDCClient.CLOCK_TOLERANCE:
            auth.audit(
                "oidc_link_refused", name, ip, f"reason=stale auth_time={'missing' if authenticated is None else 'old'}"
            )
            raise HTTPException(401, auth.t("err.oidc_reauth_stale"))
        owner = auth.store.get_oidc_user(issuer, sub)
        if owner and int(owner) != uid:
            auth.audit("oidc_link_refused", name, ip, f"reason=identity_taken account={int(owner)}")
            raise HTTPException(409, auth.t("api.oidc_link_taken"))
        if not owner:
            if auth.store.is_oidc_account(uid):
                auth.audit("oidc_link_refused", name, ip, "reason=already_linked")
                raise HTTPException(409, auth.t("api.oidc_link_exists"))
            auth.store.link_oidc(issuer, sub, uid)
            auth.audit("oidc_linked", name, ip, "by=holder")
        resp = RedirectResponse(auth.browser_path(request, "/auth/account"), 303)
        auth._delete_flow_cookie(resp, _OIDCFLOW)
        return resp

    @router.get(cfg.oidc_callback_path)
    def oidc_callback(request: Request, code: str = "", state: str = "", error: str = ""):
        if error:
            raise HTTPException(400, auth.t("api.oidc_error", reason=error))
        flow = auth.store.pop_flow("oidc:" + state)
        if not flow:
            raise HTTPException(400, auth.t("api.oidc_state"))
        # The return path must come from THE SAME browser that began the flow.
        expected = flow.get("fk")
        brought = request.cookies.get(auth.flow_cookie_name(_OIDCFLOW)) or ""
        if not expected or not secrets.compare_digest(_hash(brought), expected):
            security.seclog.warning("OIDC callback without a matching flow cookie — rejected")
            raise HTTPException(400, auth.t("api.oidc_browser"))
        # The exchange is done with the client with which the flow began. A different client would have
        # a different secret — the exchange then fails at the provider, rightly so.
        destination = str(flow.get("app") or DEFAULT_CLIENT)
        client = clients[destination]
        _asked = now()  # finding 8: a no that comes afterwards stays
        claims, tok = client.exchange(
            code, _redirect_uri(request), flow["nonce"], t=auth.t, code_verifier=str(flow.get("pkce") or "")
        )
        # The `sub` from the **signed** token is the yardstick for the UserInfo response, which
        # itself is not signed (F-18). That is why it stands before the fetch, not after.
        sub_in_token = str(claims.get("sub") or "")
        userinfo = client.userinfo(tok.get("access_token"), expected_sub=sub_in_token) or {}
        info = {**userinfo, **dict(claims)}

        # Group rule per application: `oidc_clients[host]["allowed_groups"]`, otherwise the global one.
        # The actual approval is made by the provider anyway (it gives a user who is not approved
        # no code at all) — this is the second barrier for the case that the provider
        # approves more generously than intended.
        entry = clients.entry(destination)
        allowed = entry["allowed_groups"]
        if allowed:
            groups = info.get(cfg.oidc_group_claim) or []
            if not (set(allowed) & set(groups if isinstance(groups, list) else [groups])):
                # Into the log, not only to the browser: "I cannot get in" is the most common
                # support case in gateway operation, and without this line it left
                # nothing at all on the server side. The pattern already exists in the project
                # (`forward_role_denied` in router.py).
                auth.audit(
                    "oidc_group_denied",
                    str(info.get("email") or info.get("sub") or "?"),
                    auth.client_ip(request),
                    f"app={destination} required={sorted(allowed)}",
                )
                raise HTTPException(403, auth.t("api.oidc_group"))

        issuer, sub = client.meta()["issuer"], claims["sub"]

        # The e-mail from the ID token carries decisions in TinySesam: `admin_identifiers`
        # makes its bearer admin on the first login. That presupposes that the address really belongs
        # to the person signing in — which is proven solely by `email_verified`. Whoever enters an arbitrary address
        # at an IdP with self-registration would otherwise become first admin with
        # it. Address and evidence are therefore kept as a pair: the address as
        # before into the account and into `Remote-Email`, the evidence as a note next to it.
        mail, mail_confirmed, proof_explicit = _email_with_proof(claims, userinfo, cfg.oidc_email_verified_default)
        if mail and not mail_confirmed:
            # An address WITHOUT evidence is not used (H-3, PO decision 2026-09-24): no
            # account name from it, no address in the new account, hence also no `Remote-Email` to the
            # protected app. Until then it was adopted and merely noted as unconfirmed —
            # but a downstream app that assigns users by address never saw the note:
            # whoever entered a foreign address at the provider arrived there as its owner.
            #
            # The price: a provider that never sends the optional claim (Entra ID) then
            # supplies no addresses any more. For it there is the operator's explicit statement
            # `oidc_email_verified_default=True` — "this provider verifies every address" —, which
            # `_email_with_proof` treats like evidence. An explicit `false` always stays
            # unconfirmed.
            security.seclog.warning(
                "OIDC: The provider reports %s without proof (email_verified missing or not "
                "true) — the address is NOT used (no account name, no Remote-Email). "
                "If this provider verifies every address but does not send the claim: "
                "oidc_email_verified_default=True.",
                security.for_log(mail),
            )
            auth.audit("oidc_email_unverified", str(mail), auth.client_ip(request), "used=0")

        if flow.get("link"):
            return _finish_link(request, flow, issuer, str(sub), claims)

        uid = auth.store.get_oidc_user(issuer, sub)
        if not uid and cfg.oidc_bind_precreated and mail and mail_confirmed and proof_explicit:
            # T-99: a pre-created account bound by the provider's explicitly verified address (`_precreated_by_mail`
            # names every condition). Logged, so the operator sees which identity took which account.
            pre = auth._precreated_by_mail(mail)
            if pre is not None:
                auth.store.link_oidc(issuer, sub, int(pre["id"]))
                auth.audit("oidc_bound_precreated", str(pre["username"]), auth.client_ip(request), "by=verified_email")
                uid = int(pre["id"])
        if not uid:
            if not cfg.oidc_auto_create:
                auth.audit(
                    "oidc_no_account",
                    str(info.get("email") or sub or "?"),
                    auth.client_ip(request),
                    "oidc_auto_create=False",
                )
                raise HTTPException(403, auth.t("api.oidc_nolink"))
            # Fallback name if need be from the address — but only from one with evidence (H-3). Until
            # 2026-09-24 also from an unconfirmed one ("a name is not an authorization"); but an
            # app behind forward-auth that assigns via `Remote-User` saw in it exactly the
            # foreign address that is not to be used here.
            proven_mail = mail if mail_confirmed else None
            # `preferred_username` can also be an address (Keycloak "Email as username", Entra
            # with the UPN, Zitadel) — and is then the same unverified address under another name.
            # Let through, it became account name and `Remote-User`, and the identifier was taken
            # for the real owner (attack on H-3). A name with `@` therefore counts only if it
            # is the address with evidence; otherwise the fallback name.
            # The FOLDED identifier is checked: `victim＠example.com` (full-width, U+FF20) or
            # `﹫` (U+FE6B) become `@` in `norm_identifier` — checked literally they slipped through
            # and occupied the address after all (attack on the fixes, R2-1).
            wish = str(info.get("preferred_username") or "").strip()
            if name_invalid(wish):
                wish = ""  # control characters: a different name in `Remote-User`
            if "@" in norm_identifier(wish) and not (proven_mail and norm_email(wish) == norm_email(proven_mail)):
                wish = ""
            username = wish or proven_mail or ("oidc-" + sub[:8])
            if name_invalid(username):
                username = "oidc-" + hashlib.sha256(sub.encode()).hexdigest()[:8]
            base_un, i = username, 1
            # The alternative name must be free in BOTH namespaces (finding R4-12) — a name
            # that is the e-mail of an existing account occupies its login identifier.
            while auth.identifier_taken(username):
                i += 1
                username = f"{base_un}{i}"
            try:
                # Address AND evidence go into the account together (F-14): the note decides
                # later about first admin/allowlist — regardless of by which route this
                # account signs in the next time.
                # The name comes from the provider (`name_source`): a sign-in via LDAP/SAML never binds
                # this account via it (attack round 2026-09-26, `_create_account`).
                uid = auth._create_account(
                    username,
                    display_name=info.get("name") or username,
                    email=proven_mail,
                    email_verified=bool(proven_mail),
                    name_source="oidc",
                )
            except errors.ConfigError as e:
                # The identifier of the identity already belongs to someone locally. Fail-closed: no account
                # that overwrites a foreign identifier — the operator links by hand.
                auth.audit("oidc_ident_taken", str(mail or username or sub or "?"), auth.client_ip(request))
                raise HTTPException(409, auth.t("api.idp_ident_taken")) from e
            auth.store.link_oidc(issuer, sub, uid)
        elif mail and proof_explicit:
            # Existing account: what the provider SAYS TODAY about ITS address replaces the note.
            # Otherwise an "unconfirmed" from earlier would remain after the IdP has
            # verified the address — and conversely an old evidence would remain valid although the provider
            # has withdrawn it.
            #
            # Two limits: only for the SAME address (about a different one the claim says nothing —
            # the same rule as in `_email_with_proof`), and only for an explicit
            # statement. **Silence overwrites nothing:** an account whose address the operator
            # set themselves (admin, CLI, registration with confirmation mail) would otherwise lose
            # its evidence merely because an IdP does not send the optional claim.
            account = auth.store.get_user(uid)
            if account and not str(account["email"] or "").strip() and mail_confirmed:
                # The counterpart to H-3: an account created without an address because the
                # provider did not verify it gets it as soon as it does — provided it is free.
                # If it already belongs to another account, the account stays without (fail-closed, as with
                # creation); the operator sees the line.
                if auth.identifier_taken(mail, exclude_id=uid):
                    auth.audit("oidc_email_taken", str(account["username"]), auth.client_ip(request), "backfilled=0")
                else:
                    try:
                        auth.store.set_email(uid, mail, verified=True)
                        auth.audit("oidc_email_added", str(account["username"]), auth.client_ip(request), "proof=1")
                    except sqlite3.IntegrityError:
                        # Race (G12c): assigned between check and write — the database
                        # decides, the account stays without an address as above.
                        auth.audit(
                            "oidc_email_taken", str(account["username"]), auth.client_ip(request), "backfilled=0 race=1"
                        )
            elif (
                account
                and str(account["email"] or "").lower() == str(mail).strip().lower()
                and bool(account["email_verified"]) is not bool(mail_confirmed)
            ):
                auth.store.set_email_verified(uid, mail_confirmed)

        # A blocked account gets nothing at all here any more (F-17). Until 0.18.x the
        # callback ran through completely for a `disabled=1` account: groups were adopted, the
        # admin flag could be set, a login entry was created — only the session stayed
        # out at the end. But blocking an account is the answer to "this person should be able to do
        # nothing any more"; that their roles still change in the process is the opposite. And in the
        # log it looked like a successful sign-in.
        #
        # The check stands BEFORE `apply_idp_groups`, `apply_factor` and any write access —
        # every line after it would be a change to an account that may no longer sign in.
        # Local password login and panel have always checked the same; the federated side was
        # the gap.
        _account = auth.store.get_user(uid)
        if _account and _account["disabled"]:
            auth.audit(
                "oidc_disabled",
                str(_account["username"]),
                auth.client_ip(request),
                f"app={destination} sub={security.for_log(sub)}",
            )
            security.seclog.warning(
                "%s user=%s ip=%s method=oidc reason=account_locked",
                security.log_event("oidc"),
                security.for_log(str(_account["username"])),
                security.for_log(auth.client_ip(request)),
            )
            raise HTTPException(403, auth.t("api.oidc_disabled"))
        # The provider has just confirmed the account — that wakes dormant API keys (finding 8). Only
        # here, after all rejections (group gate, identifier taken, blocked): a login that
        # fails confirms nothing.
        auth.store.confirm_idp(uid, _asked)

        # OIDC groups → local roles (if mapped). The mapping may differ per application:
        # the same directory group can be called "editor" in app A and
        # nothing at all in app B. Without an entry the global mapping applies, i.e. the behavior of 0.18.0.
        # A MISSING claim is not an empty list (T-99): a provider that leaves it out (scope `groups` not asked, a
        # userinfo endpoint without it) says nothing about the groups, and reading it as "no groups" withdrew every
        # mapped role and the provider's admin flag at each sign-in. Only a claim that is there — also an empty one —
        # synchronises; the periodic re-check (`_oidc_swap`) follows the same rule.
        _groups = []  # also the groups noted on this session's approval below: none named, none noted
        if cfg.oidc_group_claim in info:
            _grp = info.get(cfg.oidc_group_claim) or []
            _groups = _grp if isinstance(_grp, list) else [_grp]
            auth.apply_idp_groups(uid, _groups, entry["group_role_map"])
        elif entry["group_role_map"]:
            security.seclog.warning(
                "OIDC sign-in without the group claim %s (user_id=%s): the mapped roles stay as "
                'they were — ask the provider for it (oidc_scopes, e.g. "groups")',
                security.for_log(cfg.oidc_group_claim),
                uid,
            )
        # The group import (T-102) follows the same rule: a missing claim (None) changes nothing.
        if cfg.oidc_group_import:
            auth._import_idp_groups(uid, "oidc", _groups if cfg.oidc_group_claim in info else None)

        # client_ip instead of the raw peer IP — behind a proxy the peer is the proxy.
        ip, ua = auth.client_ip(request), request.headers.get("user-agent")
        # T-49 (ASVS 5.0 6.8.4, OIDC Core §2 `auth_time`): when did the person really authenticate at the provider?
        # A round through a provider session that was already running is silent — no password, no factor — and
        # until 0.25.x it counted as a fresh confirmation: on a full session it was a step-up (`apply_factor`), a new
        # session counted as signed in "now". With `oidc_reauth_check` the provider's `auth_time` decides.
        authenticated = _auth_time(claims) if cfg.oidc_reauth_check else None
        asked = int(flow.get("asked") or _asked)
        provider_fresh = authenticated is not None and authenticated >= asked - client.CLOCK_TOLERANCE
        before = auth._session_from_request(request)
        stepping_up = bool(before and before["user_id"] == uid and before["mfa_ok"])
        if cfg.oidc_reauth_check and stepping_up and not provider_fresh:
            account_name = str(_account["username"]) if _account else "?"
            if flow.get("approval"):
                # The approval page asked for a sign-in and the provider did not do one: no grant — back to the page,
                # which says so. Fail-closed also without `auth_time`.
                auth.audit(
                    "oidc_reauth_stale",
                    account_name,
                    ip,
                    f"approval={flow['approval']} auth_time={'missing' if authenticated is None else asked - authenticated}",
                )
                resp = RedirectResponse(
                    auth.browser_path(request, f"/auth/approvals/{flow['approval']}") + "?stepup=stale", 303
                )
                auth._delete_flow_cookie(resp, _OIDCFLOW)
                return resp
            if flow.get("act"):
                # The same for an administration action page (T-156): back to it, with its ticket, saying so.
                auth.audit(
                    "oidc_reauth_stale",
                    account_name,
                    ip,
                    f"act=1 auth_time={'missing' if authenticated is None else asked - authenticated}",
                )
                back = auth.safe_next(flow.get("next") or "", request)
                resp = RedirectResponse(back + ("&" if "?" in back else "?") + "stepup=stale", 303)
                auth._delete_flow_cookie(resp, _OIDCFLOW)
                return resp
            if flow.get("reauth"):
                # The confirmation page asked for a sign-in and the provider did not do one (it ignores
                # `prompt=login`, or sends no `auth_time`): no step-up — the page says so instead of a silent success.
                auth.audit(
                    "oidc_reauth_stale",
                    account_name,
                    ip,
                    f"app={destination} auth_time={'missing' if authenticated is None else asked - authenticated}",
                )
                me = auth.session_user(request)
                resp = auth.render_page(
                    "reauth",
                    status=401,
                    request=request,
                    next=auth.safe_next(flow.get("next") or "", request),
                    username=me["username"] if me else "",
                    methods=auth.stepup_options(me) if me else [],
                    reauth_oidc=False,
                    error=auth.t("err.oidc_reauth_stale"),
                )
                auth._delete_flow_cookie(resp, _OIDCFLOW)
                return resp
            # Any other round on a full session (the approval for another application, T-14): it runs on, but it
            # does not refresh the confirmation — the same rule as a sign-in link on a full session.
            auth.audit("stepup_not_counted", account_name, ip, "factor=oidc reason=no_fresh_auth_time")
            token, ok, is_new = request.cookies.get(auth.session_cookie_name), True, False
        else:
            token, ok, is_new = auth.apply_factor(request, uid, "oidc", ip, ua, email_verified=mail_confirmed)
            if is_new and authenticated is not None and not (before and before["user_id"] == uid):
                # A NEW session: its confirmation dates from the provider's sign-in, not from this round — a
                # silent sign-in an hour after the last password is an hour old (`stepup_fresh`, `login_fresh`).
                auth.store.backdate_confirmation(token, authenticated)
        if flow.get("approval") and stepping_up and provider_fresh and authenticated is not None:
            # The step-up of one approval (stage A): consumed once by `POST /auth/approvals/{id}` of this account.
            auth.store.put_flow(
                "apvoidc:" + str(flow["approval"]), {"user_id": int(uid), "auth_time": int(authenticated)}, ttl=300
            )
        if flow.get("act") and stepping_up and provider_fresh and authenticated is not None:
            # The confirmation of one administration action (T-156): consumed once by the POST of its ticket.
            from ._admin_actions import grant as _act_grant

            _act_grant(auth, "oidc", str(flow["act"]), uid, authenticated)
        # 4a: remember the refresh token — with it TinySesam regularly asks the provider whether the
        # person is still allowed (`oidc_session_refresh_minutes`). Without a refresh token this does not work.
        if tok.get("refresh_token"):
            auth._remember_oidc_session(token, destination, str(sub), str(tok["refresh_token"]))
        # The ID token as a sign-out hint (T-22): PocketID ends its session only with
        # `id_token_hint`; without it the person is left standing at its confirmation prompt.
        if tok.get("id_token"):
            auth.store.set_oidc_id_token(auth.store.session_hash(token), destination, str(tok["id_token"]))
        # The provider has agreed for THIS application — this is noted on the session.
        # For every other application this note says nothing; there `/auth/forward` asks
        # again. Exactly that is the difference to "signed in yes/no" (T-14).
        auth._record_oidc_approval(token, destination, roles=_groups)
        target = auth._login_redirect_after(request, token, uid, auth.safe_next(flow.get("next") or "", request))
        resp = RedirectResponse(target, 303)
        if is_new:
            auth.set_cookie(resp, token)
        # The flow cookie has served its purpose — leaving it would be a remnant
        # that protects nothing any more and only reveals that a flow ran here.
        auth._delete_flow_cookie(resp, _OIDCFLOW)
        return resp
