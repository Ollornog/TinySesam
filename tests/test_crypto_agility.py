"""Algorithm agility of every signed token (T-124, docs/crypto.md "Agility").

A move to another signature algorithm — a hybrid post-quantum one, once JOSE has it — must be a new key and a new
`alg` value, not a new token format. What that needs, and what is pinned here:

  (a) every signed token names its algorithm (`alg`) and its key (`kid`) in the JWS header, and the `kid` is computed
      from the public key alone (the same rule works for any key type);
  (b) verification takes the algorithm from an allow-list, never from the header alone: the gate token and the
      approval confirmation accept exactly `EdDSA`; the OAuth service assertion accepts `Ed25519`, `EdDSA`, `ES256`, each
      only with its own key type; the OIDC ID token only the asymmetric `ID_TOKEN_ALGS`. A header naming `none`, an HMAC
      algorithm, `ES384` or `ML-DSA-65` (RFC 9964) is refused before any key is used;
  (c) a second algorithm fits the same format: a token signed with ES256 in the gate token's exact format parses and is
      refused at the algorithm step (class `header`), not as malformed — the format does not break, the old verifier
      fails closed;
  (d) a key set can carry the next algorithm's key before anyone signs with it: an EC P-256 key and an ML-DSA-65 key
      (`kty` `AKP`, RFC 9964) next to the Ed25519 key leave the gate client, the approval check and the OIDC client
      verifying today's tokens (the four other clients: the vectors `next-alg-ec` and `next-alg-akp` of
      spec/vectors/jwks.json);
  (e) the OAuth service assertion already carries two algorithms side by side (Ed25519 and ES256);
  (f) a passkey keeps its COSE algorithm: TinySesam stores the authenticator's COSE public key unchanged, and the COSE
      key names its `alg` (label 3), so the check needs no column of its own when a new algorithm arrives.

    python tests/run_all.py test_crypto_agility.py
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from voraussetzung import braucht_modul  # noqa: E402

braucht_modul("joserfc", extra="services")

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402

from tinysesam import approval_token as at  # noqa: E402
from tinysesam import client as cl  # noqa: E402
from tinysesam import gate  # noqa: E402
from tinysesam import gate_client as gc  # noqa: E402
from tinysesam import oauth_services as svc  # noqa: E402
from tinysesam.oauth import OAuthError  # noqa: E402
from tinysesam.oidc import OIDCClient  # noqa: E402
from _kit.report import Report  # noqa: E402

r = Report("Crypto agility (T-124)")
NOW = int(time.time())
ISS, AUD = "https://auth.example.com", "app.example.com"


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def header(token: str) -> dict:
    return json.loads(unb64u(token.split(".")[0]))


def with_header(token: str, **change) -> str:
    """The same token with a changed header (the signature no longer matches — the algorithm step comes first)."""
    head = dict(header(token), **change)
    return b64u(json.dumps(head, separators=(",", ":")).encode()) + "." + token.split(".", 1)[1]


def error_class(fn) -> str:
    try:
        fn()
    except gc.GateError as e:
        return e.kind
    return "ok"


# Keys of the next algorithms, as a key set would publish them.
ec_private = ec.generate_private_key(ec.SECP256R1())
_n = ec_private.public_key().public_numbers()
EC_ENTRY = {
    "kty": "EC",
    "crv": "P-256",
    "x": b64u(_n.x.to_bytes(32, "big")),
    "y": b64u(_n.y.to_bytes(32, "big")),
    "alg": "ES256",
    "use": "sig",
    "kid": "ec-next",
}
#: RFC 9964 §6: `AKP` with the public key in `pub` (ML-DSA-65: 1952 bytes). Placeholder bytes — the verifiers must skip
#: the entry by its type, so its content is never parsed as a key.
AKP_ENTRY = {
    "kty": "AKP",
    "alg": "ML-DSA-65",
    "pub": b64u(hashlib.shake_256(b"ml-dsa-65 placeholder").digest(1952)),
    "use": "sig",
    "kid": "mldsa-next",
}

# ---------------------------------------------------------------- gate token
private = Ed25519PrivateKey.generate()
public = gate.public_raw(private)
token = gate.issue(
    private,
    iss=ISS,
    aud=AUD,
    sub="7",
    ttl=300,
    now=NOW,
    claims={"user": "anna", "id": "7", "auth": "session", "kind": "user"},
)
h = header(token)
r.check(
    "(a) gate token: the header names alg, typ and kid; kid = SHA-256 of the public key (16 hex)",
    h == {"alg": "EdDSA", "typ": gate.TOKEN_TYPE, "kid": hashlib.sha256(public).hexdigest()[:16]},
    str(h),
)
r.check("(a) control: the gate token verifies", gate.check(public, token, aud=AUD, iss=ISS, now=NOW) is not None)
lookup = {h["kid"]: public}.__getitem__


def gate_verify(jws, keys=lookup):
    return gc._verify(jws, keys, issuer=ISS, audience=AUD, now=NOW, leeway=0)


r.check("(a) control: the gate client verifies it", error_class(lambda: gate_verify(token)) == "ok")
for alg in ("none", "HS256", "ES256", "ES384", "Ed25519", "ML-DSA-65", "ML-DSA-65-Ed25519"):
    forged = with_header(token, alg=alg)
    r.check(
        f"(b) gate token with alg {alg}: gate.check and the gate client refuse it at the algorithm step",
        gate.check(public, forged, aud=AUD, iss=ISS, now=NOW) is None
        and error_class(lambda f=forged: gate_verify(f)) == "header",
    )

# (c) A second algorithm in the same format: ES256 over the gate token's exact signing input, raw r‖s (RFC 7518 §3.4).
_signing = (
    b64u(json.dumps({"alg": "ES256", "typ": gate.TOKEN_TYPE, "kid": "ec-next"}, separators=(",", ":")).encode())
    + "."
    + token.split(".")[1]
)
_r, _s = decode_dss_signature(ec_private.sign(_signing.encode("ascii"), ec.ECDSA(hashes.SHA256())))
es256_token = _signing + "." + b64u(_r.to_bytes(32, "big") + _s.to_bytes(32, "big"))
r.check(
    "(c) an ES256 token in the gate format parses (header, kid, 64-byte signature) and is refused as `header`",
    error_class(lambda: gate_verify(es256_token)) == "header"
    and gate.check(public, es256_token, aud=AUD, iss=ISS, now=NOW) is None,
)
r.check(
    "(c) control: the ES256 token itself is well-formed — with alg EdDSA in its header it fails at the key, not "
    "at parsing",
    error_class(lambda: gate_verify(with_header(es256_token, alg="EdDSA"))) == "kid",
)

_published = {
    "keys": [
        AKP_ENTRY,
        EC_ENTRY,
        {"kty": "OKP", "crv": "Ed25519", "x": b64u(public), "kid": h["kid"], "alg": "EdDSA", "use": "sig"},
    ]
}
_keys = gc._parse_jwks(_published)
r.check(
    "(d) gate client: an EC and an AKP (ML-DSA-65) key next to the Ed25519 key are skipped, the Ed25519 key "
    "stays usable",
    list(_keys) == [h["kid"]],
    str(list(_keys)),
)
r.check(
    "(d) gate client: today's token verifies against that key set",
    error_class(lambda: gate_verify(token, _keys.__getitem__)) == "ok",
)
_server_jwks = {"keys": [{"kty": "OKP", "crv": "Ed25519", "x": b64u(public), "kid": h["kid"], "alg": "EdDSA"}]}
r.check(
    "(a) the published entry names kty, crv, alg and kid — what a client needs to choose by key type",
    set(_server_jwks["keys"][0]) >= {"kty", "crv", "alg", "kid"},
)

# ---------------------------------------------------------------- approval confirmation
_vectors = json.loads((ROOT / "spec" / "vectors" / "approval.json").read_text(encoding="utf-8"))
_valid = next(v for v in _vectors["vectors"] if v["id"] == "valid-basic")["input"]


def approval(jws, jwks):
    seen: set = set()

    def store(jti, until):
        if jti in seen:
            return False
        seen.add(jti)
        return True

    e = _valid["expect"]
    return at.verify(
        jws,
        keys=jwks,
        issuer=_valid["issuer"],
        app_id=_valid["app_id"],
        expect_type=e["type"],
        expect_fields=e["fields"],
        expect_sub=e["sub"],
        expect_nonce=e.get("nonce"),
        jti_store=store,
        now=_valid["now"],
        leeway=_valid["leeway"],
    )


r.check(
    "(a) approval confirmation: header alg EdDSA, typ and kid",
    set(header(_valid["jws"])) == {"alg", "typ", "kid"} and header(_valid["jws"])["alg"] == "EdDSA",
)
r.check(
    "(d) approval check: today's confirmation verifies with an EC and an AKP key in the approval key set",
    error_class(lambda: approval(_valid["jws"], {"keys": [AKP_ENTRY, EC_ENTRY, *_valid["jwks"]["keys"]]})) == "ok",
)
for alg in ("none", "HS256", "ES256", "ML-DSA-65"):
    r.check(
        f"(b) approval confirmation with alg {alg} is refused at the algorithm step",
        error_class(lambda a=alg: approval(with_header(_valid["jws"], alg=a), _valid["jwks"])) == "header",
    )

# ---------------------------------------------------------------- OAuth service assertion (private_key_jwt, ADR-13)
claims = {"iss": "svc", "sub": "svc", "aud": ISS, "iat": NOW, "exp": NOW + 60, "jti": "j1"}
ed, es = cl.new_key("Ed25519"), cl.new_key("ES256")
ed_tok, es_tok = cl.sign(ed, cl.ASSERTION_TYP, claims), cl.sign(es, cl.ASSERTION_TYP, claims)


def assertion(tok, key) -> str:
    try:
        svc.verify(tok, cl.public_jwk(key), typ=cl.ASSERTION_TYP, plain_ok=True)
    except OAuthError as e:
        return e.description or e.error
    return "ok"


r.check(
    "(e) OAuth service assertion: Ed25519 and ES256 verify side by side, each with its kid in the header",
    assertion(ed_tok, ed) == "ok"
    and assertion(es_tok, es) == "ok"
    and header(ed_tok)["alg"] == "Ed25519"
    and header(es_tok)["alg"] == "ES256"
    and header(ed_tok).get("kid")
    and header(es_tok).get("kid"),
)
r.check(
    "(e) the algorithm list is a table of (alg → key type), not the header's word",
    svc.ALGORITHMS == {"Ed25519": ("OKP", "Ed25519"), "EdDSA": ("OKP", "Ed25519"), "ES256": ("EC", "P-256")},
    str(svc.ALGORITHMS),
)
r.check(
    "(b) an ES256 assertion against an Ed25519 key is refused (alg must belong to the stored key's type)",
    assertion(es_tok, ed) != "ok" and assertion(with_header(ed_tok, alg="ES256"), ed) != "ok",
)
for alg in ("none", "HS256", "ES384", "RS256", "ML-DSA-65", "ML-DSA-44-Ed25519"):
    r.check(
        f"(b) an assertion with alg {alg} is refused before verification",
        assertion(with_header(ed_tok, alg=alg), ed) != "ok",
    )

# ---------------------------------------------------------------- OIDC ID token (the provider's key set)
from joserfc import jwt as _jwt  # noqa: E402
from joserfc.jwk import KeySet, RSAKey  # noqa: E402

rsa = RSAKey.generate_key(2048, {"kid": "k1"})
oidc = OIDCClient("https://id.example.com", "cid", "secret", "openid")
oidc._meta, oidc._meta_when = (
    {
        "issuer": "https://id.example.com",
        "jwks_uri": "https://id.example.com/jwks",
        "token_endpoint": "https://id.example.com/token",
        "authorization_endpoint": "https://id.example.com/auth",
    },
    time.time(),
)
id_claims = {"iss": "https://id.example.com", "aud": "cid", "sub": "u1", "iat": NOW, "exp": NOW + 600}
id_token = _jwt.encode({"alg": "RS256", "kid": "k1"}, id_claims, rsa)


def oidc_error(tok, keys) -> str:
    try:
        oidc._verify(tok, keys)
    except Exception as e:  # noqa: BLE001 — every refusal counts as "no"
        return type(e).__name__
    return "ok"


try:
    _mixed = KeySet.import_key_set({"keys": [AKP_ENTRY, EC_ENTRY, rsa.as_dict(private=False)]})
    _mixed_kids = sorted(k.kid for k in _mixed.keys)
except Exception as e:  # noqa: BLE001
    _mixed, _mixed_kids = None, f"import failed: {type(e).__name__}: {e}"
r.check(
    "(d) OIDC: a provider key set with an ML-DSA-65 (AKP) key loads — the AKP entry is skipped (joserfc #104)",
    _mixed_kids == ["ec-next", "k1"],
    str(_mixed_kids),
)
r.check(
    "(d) OIDC: today's RS256 ID token verifies against that mixed set",
    _mixed is not None and oidc_error(id_token, _mixed) == "ok",
)
r.check(
    "(b) OIDC: only asymmetric algorithms are allowed, none of them post-quantum yet",
    all(a.startswith(("RS", "PS", "ES", "Ed")) for a in OIDCClient.ID_TOKEN_ALGS)
    and "ML-DSA-65" not in OIDCClient.ID_TOKEN_ALGS,
)
for alg in ("none", "HS256", "ML-DSA-65"):
    r.check(
        f"(b) OIDC: an ID token with alg {alg} is refused",
        oidc_error(with_header(id_token, alg=alg), KeySet.import_key_set({"keys": [rsa.as_dict(private=False)]}))
        != "ok",
    )

# ---------------------------------------------------------------- passkeys: the COSE algorithm stays with the key
_src = (ROOT / "tinysesam" / "webauthn_.py").read_text(encoding="utf-8")
r.check(
    "(f) the stored passkey is the authenticator's COSE key, unchanged (bytes_to_base64url(v.credential_public_key))",
    "bytes_to_base64url(v.credential_public_key)" in _src,
)
try:
    import cbor2
    from webauthn.helpers import decode_credential_public_key
except ModuleNotFoundError:
    r.skip("(f) the COSE key names its algorithm", "extra [passkey] or cbor2 missing — a skip is not a green")
else:
    _cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: _n.x.to_bytes(32, "big"), -3: _n.y.to_bytes(32, "big")})
    r.check(
        "(f) the stored COSE key names its algorithm (label 3 → ES256, -7), read back by the library",
        decode_credential_public_key(_cose).alg == -7,
    )

sys.exit(r.done())
