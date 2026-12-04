"""DPoP for service tokens (T-68, RFC 9449, amendment to ADR-13): an access token bound to the service's key.

A service that sends a `DPoP` proof with its token request (`client_credentials`, T-60) gets `token_type: DPoP`: the
token row remembers the RFC 7638 thumbprint of the proof's key (`cnf.jkt`). Forward auth then accepts that token only
with `Authorization: DPoP <token>` and a fresh proof of the same key for exactly this request — a copied token alone
is useless. A token without a proof stays a bearer token, as before.

The proof (RFC 9449 §4.2, §4.3), checked here for both places:

* one `DPoP` header, a compact JWS; `typ` `dpop+jwt`; `jwk` in the header — a public OKP/Ed25519 or EC/P-256 key, a
  private member refused; `alg` from the allow list of ADR-13 (`Ed25519`, `EdDSA`, `ES256`) AND of the key's type; the
  signature checked by joserfc with that key and that algorithm only;
* `htm` = the method of the request, `htu` = its URL without query and fragment, compared after the normalisation of
  RFC 3986 §6.2.2/§6.2.3 (`htu_normal`); `iat` at most `MAX_AGE` seconds old and not ahead (`CLOCK_SKEW`);
* at the resource also `ath` = the SHA-256 of the access token, and the key's thumbprint = the token's `cnf.jkt`;
* `jti` once per key, kept until the proof is too old anyway (`oauth_dpop_proof`) — written only after everything
  else held, so a stranger cannot fill the table.

Behind the proxy (`/auth/forward`) method and URL are those the proxy forwards (`X-Forwarded-Method`, the URL the rest
of forward auth reads, `_forwarded_url`) — taken only from a peer in `trusted_proxies`. No server nonce (RFC 9449 §8):
the window of `iat` and the single-use `jti` stand for it.
"""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Optional
from urllib.parse import urlsplit

from .oauth import OAuthError
from .oauth_services import ALGORITHMS, CLOCK_SKEW, MAX_JWT_LEN, _segments, public_jwk, verify

#: RFC 9449 §4.2: the explicit type of a proof.
DPOP_TYP = "dpop+jwt"
#: A proof's `iat` may be at most this many seconds old (and `CLOCK_SKEW` ahead); its `jti` is kept that long.
MAX_AGE = 60
#: RFC 9449 §7.1: the `algs` of a `WWW-Authenticate: DPoP` challenge and of the metadata.
ALGS = tuple(ALGORITHMS)
ERROR = "invalid_dpop_proof"

_JTI = re.compile(r"[\x21-\x7e]{8,200}")
_PCT = re.compile(r"%[0-9A-Fa-f]{2}")
_UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_DEFAULT_PORT = {"http": 80, "https": 443}


def _pct(m: "re.Match") -> str:
    """RFC 3986 §6.2.2.1/§6.2.2.2: an encoded unreserved character decoded, every other escape in upper case."""
    ch = chr(int(m.group(0)[1:], 16))
    return ch if ch in _UNRESERVED else m.group(0).upper()


def htu_normal(url) -> Optional[str]:
    """The form in which `htu` and the request's URL are compared (RFC 9449 §4.3 point 9): scheme and host in lower
    case, the default port dropped, an empty path as `/`, percent escapes normalised — without query and fragment
    (§4.2). None for anything that is no absolute http(s) URL."""
    if not isinstance(url, str) or not url or len(url) > 8192:
        return None
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").rstrip(".")
    if scheme not in _DEFAULT_PORT or not host or parts.username is not None or parts.password is not None:
        return None
    if ":" in host:
        host = f"[{host}]"
    netloc = host if port in (None, _DEFAULT_PORT[scheme]) else f"{host}:{port}"
    path = _PCT.sub(_pct, parts.path or "/")
    return f"{scheme}://{netloc}{path}"


def ath_of(access_token: str) -> str:
    """RFC 9449 §4.2: base64url (no padding) of the SHA-256 of the access token's ASCII text."""
    return base64.urlsafe_b64encode(hashlib.sha256(access_token.encode("ascii")).digest()).decode("ascii").rstrip("=")


def challenge(error: str = "invalid_token", description: str = "") -> str:
    """`WWW-Authenticate` of a refused DPoP request (RFC 9449 §7.1)."""
    value = f'DPoP algs="{" ".join(ALGS)}", error="{error}"'
    if description:
        value += f', error_description="{description}"'
    return value


def check(
    store,
    values: list,
    *,
    htm: str,
    htu: str,
    now: int,
    access_token: Optional[str] = None,
    jkt: Optional[str] = None,
) -> str:
    """The thumbprint of the key of a valid proof — or `OAuthError("invalid_dpop_proof")` with the reason.

    `values`: every `DPoP` header of the request (exactly one is allowed). `access_token` and `jkt`: at the resource —
    `ath` must match the token, the key must be the one the token is bound to. The `jti` is noted last."""
    if len(values) != 1:
        raise OAuthError(ERROR, "exactly one DPoP header")
    proof = values[0]
    if not isinstance(proof, str) or not proof or len(proof) > MAX_JWT_LEN:
        raise OAuthError(ERROR, "malformed proof")
    try:
        header, _ = _segments(proof)
    except OAuthError:
        raise OAuthError(ERROR, "malformed proof") from None
    try:
        # Refuses a missing key, a private member, any other key type, a point off the curve; a `jwk` that is no JSON
        # object fails at joserfc's signature check (RFC 7515 §4.1.3).
        key, thumbprint = public_jwk(header.get("jwk"))
    except OAuthError as e:
        raise OAuthError(ERROR, e.description) from None
    # `verify`: `typ` must be dpop+jwt, `alg` on the list of ADR-13 AND of the key's type, then the signature.
    _, claims = verify(proof, key, typ=DPOP_TYP, plain_ok=False, error=ERROR)
    jti = claims.get("jti")
    if not isinstance(jti, str) or not _JTI.fullmatch(jti):
        raise OAuthError(ERROR, "jti missing or malformed")
    if not isinstance(htm, str) or claims.get("htm") != htm:
        raise OAuthError(ERROR, "htm is not the method of the request")
    wanted = htu_normal(htu)
    if wanted is None or htu_normal(claims.get("htu")) != wanted:
        raise OAuthError(ERROR, "htu is not the URL of the request")
    iat = claims.get("iat")
    if isinstance(iat, bool) or not isinstance(iat, (int, float)):
        raise OAuthError(ERROR, "iat missing")
    if iat > now + CLOCK_SKEW:
        raise OAuthError(ERROR, "iat lies in the future")
    if iat < now - MAX_AGE - CLOCK_SKEW:
        raise OAuthError(ERROR, f"the proof is older than {MAX_AGE} s")
    if access_token is not None:
        ath = claims.get("ath")
        if not isinstance(ath, str) or ath != ath_of(access_token):
            raise OAuthError(ERROR, "ath does not match the access token")
    if jkt is not None and thumbprint != jkt:
        raise OAuthError(ERROR, "the proof's key is not the key the token is bound to")
    if not store.oauth_note_dpop(thumbprint, jti, int(iat) + MAX_AGE + 2 * CLOCK_SKEW):
        raise OAuthError(ERROR, "proof replayed (jti already used)")
    return thumbprint
