"""The building blocks the gate client (`tinysesam.gate_client`) shares with its modules of the application's views
(`_gate_views.py`, spec §8) and the permission registration (`_gate_permissions.py`, spec §3.4): the errors, the
strict JSON decoding, the bounded fetch and the small checks (T-237).

`gate_client` re-exports every name; import them from there. The modules depend in one direction only: this one
imports nothing of the client, the client and the two modules import from it.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from typing import Any, ClassVar, Optional

from .errors import ConfigError

_MAX_SAFE_INTEGER = 2**53 - 1
_FETCH_TIMEOUT = 5.0  # seconds for one fetch in total: connect, TLS, headers, body
_MAX_JWKS_BYTES = 64 * 1024
_MAX_REDIRECTS = 3


# ---------- errors ----------


class GateError(Exception):
    """A refused request. `kind` is the error class of the specification; every class means *not authenticated*.

    `kid` is set when the token named a well-formed key id (safe to log). The message never holds the token, a claim
    or a header value."""

    kind: ClassVar[str] = "internal"

    def __init__(self, detail: str = "", *, kid: str = ""):
        super().__init__(f"{self.kind}: {detail}" if detail else self.kind)
        self.detail = detail
        self.kid = kid


class Unauthenticated(GateError):
    """No or an empty `Remote-User` (header mode), no token (token mode)."""

    kind = "unauthenticated"


class UntrustedPeer(GateError):
    """Header mode with `trusted_proxies`: the request did not come from one of them."""

    kind = "untrusted_peer"


class HeaderError(GateError):
    """A malformed `Remote-*` header (a missing or malformed `Remote-Kind` included), or a forbidden member, `alg` or
    `typ` in the token's header."""

    kind = "header"


class InternalError(GateError):
    """An unexpected failure inside the client — refused like every other error (fail closed)."""

    kind = "internal"


class TokenError(GateError):
    """Base of the token-mode classes below."""


class MalformedToken(TokenError):
    """Size, structure, base64url, JSON, repeated members, more than one gate cookie."""

    kind = "malformed"


class KidError(TokenError):
    """`kid` missing, malformed, or not in the key set."""

    kind = "kid"


class SignatureError(TokenError):
    """The signature has the wrong length or does not verify."""

    kind = "signature"


class KeyUnavailable(TokenError):
    """No key set could be obtained (JWKS)."""

    kind = "key_unavailable"


class ClaimsError(TokenError):
    """A claim of the wrong type, a control character, an inconsistency, a missing or malformed `ts_kind`."""

    kind = "claims"


class IssuerError(TokenError):
    """`iss` is not the configured issuer."""

    kind = "issuer"


class AudienceError(TokenError):
    """`aud` does not name the configured audience."""

    kind = "audience"


class LifetimeError(TokenError):
    """`exp - nbf` is not in (0, 3600]."""

    kind = "lifetime"


class NotYetValid(TokenError):
    """Before `nbf - leeway`."""

    kind = "not_yet_valid"


class Expired(TokenError):
    """At or after `exp + leeway`."""

    kind = "expired"


class TenantError(GateError):
    """With a tenant mapping (spec §3.5): the request's host is not in it, or `Remote-Tenant` / `ts_tenant` is missing or
    names another tenant than the host's."""

    kind = "tenant"


class _JWKSInvalid(GateError):
    """A key set document of the wrong shape (only ever a failed fetch for the application)."""

    kind = "jwks_invalid"


def _has_control(text: str) -> bool:
    """C0 control characters and DEL — exactly what TinySesam removes before sending."""
    return any(c < " " or c == "\x7f" for c in text)


def _decode_utf8(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise MalformedToken("not UTF-8") from e


def _check_bom(text: str) -> str:
    if text.startswith("\ufeff"):
        raise MalformedToken("byte order mark")
    return text


def _unique_pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in items:
        if key in out:
            raise MalformedToken("repeated member")
        out[key] = value
    return out


def _json_constant(name: str) -> Any:
    raise MalformedToken(f"JSON constant {name}")


def _strict_json(raw: bytes) -> Any:
    """Strict JSON from UTF-8 bytes: no BOM, no repeated member names, no NaN/Infinity."""
    text = _check_bom(_decode_utf8(raw))
    try:
        return json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_json_constant)
    except MalformedToken:
        raise
    except (ValueError, RecursionError) as e:
        raise MalformedToken("not JSON") from e


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= _MAX_SAFE_INTEGER


@dataclasses.dataclass(frozen=True, slots=True)
class _FetchResult:
    status: int = 0
    cache_control: str = ""
    body: Optional[bytes] = None
    error: str = ""


class _SameHostRedirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to the same host and never from https to http."""

    max_redirections = _MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        old, new = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        if new.netloc != old.netloc or (old.scheme == "https" and new.scheme != "https"):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _read_limited(url: str, headers: Mapping[str, str], timeout: float, limit: int) -> _FetchResult:
    """One GET with a total deadline and a body limit; a redirect only to the same host."""
    deadline = time.monotonic() + timeout
    opener = urllib.request.build_opener(_SameHostRedirects)
    request = urllib.request.Request(url, headers=dict(headers), method="GET")
    try:
        with opener.open(request, timeout=timeout) as resp:
            status, cache_control = resp.status, resp.headers.get("Cache-Control", "")
            body = bytearray()
            while True:
                if time.monotonic() > deadline:
                    return _FetchResult(error="deadline")
                chunk = resp.read1(16384)
                if not chunk:
                    break
                body += chunk
                if len(body) > limit:
                    return _FetchResult(error="body too large")
    except urllib.error.HTTPError as e:
        e.close()
        return _FetchResult(status=e.code, error="status")
    except (OSError, ValueError, urllib.error.URLError) as e:
        return _FetchResult(error=type(e).__name__)
    if time.monotonic() > deadline:
        return _FetchResult(error="deadline")
    return _FetchResult(status=status, cache_control=cache_control, body=bytes(body))


def _check_fetch_url(url: Any, what: str) -> str:
    if not isinstance(url, str) or not url:
        raise ConfigError(f"{what}: a URL is required")
    parts = urllib.parse.urlsplit(url)
    if not parts.hostname:
        raise ConfigError(f"{what}: no host")
    if parts.scheme == "https":
        return url
    if parts.scheme == "http":
        host = parts.hostname
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = host == "localhost"
        if loopback:
            return url
    raise ConfigError(f"{what}: https only (plain http only to a loopback address)")
