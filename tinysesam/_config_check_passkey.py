"""Configuration rules for passkeys of other domains (T-191): `passkey_related_origins`, WebAuthn Level 3 related
origin requests. Split from `config_check` like the other feature rules (T-112); called from its WebAuthn checks."""

from __future__ import annotations

from . import security
from ._config_check_base import _an, _t

#: How many registrable domains a browser takes from `/.well-known/webauthn` (WebAuthn L3: at least 5; Chrome, Safari
#: and Firefox take 5). An origin beyond them is skipped.
RELATED_LABELS_MAX = 5


def related_findings(config, rp_id: str, origins: list, error: list, warnings: list) -> None:
    """`passkey_related_origins` (T-191): https origins of another domain than `rp_id`, none twice, none in `origin`."""
    from urllib.parse import urlsplit

    related = getattr(config, "passkey_related_origins", None) or []
    if not isinstance(related, (list, tuple)) or not all(isinstance(o, str) for o in related):
        error.append(_t(config, 'passkey_related_origins: a list of origins like "https://login.example.org"'))
        return
    seen: set = set()
    for origin in related:
        parts = urlsplit(origin)
        host = (parts.hostname or "").lower()
        if (
            parts.scheme != "https"
            or not host
            or parts.path not in ("", "/")
            or parts.query
            or parts.fragment
            or origin.endswith("/")
        ):
            error.append(
                _t(
                    config,
                    "passkey_related_origins: {origin!r} is no https origin — exactly scheme, host and optionally "
                    'port ("https://login.example.org"); the browser fetches the document and compares over https.',
                    origin=origin,
                )
            )
            continue
        if rp_id and (host == rp_id or host.endswith("." + rp_id)):
            error.append(
                _t(
                    config,
                    "passkey_related_origins: {origin!r} lies under rp_id={rp!r} — such an origin belongs in origin, "
                    "a related origin is one of another domain.",
                    origin=origin,
                    rp=rp_id,
                )
            )
        if origin.lower() in seen or origin.lower() in [o.lower() for o in origins]:
            error.append(_t(config, "passkey_related_origins: {origin!r} twice (or also in origin)", origin=origin))
        seen.add(origin.lower())
    if len(seen) > RELATED_LABELS_MAX:
        warnings.append(
            _t(
                config,
                "passkey_related_origins lists {n} origins: a browser takes at most {most} registrable domains "
                "from /.well-known/webauthn and skips the origins beyond them — their passkey ceremony fails there.",
                n=len(seen),
                most=RELATED_LABELS_MAX,
            )
        )


def passkey_findings(config, error: list, warnings: list) -> None:
    """rp_id, origin and the related origins of the passkeys (B3-10, T-191) — moved from `config_check`."""
    # --- WebAuthn: rp_id and origin (B3-10) ---
    # Both fields carry developer values as default (`localhost`, `http://localhost:8000`).
    # Forgotten in production, EVERY passkey ceremony fails — only in the browser, with a message
    # that looks like a problem of the authenticator. What is checked is what can be proven without the
    # outside world: form, matching, and the comparison with `base_url`.
    if not _an(config, "passkey_enabled"):
        return
    from urllib.parse import urlsplit

    rp_id = str(getattr(config, "rp_id", "") or "").strip().lower()
    raw = getattr(config, "origin", "")
    raw = "" if raw is None else raw
    # py_webauthn also accepts a list as `expected_origin` (A5): whoever serves the sign-in page under
    # several names enters them all. Each entry is then checked individually —
    # `str(list)` is never an origin, and so a working config became an error.
    origins = [str(o).strip() for o in raw] if isinstance(raw, (list, tuple)) else [str(raw).strip()]
    if not origins:
        error.append(
            _t(
                config,
                'origin is an empty list — at least one origin like "https://auth.example.com" '
                "must be there, otherwise every passkey fails.",
            )
        )
        return
    hosts = []
    for origin in origins:
        parts = urlsplit(origin)
        host = (parts.hostname or "").lower()
        if (
            parts.scheme not in ("http", "https")
            or not host
            or parts.path not in ("", "/")
            or parts.query
            or parts.fragment
            or origin.endswith("/")
        ):
            error.append(
                _t(
                    config,
                    "origin={origin!r} is not an origin. Required is exactly scheme, host and "
                    'optionally port ("https://auth.example.com"), without a path and without a '
                    "trailing slash — the browser compares character by character.",
                    origin=origin,
                )
            )
            return
        hosts.append(host)
    if not rp_id or "://" in rp_id or ":" in rp_id or "/" in rp_id:
        error.append(
            _t(
                config,
                "rp_id={rp!r} must be a hostname without scheme and port, e.g. "
                '"auth.example.com" or the domain above it ("example.com").',
                rp=rp_id,
            )
        )
    else:
        for origin, host in zip(origins, hosts, strict=True):
            if not (host == rp_id or host.endswith("." + rp_id)):
                error.append(
                    _t(
                        config,
                        "rp_id={rp!r} does not match origin={origin!r}: the rp_id must be the host "
                        "of the origin or a domain above it. Every browser rejects the passkey "
                        "ceremony that way.",
                        rp=rp_id,
                        origin=origin,
                    )
                )
    related_findings(config, rp_id, origins, error, warnings)
    base = security.normalize_base(str(getattr(config, "base_url", "") or "").strip())
    if base:
        b = urlsplit(base)
        should = f"{b.scheme}://{b.netloc}"
        if should.lower() not in [o.lower() for o in origins]:
            # Warning, not error: whoever serves the sign-in page under a second name of their own
            # (base_url only for the mail links) may want it that way.
            display = origins[0] if len(origins) == 1 else origins
            warnings.append(
                _t(
                    config,
                    "origin={shown!r} differs from base_url ({base}). The login page runs under "
                    "base_url, and the browser reports exactly this origin — with the value here "
                    "every passkey fails. Usually the development default is still in place here.",
                    shown=display,
                    base=should,
                )
            )
    elif all(h in ("localhost", "127.0.0.1", "::1") for h in hosts) and rp_id == "localhost":
        warnings.append(
            _t(
                config,
                "passkey_enabled=True with the developer values rp_id={rp!r}, origin={origin!r}. "
                "Outside your own machine every passkey fails with them — in production set both "
                "to the public address (and base_url as well).",
                rp=rp_id,
                origin=raw,
            )
        )
