"""Registering an application's permissions with TinySesam, for the gate client (`tinysesam.gate_client`, spec §3.4).

T-237: until then part of `gate_client.py`, which re-exports every public name and loads this module on the first use
of one of them.
"""

from __future__ import annotations

import dataclasses
import json
import re
import urllib.error
import urllib.request
from typing import Any

from .errors import ConfigError


def _client():
    """`tinysesam.gate_client`, imported where it is used: the client re-exports this module's names, so an import at
    the top would make the two a cycle (CodeQL `py/unsafe-cyclic-import`). A relaxation of the client's checks
    (`tests/_gate_relax.py`) reaches this module through it."""
    from . import gate_client

    return gate_client


#: The application id rule of `apps` and the permission name rule of TinySesam (ADR-17); at most 200 per manifest.
_APP_ID = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_PERMISSION_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,31}(\.[a-z0-9_-]{1,32}){1,3}$")
_MAX_PERMISSIONS = 200


class RegistrationFailed(Exception):
    """TinySesam did not take the manifest: not reachable, or any answer but 200 (`status`, 0 without an answer). A
    manifest the client refuses before sending is a `ConfigError` (spec §3.4)."""

    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


@dataclasses.dataclass(frozen=True, slots=True)
class PermissionRequest:
    """The request `register_permissions` sends: `PUT <base>/auth/api/apps/<app>/permissions` with `body` as JSON."""

    method: str
    url: str
    body: dict[str, Any]


def register_request(base_url: str, app: str, permissions: Any) -> PermissionRequest:
    """Check a manifest the way spec §3.4 asks and build the request — no network. `ConfigError` for an application
    id outside the rule, a manifest that is no list of objects, a name outside the rule, a name twice or more than 200
    entries; the server checks the rest (labels, descriptions) again."""
    base = _client()._check_fetch_url(base_url, "register_permissions").rstrip("/")
    if not isinstance(app, str) or not _APP_ID.fullmatch(app):
        raise ConfigError("the application id must match ^[a-z][a-z0-9_]{0,31}$")
    if not isinstance(permissions, list) or len(permissions) > _MAX_PERMISSIONS:
        raise ConfigError(f"the manifest is a list of at most {_MAX_PERMISSIONS} permissions")
    seen: set[str] = set()
    for entry in permissions:
        name = entry.get("name") if isinstance(entry, dict) else None
        if not isinstance(name, str) or not _PERMISSION_NAME.fullmatch(name):
            raise ConfigError("every permission is an object whose name matches the rule of spec §3.4")
        if name in seen:
            raise ConfigError("a permission name twice")
        seen.add(name)
    return PermissionRequest("PUT", f"{base}/auth/api/apps/{app}/permissions", {"permissions": permissions})


def register_permissions(base_url: str, app: str, permissions: Any, api_key: str) -> dict[str, Any]:
    """Register the application's whole manifest with TinySesam (`PUT /auth/api/apps/{id}/permissions`, an automation
    key of the application's service account with the scope `permissions:register`). Registering grants nothing.
    Returns TinySesam's answer (`added`, `updated`, `returned`, `orphaned`); `ConfigError` for a manifest the client
    refuses, `RegistrationFailed` for any answer but 200 (`status`). 5-second deadline; the key goes in `X-Api-Key`,
    never in a log."""
    gc = _client()
    req = register_request(base_url, app, permissions)
    if not isinstance(api_key, str) or not api_key or gc._has_control(api_key):
        raise ConfigError("register_permissions: an API key is required")
    data = json.dumps(req.body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        req.url,
        data=data,
        method=req.method,
        headers={"Content-Type": "application/json", "Accept": "application/json", "X-Api-Key": api_key},
    )
    try:
        with urllib.request.urlopen(request, timeout=gc._FETCH_TIMEOUT) as answer:  # noqa: S310 — https checked above
            body = answer.read(gc._MAX_JWKS_BYTES + 1)
            status = answer.status
    except urllib.error.HTTPError as e:
        raise RegistrationFailed(f"TinySesam refused the manifest ({e.code})", e.code) from None
    except (OSError, ValueError) as e:
        raise RegistrationFailed(f"TinySesam not reachable ({type(e).__name__})") from None
    if status != 200 or len(body) > gc._MAX_JWKS_BYTES:
        raise RegistrationFailed(f"unexpected answer ({status})", status)
    try:
        out = gc._strict_json(body)
    except gc.GateError:
        raise RegistrationFailed("an answer that is no JSON", status) from None
    if not isinstance(out, dict):
        raise RegistrationFailed("an answer that is no object", status)
    return out
