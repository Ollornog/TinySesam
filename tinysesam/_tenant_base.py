"""The ground the tenant modules share (T-170, T-171, T-177): the shape of `config.tenants` and the key of a tenant,
wrapped by the instance key. No tenant module is imported here, so `tenants`, `_tenant_files` and `_diagnose` can
each use it without an import cycle.
"""
from __future__ import annotations

import base64
import logging
import os
import threading

from . import keys as _keys
from . import vault as _vault
from .errors import ConfigError

#: Default of `tenants.open_max`: how many tenant databases stay open at once. Designed for 1,000 tenants per
#: instance (ADR-20): the busiest stay open, the others open on their next request.
OPEN_MAX_DEFAULT = 64


def settings(config) -> tuple[str, str, int]:
    """(hoster database, tenant directory, open maximum) of `config.tenants` — the shape is checked by `config_check`."""
    t = dict(config.tenants or {})
    hoster_db = str(t.get("hoster_db") or "")
    directory = str(t.get("directory") or "") or os.path.join(os.path.dirname(os.path.abspath(hoster_db)), "tenants")
    return hoster_db, directory, int(t.get("open_max") or OPEN_MAX_DEFAULT)


def key_context(tenant_id: str, position: int) -> str:
    return _vault.context("tenant_key.wrapped", tenant_id, position)


def unwrap(instance: "_vault.Vault", tenant_id: str, position: int, wrapped: str) -> bytes:
    plain = instance.decrypt(wrapped, key_context(tenant_id, position))
    return base64.urlsafe_b64decode(str(plain).encode("ascii"))


def wrap(instance: "_vault.Vault", tenant_id: str, position: int, material: bytes) -> str:
    return instance.encrypt(base64.urlsafe_b64encode(material).decode("ascii"), key_context(tenant_id, position))


def ring_of(instance: "_vault.Vault", tenant_id: str, wrapped: list) -> "_keys.Keyring":
    """The vault keyring of a tenant from its wrapped keys (the active one first)."""
    if not wrapped:
        raise ConfigError(f"The tenant {tenant_id!r} has no key in the hoster database — its secrets cannot be read; "
                          "it is not given a new one.")
    materials = [unwrap(instance, tenant_id, i, w) for i, w in enumerate(wrapped)]
    return _keys.Keyring(_keys.VAULT, [_keys.Key(_keys.fingerprint(_keys.VAULT, m), m) for m in materials], "tenant")


def reloader(hoster, instance: "_vault.Vault", tenant_id: str, generation: int):
    """Re-read a tenant's keyring from the hoster database when its key generation moved since the one it was loaded
    with (T-204) — another process or the command line rotated, retired or restored its keys (`rotate_tenant_key`,
    `tinysesam keys rotate|retire --tenant`, `restore_tenant`). The tenant's vault asks it before every encryption (a
    write never uses a key that was retired elsewhere) and when it meets a value of a key it has not loaded (T-185, as
    `keys.reloader` does for the instance key). One number read per call, the keys only when it moved; None when it did
    not move or nothing can be read (a warning in the log) — the keyring in use stays."""
    lock = threading.Lock()
    seen = [int(generation)]

    def again():
        try:
            now = hoster.key_generation(tenant_id)
            with lock:
                if now == seen[0]:
                    return None
            ring = ring_of(instance, tenant_id, hoster.wrapped_keys(tenant_id))
        except Exception as e:   # noqa: BLE001 — a closed hoster database, a key that does not open
            logging.getLogger("tinysesam").warning("TinySesam: the keys of the tenant %r could not be re-read: %s",
                                                   tenant_id, type(e).__name__)
            return None
        with lock:
            seen[0] = now
        return ring

    return again


def instance_vault(db_path: str, secrets_key_file: str = "") -> "_vault.Vault":
    """The instance key as the service loads it — never created: a command that made one up would hand out a key the
    service does not use."""
    if not (os.environ.get(_keys.ENV[_keys.VAULT], "").strip() or secrets_key_file
            or os.path.exists(db_path + ".key")):
        raise ConfigError(f"No instance key: neither {_keys.ENV[_keys.VAULT]} nor secrets_key_file nor "
                          f"{db_path}.key. Call it with the same environment as the service.")
    return _vault.Vault(_keys.load_vault(db_path, secrets_key_file))
