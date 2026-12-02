"""The ground the tenant modules share (T-170, T-171, T-177): the shape of `config.tenants` and the key of a tenant,
wrapped by the instance key. No tenant module is imported here, so `tenants`, `_tenant_files` and `_diagnose` can
each use it without an import cycle.
"""
from __future__ import annotations

import base64
import logging
import os
from typing import Optional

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


def reencrypt_file(db: str, tenant_id: str, ring: "_keys.Keyring") -> int:
    """Rewrite every secret of a tenant's file with the active key of `ring` — the columns and the provider secrets of
    its sign-in choice (`Store.reencrypt`, B-24). Returns how many values were rewritten."""
    from .store import Store
    from .vault import Vault
    if not os.path.exists(db):
        raise ConfigError(f"No database at {db}.")
    store = Store(db)
    try:
        store.vault = Vault(ring)
        store.extract_secrets()
        return sum(store.reencrypt(tenant_id=tenant_id).values())
    finally:
        store.close()


class KeyWatch:
    """The key generation of one tenant in the hoster database (T-204, B-31), for the tenant's vault (`Vault(watch=…)`).

    Every change of a tenant's wrapped keys raises it — `rotate_tenant_key`, `tinysesam keys rotate|retire --tenant`,
    `restore_tenant`, in this process or another. The vault asks before every encryption and on a value of a key it has
    not loaded (`moved`: one number read, the keys only when it moved, T-185), and after every commit that sealed a
    value (`generation`): when it moved in between, another process may have counted the values of the old key and
    retired it before the commit, so the vault writes such values again with the new key (`repair`) while the old one
    is still in memory. A number or keys that cannot be read leave the keyring in use (a warning in the log)."""

    def __init__(self, hoster, instance: "_vault.Vault", tenant_id: str, generation: int, path: str):
        self.hoster, self.instance, self.tenant_id, self.path = hoster, instance, tenant_id, path
        self.start = int(generation)

    def generation(self) -> Optional[int]:
        try:
            return int(self.hoster.key_generation(self.tenant_id))
        except Exception as e:   # noqa: BLE001 — a closed hoster database
            logging.getLogger("tinysesam").warning("TinySesam: the key generation of the tenant %r could not be read: "
                                                   "%s", self.tenant_id, type(e).__name__)
            return None

    def moved(self, since: int) -> Optional[tuple]:
        """(generation, keyring) when the generation is no longer `since`, else None."""
        now = self.generation()
        if now is None or now == since:
            return None
        try:
            return now, ring_of(self.instance, self.tenant_id, self.hoster.wrapped_keys(self.tenant_id))
        except Exception as e:   # noqa: BLE001 — a key that does not open
            logging.getLogger("tinysesam").warning("TinySesam: the keys of the tenant %r could not be re-read: %s",
                                                   self.tenant_id, type(e).__name__)
            return None

    def repair(self, current: "_keys.Keyring", old: "_keys.Keyring") -> int:
        """Write every value of the tenant's file that names no key of `current` again with its active key, reading
        it with the keys of `old` (still in memory) — on a connection of its own, compare-and-swap per row. Returns
        how many values were written."""
        known = {k.kid for k in current.keys}
        ring = _keys.Keyring(_keys.VAULT, list(current.keys) + [k for k in old.keys if k.kid not in known], "tenant")
        return reencrypt_file(self.path, self.tenant_id, ring)


def instance_vault(db_path: str, secrets_key_file: str = "") -> "_vault.Vault":
    """The instance key as the service loads it — never created: a command that made one up would hand out a key the
    service does not use."""
    if not (os.environ.get(_keys.ENV[_keys.VAULT], "").strip() or secrets_key_file
            or os.path.exists(db_path + ".key")):
        raise ConfigError(f"No instance key: neither {_keys.ENV[_keys.VAULT]} nor secrets_key_file nor "
                          f"{db_path}.key. Call it with the same environment as the service.")
    return _vault.Vault(_keys.load_vault(db_path, secrets_key_file))
