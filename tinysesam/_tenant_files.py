"""Files of one tenant (T-177, ADR-20 point 5): the key of a tenant outside a running `Tenants`, export and restore.

`Tenants.export_tenant` / `restore_tenant` and the command line (`tinysesam tenants …`, `tinysesam keys --tenant …`)
share these functions, so a maintenance command never builds a `TinySesam` (no demo seeding, no first-admin token) and
never makes up a key: the instance key comes from where the service takes it (`TINYSESAM_SECRETS_KEY`,
`secrets_key_file`, `<db_path>.key`), the tenant's key from the hoster database, unwrapped with it.

An export is a single-tenant TinySesam backup: the database copy and, beside it, `<file>.key` — the tenant's own vault
keyring as a keyring file (mode 0600), each key noted `tenant:<id>`. It opens anywhere with `secrets_key_file` set to
that file, and `restore_tenant` takes it back — into the same tenant only.
"""
from __future__ import annotations

import base64
import os
import shutil
import sqlite3
from typing import Optional
from urllib.parse import quote

from . import keys as _keys
from . import vault as _vault
from ._hoster_store import MAIN, Refused, valid_tenant_id
from .errors import ConfigError

#: The note on every key of an export's key file: the tenant it belongs to.
NOTE = "tenant:"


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


def instance_vault(db_path: str, secrets_key_file: str = "") -> "_vault.Vault":
    """The instance key as the service loads it — never created: a command that made one up would hand out a key the
    service does not use."""
    if not (os.environ.get(_keys.ENV[_keys.VAULT], "").strip() or secrets_key_file
            or os.path.exists(db_path + ".key")):
        raise ConfigError(f"No instance key: neither {_keys.ENV[_keys.VAULT]} nor secrets_key_file nor "
                          f"{db_path}.key. Call it with the same environment as the service.")
    return _vault.Vault(_keys.load_vault(db_path, secrets_key_file))


def read_only(path: str) -> sqlite3.Connection:
    return sqlite3.connect(f"file:{quote(os.path.abspath(path))}?mode=ro", uri=True)


def hoster_rows(hoster_db: str) -> list:
    """Every tenant of a hoster database, read without writing: [(id, name, state, [hosts])]."""
    if not os.path.exists(hoster_db):
        raise ConfigError(f"No hoster database at {hoster_db}.")
    db = read_only(hoster_db)
    try:
        hosts: dict = {}
        for tenant_id, host in db.execute("SELECT tenant_id, host FROM tenant_host ORDER BY is_primary DESC, host"):
            hosts.setdefault(tenant_id, []).append(host)
        return [(t, n, s, hosts.get(t, [])) for t, n, s in db.execute("SELECT id, name, state FROM tenant ORDER BY id")]
    finally:
        db.close()


def wrapped_of(hoster_db: str, tenant_id: str) -> list:
    db = read_only(hoster_db)
    try:
        if db.execute("SELECT 1 FROM tenant WHERE id=?", (tenant_id,)).fetchone() is None:
            raise KeyError(tenant_id)
        return [r[0] for r in db.execute("SELECT wrapped FROM tenant_key WHERE tenant_id=? ORDER BY position",
                                         (tenant_id,))]
    finally:
        db.close()


def write_key_file(path: str, tenant_id: str, ring: "_keys.Keyring") -> None:
    """A new keyring file (exclusive, mode 0600) with the tenant's keys, each noted `tenant:<id>`."""
    keys = [_keys.Key(k.kid, k.material, None, NOTE + tenant_id) for k in ring.keys]
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(_keys.render(_keys.VAULT, keys))


def export(db: str, destination: str, tenant_id: str, ring: Optional["_keys.Keyring"]) -> dict:
    """Consistent copy of a tenant's database (also while it serves) plus its key file; `ring` None: `main`, whose key
    is the instance key and is never written out. Nothing is overwritten."""
    from .store import Store
    key_file = destination + ".key" if ring is not None else None
    for path in (destination, key_file):
        if path and os.path.exists(path):
            raise Refused("taken", f"{path} exists already — nothing overwritten")
    try:
        Store.secure_file(db, destination)
        if key_file and ring is not None:
            write_key_file(key_file, tenant_id, ring)
    except BaseException:
        for path in (destination, destination + "-wal", destination + "-shm", key_file):
            if path and os.path.exists(path):
                os.remove(path)
        raise
    return {"file": destination, "key_file": key_file, "bytes": os.path.getsize(destination)}


def check_backup(source: str, ring: Optional["_keys.Keyring"]) -> dict:
    """A backup worth restoring: readable, `integrity_check` ok, a schema this version knows, and every stored secret
    under a key of `ring` (None: `main`, checked against nothing here — its key is the instance key)."""
    from .store import Store
    if not os.path.exists(source):
        raise Refused("invalid", f"No backup at {source}.")
    try:
        db = read_only(source)
        try:
            whole = db.execute("PRAGMA integrity_check").fetchone()[0]
            accounts = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            schema = db.execute("PRAGMA user_version").fetchone()[0]
            kids: set = set()
            for query in Store.ciphertext_kid_queries():
                kids |= {r[0] for r in db.execute(query)}
        finally:
            db.close()
    except sqlite3.Error as e:
        raise Refused("invalid", f"{source} is not a readable TinySesam database: {e}") from None
    if whole != "ok":
        raise Refused("invalid", f"The backup is damaged (integrity_check: {whole}).")
    if schema > Store.SCHEMA_VERSION:
        raise Refused("invalid", f"The backup carries schema {schema}, this version knows {Store.SCHEMA_VERSION}.")
    if ring is not None and not kids <= set(ring.kids()):
        raise Refused("key_mismatch", f"The backup holds secrets under key(s) {', '.join(sorted(kids - set(ring.kids())))} "
                                      "the key file does not have — restore it with the key file of its export.")
    return {"accounts": int(accounts), "schema": int(schema)}


def key_file_ring(path: str, tenant_id: str) -> "_keys.Keyring":
    """The keyring of an export's key file — refused when its keys are noted for another tenant."""
    keys = _keys.read_file(_keys.VAULT, path, "key file")
    others = {k.note[len(NOTE):] for k in keys if k.note.startswith(NOTE)} - {tenant_id}
    if others:
        raise Refused("other_tenant", f"The key file {path} belongs to the tenant {sorted(others)[0]!r}, not "
                                      f"{tenant_id!r} — an export is restored into its own tenant only.")
    return _keys.Keyring(_keys.VAULT, keys, "file", path)


def replace_file(source: str, db: str) -> None:
    """The order of `tinysesam restore`: -wal/-shm away first, then the copy (mode 0600) — atomically in place."""
    from .store import Store
    between = f"{db}.restore-{os.getpid()}"
    shutil.copyfile(source, between)
    try:
        os.chmod(between, Store.FILE_PERMISSIONS)
    except OSError:
        pass   # a file system without Unix permissions — the copy itself is complete
    for rest in ("-wal", "-shm"):
        if os.path.exists(db + rest):
            os.remove(db + rest)
    os.replace(between, db)


# ---------- the command line: `tinysesam tenants …` and `tinysesam keys --tenant …` ----------
def load_config(spec: str):
    """The configuration of `--config`: a TOML file of the server (`*.toml`) or `module:attr` / `file.py:attr` as for
    `tinysesam diagnose`. Default: `TINYSESAM_CONFIG`."""
    spec = spec or os.environ.get("TINYSESAM_CONFIG", "")
    if not spec:
        raise ConfigError("--config: the configuration with [tenants] (a TOML file or module:attr), or set "
                          "TINYSESAM_CONFIG")
    if spec.endswith(".toml"):
        from ._server_config import FileError, config_from_file
        try:
            cfg = config_from_file(spec, {})
        except FileError as e:
            raise ConfigError(str(e)) from None
    else:
        from ._diagnose import _load_config
        cfg = _load_config(spec)
    if not cfg.tenants:
        raise ConfigError(f"{spec}: no [tenants] table — without tenants use --db")
    return cfg


def tenant_target(cfg, tenant_id: str) -> tuple:
    """(database path, vault keyring) of a tenant for a maintenance command — the keyring unwrapped from the hoster
    database with the instance key (`main`: the instance key itself), never created."""
    from .tenants import settings
    hoster_db, directory, _open_max = settings(cfg)
    instance = instance_vault(cfg.db_path, cfg.secrets_key_file)
    if tenant_id == MAIN:
        return cfg.db_path, instance.keyring, hoster_db
    if not valid_tenant_id(tenant_id):
        raise ConfigError(f"tenant ID {tenant_id!r}")
    try:
        wrapped = wrapped_of(hoster_db, tenant_id)
    except KeyError:
        raise ConfigError(f"No tenant {tenant_id!r} in {hoster_db}.") from None
    return os.path.join(directory, f"{tenant_id}.db"), ring_of(instance, tenant_id, wrapped), hoster_db


def run(argv: list, prog: str = "tinysesam tenants") -> int:
    import argparse
    import sys
    ap = argparse.ArgumentParser(prog=prog, description="The tenants of an instance (T-177): list them, export one "
                                 "tenant's database with its key, restore one tenant. Never prints key material.")
    sub = ap.add_subparsers(dest="action", required=True)
    for name, text in (("list", "every tenant with state and host names (read-only)"),
                       ("export", "a consistent copy of one tenant's database plus <destination>.key (its own key) — "
                                  "also while the service runs; writes nothing else"),
                       ("restore", "replace one tenant's database and key by an export — stop the service first")):
        p = sub.add_parser(name, help=text, description=text)
        p.add_argument("--config", default="", help="the configuration with [tenants]: a TOML file of the server or "
                                                    "module:attr (default: TINYSESAM_CONFIG)")
        if name != "list":
            p.add_argument("tenant", help="the tenant ID")
        if name == "export":
            p.add_argument("destination", help="path of the copy (created; <destination>.key beside it)")
        if name == "restore":
            p.add_argument("source", help="the export (its key file: <source>.key)")
            p.add_argument("--key-file", default="", help="the export's key file, if not <source>.key")
            p.add_argument("--yes", action="store_true", help="do not ask for confirmation (for scripts)")
    a = ap.parse_args(argv)
    try:
        cfg = load_config(a.config)
        from .tenants import settings
        hoster_db = settings(cfg)[0]
        if a.action == "list":
            for tenant_id, name, state, hosts in hoster_rows(hoster_db):
                print(f"{tenant_id:<32} {state:<9} {', '.join(hosts)}" + (f"  ({name})" if name else ""))
            return 0
        db, ring, hoster_db = tenant_target(cfg, a.tenant)
        if a.action == "export":
            out = export(db, a.destination, a.tenant, None if a.tenant == MAIN else ring)
            print(f"Exported the tenant {a.tenant}: {out['file']} ({out['bytes']} bytes, mode 0600)"
                  + (f", its key in {out['key_file']} (mode 0600) — keep the two apart." if out["key_file"] else
                     ". The tenant main keeps the instance key: back it up separately (it is not in the export)."))
            return 0
        new_ring = None if a.tenant == MAIN else key_file_ring(a.key_file or a.source + ".key", a.tenant)
        found = check_backup(a.source, new_ring)
        print(f"Backup: {a.source} — {found['accounts']} accounts, schema {found['schema']}, integrity_check ok")
        if not a.yes:
            print(f"This replaces the database of the tenant {a.tenant} ({db}). The service must be STOPPED.")
            if input("Continue? [y/N] ").strip().lower() not in ("j", "ja", "y", "yes"):
                print("Aborted.")
                return 1
        from ._hoster_store import HosterStore
        hoster = HosterStore(hoster_db)
        try:
            if new_ring is not None:
                instance = instance_vault(cfg.db_path, cfg.secrets_key_file)
                hoster.replace_keys(a.tenant, [wrap(instance, a.tenant, i, k.material)
                                               for i, k in enumerate(new_ring.keys)])
            replace_file(a.source, db)
            hoster.add_event("tenant.restored", a.tenant, "cli", found)
        finally:
            hoster.close()
        print(f"Restored the tenant {a.tenant}: {db} (mode 0600); the other tenants are untouched. Start the "
              "service again.")
        return 0
    except (ConfigError, Refused, KeyError, OSError) as e:
        print(str(e), file=sys.stderr)
        return 1
