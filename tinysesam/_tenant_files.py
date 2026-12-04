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

import contextlib
import os
import shutil
import sqlite3
import sys
from typing import Iterator, Optional
from urllib.parse import quote

from . import keys as _keys
from ._hoster_store import MAIN, Refused, valid_tenant_id
from ._tenant_base import instance_vault, reencrypt_file, ring_of, settings, wrap
from .errors import ConfigError

#: The note on every key of an export's key file: the tenant it belongs to.
NOTE = "tenant:"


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
        return [
            r[0] for r in db.execute("SELECT wrapped FROM tenant_key WHERE tenant_id=? ORDER BY position", (tenant_id,))
        ]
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
    except (sqlite3.Error, UnicodeDecodeError) as e:
        # A damaged schema page can make SQLite's own error message bytes that are no UTF-8: Python raises
        # UnicodeDecodeError instead of DatabaseError — the same "not readable", never an error out of the restore.
        raise Refused("invalid", f"{source} is not a readable TinySesam database: {type(e).__name__}") from None
    if whole != "ok":
        raise Refused("invalid", f"The backup is damaged (integrity_check: {whole}).")
    if schema > Store.SCHEMA_VERSION:
        raise Refused("invalid", f"The backup carries schema {schema}, this version knows {Store.SCHEMA_VERSION}.")
    if ring is not None and not kids <= set(ring.kids()):
        raise Refused(
            "key_mismatch",
            f"The backup holds secrets under key(s) {', '.join(sorted(kids - set(ring.kids())))} "
            "the key file does not have — restore it with the key file of its export.",
        )
    return {"accounts": int(accounts), "schema": int(schema)}


def key_file_ring(path: str, tenant_id: str) -> "_keys.Keyring":
    """The keyring of an export's key file — refused when its keys are noted for another tenant."""
    keys = _keys.read_file(_keys.VAULT, path, "key file")
    others = {k.note[len(NOTE) :] for k in keys if k.note.startswith(NOTE)} - {tenant_id}
    if others:
        raise Refused(
            "other_tenant",
            f"The key file {path} belongs to the tenant {sorted(others)[0]!r}, not "
            f"{tenant_id!r} — an export is restored into its own tenant only.",
        )
    return _keys.Keyring(_keys.VAULT, keys, "file", path)


# ---------- a new key for a tenant (T-185) ----------
def add_key(hoster, instance, tenant_id: str) -> "_keys.Keyring":
    """A new active vault key for a tenant; its keys so far stay behind it as previous ones, each wrapped again at its
    new position (the position is part of the wrapping's context). The tenant's file is not touched. Returns the new
    keyring."""
    ring = ring_of(instance, tenant_id, hoster.wrapped_keys(tenant_id))
    materials = [_keys.new_material(_keys.VAULT)] + [k.material for k in ring.keys]
    hoster.replace_keys(tenant_id, [wrap(instance, tenant_id, i, m) for i, m in enumerate(materials)])
    return ring_of(instance, tenant_id, hoster.wrapped_keys(tenant_id))


def retire_keys(hoster, instance, db: str, tenant_id: str, kids: Optional[list] = None) -> tuple:
    """Remove a tenant's previous keys (`kids`: only these) that no stored value of its file names any more. Returns
    (retired key IDs, refusals); a key a value still needs stays, with the reason in the refusals."""
    from .store import Store

    ring = ring_of(instance, tenant_id, hoster.wrapped_keys(tenant_id))
    counts: dict = {}
    conn = read_only(db)
    try:
        for query in Store.ciphertext_count_queries():
            for kid, n in conn.execute(query):
                counts[kid] = counts.get(kid, 0) + int(n)
        old = sum(conn.execute(q).fetchone()[0] for q in Store.old_format_queries())
    finally:
        conn.close()
    keep, retired, refusals = [], [], []
    for k in ring.previous:
        if kids and k.kid not in kids:
            keep.append(k)
        elif counts.get(k.kid) or old:
            keep.append(k)
            refusals.append(
                f"{k.kid}: {counts.get(k.kid) or old} stored value(s) still need it — "
                f"`tinysesam keys reencrypt --tenant {tenant_id}`"
            )
        else:
            retired.append(k.kid)
    if retired:
        materials = [ring.active.material] + [k.material for k in keep]
        hoster.replace_keys(tenant_id, [wrap(instance, tenant_id, i, m) for i, m in enumerate(materials)])
    return retired, refusals


def rotate(hoster, instance, db: str, tenant_id: str, actor: str) -> dict:
    """The whole rotation of a tenant's key in one step (`Tenants.rotate_tenant_key`, the tenant not open anywhere): a
    new key, every secret of its file rewritten with it, the previous keys retired. Returns `{"kid", "reencrypted",
    "retired", "kept"}` — `kept`: a previous key a value still needs, with the reason (none, unless a value lies where
    `reencrypt` does not look; it stays until `keys retire`)."""
    from .store import Store

    ring = add_key(hoster, instance, tenant_id)
    done = reencrypt_file(db, tenant_id, ring)
    retired, kept = retire_keys(hoster, instance, db, tenant_id)
    store = Store(db)
    try:
        store.audit_log(
            "key_rotated",
            None,
            None,
            f"purpose=vault kid={ring.active.kid} tenant={tenant_id} "
            f"retired={','.join(retired) or '-'} source={actor or 'library'}",
        )
    finally:
        store.close()
    return {"kid": ring.active.kid, "reencrypted": done, "retired": retired, "kept": kept}


def key_step(a, store) -> dict:
    """`tinysesam keys rotate|retire --purpose vault --tenant <id>` (T-185): the tenant's own key, wrapped in the hoster
    database — the command line prints the outcome. Rotate adds the new key (the old one stays previous): `{"kid",
    "previous"}`; retire removes the previous keys (`--kid`: only these) nothing needs: `{"unknown", "previous",
    "retired", "refusals"}`. The same steps as for the instance key, with a restart and `keys reencrypt --tenant` in
    between; each is an audit line in the tenant's file, a rotation also an event of the hoster database. Refused as
    `in_use` while another process restores, rotates or deletes the tenant (T-244)."""
    from ._hoster_store import HosterStore

    cfg = load_config(a.config)
    instance = instance_vault(cfg.db_path, cfg.secrets_key_file)
    hoster = HosterStore(settings(cfg)[0])
    try:
        # T-244: never beside a restore, rotation or deletion of the tenant in another process.
        with tenant_lock(a.db, a.tenant, hoster):
            return _key_step(a, store, hoster, instance)
    finally:
        hoster.close()


def _key_step(a, store, hoster, instance) -> dict:
    """`key_step` under the tenant's lock."""
    if a.action == "rotate":
        ring = add_key(hoster, instance, a.tenant)
        store.audit_log("key_rotated", None, None, f"purpose=vault kid={ring.active.kid} tenant={a.tenant} source=cli")
        hoster.add_event("tenant.key_rotated", a.tenant, "cli", {"kid": ring.active.kid})
        return {"kid": ring.active.kid, "previous": ring.previous[0].kid}
    ring = ring_of(instance, a.tenant, hoster.wrapped_keys(a.tenant))
    unknown = sorted(set(a.kid) - {k.kid for k in ring.previous})
    if unknown or not ring.previous:
        return {"unknown": unknown, "previous": bool(ring.previous), "retired": [], "refusals": []}
    retired, refusals = retire_keys(hoster, instance, a.db, a.tenant, a.kid)
    for kid in retired:
        store.audit_log("key_retired", None, None, f"purpose=vault kid={kid} tenant={a.tenant} source=cli")
    return {"unknown": [], "previous": True, "retired": retired, "refusals": refusals}


#: The suffixes of a restore in progress beside a tenant's file (T-240): the copy waiting for its rename and the marker
#: that names the keys before and after.
RESTORE_COPY = ".restore-new"
RESTORE_MARK = ".restore-mark"
#: The lock of a tenant's file and keys across processes (T-242, T-244): `<db>.lock`, kept beside the file.
RESTORE_LOCK = ".lock"


@contextlib.contextmanager
def tenant_lock(db: str, tenant_id: str, hoster=None) -> Iterator[None]:
    """Hold every change of one tenant's file and keys exclusive across processes — a restore (T-242: the library's
    `restore_tenant`, the hoster API, the command line and the start's `recover`), a key rotation and a retirement of
    keys (T-244: `rotate_tenant_key`, the hoster API's `key/rotate`, `tinysesam keys rotate|retire --tenant`) and the
    deletion of the tenant. Two of them used to interleave: two restores shared the copy and the marker, and a rotation
    beside a restore wrote its keys over the restore's — either way the tenant was left with keys its file was not
    written with. A second one is refused as `in_use` at once. `hoster`: the tenant (not `main`) must still be in the
    hoster database once the lock is held (`KeyError` otherwise) — a deletion in another process may have ended just
    before.
    The lock is the operating system's on an open file (`flock`, `msvcrt.locking`): a process that dies releases it,
    the empty file stays."""
    fd = os.open(db + RESTORE_LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            if sys.platform == "win32":  # the platform test type checkers understand (B: mypy on Linux)
                import msvcrt

                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Refused(
                "in_use",
                f"another restore, key change or deletion of the tenant {tenant_id!r} is running — ask again when it "
                "ended",
            ) from None
        if hoster is not None and tenant_id != MAIN and hoster.tenant(tenant_id) is None:  # `main` is never deleted
            raise KeyError(tenant_id)
        yield
    finally:
        os.close(fd)  # closing the file releases the lock


def _crash_point(step: str) -> None:
    """A place where a restore may stop (T-240): tests raise here to prove every stop leaves a tenant that opens."""


def _write_atomic(path: str, text: str) -> None:
    between = path + ".tmp"
    fd = os.open(between, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(between, path)


def _set_keys(hoster, instance, tenant_id: str, keys: list) -> None:
    hoster.replace_keys(tenant_id, [wrap(instance, tenant_id, i, k.material) for i, k in enumerate(keys)])


def restore_steps(hoster, instance, source: str, db: str, tenant_id: str, ring) -> None:
    """Replace a tenant's file and keys so that a stop at any point leaves the old or the new state, both readable
    (T-240) — the library, the hoster API and the command line share it. `ring` is the export's keyring (None: `main`,
    whose key is the instance key, only the file changes).

    1. the backup is copied beside the file (`<db>.restore-new`, flushed);
    2. a marker (`<db>.restore-mark`) names the key IDs before and after;
    3. the tenant gets both keyrings in one transaction — the export's first (it writes), the old ones behind: the old
       file and the new one both read;
    4. the copy takes the file's place in one rename;
    5. the old key IDs leave (one transaction) and the marker goes.
    `recover` finishes a restore a stop left behind: before the rename back to the old keys, after it on to the new."""
    import json

    copy, mark = db + RESTORE_COPY, db + RESTORE_MARK
    from .store import Store

    shutil.copyfile(source, copy)
    try:
        os.chmod(copy, Store.FILE_PERMISSIONS)
    except OSError:
        pass  # a file system without Unix permissions — the copy itself is complete
    with open(copy, "rb") as fh:
        os.fsync(fh.fileno())
    _crash_point("copied")
    if ring is None:
        _swap(copy, db)
        return
    old = ring_of(instance, tenant_id, hoster.wrapped_keys(tenant_id))
    _write_atomic(mark, json.dumps({"old": old.kids(), "new": ring.kids()}))
    _crash_point("marked")
    new_kids = set(ring.kids())
    _set_keys(hoster, instance, tenant_id, list(ring.keys) + [k for k in old.keys if k.kid not in new_kids])
    _crash_point("both keys")
    _swap(copy, db)
    _crash_point("swapped")
    _set_keys(hoster, instance, tenant_id, list(ring.keys))
    _crash_point("new keys")
    os.remove(mark)


def _swap(copy: str, db: str) -> None:
    """The copy in the file's place: -wal/-shm of the old file away first, then one rename."""
    for rest in ("-wal", "-shm"):
        if os.path.exists(db + rest):
            os.remove(db + rest)
    os.replace(copy, db)


def recover(hoster, instance, db: str, tenant_id: str) -> Optional[str]:
    """Finish a restore a stop left behind (T-240), at start: with the copy still there the rename never happened —
    the copy goes and the tenant keeps its old keys; without it the new file is in place — the old keys go. A copy
    without a marker (a stop right after copying) goes too. Returns what it did, or None."""
    import json

    copy, mark = db + RESTORE_COPY, db + RESTORE_MARK
    if not os.path.exists(mark):
        if os.path.exists(copy):
            os.remove(copy)
            return "removed an unfinished copy"
        return None
    with open(mark, encoding="utf-8") as fh:
        kids = json.load(fh)
    current = ring_of(instance, tenant_id, hoster.wrapped_keys(tenant_id))
    if os.path.exists(copy):
        keep, done = set(kids["old"]), "back to the state before the restore"
        os.remove(copy)
    else:
        keep, done = set(kids["new"]), "finished the restore"
    kept = [k for k in current.keys if k.kid in keep]
    if kept and len(kept) != len(current.keys):
        _set_keys(hoster, instance, tenant_id, kept)
    os.remove(mark)
    return done


def replace_file(source: str, db: str) -> None:
    """The order of `tinysesam restore`: -wal/-shm away first, then the copy (mode 0600) — atomically in place."""
    from .store import Store

    between = f"{db}.restore-{os.getpid()}"
    shutil.copyfile(source, between)
    try:
        os.chmod(between, Store.FILE_PERMISSIONS)
    except OSError:
        pass  # a file system without Unix permissions — the copy itself is complete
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
        raise ConfigError(
            "--config: the configuration with [tenants] (a TOML file or module:attr), or set TINYSESAM_CONFIG"
        )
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


def run(argv: list, prog: str = "tinysesam tenants", passwd=None) -> int:
    """`tinysesam tenants …`; `passwd` is the command line's `passwd` (`admin` sets the password with it — passed in,
    so that this module does not import the command line)."""
    import argparse
    import sys

    ap = argparse.ArgumentParser(
        prog=prog,
        description="The tenants of an instance (T-177): list them, export one "
        "tenant's database with its key, restore one tenant. Never prints key material.",
    )
    sub = ap.add_subparsers(dest="action", required=True)
    for name, text in (
        ("list", "every tenant with state and host names (read-only)"),
        (
            "export",
            "a consistent copy of one tenant's database plus <destination>.key (its own key) — "
            "also while the service runs; writes nothing else",
        ),
        ("restore", "replace one tenant's database and key by an export — stop the service first"),
        (
            "admin",
            "a hoster administrator (T-173): an owner account of the tenant hoster — created if "
            "missing — and its password (the hoster panel's first sign-in)",
        ),
    ):
        p = sub.add_parser(name, help=text, description=text)
        p.add_argument(
            "--config",
            default="",
            help="the configuration with [tenants]: a TOML file of the server or "
            "module:attr (default: TINYSESAM_CONFIG)",
        )
        if name == "admin":
            p.add_argument("username", help="the hoster administrator's username")
            p.add_argument("--stdin", action="store_true", help="read the password from standard input")
        elif name != "list":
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
        hoster_db = settings(cfg)[0]
        if a.action == "list":
            for tenant_id, name, state, hosts in hoster_rows(hoster_db):
                print(f"{tenant_id:<32} {state:<9} {', '.join(hosts)}" + (f"  ({name})" if name else ""))
            return 0
        if a.action == "admin":
            db = hoster_admin(cfg, a.username)
            print(f"'{a.username}' is a hoster administrator (owner of the tenant hoster).", file=sys.stderr)
            if passwd is None:
                raise ConfigError(
                    "tenants admin: the password is set through the command line (tinysesam tenants admin …)"
                )
            return passwd([a.username, "--db", db] + (["--stdin"] if a.stdin else []))
        db, ring, hoster_db = tenant_target(cfg, a.tenant)
        if a.action == "export":
            out = export(db, a.destination, a.tenant, None if a.tenant == MAIN else ring)
            print(
                f"Exported the tenant {a.tenant}: {out['file']} ({out['bytes']} bytes, mode 0600)"
                + (
                    f", its key in {out['key_file']} (mode 0600) — keep the two apart."
                    if out["key_file"]
                    else ". The tenant main keeps the instance key: back it up separately (it is not in the export)."
                )
            )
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
            instance = instance_vault(cfg.db_path, cfg.secrets_key_file)
            with tenant_lock(db, a.tenant, hoster):  # never beside another change of the tenant (T-242, T-244)
                recover(hoster, instance, db, a.tenant)  # a restore a stop left behind first (T-240)
                restore_steps(hoster, instance, a.source, db, a.tenant, new_ring)
            hoster.add_event("tenant.restored", a.tenant, "cli", found)
        finally:
            hoster.close()
        print(
            f"Restored the tenant {a.tenant}: {db} (mode 0600); the other tenants are untouched. Start the "
            "service again."
        )
        return 0
    except KeyError as e:  # deleted by another process while this one waited (T-244)
        print(f"No tenant {e.args[0]!r} any more — deleted meanwhile.", file=sys.stderr)
        return 1
    except (ConfigError, Refused, OSError) as e:
        print(str(e), file=sys.stderr)
        return 1


def hoster_admin(cfg, username: str) -> str:
    """`tinysesam tenants admin` (T-173): make `username` an owner of the tenant `hoster` — created as an account of a
    person when missing; `run` then sets its password with the rules of `tinysesam passwd`. The way to the first hoster
    administrator on the server, where nobody registers into the tenant `hoster`. Needs `hoster_host`. Returns the
    database of the tenant `hoster`."""
    from ._hoster_store import HOSTER
    from .store import Store, name_invalid

    db, _ring, _hoster_db = tenant_target(cfg, HOSTER)
    if not os.path.exists(db):
        raise ConfigError(
            f"No database of the tenant hoster at {db} — set tenants.hoster_host and start the service once."
        )
    if not username or len(username) > 150 or name_invalid(username) or username != username.strip():
        raise ConfigError(f"username {username!r}: at most 150 characters, no control characters or outer spaces")
    store = Store(db)
    try:
        user = store.get_user_by_name(username)
        if user is not None and (user["is_service"] or user["disabled"]):
            raise ConfigError(f"{username!r} is a service account or locked — a hoster administrator signs in")
        if user is None:
            uid = store.create_user(username, is_admin=True)
            store.audit_log("user_created", username, None, "source=cli tenant=hoster")
        else:
            uid = user["id"]
        store.set_owner(uid, True)
        store.audit_log("owner_grant", username, None, "source=cli tenant=hoster")
    finally:
        store.close()
    return db
