"""The hoster database (T-170, ADR-20): the tenants of an instance, their host names, state, quotas and allowed sign-in
methods — a small SQLite file of its own, apart from every tenant's database.

It exists only with tenants switched on (`TinySesamConfig.tenants`): a single-tenant installation never creates or
opens it. It holds no account, no secret of a tenant and no audit row — whoever reads it learns which tenants exist and
under which names, nothing about their users. Its schema has a stamp of its own (`HOSTER_SCHEMA_VERSION`, in
`PRAGMA user_version`) and an application ID that tells it apart from a tenant database, so that one is never opened
as the other.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import threading
from typing import Optional

from . import security as _security
from .errors import ConfigError
from .store import now as _now

#: State of the hoster schema (`PRAGMA user_version`). Raised by one with every change after the first release that
#: carries it, together with one migration step.
#:
#: 1 — the start (T-170, T-171, T-172): `tenant`, `tenant_host`, `tenant_key` and `tenant_event`.
#: 2 — `tenant.key_generation` (T-204): raised with every change of a tenant's wrapped keys, so that another process
#:     serving the tenant re-reads them before it encrypts. Step from 1: the column with 0.
#: 3 — `tenant.own_providers` (T-239): the hoster lets the tenant's administrators set their own OIDC provider or LDAP
#:     directory (under the outbound guard). Step from 2: the column with 0 — nobody may until the hoster says so.
HOSTER_SCHEMA_VERSION = 3

#: `PRAGMA application_id` of a hoster database ("TSHo"): a tenant database carries 0, so a path mix-up in the
#: configuration (the hoster database pointed at a tenant file or the other way round) stops the start.
APPLICATION_ID = 0x5453486F

#: The tenant whose database is the installation's own `db_path` (the database of the single-tenant mode, kept as it is
#: when tenants are switched on) and the tenant of the hoster administrators (T-173). Neither can be deleted (T-172).
MAIN = "main"
HOSTER = "hoster"
RESERVED = (MAIN, HOSTER)

#: The lifecycle stages of a tenant (ADR-20 point 5); what each one does at a request is T-177.
STATES = ("active", "locked", "archived")

#: The quotas a hoster sets per tenant (T-172) with their allowed range: `max_accounts` — accounts of people (service
#: accounts do not count) the tenant may hold; reached, creating one more is refused on every path.
QUOTAS = {"max_accounts": (1, 1_000_000)}

#: The sign-in methods a hoster allows a tenant (T-174, ADR-20 point 7) and a tenant chooses from: passkeys,
#: password, TOTP as the second factor after a password (chosen: required), the tenant's own OIDC provider, the
#: tenant's own LDAP directory, self-registration. SAML stays per instance.
SIGN_IN_METHODS = ("passkey", "password", "totp", "oidc", "ldap", "signup", "trusted_browser")

#: The longest display name of a tenant.
NAME_MAX = 100

#: How many events the hoster database keeps (T-172): the newest ones; an application that follows the feed reads it
#: more often than this many changes happen.
EVENTS_KEPT = 10_000

#: A tenant ID: lower-case letters, digits and inner hyphens, at most 32 characters. It is also the name of the
#: tenant's file, so it can carry no path, dot or separator.
TENANT_ID = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?")

#: One label of a host name (ASCII, an IDN as its `xn--` form).
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenant (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'locked', 'archived')),
    quotas TEXT NOT NULL DEFAULT '{}',
    sign_in_methods TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL,
    changed_at INTEGER NOT NULL,
    key_generation INTEGER NOT NULL DEFAULT 0,
    own_providers INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tenant_host (
    host TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    is_primary INTEGER NOT NULL DEFAULT 0 CHECK (is_primary IN (0, 1))
);
CREATE TABLE IF NOT EXISTS tenant_key (
    tenant_id TEXT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    position INTEGER NOT NULL DEFAULT 0,
    wrapped TEXT NOT NULL,
    PRIMARY KEY (tenant_id, position)
);
CREATE TABLE IF NOT EXISTS tenant_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    event TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    data TEXT NOT NULL DEFAULT '{}'
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_tenant_host_primary ON tenant_host(tenant_id) WHERE is_primary = 1;
CREATE INDEX IF NOT EXISTS ix_tenant_host_tenant ON tenant_host(tenant_id);
"""


class Refused(ValueError):
    """A change of the tenant list that is refused (T-172): a `ValueError` with a code the hoster API answers with —
    `invalid`, `taken`, `reserved`, `not_archived`, `confirm`, `in_use`."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def valid_tenant_id(value) -> bool:
    return isinstance(value, str) and TENANT_ID.fullmatch(value) is not None


def host_forms(hosts) -> list:
    """The stored forms of a list of host names — `ValueError` unless it is a non-empty list of distinct host names."""
    if isinstance(hosts, str) or not isinstance(hosts, (list, tuple)):
        raise Refused("invalid", f"host names {hosts!r}: a list of host names")
    forms = [host_form(h) for h in hosts]
    if not forms or "" in forms or len(set(forms)) != len(forms):
        raise Refused(
            "invalid", f"host names {hosts!r}: at least one, each a host name without scheme or port, no repeats"
        )
    return forms


def checked_name(name) -> str:
    """A tenant's display name: text up to `NAME_MAX` characters without control characters."""
    if not isinstance(name, str) or len(name) > NAME_MAX or any(ord(c) < 32 or 127 <= ord(c) < 160 for c in name):
        raise Refused("invalid", f"name: text of at most {NAME_MAX} characters without control characters")
    return name.strip()


def checked_quotas(quotas) -> dict:
    """The quotas of a tenant: a dict of known keys (`QUOTAS`) with whole numbers in their range; `{}` = none."""
    if quotas is None:
        return {}
    if not isinstance(quotas, dict):
        raise Refused("invalid", "quotas: an object of " + ", ".join(QUOTAS))
    out = {}
    for key, value in quotas.items():
        if key not in QUOTAS:
            raise Refused("invalid", f"quotas: unknown key {str(key)[:40]!r} — known are " + ", ".join(QUOTAS))
        low, high = QUOTAS[key]
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise Refused("invalid", f"quotas.{key}: a whole number from {low} to {high}")
        out[key] = value
    return out


def checked_sign_in_methods(methods) -> list:
    """A list of sign-in methods (`SIGN_IN_METHODS`), sorted and without repeats; `[]` is a valid list."""
    if isinstance(methods, str) or not isinstance(methods, (list, tuple)):
        raise Refused("invalid", "sign-in methods: a list of " + ", ".join(SIGN_IN_METHODS))
    unknown = [str(m)[:40] for m in methods if m not in SIGN_IN_METHODS]
    if unknown:
        raise Refused("invalid", f"sign-in methods: unknown {unknown[0]!r} — known are " + ", ".join(SIGN_IN_METHODS))
    return sorted(set(methods), key=SIGN_IN_METHODS.index)


def host_form(value) -> str:
    """A host name as the hoster database keeps it — lower case, ASCII, no port, no trailing dot — or "" when it is
    not one. An IP address is not a tenant host (a passkey needs a name, ADR-20 point 1)."""
    if not isinstance(value, str):
        return ""
    h = value.strip().lower().rstrip(".")
    if not h or len(h) > 253 or not h.isascii() or "." not in h and h != "localhost":
        return ""
    labels = h.split(".")
    if not all(_LABEL.fullmatch(label) for label in labels) or labels[-1].isdigit():
        return ""
    return h


class HosterStore:
    """The hoster database: one connection, a lock, the two tables. Thread-safe like `Store`."""

    FILE_PERMISSIONS = 0o600

    def __init__(self, path: str):
        if not path or path == ":memory:":
            raise ConfigError("tenants.hoster_db: a file path — the hoster database must outlive the process")
        new = not os.path.exists(path)
        if new:
            # Created with narrow permissions before SQLite writes into it (as `Store` does).
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, self.FILE_PERMISSIONS))
        self.path = path
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=10)
        self.db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        try:
            self._open_schema(new)
        except BaseException:
            self.db.close()
            raise

    def _open_schema(self, new: bool) -> None:
        app_id = int(self.db.execute("PRAGMA application_id").fetchone()[0] or 0)
        version = int(self.db.execute("PRAGMA user_version").fetchone()[0] or 0)
        tables = {r[0] for r in self.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if app_id != APPLICATION_ID and (tables or version):
            raise ConfigError(
                f"tenants.hoster_db={self.path!r} is not a hoster database (a tenant database or another "
                "program's file?) — point it at a file of its own; nothing was written."
            )
        if version > HOSTER_SCHEMA_VERSION:
            raise ConfigError(
                f"The hoster database {self.path!r} carries schema {version}; this TinySesam version "
                f"knows {HOSTER_SCHEMA_VERSION}. It was written by a newer version — update TinySesam."
            )
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA secure_delete=ON")
        with self._lock:
            if version in (1, 2):
                # The steps from 1 (T-204: the key generation of every tenant starts at 0) and from 2 (T-239: no
                # tenant sets its own provider until the hoster lets it). In the same transaction as the stamp — an
                # interrupted start leaves the old schema, and the next one takes the steps; a second process starting
                # at the same time finds the stamp moved inside its own write transaction.
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    found = int(self.db.execute("PRAGMA user_version").fetchone()[0] or 0)
                    if found == 1:
                        self.db.execute("ALTER TABLE tenant ADD COLUMN key_generation INTEGER NOT NULL DEFAULT 0")
                    if found in (1, 2):
                        self.db.execute("ALTER TABLE tenant ADD COLUMN own_providers INTEGER NOT NULL DEFAULT 0")
                        self.db.execute(f"PRAGMA user_version={HOSTER_SCHEMA_VERSION}")
                    self.db.commit()
                except BaseException:
                    self.db.rollback()
                    raise
            self.db.executescript(SCHEMA)
            self.db.execute(f"PRAGMA application_id={APPLICATION_ID}")
            self.db.execute(f"PRAGMA user_version={HOSTER_SCHEMA_VERSION}")
            self.db.commit()

    def close(self) -> None:
        with self._lock:
            self.db.close()

    def _one(self, sql, args=()):
        with self._lock:
            return self.db.execute(sql, args).fetchone()

    def _all(self, sql, args=()):
        with self._lock:
            return self.db.execute(sql, args).fetchall()

    # ---------- reading ----------
    def lookup_host(self, host: str) -> Optional[tuple]:
        """(tenant ID, state) of a host name — exact match on the stored form, None for an unknown host; one read, what
        a request needs before it opens anything (T-177)."""
        r = self._one(
            "SELECT h.tenant_id, t.state FROM tenant_host h JOIN tenant t ON t.id = h.tenant_id WHERE h.host=?", (host,)
        )
        return (r["tenant_id"], r["state"]) if r else None

    def states(self) -> dict:
        """{tenant ID: state} of every tenant."""
        return {r["id"]: r["state"] for r in self._all("SELECT id, state FROM tenant")}

    def tenant(self, tenant_id: str) -> Optional[dict]:
        r = self._one("SELECT * FROM tenant WHERE id=?", (tenant_id,))
        if r is None:
            return None
        d = dict(r)
        d["quotas"] = json.loads(d["quotas"] or "{}")
        d["sign_in_methods"] = json.loads(d["sign_in_methods"] or "[]")
        d["own_providers"] = bool(d.get("own_providers"))
        d["hosts"] = self.hosts(tenant_id)
        return d

    def hosts(self, tenant_id: str) -> list:
        """The host names of a tenant, the primary one first."""
        return [
            r["host"]
            for r in self._all(
                "SELECT host FROM tenant_host WHERE tenant_id=? ORDER BY is_primary DESC, host", (tenant_id,)
            )
        ]

    def tenant_ids(self) -> list:
        return [r["id"] for r in self._all("SELECT id FROM tenant ORDER BY id")]

    def without_alias(self) -> list:
        """The IDs of the tenants in service (not archived) with no host name besides their primary one (T-203) —
        one read."""
        return [
            r["id"]
            for r in self._all(
                "SELECT t.id FROM tenant t WHERE t.state <> 'archived' AND "
                "(SELECT COUNT(*) FROM tenant_host h WHERE h.tenant_id = t.id) < 2 ORDER BY t.id"
            )
        ]

    def key_generation(self, tenant_id: str) -> int:
        """The generation of a tenant's wrapped keys (T-204): one number, raised by every `replace_keys` — what a
        process reads before it encrypts for the tenant, to learn whether another one rotated or retired a key."""
        r = self._one("SELECT key_generation FROM tenant WHERE id=?", (tenant_id,))
        return int(r[0]) if r else 0

    # ---------- writing (internal until the hoster methods of T-172) ----------
    def add_tenant(
        self, tenant_id: str, hosts: list, name: str = "", wrapped_keys: tuple = (), quotas: Optional[dict] = None
    ) -> None:
        """Register a tenant with its host names (the first is the primary one) and its wrapped vault keys (T-171), in
        one transaction. Raises `ValueError` for a bad ID or host and for a host or ID that is taken."""
        if not valid_tenant_id(tenant_id):
            raise Refused(
                "invalid", f"tenant ID {tenant_id!r}: lower-case letters, digits and inner hyphens, at most 32"
            )
        forms = host_forms(hosts)
        name, quotas = checked_name(name or ""), checked_quotas(quotas)
        t = _now()
        with self._lock:
            try:
                self.db.execute(
                    "INSERT INTO tenant(id, name, quotas, created_at, changed_at) VALUES (?,?,?,?,?)",
                    (tenant_id, name, json.dumps(quotas, sort_keys=True), t, t),
                )
                self.db.executemany(
                    "INSERT INTO tenant_host(host, tenant_id, is_primary) VALUES (?,?,?)",
                    [(h, tenant_id, 1 if i == 0 else 0) for i, h in enumerate(forms)],
                )
                self.db.executemany(
                    "INSERT INTO tenant_key(tenant_id, position, wrapped) VALUES (?,?,?)",
                    [(tenant_id, i, w) for i, w in enumerate(wrapped_keys)],
                )
                self.db.commit()
            except sqlite3.IntegrityError as e:
                self.db.rollback()
                raise Refused("taken", f"tenant {tenant_id!r} or one of its host names {forms!r} is taken") from e
            except BaseException:
                self.db.rollback()
                raise

    def set_primary_host(self, tenant_id: str, host: str) -> None:
        """Make `host` the primary host of a tenant in place of the one before (which goes). Raises `ValueError` when
        the host belongs to another tenant."""
        form = host_form(host)
        if not form:
            raise ValueError(f"host name {host!r}")
        with self._lock:
            try:
                owner = self.db.execute("SELECT tenant_id FROM tenant_host WHERE host=?", (form,)).fetchone()
                if owner is not None and owner[0] != tenant_id:
                    raise ValueError(f"host name {form!r} belongs to tenant {owner[0]!r}")
                self.db.execute("DELETE FROM tenant_host WHERE tenant_id=? AND is_primary=1", (tenant_id,))
                self.db.execute("DELETE FROM tenant_host WHERE host=?", (form,))
                self.db.execute(
                    "INSERT INTO tenant_host(host, tenant_id, is_primary) VALUES (?,?,1)", (form, tenant_id)
                )
                self.db.execute("UPDATE tenant SET changed_at=? WHERE id=?", (_now(), tenant_id))
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

    def set_hosts(self, tenant_id: str, hosts: list) -> list:
        """Replace the host names of a tenant (the first is the primary one) in one transaction; returns the stored
        forms. Raises `ValueError` for a bad host and for one that belongs to another tenant."""
        forms = host_forms(hosts)
        with self._lock:
            try:
                taken = [
                    r[0]
                    for r in self.db.execute(
                        f"SELECT host FROM tenant_host WHERE tenant_id<>? AND host IN ({','.join('?' * len(forms))})",
                        (tenant_id, *forms),
                    )
                ]
                if taken:
                    raise Refused("taken", f"host name {taken[0]!r} belongs to another tenant")
                self.db.execute("DELETE FROM tenant_host WHERE tenant_id=?", (tenant_id,))
                self.db.executemany(
                    "INSERT INTO tenant_host(host, tenant_id, is_primary) VALUES (?,?,?)",
                    [(h, tenant_id, 1 if i == 0 else 0) for i, h in enumerate(forms)],
                )
                self.db.execute("UPDATE tenant SET changed_at=? WHERE id=?", (_now(), tenant_id))
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise
        return forms

    def update_tenant(self, tenant_id: str, **columns) -> None:
        """Set `name`, `state`, `quotas`, `sign_in_methods` or `own_providers` of a tenant (already checked by the
        caller)."""
        if not columns or not set(columns) <= {"name", "state", "quotas", "sign_in_methods", "own_providers"}:
            raise ValueError(f"columns {sorted(columns)}")
        values = {
            k: json.dumps(v, sort_keys=True)
            if k in ("quotas", "sign_in_methods")
            else int(v)
            if k == "own_providers"
            else v
            for k, v in columns.items()
        }
        sets = ", ".join(f"{k}=?" for k in values)
        with self._lock:
            try:
                self.db.execute(
                    f"UPDATE tenant SET {sets}, changed_at=? WHERE id=?", (*values.values(), _now(), tenant_id)
                )
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

    def quotas(self, tenant_id: str) -> dict:
        r = self._one("SELECT quotas FROM tenant WHERE id=?", (tenant_id,))
        return json.loads(r["quotas"] or "{}") if r else {}

    # ---------- events (T-172) ----------
    def add_event(self, event: str, tenant_id: str, actor: str = "", data: Optional[dict] = None) -> int:
        """Record a change of the tenant list; the oldest events beyond `EVENTS_KEPT` go."""
        with self._lock:
            try:
                cur = self.db.execute(
                    "INSERT INTO tenant_event(at, event, tenant_id, actor, data) VALUES (?,?,?,?,?)",
                    (_now(), event, tenant_id, str(actor or "")[:200], json.dumps(data or {}, sort_keys=True)),
                )
                eid = int(cur.lastrowid or 0)
                self.db.execute("DELETE FROM tenant_event WHERE id<=?", (eid - EVENTS_KEPT,))
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise
        return eid

    def events(self, after: int = 0, limit: int = 100) -> list:
        """Events with an ID above `after`, oldest first, at most `limit`."""
        rows = self._all(
            "SELECT id, at, event, tenant_id, actor, data FROM tenant_event WHERE id>? ORDER BY id LIMIT ?",
            (int(after), int(limit)),
        )
        return [
            {**{k: r[k] for k in ("id", "at", "event", "tenant_id", "actor")}, "data": json.loads(r["data"])}
            for r in rows
        ]

    def replace_keys(self, tenant_id: str, wrapped: list) -> None:
        """Replace every wrapped key of a tenant in one transaction (a restore brings the key of its export, T-177) and
        raise its key generation with them (T-204)."""
        with self._lock:
            try:
                self.db.execute("DELETE FROM tenant_key WHERE tenant_id=?", (tenant_id,))
                self.db.executemany(
                    "INSERT INTO tenant_key(tenant_id, position, wrapped) VALUES (?,?,?)",
                    [(tenant_id, i, w) for i, w in enumerate(wrapped)],
                )
                self.db.execute("UPDATE tenant SET key_generation = key_generation + 1 WHERE id=?", (tenant_id,))
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

    def wrapped_keys(self, tenant_id: str) -> list:
        """The wrapped vault keys of a tenant, the active one first (T-171)."""
        return [
            r["wrapped"]
            for r in self._all("SELECT wrapped FROM tenant_key WHERE tenant_id=? ORDER BY position", (tenant_id,))
        ]

    def all_wrapped_keys(self) -> list:
        """(tenant ID, position, wrapped key) of every tenant — for the check and the rewrap at start."""
        return [
            tuple(r)
            for r in self._all("SELECT tenant_id, position, wrapped FROM tenant_key ORDER BY tenant_id, position")
        ]

    def rewrap(self, rows: list) -> None:
        """Replace wrapped keys: [(tenant ID, position, wrapped)] in one transaction."""
        with self._lock:
            try:
                self.db.executemany(
                    "UPDATE tenant_key SET wrapped=? WHERE tenant_id=? AND position=?", [(w, t, p) for t, p, w in rows]
                )
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

    def remove_tenant(self, tenant_id: str) -> bool:
        """Remove a tenant's rows — its host names and its wrapped keys go with it (overwritten, `secure_delete`)."""
        with self._lock:
            try:
                n = self.db.execute("DELETE FROM tenant WHERE id=?", (tenant_id,)).rowcount
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise
        return n > 0

    def write_probe(self) -> None:
        """A real write — the health check of the server in tenant mode (like `Store.write_probe`)."""
        with self._lock:
            try:
                self.db.execute(f"PRAGMA user_version={HOSTER_SCHEMA_VERSION}")
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise


def other_tenants(path: str) -> Optional[list]:
    """The customer tenants in the hoster database at `path` — every tenant but the reserved `main` and `hoster`
    (T-173: the hoster's own accounts are no customer's) —, read without writing anything; None when the file is
    missing. For the start of a single-tenant installation that was once switched to tenants (T-170)."""
    if not os.path.exists(path):
        return None
    from urllib.parse import quote

    db = sqlite3.connect(f"file:{quote(os.path.abspath(path))}?mode=ro", uri=True)
    try:
        return [r[0] for r in db.execute("SELECT id FROM tenant WHERE id NOT IN (?, ?) ORDER BY id", RESERVED)]
    except sqlite3.Error:
        return None
    finally:
        db.close()


def refuse_switch_off(marker: str, db_path: str) -> None:
    """Called by `TinySesam` when a database without tenants carries the marker of a hoster database: customer tenants
    there → `ConfigError` (they would become unreachable); only `main` (and the reserved `hoster`, T-173: the hoster's
    own accounts, no customer) → back to the single-tenant mode, said once. The hoster database and the file of
    `hoster` stay where they are; switching on again finds them."""
    others = other_tenants(marker)
    if others is None:
        _security.seclog.warning(
            "The database %s was the tenant main of the hoster database %s, which is gone — starting without tenants.",
            db_path,
            marker,
        )
        return
    if others:
        shown = ", ".join(others[:10]) + (" …" if len(others) > 10 else "")
        raise ConfigError(
            f"The database {db_path} is the tenant main of the hoster database {marker}, which holds "
            f"{len(others)} other tenant(s) ({shown}). Switching tenants off would leave them "
            'unreachable: keep [tenants] in the configuration (docs/OPERATIONS.md "Switching tenants '
            'on"), or delete the other tenants first.'
        )
    logging.getLogger("tinysesam").info(
        "TinySesam: tenants switched off — %s was the only customer tenant (main) of %s; single-tenant mode with "
        "the same file (the tenant hoster, if any, stays in the hoster database until tenants are on again).",
        db_path,
        marker,
    )
