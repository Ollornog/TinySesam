"""Tenants (T-170, ADR-20): one instance for many customers, each found by its host name, each with a database of its
own.

`Tenants(config)` with `config.tenants` set is the entry point, for the library and the server alike (the server builds
its app with it). Per request it reads the host name — only from a peer in `trusted_proxies`, matched exactly against
the host names of the hoster database — opens that tenant's database on demand and hands the request to the
application the factory built for that tenant's `TinySesam`. The application works with its tenant's `auth` as it
does without tenants. An unknown host gets 404 and touches no tenant file.

Without `config.tenants` none of this is imported: one database, no hoster database, nothing changes.

The installation's own database (`db_path`) is the reserved tenant `main`, with the host of `base_url` as its primary
host name. Switching tenants on therefore keeps every account, session, passkey, TOTP setup, API key and open link of
an existing installation as it was — nothing is copied, no row is migrated. Every other tenant has its file
`<directory>/<tenant>.db` and a `base_url` built from its primary host name (scheme, port and path of the configured
`base_url`). Switching off again is possible as long as `main` is the only tenant (`TinySesam` refuses to start on a
`main` database whose hoster database names other tenants).

**Secrets at rest per tenant (T-171, ADR-20 point 8).** Every tenant besides `main` has a vault key of its own: 32
random bytes made when the tenant is created, kept in the hoster database only wrapped — encrypted with the instance
key (the vault keyring of `main`: `TINYSESAM_SECRETS_KEY`, `secrets_key_file` or `<db_path>.key`) in the vault's format,
bound to the tenant's ID — and never written next to the tenant's file. A tenant's file copied to another tenant does
not decrypt there; deleting a tenant removes its wrapped key with its file. Rotating the instance key rewraps the
tenant keys at the next start and touches no tenant file. `main` keeps the instance key itself, as in the single-tenant
mode: switching tenants on and off needs no key step, and its key material exists in one place only.

Managing tenants (create, rename, lock, archive, delete, host names, quotas) is T-172; until then the internal
`_add_tenant` / `_remove_tenant` serve the tests.
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import dataclasses
import logging
import os
import secrets
import threading
from collections import OrderedDict
from typing import Any, Callable, Iterator, Optional
from urllib.parse import urlsplit

from . import keys as _keys
from . import security
from . import vault as _vault
from ._hoster_store import MAIN, RESERVED, HosterStore, host_form, valid_tenant_id
from .config import TinySesamConfig
from .errors import ConfigError

log = logging.getLogger("tinysesam")

#: Setting in the `main` database that records the hoster database it belongs to (T-170): the start of a single-tenant
#: installation reads it to refuse switching off while other tenants exist.
MARKER_SETTING = "tenants_hoster_db"

#: Default of `tenants.open_max`: how many tenant databases stay open at once. Designed for 1,000 tenants per
#: instance (ADR-20): the busiest stay open, the others open on their next request.
OPEN_MAX_DEFAULT = 64


def settings(config) -> tuple[str, str, int]:
    """(hoster database, tenant directory, open maximum) of `config.tenants` — the shape is checked by `config_check`."""
    t = dict(config.tenants or {})
    hoster_db = str(t.get("hoster_db") or "")
    directory = str(t.get("directory") or "") or os.path.join(os.path.dirname(os.path.abspath(hoster_db)), "tenants")
    return hoster_db, directory, int(t.get("open_max") or OPEN_MAX_DEFAULT)


def tenant_base_url(base_url: str, host: str) -> str:
    """The `base_url` of a tenant: the configured one with its host name replaced by the tenant's primary host —
    scheme, port and path stay (ADR-20 point 3: addresses come from `base_url`, per tenant)."""
    parts = urlsplit(base_url)
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{host}{port}{parts.path.rstrip('/')}"


def refuse_switch_off(marker: str, db_path: str) -> None:
    """Called by `TinySesam` when a database without tenants carries the marker of a hoster database: other tenants
    there → `ConfigError` (they would become unreachable); only `main` → back to the single-tenant mode, said once."""
    from ._hoster_store import other_tenants
    others = other_tenants(marker)
    if others is None:
        security.seclog.warning("The database %s was the tenant main of the hoster database %s, which is gone — "
                                "starting without tenants.", db_path, marker)
        return
    if others:
        shown = ", ".join(others[:10]) + (" …" if len(others) > 10 else "")
        raise ConfigError(f"The database {db_path} is the tenant main of the hoster database {marker}, which holds "
                          f"{len(others)} other tenant(s) ({shown}). Switching tenants off would leave them "
                          "unreachable: keep [tenants] in the configuration (docs/OPERATIONS.md \"Switching tenants "
                          "on\"), or delete the other tenants first.")
    log.info("TinySesam: tenants switched off — %s was the only tenant (main) of %s; single-tenant mode with the same "
             "file.", db_path, marker)


@dataclasses.dataclass
class _Open:
    """A tenant's open `TinySesam`, the applications built for it (per factory), and the requests using it."""
    tenant_id: str
    auth: Any
    apps: dict = dataclasses.field(default_factory=dict)
    leases: int = 0


class Tenants:
    """The tenants of one instance: the hoster database and a bounded set of open tenant databases.

    `app(factory)` gives the ASGI application that serves every tenant on its host names; `open(tenant_id)` lends a
    tenant's `TinySesam` to code outside a request (a job, a script)."""

    def __init__(self, config: TinySesamConfig):
        if not config.tenants:
            raise ConfigError("Tenants needs TinySesamConfig.tenants (hoster_db, …) — without tenants build "
                              "TinySesam(config).")
        from .config_check import tenant_findings
        errors = tenant_findings(config)
        if errors:
            raise ConfigError("Configuration of tenants:\n  - " + "\n  - ".join(errors))
        self.cfg = config
        self._hoster_db, self._directory, self._open_max = settings(config)
        self._main_host = host_form(security.host_name(config.base_url))
        self._lock = threading.Lock()          # the map of open tenants and their leases
        self._opening = threading.Lock()       # one tenant database opens at a time: never two `TinySesam` per file
        self._cache: "OrderedDict[str, _Open]" = OrderedDict()
        self._closed = False
        # One in-memory rate limiter for all tenants (ADR-20 point 10): a per-address budget that spans the tenants,
        # and one that closing an idle tenant does not reset.
        self._rl: Any = None
        # The instance key wraps the tenant keys (T-171): the vault keyring of `main`, loaded as `main` loads it.
        self._instance = _vault.Vault(_keys.load_vault(config.db_path, config.secrets_key_file))
        # The hoster database comes into being when tenants are switched on; `main` is the installation's own file.
        self._hoster = HosterStore(self._hoster_db)
        try:
            self._check_keys()
            self._register_main()
            with self.open(MAIN) as main:
                main.store.set_setting(MARKER_SETTING, os.path.abspath(self._hoster_db))
        except BaseException:
            self.close()
            raise

    # ---------- the registry ----------
    def _register_main(self) -> None:
        """`main` with the host of `base_url` as its primary host name — on the first start in tenant mode, and again
        when `base_url` changed."""
        if self._hoster.tenant(MAIN) is None:
            self._hoster.add_tenant(MAIN, [self._main_host])
        elif self._hoster.hosts(MAIN)[:1] != [self._main_host]:
            try:
                self._hoster.set_primary_host(MAIN, self._main_host)
            except ValueError as e:
                raise ConfigError(f"base_url: {e} — the host of base_url is the primary host of the tenant main") from e

    # ---------- the key of a tenant (T-171) ----------
    @staticmethod
    def _key_context(tenant_id: str, position: int) -> str:
        return _vault.context("tenant_key.wrapped", tenant_id, position)

    def _wrap(self, tenant_id: str, position: int, material: bytes) -> str:
        """A tenant key encrypted with the active instance key, bound to the tenant and its position (AAD)."""
        return self._instance.encrypt(base64.urlsafe_b64encode(material).decode("ascii"),
                                      self._key_context(tenant_id, position))

    def _unwrap(self, tenant_id: str, position: int, wrapped: str) -> bytes:
        plain = self._instance.decrypt(wrapped, self._key_context(tenant_id, position))
        return base64.urlsafe_b64decode(str(plain).encode("ascii"))

    def _keyring(self, tenant_id: str):
        """The vault keyring of a tenant from its wrapped keys. None for `main` (it keeps the instance key)."""
        if tenant_id == MAIN:
            return None
        wrapped = self._hoster.wrapped_keys(tenant_id)
        if not wrapped:
            raise ConfigError(f"The tenant {tenant_id!r} has no key in the hoster database — its secrets cannot be "
                              "read; it is not given a new one.")
        materials = [self._unwrap(tenant_id, i, w) for i, w in enumerate(wrapped)]
        return _keys.Keyring(_keys.VAULT, [_keys.Key(_keys.fingerprint(_keys.VAULT, m), m) for m in materials],
                             "tenant")

    def _check_keys(self) -> None:
        """Every wrapped key opens with the instance keyring — otherwise the start stops (a wrong instance key, or the
        previous one retired before the rewrap). Keys wrapped by a previous instance key are rewrapped with the active
        one; no tenant file is touched."""
        rows = self._hoster.all_wrapped_keys()
        stale = []
        for tenant_id, position, wrapped in rows:
            try:
                material = self._unwrap(tenant_id, position, wrapped)
            except Exception as e:   # noqa: BLE001 — InvalidTag, an unknown key ID or a planted value all stop the start
                raise ConfigError(f"The key of the tenant {tenant_id!r} does not open with the instance key ("
                                  f"{_keys.ENV[_keys.VAULT]}, secrets_key_file or {self.cfg.db_path}.key): "
                                  f"{type(e).__name__}. Start with the instance key that wrapped it (after a rotation "
                                  "keep the previous key until one start has rewrapped them).") from None
            if self._instance.needs_rewrite(wrapped):
                stale.append((tenant_id, position, self._wrap(tenant_id, position, material)))
        if stale:
            self._hoster.rewrap(stale)
            log.info("TinySesam: %d tenant key(s) rewrapped with the active instance key %s; no tenant file changed.",
                     len(stale), self._instance.active_kid)

    def _path(self, tenant_id: str) -> str:
        if tenant_id == MAIN:
            return self.cfg.db_path
        if not valid_tenant_id(tenant_id):            # the ID becomes a file name: never a path
            raise ValueError(f"tenant ID {tenant_id!r}")
        return os.path.join(self._directory, f"{tenant_id}.db")

    def _tenant_config(self, tenant_id: str, hosts: list) -> TinySesamConfig:
        """The configuration of one tenant: `main` keeps the configured one as it is (same file, same `base_url`, same
        passkey RP ID); every other tenant gets its file, its `base_url`, RP ID and origins from its host names."""
        if tenant_id == MAIN:
            return dataclasses.replace(self.cfg, tenants={})
        base = tenant_base_url(self.cfg.base_url, hosts[0])
        port = urlsplit(base).port
        origins = [f"{urlsplit(base).scheme}://{h}" + (f":{port}" if port else "") for h in hosts]
        origin: Any = origins if len(origins) > 1 else origins[0]     # `origin` takes one origin or a list
        return dataclasses.replace(self.cfg, tenants={}, db_path=self._path(tenant_id), base_url=base,
                                   rp_id=hosts[0], origin=origin, admin_claim_token_file="", secrets_key_file="")

    def _build(self, tenant_id: str, create: bool = False):
        """A tenant's `TinySesam`. A registered tenant whose file is missing is refused instead of starting empty — a
        lost or misplaced file must not look like a tenant without accounts. `main` may be created: it is the
        installation's first start."""
        info = self._hoster.tenant(tenant_id)
        if info is None:
            raise KeyError(tenant_id)
        cfg = self._tenant_config(tenant_id, info["hosts"])
        if tenant_id != MAIN and not create and not os.path.exists(cfg.db_path):
            raise ConfigError(f"The database of the tenant {tenant_id!r} is missing ({cfg.db_path}) — restore it; it "
                              "is not created anew.")
        from .manager import TinySesam
        keyring = self._keyring(tenant_id)
        auth = TinySesam.__new__(TinySesam)
        auth._tenant = tenant_id                   # built as a tenant: read by the constructor (and by T-176 later)
        auth._tenant_keyring = keyring             # its own vault key (T-171); None for main
        TinySesam.__init__(auth, cfg)
        if self._rl is None:
            self._rl = auth.rl
        auth.rl = self._rl
        return auth

    # ---------- open tenants ----------
    def _lease(self, tenant_id: str) -> Optional[_Open]:
        with self._lock:
            entry = self._cache.get(tenant_id)
            if entry is not None:
                entry.leases += 1
                self._cache.move_to_end(tenant_id)
            return entry

    def _acquire(self, tenant_id: str, create: bool = False) -> _Open:
        if self._closed:
            raise ConfigError("Tenants is closed")
        entry = self._lease(tenant_id)
        if entry is not None:
            return entry
        with self._opening:
            entry = self._lease(tenant_id)
            if entry is not None:
                return entry
            entry = _Open(tenant_id, self._build(tenant_id, create), leases=1)
            with self._lock:
                self._cache[tenant_id] = entry
                idle = self._evict()
        for e in idle:
            e.auth.close()
        return entry

    def _evict(self) -> list:
        """Above `open_max`, the idle tenants used longest ago leave the set (under `_lock`); a tenant in use stays."""
        idle = []
        for tenant_id in list(self._cache):
            if len(self._cache) <= self._open_max:
                break
            if self._cache[tenant_id].leases == 0:
                idle.append(self._cache.pop(tenant_id))
        return idle

    def _release(self, entry: _Open) -> None:
        with self._lock:
            entry.leases -= 1
            idle = self._evict()
        for e in idle:
            e.auth.close()

    @contextlib.contextmanager
    def open(self, tenant_id: str) -> Iterator[Any]:
        """Lend the `TinySesam` of a tenant for the block: `with tenants.open("main") as auth: auth.create_user(…)`.
        An unknown tenant raises `KeyError`."""
        entry = self._acquire(tenant_id)
        try:
            yield entry.auth
        finally:
            self._release(entry)

    # ---------- requests ----------
    def _tenant_of(self, scope) -> Optional[str]:
        """The tenant of a request: the host name only from a peer in `trusted_proxies` (ADR-20 point 3), matched exactly
        against the hoster database. None for anything else — and nothing of a tenant was opened."""
        peer = (scope.get("client") or ("", 0))[0] or ""
        if not security.is_trusted(peer, self.cfg.trusted_proxies):
            if security.report_once("tenant-peer:" + peer):
                security.seclog.warning(
                    "Tenants: a request from %s, which is not in trusted_proxies — its host name is not read and it "
                    "gets 404. Tenants are served only behind the proxy (enter its network in trusted_proxies).",
                    security.for_log(peer))
            return None
        raw = next((v.decode("latin-1") for k, v in scope.get("headers") or () if k == b"host"), "")
        host = host_form(security.host_name(raw))
        return self._hoster.tenant_by_host(host) if host else None

    def app(self, factory: Callable[[Any], Any]) -> Callable:
        """The ASGI application of all tenants: per request the tenant of the host name, its `TinySesam` opened on
        demand and the application `factory(auth)` built for it (once per open tenant). An unknown host gets 404.

        The applications the factory builds run without their own lifespan; `Tenants` closes each tenant's `auth`
        when it leaves the set of open ones and all of them at shutdown."""

        async def asgi(scope, receive, send):
            kind = scope.get("type")
            if kind == "lifespan":
                await self._lifespan(receive, send)
                return
            if self._closed:
                await _not_found(scope, send, status=503)
                return
            tenant_id = self._tenant_of(scope) if kind in ("http", "websocket") else None
            if tenant_id is None:
                await _not_found(scope, send)
                return
            try:
                entry = await asyncio.to_thread(self._acquire, tenant_id)
            except (ConfigError, KeyError) as e:
                security.seclog.error("Tenants: the tenant %s cannot be opened: %s", tenant_id, e)
                await _not_found(scope, send, status=503)
                return
            try:
                with self._lock:
                    inner = entry.apps.get(factory)
                if inner is None:
                    inner = factory(entry.auth)
                    with self._lock:
                        inner = entry.apps.setdefault(factory, inner)
                await inner(scope, receive, send)
            finally:
                await asyncio.to_thread(self._release, entry)

        asgi.tenants = self    # type: ignore[attr-defined]
        return asgi

    async def _lifespan(self, receive, send) -> None:
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                await asyncio.to_thread(self.close)
                await send({"type": "lifespan.shutdown.complete"})
                return

    # ---------- internal until T-172 ----------
    def _add_tenant(self, tenant_id: str, hosts: list, name: str = "") -> None:
        """Register a tenant and create its database (internal; the hoster methods of T-172 make it public)."""
        if tenant_id in RESERVED:
            raise ValueError(f"{tenant_id!r} is a reserved tenant")
        os.makedirs(self._directory, mode=0o700, exist_ok=True)
        if os.path.exists(self._path(tenant_id)):
            raise ValueError(f"a file for the tenant {tenant_id!r} exists already: {self._path(tenant_id)}")
        # Its own vault key, kept only wrapped by the instance key (T-171); the material never touches the disk.
        material = secrets.token_bytes(32)
        self._hoster.add_tenant(tenant_id, hosts, name, wrapped_keys=(self._wrap(tenant_id, 0, material),))
        try:
            self._release(self._acquire(tenant_id, create=True))
        except BaseException:
            self._hoster.remove_tenant(tenant_id)
            raise

    def _remove_tenant(self, tenant_id: str) -> None:
        """Close a tenant, remove its rows and its files (internal; T-172 adds the lifecycle around it)."""
        if tenant_id in RESERVED:
            raise ValueError(f"{tenant_id!r} is a reserved tenant")
        path = self._path(tenant_id)
        with self._lock:
            entry = self._cache.get(tenant_id)
            if entry is not None and entry.leases:
                raise ValueError(f"the tenant {tenant_id!r} is in use")
            self._cache.pop(tenant_id, None)
        if entry is not None:
            entry.auth.close()
        self._hoster.remove_tenant(tenant_id)
        for suffix in ("", "-wal", "-shm", ".key", ".claim"):
            with contextlib.suppress(FileNotFoundError):
                os.remove(path + suffix)

    def _gc_all(self) -> None:
        """`gc()` of every tenant (the server's housekeeping)."""
        for tenant_id in self._hoster.tenant_ids():
            try:
                with self.open(tenant_id) as auth:
                    auth.gc()
            except Exception as e:   # noqa: BLE001 — one tenant's failure must not stop the others' housekeeping
                security.seclog.error("Housekeeping (gc) of the tenant %s failed: %s: %s", tenant_id,
                                      type(e).__name__, e)

    def close(self) -> None:
        """Close every open tenant and the hoster database — idempotent."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            entries = list(self._cache.values())
            self._cache.clear()
        for e in entries:
            e.auth.close()
        self._hoster.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()


async def _not_found(scope, send, status: int = 404) -> None:
    """404 (or 503) without a page of any tenant — the request reached no tenant."""
    if scope.get("type") == "websocket":
        await send({"type": "websocket.close", "code": 1008})
        return
    if scope.get("type") != "http":
        return
    body = b'{"detail":"Not Found"}' if status == 404 else b'{"detail":"Service Unavailable"}'
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})
