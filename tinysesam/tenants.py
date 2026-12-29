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
`base_url`). Switching off again is possible as long as `main` is the only customer tenant — the reserved `hoster`
does not count (T-173) — and `TinySesam` refuses to start on a `main` database whose hoster database names others.

**Secrets at rest per tenant (T-171, ADR-20 point 8).** Every tenant besides `main` has a vault key of its own: 32
random bytes made when the tenant is created, kept in the hoster database only wrapped — encrypted with the instance
key (the vault keyring of `main`: `TINYSESAM_SECRETS_KEY`, `secrets_key_file` or `<db_path>.key`) in the vault's format,
bound to the tenant's ID — and never written next to the tenant's file. A tenant's file copied to another tenant does
not decrypt there; deleting a tenant removes its wrapped key with its file. Rotating the instance key rewraps the
tenant keys at the next start and touches no tenant file. `main` keeps the instance key itself, as in the single-tenant
mode: switching tenants on and off needs no key step, and its key material exists in one place only. A tenant's own
key rotates with `rotate_tenant_key` or `tinysesam keys rotate|reencrypt|retire --tenant` (T-185).

**Managing tenants (T-172, ADR-20 points 4 and 5).** TinySesam is the source of the tenant list: the hoster methods
(`list_tenants`, `get_tenant`, `create_tenant`, `rename_tenant`, `set_tenant_state`, `set_tenant_hosts`,
`set_tenant_quotas`, `delete_tenant`, `tenant_events`) change it, and every change is an event in the hoster database
that an application follows with `tenant_events(after=…)`. The server serves the same as the hoster API
(`/auth/hoster/api/*`, `_hoster_api`) on the hosts of the reserved tenant `hoster` (`tenants.hoster_host`), for an
automation key of a service account of that tenant — `Tenants.app` routes it there for the library too.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import logging
import os
import secrets
import threading
from collections import OrderedDict
from typing import Any, Callable, Iterator, Optional
from urllib.parse import urlsplit

from . import _tenant_base as _base
from . import _tenant_files as _files
from . import _tenant_hosts
from . import _tenant_sign_in as _sign_in
from ._tenant_base import settings
from . import keys as _keys
from . import security
from . import vault as _vault
from ._hoster_store import (
    HOSTER,
    MAIN,
    RESERVED,
    STATES,
    HosterStore,
    Refused,
    checked_name,
    checked_quotas,
    checked_sign_in_methods,
    host_form,
    host_forms,
    valid_tenant_id,
)
from .config import TinySesamConfig
from .errors import ConfigError

log = logging.getLogger("tinysesam")

#: Setting in the `main` database that records the hoster database it belongs to (T-170): the start of a single-tenant
#: installation reads it to refuse switching off while other tenants exist.
MARKER_SETTING = "tenants_hoster_db"

#: The path prefix of the hoster API (T-172) on the hosts of the tenant `hoster`.
HOSTER_API_PREFIX = "/auth/hoster/api"

#: The gate key set (T-48), served by `Tenants.app` for every host (T-202).
GATE_JWKS_PATH = "/auth/gate/jwks.json"

#: Housekeeping (T-180): every tenant is cleaned at least once in this many seconds, the ones in use every run. The
#: tenants not used since their last run are spread over the day — a run opens at most `ceil(N / SWEEP_RUNS)` of them.
SWEEP_SEC = 86400
SWEEP_RUNS = 24

#: The keys of the hoster API's and the hoster panel's applications among the applications of the open tenant `hoster`
#: (`_Open.apps`).
_HOSTER_API = object()
_HOSTER_PANEL = object()


def public(info: dict) -> dict:
    """A tenant as the hoster methods and the hoster API give it: ID, name, state, host names (the primary one first),
    quotas and the two times — names and numbers only, nothing of its accounts."""
    return {
        k: info[k] for k in ("id", "name", "state", "hosts", "quotas", "sign_in_methods", "created_at", "changed_at")
    }


def tenant_base_url(base_url: str, host: str) -> str:
    """The `base_url` of a tenant: the configured one with its host name replaced by the tenant's primary host —
    scheme, port and path stay (ADR-20 point 3: addresses come from `base_url`, per tenant)."""
    parts = urlsplit(base_url)
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{host}{port}{parts.path.rstrip('/')}"


# `refuse_switch_off` lives in `_hoster_store` (the constructor of `TinySesam` calls it without importing this module).
class _TenantLimiter:
    """The in-memory rate limiter of one tenant (T-175, ADR-20 point 10), a view of the instance's one limiter.

    Every key of the tenant lives in a namespace of its own: an account ID, a name or an address of one tenant never
    shares a bucket with another tenant's (a mail throttle of account 1 in one tenant would otherwise hold back account
    1 of every other). The sign-in budget per address (`address`, read by `_rate_ok`) is the instance's: an address that
    sprays sign-ins across tenants meets one budget, the one a single-tenant instance gives it."""

    def __init__(self, shared, tenant_id: str, instance_budget=None):
        self.address = shared
        self.tenant_id = tenant_id
        # (rate_limit_max, rate_limit_window_sec) of the instance — `main`'s hardening values (B-25): the shared
        # per-address budget never exceeds them, whatever a tenant's administrator sets.
        self.instance_budget = instance_budget

    def allow(self, key, max_requests: int, window_sec: int) -> bool:
        return self.address.allow(f"tenant:{self.tenant_id}:{key}", max_requests, window_sec)


@dataclasses.dataclass
class _Open:
    """A tenant's open `TinySesam`, the applications built for it (per factory), and the requests using it."""

    tenant_id: str
    auth: Any
    apps: dict = dataclasses.field(default_factory=dict)
    leases: int = 0
    stale: bool = False  # left the set because its host names changed: closed when its last request ends


class Tenants:
    """The tenants of one instance: the hoster database and a bounded set of open tenant databases.

    `app(factory)` gives the ASGI application that serves every tenant on its host names; `open(tenant_id)` lends a
    tenant's `TinySesam` to code outside a request (a job, a script)."""

    def __init__(self, config: TinySesamConfig):
        if not config.tenants:
            raise ConfigError(
                "Tenants needs TinySesamConfig.tenants (hoster_db, …) — without tenants build TinySesam(config)."
            )
        from .config_check import tenant_findings

        errors = tenant_findings(config)
        if errors:
            raise ConfigError("Configuration of tenants:\n  - " + "\n  - ".join(errors))
        self.cfg = config
        self._hoster_db, self._directory, self._open_max = settings(config)
        self._main_host = host_form(security.host_name(config.base_url))
        self._hoster_host = host_form(str(dict(config.tenants).get("hoster_host") or ""))
        self._manage = threading.Lock()  # one change of the tenant list at a time (check, then act)
        self._lock = threading.Lock()  # the map of open tenants and their leases
        self._opening = threading.Lock()  # one tenant database opens at a time: never two `TinySesam` per file
        self._cache: "OrderedDict[str, _Open]" = OrderedDict()
        self._stale: list = []  # out of the set after a host change, still in use (`_drop`)
        # Housekeeping (T-180): the tenants used since the last run, and when each was cleaned last (in memory — after a
        # restart the sweep starts again, spread over the day).
        self._used: set = set()
        self._cleaned: dict = {}
        self._closed = False
        # One in-memory rate limiter for all tenants (ADR-20 point 10, T-175): each tenant's keys in a namespace of
        # their own (`_TenantLimiter`), the sign-in budget per address shared by all — and none of it reset when an
        # idle tenant closes.
        self._rl: Any = None
        # The instance's gate keyring (T-176, ADR-20 point 9): `main`'s, lent to every other tenant — one key, one
        # JWKS for every proxy and gate client; the tenants stay apart by `iss`, `aud` and the signed `ts_tenant`.
        self._gate: Any = None
        self._identity: Any = None  # the identity keyring of the instance (ADR-21), `main`'s — lent like the gate's
        # The instance key wraps the tenant keys (T-171): the vault keyring of `main`, loaded as `main` loads it.
        self._instance = _vault.Vault(_keys.load_vault(config.db_path, config.secrets_key_file))
        # The hoster database comes into being when tenants are switched on; `main` is the installation's own file.
        self._hoster = HosterStore(self._hoster_db)
        try:
            self._recover_restores()
            self._check_keys()
            self._register_main()
            # `main` opens before any other tenant: its gate keyring is the instance's (T-176).
            with self.open(MAIN) as main:
                main.store.set_setting(MARKER_SETTING, os.path.abspath(self._hoster_db))
            self._register_hoster()
            self._used.clear()  # the start opened them, no request used them (T-180)
            if config.oauth_enabled:
                self._warn_oauth(self._hoster.without_alias())
        except BaseException:
            self.close()
            raise

    def _recover_restores(self) -> None:
        """A restore a stop left behind (T-240) is finished at start — before any tenant opens."""
        for tenant_id in self._hoster.tenant_ids():
            try:
                with _files.tenant_lock(self._path(tenant_id), tenant_id):
                    done = _files.recover(self._hoster, self._instance, self._path(tenant_id), tenant_id)
            except Refused:  # another process restores it right now (T-242): its copy and marker are not left behind
                continue
            if done:
                security.seclog.warning("Tenants: the restore of the tenant %s was interrupted — %s", tenant_id, done)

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

    def _register_hoster(self) -> None:
        """The reserved tenant `hoster` (T-172) on `tenants.hoster_host`: created with its file and key on the first
        start that names the host, its primary host following the configuration. Without `hoster_host` an existing
        `hoster` keeps its host names; none is created."""
        if not self._hoster_host:
            return
        if self._hoster.tenant(HOSTER) is None:
            try:
                self._create(HOSTER, [self._hoster_host], "Hoster", None)
            except ValueError as e:
                raise ConfigError(f"tenants.hoster_host: {e}") from e
        elif self._hoster.hosts(HOSTER)[:1] != [self._hoster_host]:
            try:
                self._hoster.set_primary_host(HOSTER, self._hoster_host)
            except ValueError as e:
                raise ConfigError(f"tenants.hoster_host: {e}") from e

    def _warn_oauth(self, tenant_ids: list) -> None:
        """Warn about tenants without an alias host while OAuth is on (T-203): OAuth is off for them
        (`_tenant_hosts.oauth_off`). The reserved tenants are left out — `main` keeps its configured resources, `hoster`
        serves no resource."""
        from ._config_check_tenants import missing_alias_warning

        text = missing_alias_warning(self.cfg, [t for t in tenant_ids if t not in RESERVED])
        if text:
            security.seclog.warning("configuration: %s", text)

    # ---------- the key of a tenant (T-171) ----------
    def _wrap(self, tenant_id: str, position: int, material: bytes) -> str:
        """A tenant key encrypted with the active instance key, bound to the tenant and its position (AAD)."""
        return _base.wrap(self._instance, tenant_id, position, material)

    def _unwrap(self, tenant_id: str, position: int, wrapped: str) -> bytes:
        return _base.unwrap(self._instance, tenant_id, position, wrapped)

    def _keyring(self, tenant_id: str):
        """The vault keyring of a tenant from its wrapped keys. None for `main` (it keeps the instance key)."""
        if tenant_id == MAIN:
            return None
        return _base.ring_of(self._instance, tenant_id, self._hoster.wrapped_keys(tenant_id))

    def _vault_of(self, tenant_id: str, keyring=None):
        """The vault that encrypts a tenant's secrets at rest: its own key, the instance key for `main`."""
        if tenant_id == MAIN:
            return self._instance
        return _vault.Vault(keyring if keyring is not None else self._keyring(tenant_id))

    def _check_keys(self) -> None:
        """Every wrapped key opens with the instance keyring — otherwise the start stops (a wrong instance key, or the
        previous one retired before the rewrap). Keys wrapped by a previous instance key are rewrapped with the active
        one; no tenant file is touched."""
        rows = self._hoster.all_wrapped_keys()
        stale = []
        for tenant_id, position, wrapped in rows:
            try:
                material = self._unwrap(tenant_id, position, wrapped)
            except Exception as e:  # noqa: BLE001 — InvalidTag, an unknown key ID or a planted value all stop the start
                raise ConfigError(
                    f"The key of the tenant {tenant_id!r} does not open with the instance key ("
                    f"{_keys.ENV[_keys.VAULT]}, secrets_key_file or {self.cfg.db_path}.key): "
                    f"{type(e).__name__}. Start with the instance key that wrapped it (after a rotation "
                    "keep the previous key until one start has rewrapped them)."
                ) from None
            if self._instance.needs_rewrite(wrapped):
                stale.append((tenant_id, position, self._wrap(tenant_id, position, material)))
        if stale:
            self._hoster.rewrap(stale)
            log.info(
                "TinySesam: %d tenant key(s) rewrapped with the active instance key %s; no tenant file changed.",
                len(stale),
                self._instance.active_kid,
            )

    def _path(self, tenant_id: str) -> str:
        if tenant_id == MAIN:
            return self.cfg.db_path
        if not valid_tenant_id(tenant_id):  # the ID becomes a file name: never a path
            raise ValueError(f"tenant ID {tenant_id!r}")
        return os.path.join(self._directory, f"{tenant_id}.db")

    def _tenant_config(
        self, tenant_id: str, hosts: list, allowed: Optional[list] = None, choice: Optional[dict] = None
    ) -> TinySesamConfig:
        """The configuration of one tenant: `main` keeps the configured one as it is (same file, same `base_url`, same
        passkey RP ID); every other tenant gets its file, its `base_url`, RP ID and origins from its host names. Its
        sign-in (T-174) follows what the hoster allows (`allowed`) and what the tenant chose within it (`choice`) —
        without either, the configured one."""
        cfg = dataclasses.replace(self.cfg, **_sign_in.overrides(self.cfg, allowed or [], choice))
        # Only its own host names (T-192): redirect targets, host-keyed tables and page targets.
        cfg = dataclasses.replace(cfg, **_tenant_hosts.overrides(self.cfg, tenant_id, list(hosts), MAIN))
        if tenant_id == MAIN:
            return dataclasses.replace(cfg, tenants={})
        base = tenant_base_url(self.cfg.base_url, hosts[0])
        port = urlsplit(base).port
        # Passkeys (T-175): the RP ID is the primary host on every host of the tenant; an alias under the primary
        # host's domain (`sso.acme.example.com` for `acme.example.com`) is a passkey origin. An alias of another domain
        # is a related origin (T-191, WebAuthn L3): the tenant's `/.well-known/webauthn` on its primary host names it,
        # and a browser that supports related origin requests lets it use the tenant's passkeys — over https only.
        scheme = urlsplit(base).scheme
        origins, related = [], []
        for h in hosts:
            o = f"{scheme}://{h}" + (f":{port}" if port else "")
            if h == hosts[0] or h.endswith("." + hosts[0]):
                origins.append(o)
            elif scheme == "https":
                related.append(o)
        origin: Any = origins if len(origins) > 1 else origins[0]  # `origin` takes one origin or a list
        extra: dict = {}
        if tenant_id == HOSTER:
            # The hoster's own accounts (T-172, T-173): nobody registers into it, and its service accounts call the
            # hoster API with automation keys.
            extra = {"allow_signup": False, "apikey_enabled": True}
        return dataclasses.replace(
            cfg,
            tenants={},
            db_path=self._path(tenant_id),
            base_url=base,
            rp_id=hosts[0],
            origin=origin,
            passkey_related_origins=related,
            admin_claim_token_file="",
            secrets_key_file="",
            **extra,
        )

    def _build(self, tenant_id: str, create: bool = False):
        """A tenant's `TinySesam`. A registered tenant whose file is missing is refused instead of starting empty — a
        lost or misplaced file must not look like a tenant without accounts. `main` may be created: it is the
        installation's first start."""
        info = self._hoster.tenant(tenant_id)
        if info is None:
            raise KeyError(tenant_id)
        path = self._path(tenant_id)
        if tenant_id != MAIN and not create and not os.path.exists(path):
            raise ConfigError(
                f"The database of the tenant {tenant_id!r} is missing ({path}) — restore it; it is not created anew."
            )
        from .manager import TinySesam

        generation = self._hoster.key_generation(tenant_id)  # before the keys: a change in between reloads once more
        keyring = self._keyring(tenant_id)
        choice = _sign_in.read(path, tenant_id, self._vault_of(tenant_id, keyring))
        cfg = self._tenant_config(tenant_id, info["hosts"], info["sign_in_methods"], choice)
        auth = TinySesam.__new__(TinySesam)
        auth._tenant = tenant_id  # built as a tenant: read by the constructor (and by T-176 later)
        auth._tenant_keyring = keyring  # its own vault key (T-171); None for main
        if keyring is not None:  # a rotation elsewhere: T-185, T-204, B-31
            auth._tenant_watch = _base.KeyWatch(self._hoster, self._instance, tenant_id, generation, path)
        auth._tenant_quota = lambda: self._hoster.quotas(tenant_id)  # read fresh at every account (T-172)
        auth._tenant_hosts = list(info["hosts"])  # the hosts its gate tokens are for (T-176)
        # Its administrators choose its sign-in in its admin panel (T-187, `_admin_sign_in`): its own two hoster methods.
        auth._tenant_sign_in = (
            lambda: self.get_tenant_sign_in(tenant_id),
            lambda methods, actor, oidc=None, ldap=None: self._set_sign_in(
                tenant_id, methods, oidc, ldap, actor, by_tenant=True
            ),
        )
        if tenant_id != MAIN:
            if self._gate is None:  # `main` opens first at every start (`__init__`)
                raise ConfigError("the gate key of the instance is not loaded — the tenant main opens first")
            auth._tenant_gate_keyring = self._gate
            # ADR-21: one identity key per instance as well, so an application checks every tenant host with one key
            # set; the tenants stay apart by `iss`, `aud` and `ts_tenant`, as with the gate token.
            auth._tenant_identity_keyring = self._identity
        TinySesam.__init__(auth, cfg)
        if tenant_id == MAIN:
            self._gate = auth._gate_keyring
            self._identity = auth._identity_keyring
        if self._rl is None:
            self._rl = auth.rl
        auth.rl = _TenantLimiter(self._rl, tenant_id, self._instance_budget)
        return auth

    def _instance_budget(self) -> tuple:
        """(rate_limit_max, rate_limit_window_sec) of the instance (B-25): `main`'s hardening values, read from its file
        read-only without opening it — only on a sign-in, a small read."""
        from .store import read_setting

        class _Main:
            @staticmethod
            def get_setting(key):
                return read_setting(self.cfg.db_path, key)

        return (
            security.read_hardening(_Main, "rate_limit_max"),
            security.read_hardening(_Main, "rate_limit_window_sec"),
        )

    # ---------- open tenants ----------
    def _lease(self, tenant_id: str, cold: bool = False) -> Optional[_Open]:
        with self._lock:
            entry = self._cache.get(tenant_id)
            if entry is not None:
                entry.leases += 1
                if not cold:
                    self._cache.move_to_end(tenant_id)
                    self._used.add(tenant_id)
            return entry

    def _acquire(self, tenant_id: str, create: bool = False, cold: bool = False) -> _Open:
        """Lend a tenant's open entry, opening it when needed. `cold` (housekeeping, T-180): the use does not count as
        a use — an open tenant keeps its place in the order of the set, a tenant opened for it goes to the front, so the
        next eviction closes it and not one a request is using."""
        if self._closed:
            raise ConfigError("Tenants is closed")
        entry = self._lease(tenant_id, cold)
        if entry is not None:
            return entry
        with self._opening:
            entry = self._lease(tenant_id, cold)
            if entry is not None:
                return entry
            entry = _Open(tenant_id, self._build(tenant_id, create), leases=1)
            with self._lock:
                self._cache[tenant_id] = entry
                if cold:
                    self._cache.move_to_end(tenant_id, last=False)
                else:
                    self._used.add(tenant_id)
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
            if entry.stale and entry.leases == 0 and entry in self._stale:
                self._stale.remove(entry)
                idle.append(entry)
        for e in idle:
            e.auth.close()

    def _drop(self, tenant_id: str, in_use_ok: bool = True) -> None:
        """Take a tenant out of the set of open ones — after its host names changed, its next request builds it with
        the new `base_url`, RP ID and origins. In use: closed when its last request ends, or (`in_use_ok=False`)
        refused."""
        with self._lock:
            if not in_use_ok and any(e.tenant_id == tenant_id for e in self._stale):
                raise Refused("in_use", f"the tenant {tenant_id!r} is in use")
            entry = self._cache.get(tenant_id)
            if entry is None:
                return
            if entry.leases:
                if not in_use_ok:
                    raise Refused("in_use", f"the tenant {tenant_id!r} is in use")
                entry.stale = True
                self._stale.append(entry)
                self._cache.pop(tenant_id)
                return
            self._cache.pop(tenant_id)
        entry.auth.close()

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
    def _tenant_of(self, scope) -> Optional[tuple]:
        """(tenant, state) of a request: the host name only from a peer in `trusted_proxies` (ADR-20 point 3), matched
        exactly against the hoster database. None for anything else — and nothing of a tenant was opened."""
        peer = (scope.get("client") or ("", 0))[0] or ""
        if not security.is_trusted(peer, self.cfg.trusted_proxies):
            if security.report_once("tenant-peer:" + peer):
                security.seclog.warning(
                    "Tenants: a request from %s, which is not in trusted_proxies — its host name is not read and it "
                    "gets 404. Tenants are served only behind the proxy (enter its network in trusted_proxies).",
                    security.for_log(peer),
                )
            return None
        headers = scope.get("headers") or ()
        raw = next((v.decode("latin-1") for k, v in headers if k == b"host"), "")
        if _forward_path(scope.get("path") or ""):
            # The forward-auth check (T-176) decides about the APPLICATION's host, which the proxy names in
            # X-Forwarded-Host: nginx's auth_request and Traefik's forwardAuth send it to TinySesam's own address as
            # Host. The tenant of the decision is the tenant of that host — never another one's.
            forwarded = next((v.decode("latin-1") for k, v in headers if k == b"x-forwarded-host"), "")
            raw = forwarded.split(",")[0].strip() or raw
        host = host_form(security.host_name(raw))
        return self._hoster.lookup_host(host) if host else None

    def app(self, factory: Callable[[Any], Any]) -> Callable:
        """The ASGI application of all tenants: per request the tenant of the host name, its `TinySesam` opened on
        demand and the application `factory(auth)` built for it (once per open tenant). An unknown host gets 404 —
        only the gate key set answers on every host (T-202).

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
            if kind == "http" and self._gate_keys_asked(scope):
                await self._gate_keys(send)
                return
            route = self._tenant_of(scope) if kind in ("http", "websocket") else None
            # The lifecycle at the door (T-177): an archived tenant is out of service — its hosts answer like an
            # unknown one; a locked tenant refuses every request (no sign-in, no session, no forward-auth answer).
            # Neither opens the tenant's file; its data stay as they are.
            if route is None or route[1] == "archived":
                await _not_found(scope, send)
                return
            tenant_id, state = route
            if state == "locked":
                await _not_found(scope, send, status=403)
                return
            try:
                entry = await asyncio.to_thread(self._acquire, tenant_id)
            except (ConfigError, KeyError) as e:
                security.seclog.error("Tenants: the tenant %s cannot be opened: %s", tenant_id, e)
                await _not_found(scope, send, status=503)
                return
            try:
                which: Any = factory
                if tenant_id == HOSTER:
                    # The hoster API (T-172) and the hoster panel (T-173) on the hoster's hosts, for any factory —
                    # library and server alike; every other path is the factory's (the hoster's sign-in pages).
                    path = scope.get("path") or ""
                    if _hoster_path(path):
                        which = _HOSTER_API
                    elif _panel_path(path):
                        which = _HOSTER_PANEL
                with self._lock:
                    inner = entry.apps.get(which)
                if inner is None:
                    inner = (
                        self._hoster_api(entry.auth)
                        if which is _HOSTER_API
                        else self._hoster_panel(entry.auth)
                        if which is _HOSTER_PANEL
                        else factory(entry.auth)
                    )
                    with self._lock:
                        inner = entry.apps.setdefault(which, inner)
                await inner(scope, receive, send)
            finally:
                await asyncio.to_thread(self._release, entry)

        asgi.tenants = self  # type: ignore[attr-defined]
        return asgi

    def _gate_keys_asked(self, scope) -> bool:
        """A GET of the gate key set (T-202) while forward auth is on — answered for every host and every peer, like
        `/healthz`: the proxy fetches it from TinySesam's service address (`jwk_url`), which names no tenant host."""
        return (
            scope.get("path") == GATE_JWKS_PATH
            and scope.get("method") == "GET"
            and bool(self.cfg.forward_auth_enabled)
            and self._gate is not None
        )

    async def _gate_keys(self, send) -> None:
        """The instance's gate key set (T-202, ADR-20 point 9: one gate key per instance) — the document every tenant
        serves at `/auth/gate/jwks.json` (`gate_jwks`): the active key and the previous ones within their overlap,
        public keys only. No tenant is opened; the tenants stay apart at the proxy by `iss` and `aud`."""
        import json
        from . import manager as _manager

        body = json.dumps(_keys.jwks(self._gate, _manager._wall_now()), separators=(",", ":")).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                    (b"cache-control", b"public, max-age=300"),
                    (b"x-content-type-options", b"nosniff"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def _lifespan(self, receive, send) -> None:
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                await asyncio.to_thread(self.close)
                await send({"type": "lifespan.shutdown.complete"})
                return

    # ---------- the hoster methods (T-172) ----------
    def _hoster_api(self, hoster_auth):
        """The ASGI application of the hoster API for the open tenant `hoster` (`_hoster_api`)."""
        from ._hoster_api import build

        return build(self, hoster_auth)

    def _hoster_panel(self, hoster_auth):
        """The ASGI application of the hoster panel for the open tenant `hoster` (`_hoster_panel`, T-173)."""
        from ._hoster_panel import build

        return build(self, hoster_auth)

    def _numbers(self, tenant_id: str) -> dict:
        """The numbers of a tenant the hoster sees (T-173): `{"accounts", "services"}` — accounts of people and service
        accounts, counted read-only in its file without opening its `TinySesam`; None each when the file cannot be
        read. Nothing else of the file leaves this method."""
        import sqlite3
        from urllib.parse import quote

        path = self._path(tenant_id)
        if not os.path.exists(path):
            return {"accounts": None, "services": None}
        try:
            db = sqlite3.connect(f"file:{quote(os.path.abspath(path))}?mode=ro", uri=True, timeout=2)
        except sqlite3.Error:
            return {"accounts": None, "services": None}
        try:
            people, services = db.execute(
                "SELECT COALESCE(SUM(is_service=0), 0), COALESCE(SUM(is_service<>0), 0) FROM users"
            ).fetchone()
            return {"accounts": int(people), "services": int(services)}
        except sqlite3.Error:
            return {"accounts": None, "services": None}
        finally:
            db.close()

    def _event(self, event: str, tenant_id: str, actor: str, **data) -> None:
        self._hoster.add_event(event, tenant_id, actor, data)
        security.seclog.info(
            "Tenants: %s %s by %s %s",
            event,
            tenant_id,
            security.for_log(actor or "library"),
            security.for_log(str(data)[:300]),
        )

    def _known(self, tenant_id) -> dict:
        info = self._hoster.tenant(tenant_id) if isinstance(tenant_id, str) else None
        if info is None:
            raise KeyError(tenant_id)
        return info

    def list_tenants(self) -> list:
        """Every tenant of the instance — ID, name, state, host names, quotas, times — sorted by ID. The reserved
        tenants `main` and `hoster` are in the list. Names and numbers only, nothing of a tenant's accounts."""
        return [public(self._known(t)) for t in self._hoster.tenant_ids()]

    def get_tenant(self, tenant_id: str) -> Optional[dict]:
        """One tenant as `list_tenants` shows it, or None."""
        info = self._hoster.tenant(tenant_id) if isinstance(tenant_id, str) else None
        return public(info) if info else None

    def _create(self, tenant_id: str, hosts: list, name: str, quotas: Optional[dict]) -> None:
        """Register a tenant with its own key and create its database — no reserved-name check, no event."""
        if not valid_tenant_id(tenant_id):
            raise Refused(
                "invalid", f"tenant ID {tenant_id!r}: lower-case letters, digits and inner hyphens, at most 32"
            )
        os.makedirs(self._directory, mode=0o700, exist_ok=True)
        if os.path.exists(self._path(tenant_id)):
            raise Refused("taken", f"a file for the tenant {tenant_id!r} exists already: {self._path(tenant_id)}")
        # Its own vault key, kept only wrapped by the instance key (T-171); the material never touches the disk.
        material = secrets.token_bytes(32)
        self._hoster.add_tenant(
            tenant_id, hosts, name, wrapped_keys=(self._wrap(tenant_id, 0, material),), quotas=quotas
        )
        try:
            self._release(self._acquire(tenant_id, create=True))
        except BaseException:
            self._hoster.remove_tenant(tenant_id)
            raise

    def create_tenant(
        self, tenant_id: str, hosts: list, *, name: str = "", quotas: Optional[dict] = None, actor: str = ""
    ) -> dict:
        """Create a tenant: its ID (lower-case letters, digits, inner hyphens, at most 32 — it names its file and is
        the tenant the gate reports), its host names (the first is the primary one: its `base_url` and passkey RP ID),
        an optional display name and quotas. It gets its own database and vault key; it starts `active` and without
        accounts. `ValueError` for a reserved or taken ID, a bad or taken host name or bad quotas. `actor` names who
        did it in the event (the hoster API passes the calling service account). Returns the tenant."""
        if tenant_id in RESERVED:
            raise Refused("reserved", f"{tenant_id!r} is a reserved tenant")
        with self._manage:
            self._create(tenant_id, hosts, name, quotas)
            info = self._known(tenant_id)
            self._event(
                "tenant.created", tenant_id, actor, name=info["name"], hosts=info["hosts"], quotas=info["quotas"]
            )
        self._warn_oauth([tenant_id] if len(info["hosts"]) < 2 else [])
        return public(info)

    def rename_tenant(self, tenant_id: str, name: str, *, actor: str = "") -> dict:
        """Change the display name of a tenant. The ID stays: it names the tenant's file, binds its key and is the
        tenant the gate reports to applications. `KeyError` for an unknown tenant."""
        name = checked_name(name)
        with self._manage:
            self._known(tenant_id)
            self._hoster.update_tenant(tenant_id, name=name)
            self._event("tenant.renamed", tenant_id, actor, name=name)
            return public(self._known(tenant_id))

    def set_tenant_state(self, tenant_id: str, state: str, *, actor: str = "") -> dict:
        """Move a tenant between the lifecycle stages `active`, `locked` (sign-in refused, data kept) and `archived`
        (out of service; only an archived tenant can be deleted). The reserved tenants stay `active`."""
        if state not in STATES:
            raise Refused("invalid", f"state {str(state)[:40]!r}: one of {', '.join(STATES)}")
        with self._manage:
            before = self._known(tenant_id)["state"]
            if tenant_id in RESERVED:
                raise Refused("reserved", f"{tenant_id!r} is a reserved tenant: it stays active")
            if state != before:
                self._hoster.update_tenant(tenant_id, state=state)
                self._event("tenant.state", tenant_id, actor, state=state, before=before)
            return public(self._known(tenant_id))

    def set_tenant_hosts(self, tenant_id: str, hosts: list, *, actor: str = "") -> dict:
        """Replace the host names of a tenant; the first is the primary one. A new primary host gives the tenant a new
        `base_url` and passkey RP ID — passkeys registered on the old one no longer sign in. `main` keeps the host of
        `base_url` and `hoster` the host of `tenants.hoster_host` as their primary host (aliases may change). With OAuth
        on, a tenant's OAuth resources lie on its aliases (T-193) — without one OAuth is off for it (T-203)."""
        forms = host_forms(hosts)
        with self._manage:
            self._known(tenant_id)
            fixed = {MAIN: self._main_host, HOSTER: self._hoster_host}.get(tenant_id)
            if fixed and forms[0] != fixed:
                raise Refused("reserved", f"the primary host of {tenant_id!r} comes from the configuration: {fixed}")
            if forms != self._hoster.hosts(tenant_id):
                self._hoster.set_hosts(tenant_id, forms)
                self._drop(tenant_id)
                self._event("tenant.hosts", tenant_id, actor, hosts=forms)
                self._warn_oauth([tenant_id] if len(forms) < 2 else [])
            return public(self._known(tenant_id))

    def set_tenant_quotas(self, tenant_id: str, quotas: dict, *, actor: str = "") -> dict:
        """Replace the quotas of a tenant (`{}` = none). Known: `max_accounts` — accounts of people the tenant may
        hold (service accounts do not count); reached, creating one more is refused on every path, the accounts that
        exist stay."""
        quotas = checked_quotas(quotas)
        with self._manage:
            self._known(tenant_id)
            self._hoster.update_tenant(tenant_id, quotas=quotas)
            self._event("tenant.quotas", tenant_id, actor, quotas=quotas)
            return public(self._known(tenant_id))

    def set_tenant_sign_in_methods(self, tenant_id: str, methods: list, *, actor: str = "") -> dict:
        """The sign-in methods the hoster allows a tenant (T-174, ADR-20 point 7) — a list of `passkey`, `password`,
        `totp`, `oidc`, `ldap`, `signup`; `[]` (the default) restricts nothing: the tenant signs in as the instance is
        configured. A method left out is off for the tenant whatever it chose (`set_tenant_sign_in`) and whatever the
        instance configures; nothing switches a method on by being allowed. Takes effect at the tenant's next
        request."""
        methods = checked_sign_in_methods(methods)
        with self._manage:
            info = self._known(tenant_id)
            with self.open(tenant_id) as auth:  # the tenant's configuration must still hold (`invalid`)
                choice = _sign_in.read(auth.cfg.db_path, tenant_id, auth.store.vault)
            self._check_sign_in(tenant_id, info["hosts"], methods, choice)
            self._hoster.update_tenant(tenant_id, sign_in_methods=methods)
            self._drop(tenant_id)
            self._event("tenant.sign_in_methods", tenant_id, actor, sign_in_methods=methods)
            return public(self._known(tenant_id))

    def _check_sign_in(self, tenant_id: str, hosts: list, allowed: list, choice: Optional[dict]) -> None:
        """The configuration a tenant would run with passes the configuration check — else `invalid` with the
        finding, and nothing is stored (a tenant must never be left with a configuration it cannot start with)."""
        from .config_check import check_config

        errors, _warnings = check_config(self._tenant_config(tenant_id, hosts, allowed, choice))
        if errors:
            raise Refused("invalid", "sign-in: " + "; ".join(str(e) for e in errors)[:300])

    def get_tenant_sign_in(self, tenant_id: str) -> dict:
        """A tenant's own sign-in as it chose it within what the hoster allows: `{"allowed", "methods", "oidc",
        "ldap", "effective"}` — `methods` None while it keeps the configured one; a provider's secret only as
        `client_secret_set` / `bind_password_set`, never its value. `effective`: what its sign-in pages offer now."""
        info = self._known(tenant_id)
        with self.open(tenant_id) as auth:
            choice = _sign_in.read(auth.cfg.db_path, tenant_id, auth.store.vault)
            cfg = auth.cfg
        return {
            "allowed": info["sign_in_methods"],
            "own_providers": info["own_providers"],
            **_sign_in.shown(choice),
            "effective": _sign_in.effective(cfg),
        }

    def set_tenant_own_providers(self, tenant_id: str, allowed: bool, *, actor: str = "") -> dict:
        """Let a tenant's administrators set its own OIDC provider or LDAP directory in their admin panel (T-239) —
        `False` (the default) keeps that the hoster's. A provider they set is a server the instance connects to: every
        connection to it passes the outbound guard (https or ldaps/StartTLS only, the host resolved once and refused on
        a loopback, private, link-local, ULA, shared, metadata, unspecified, multicast or reserved address, the
        connection to exactly that address, the certificate checked against the host name; `tenants.provider_hosts`
        narrows the hosts). Switched off again, a provider they set stays — guarded — until they or the hoster change
        it. Event `tenant.own_providers`. Returns `get_tenant_sign_in`."""
        if not isinstance(allowed, bool):
            raise Refused("invalid", "own_providers: true or false")
        with self._manage:
            self._known(tenant_id)
            self._hoster.update_tenant(tenant_id, own_providers=allowed)
            self._event("tenant.own_providers", tenant_id, actor, own_providers=allowed)
        return self.get_tenant_sign_in(tenant_id)

    def set_tenant_sign_in(
        self,
        tenant_id: str,
        methods: Optional[list],
        *,
        oidc: Optional[dict] = None,
        ldap: Optional[dict] = None,
        actor: str = "",
    ) -> dict:
        """Choose a tenant's sign-in within what the hoster allows (T-174, ADR-20 point 7): `methods` from
        `passkey`, `password`, `totp` (required after a password), `oidc`, `ldap`, `signup`, `trusted_browser` (T-209:
        the TOTP step skipped in a trusted browser, with `totp`, as long as the instance's `mfa_remember_days`) — each one allowed by the
        hoster (`set_tenant_sign_in_methods`, else `not_allowed`); `None` goes back to the configured sign-in.
        `oidc`: the tenant's own provider (`issuer`, `client_id`, `client_secret`, optional `name`, `scopes`,
        `group_claim`, `group_role_map`, `allowed_groups`, `auto_create`) — groups come from the claim, accounts by
        `preferred_username`. `ldap`: the tenant's own directory (`url`, `user_dn_template` or `bind_dn` +
        `bind_password` + `user_base`, optional `start_tls`, `user_filter`, `attr_email`, `attr_name`, `group_attr`,
        `group_role_map`, `allowed_groups`, `auto_create`). The secrets are stored in the tenant's database encrypted
        with its own key; a provider or a secret left out keeps the stored one. Checked like a configuration before
        anything is stored (`invalid` with the finding). Takes effect at the tenant's next request. A provider set
        here is the hoster's and not guarded; the tenant's administrators set their own in their admin panel when the
        hoster lets them (`set_tenant_own_providers`, T-239). Every change of a provider is an event `tenant.provider`
        and `provider_changed` in the tenant's audit log — its host and whether the secret changed, never the secret.
        Returns `get_tenant_sign_in`."""
        return self._set_sign_in(tenant_id, methods, oidc, ldap, actor)

    def _set_sign_in(self, tenant_id, methods, oidc, ldap, actor: str, by_tenant: bool = False) -> dict:
        """`set_tenant_sign_in`; `by_tenant`: the tenant's administrators choose (their admin panel, T-187) — an own
        provider only when the hoster lets them (`not_allowed`), checked for the outbound guard when saved, marked
        `set_by: tenant` and guarded at every connection (T-239)."""
        with self._manage:
            info = self._known(tenant_id)
            if by_tenant and (oidc is not None or ldap is not None) and not info["own_providers"]:
                raise Refused("not_allowed", "sign-in: the hoster sets this tenant's OIDC provider and LDAP directory")
            hosts = tuple((self.cfg.tenants or {}).get("provider_hosts") or ())
            choice = _sign_in.checked(methods, oidc, ldap, info["sign_in_methods"], by_tenant, hosts)
            with self.open(tenant_id) as auth:
                vault = auth.store.vault
                stored = _sign_in.read(auth.cfg.db_path, tenant_id, vault)
                choice = _sign_in.keep_stored(choice, stored, self.cfg)
                self._check_sign_in(tenant_id, info["hosts"], info["sign_in_methods"], choice)
                _sign_in.write(auth.store, tenant_id, choice)
                changes = _sign_in.provider_changes(stored, choice)
                for change in changes:
                    auth.store.audit_log("provider_changed", actor or "hoster", None, _sign_in.change_text(change))
            for change in changes:
                self._event("tenant.provider", tenant_id, actor, **change)
            self._drop(tenant_id)
            self._event(
                "tenant.sign_in",
                tenant_id,
                actor,
                methods=None if choice is None else choice["methods"],
                oidc=bool(choice and choice.get("oidc")),
                ldap=bool(choice and choice.get("ldap")),
            )
        return self.get_tenant_sign_in(tenant_id)

    def delete_tenant(self, tenant_id: str, *, confirm: str, actor: str = "") -> None:
        """Delete a tenant for good: its database and its key are destroyed, its host names and its ID become free.
        Only an `archived` tenant, only with its ID typed again as `confirm`, never a reserved one, never while a
        request uses it, never while another process restores it or changes its key (`in_use`, T-244). There is no way
        back but a backup of its file and the hoster database."""
        with self._manage:
            info = self._known(tenant_id)
            if tenant_id in RESERVED:
                raise Refused("reserved", f"{tenant_id!r} is a reserved tenant: it cannot be deleted")
            if info["state"] != "archived":
                raise Refused("not_archived", f"the tenant {tenant_id!r} is {info['state']}: archive it first")
            if not isinstance(confirm, str) or not secrets.compare_digest(confirm.encode(), tenant_id.encode()):
                raise Refused("confirm", "confirm: type the tenant's ID to delete it")
            path = self._path(tenant_id)
            with self._opening:  # no request or `open` builds it again between the check and the removal
                self._drop(tenant_id, in_use_ok=False)
                # T-244: never beside a restore or key change of the tenant in another process — one that waited for
                # the lock finds the tenant gone (`KeyError`) instead of writing its file and keys back.
                with _files.tenant_lock(path, tenant_id):
                    self._hoster.remove_tenant(tenant_id)
                    for suffix in ("", "-wal", "-shm", ".key", ".claim", _files.RESTORE_COPY, _files.RESTORE_MARK):
                        with contextlib.suppress(FileNotFoundError):
                            os.remove(path + suffix)
                # The lock file last, once released (Windows removes no file that is open); one another process holds
                # right now stays as an empty file.
                with contextlib.suppress(FileNotFoundError, PermissionError):
                    os.remove(path + _files.RESTORE_LOCK)
            self._event("tenant.deleted", tenant_id, actor)

    def export_tenant(self, tenant_id: str, destination: str, *, actor: str = "") -> dict:
        """Write a consistent copy of one tenant's database to `destination` (mode 0600, also while it serves) and its
        own vault key beside it as `<destination>.key` (a keyring file, mode 0600, each key noted `tenant:<id>`) —
        together a single-tenant TinySesam backup that opens with `secrets_key_file` set to the key file and that
        `restore_tenant` takes back. Any state, also archived. `main` keeps the instance key, which wraps every tenant's
        key: its export carries no key file. Nothing is overwritten, nothing of another tenant is read. Returns
        `{"file", "key_file", "bytes"}`."""
        with self._manage:
            self._known(tenant_id)
            out = _files.export(self._path(tenant_id), destination, tenant_id, self._keyring(tenant_id))
            self._event("tenant.exported", tenant_id, actor)
        return out

    def restore_tenant(self, tenant_id: str, source: str, *, key_file: str = "", actor: str = "") -> dict:
        """Replace one tenant's database by a backup of it (`export_tenant`, `tinysesam backup`) and its key by the
        key file of that export (`key_file`, default `<source>.key`; `main` keeps the instance key and takes none).
        Checked before anything changes: the backup is readable and whole, of a schema this version knows, every
        stored secret opens with the key, and the key file belongs to this tenant. Refused while a request uses the
        tenant. Every other tenant — its file, its key, its rows in the hoster database — stays as it is. Returns
        `{"accounts", "schema"}` of the restored file."""
        with self._manage:
            self._known(tenant_id)
            ring = None
            if tenant_id != MAIN:
                ring = _files.key_file_ring(key_file or source + ".key", tenant_id)
            found = _files.check_backup(source, ring)
            with self._opening:  # no request or `open` builds it while its file and key change
                self._drop(tenant_id, in_use_ok=False)
                # T-240: a stop at any point leaves the old or the new state, both readable; T-242/T-244: never beside
                # a restore, key change or deletion of the same tenant in another process (the command line, a worker).
                with _files.tenant_lock(self._path(tenant_id), tenant_id, self._hoster):
                    _files.restore_steps(self._hoster, self._instance, source, self._path(tenant_id), tenant_id, ring)
            self._event("tenant.restored", tenant_id, actor, **found)
        return found

    def rotate_tenant_key(self, tenant_id: str, *, actor: str = "") -> dict:
        """Give a tenant a new vault key (T-185): the new key becomes active, every secret of the tenant's file is
        encrypted again with it — TOTP secrets, provider tokens, the pepper and approval keys of its database, the
        provider secrets of its sign-in choice — and the previous key is retired. Other tenants and their keys stay as
        they are. `main` keeps the instance key and its way (`tinysesam keys rotate --purpose vault --db`): refused as
        `reserved`. Refused while a request of this process uses the tenant (`in_use`); its requests wait while it
        runs. Another process serving the tenant reads its key generation before it writes and re-reads its keys when
        it moved (T-204): it never writes with the retired key; a write that raced the rotation keeps the old key
        (`kept`) or, when this rotation retired it before that write's commit, is written again with the new key by
        the writer (B-31).
        Returns `{"kid", "reencrypted", "retired", "kept"}` — `kept` lists a previous key a value still needs."""
        if tenant_id == MAIN:
            raise Refused(
                "reserved",
                "main keeps the instance key: tinysesam keys rotate --purpose vault --db "
                "<db_path>, restart, keys reencrypt, keys retire",
            )
        with self._manage:
            self._known(tenant_id)
            with self._opening:  # no request or `open` builds it while its key and secrets change
                self._drop(tenant_id, in_use_ok=False)
                # T-244: never beside a restore, key change or deletion of the tenant in another process.
                with _files.tenant_lock(self._path(tenant_id), tenant_id, self._hoster):
                    out = _files.rotate(self._hoster, self._instance, self._path(tenant_id), tenant_id, actor)
            self._event("tenant.key_rotated", tenant_id, actor, kid=out["kid"], retired=out["retired"])
        return out

    def tenant_events(self, after: int = 0, limit: int = 100) -> list:
        """The changes of the tenant list since the event `after` (0: the oldest kept), oldest first, at most `limit`
        (1–1000): `{"id", "at", "event", "tenant_id", "actor", "data"}` with the events `tenant.created`,
        `tenant.renamed`, `tenant.state`, `tenant.hosts`, `tenant.quotas`, `tenant.sign_in_methods`, `tenant.sign_in`,
        `tenant.own_providers`, `tenant.provider`,
        `tenant.exported`, `tenant.restored`, `tenant.key_rotated` and `tenant.deleted`. An application
        follows the list by asking again with the last `id` it saw."""
        if isinstance(after, bool) or not isinstance(after, int) or after < 0:
            raise Refused("invalid", "after: a whole number from 0")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise Refused("invalid", "limit: a whole number from 1 to 1000")
        return self._hoster.events(after, limit)

    def _gc_due(self, now: float) -> list:
        """The tenants one housekeeping run cleans (T-180): every tenant used since the last run, and of the others
        those not cleaned within `SWEEP_SEC` — the longest ago first, at most `ceil(N / SWEEP_RUNS)` per run, so a
        day of runs reaches every tenant without opening a thousand files at once. Archived tenants never (T-177)."""
        with self._lock:
            used, self._used = self._used, set()
        active = sorted(t for t, state in self._hoster.states().items() if state != "archived")
        self._cleaned = {t: v for t, v in self._cleaned.items() if t in active}  # deleted tenants drop out
        due = [t for t in active if t in used]
        rest = sorted(
            (t for t in active if t not in used and now - self._cleaned.get(t, 0) >= SWEEP_SEC),
            key=lambda t: (self._cleaned.get(t, 0), t),
        )
        return due + rest[: -(-len(active) // SWEEP_RUNS)]

    def gc(self) -> dict:
        """One housekeeping run across the tenants (T-198) — the server's hourly run, for an installation that runs
        its own scheduler: call it every hour. It cleans every tenant used since the last run and, of the others,
        those not cleaned within a day — the longest ago first, a share per run, so a day of hourly runs reaches every
        tenant without opening all files at once; archived tenants never. Returns `{"cleaned": [ID, …], "failed":
        [ID, …]}`; a failed tenant is logged and due again in the next run. A single tenant's `gc()` stays the way for
        a cleanup now (`with tenants.open(id) as auth: auth.gc()`)."""
        return self._gc_all()

    def _gc_all(self, now: Optional[float] = None) -> dict:
        """`gc()` of the tenants that are due (`_gc_due`). A tenant opened only for it is the first to close again;
        the tenants requests are using keep their place in the set. `now` for tests."""
        import time

        now = time.time() if now is None else now
        out: dict = {"cleaned": [], "failed": []}
        for tenant_id in self._gc_due(now):
            try:
                entry = self._acquire(tenant_id, cold=True)
                try:
                    entry.auth.gc()
                finally:
                    self._release(entry)
                self._cleaned[tenant_id] = now
                out["cleaned"].append(tenant_id)
            except Exception as e:  # noqa: BLE001 — one tenant's failure must not stop the others' housekeeping
                out["failed"].append(tenant_id)
                security.seclog.error(
                    "Housekeeping (gc) of the tenant %s failed: %s: %s", tenant_id, type(e).__name__, e
                )
        return out

    def close(self) -> None:
        """Close every open tenant and the hoster database — idempotent."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            entries = list(self._cache.values()) + self._stale
            self._cache.clear()
            self._stale = []
        for e in entries:
            e.auth.close()
        self._hoster.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def _hoster_path(path: str) -> bool:
    return path == HOSTER_API_PREFIX or path.startswith(HOSTER_API_PREFIX + "/")


#: The forward-auth routes (`_routes_forward`), with or without a mount prefix: their tenant is the one of the
#: application's host in X-Forwarded-Host (T-176).
_FORWARD_PATHS = ("/auth/forward", "/auth/verify")


def _forward_path(path: str) -> bool:
    return path.endswith(_FORWARD_PATHS)


def _panel_path(path: str) -> bool:
    from ._hoster_panel import is_panel_path

    return is_panel_path(path)


async def _not_found(scope, send, status: int = 404) -> None:
    """404 (403 for a locked tenant, 503) without a page of any tenant — the request reached no tenant."""
    if scope.get("type") == "websocket":
        await send({"type": "websocket.close", "code": 1008})
        return
    if scope.get("type") != "http":
        return
    body = {404: b'{"detail":"Not Found"}', 403: b'{"detail":"Tenant locked"}'}.get(
        status, b'{"detail":"Service Unavailable"}'
    )
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
        }
    )
    await send({"type": "http.response.body", "body": body})
