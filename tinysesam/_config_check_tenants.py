"""Configuration rules for tenants (T-170, ADR-20): the shape of `tenants` and what tenant mode needs.

Split like the other feature rules (T-112); `config_check` re-exports `tenant_findings`. Without `tenants` nothing
here runs beyond one truth test.
"""

from __future__ import annotations

from . import security
from ._config_check_base import _t

#: The keys of `TinySesamConfig.tenants`.
TENANT_KEYS = (
    "hoster_db",
    "directory",
    "open_max",
    "hoster_host",
    "hoster_api_per_address_minute",
    "hoster_api_per_key_minute",
    "hoster_api_transfer_per_key_hour",
    "hoster_api_restore_max_mib",
    "provider_hosts",
)
#: The ranges of the hoster API's transfer limits (T-190): exports and restores per key and hour, the largest package.
TRANSFER_LIMITS = {"hoster_api_transfer_per_key_hour": 1000, "hoster_api_restore_max_mib": 65536}
#: Largest budget of the hoster API per minute (T-207) — beyond it the limiter protects nothing.
BUDGET_LIMIT = 100000
#: Largest `open_max`: every open tenant holds a database connection and its in-memory state.
OPEN_MAX_LIMIT = 10000
#: How many tenant IDs a warning names before it counts the rest (an instance is designed for 1,000 tenants).
NAMED_MAX = 10


def missing_alias_warning(config, tenant_ids: list) -> str:
    """The warning for tenants without an alias host while OAuth is on (T-203) — "" when there is none or OAuth is
    off. Such a tenant has no OAuth resource (they lie on its alias hosts, T-193), so OAuth is off for it. `Tenants`
    logs it at start for all of them and when the hoster creates a tenant or sets its hosts; at most `NAMED_MAX` IDs,
    the rest counted. (Its name carries no "auth": CodeQL counts what a function named so returns as a password,
    py/clear-text-logging-sensitive-data, and this text goes to the log.)"""
    if not getattr(config, "oauth_enabled", False) or not tenant_ids:
        return ""
    named = ", ".join(tenant_ids[:NAMED_MAX])
    if len(tenant_ids) > NAMED_MAX:
        named += f" (+{len(tenant_ids) - NAMED_MAX})"
    return _t(
        config,
        "oauth_enabled=True, but {count} tenant(s) have no alias host: {tenants} — a tenant's OAuth "
        "resources lie on its alias hosts, so OAuth is off for them (no authorization server, no access "
        "token) until set_tenant_hosts gives them an application host.",
        count=len(tenant_ids),
        tenants=named,
    )


def tenant_findings(config) -> list:
    """The errors of a configuration with tenants — empty without tenants."""
    tenants = getattr(config, "tenants", None)
    if not tenants:
        return []
    if not isinstance(tenants, dict):
        return [
            _t(
                config,
                "tenants: a table with hoster_db (and optionally directory, open_max, hoster_host, "
                "hoster_api_per_address_minute, hoster_api_per_key_minute, hoster_api_transfer_per_key_hour, "
                "hoster_api_restore_max_mib) — or empty",
            )
        ]
    error = []
    unknown = sorted(str(k) for k in tenants if k not in TENANT_KEYS)
    if unknown:
        error.append(
            _t(
                config,
                "tenants: unknown key(s) {keys} — the keys are {known}",
                keys=", ".join(unknown),
                known=", ".join(TENANT_KEYS),
            )
        )
    hoster_db = tenants.get("hoster_db")
    db_path = str(getattr(config, "db_path", "") or "")
    if not isinstance(hoster_db, str) or not hoster_db.strip() or hoster_db.strip() == ":memory:":
        error.append(_t(config, "tenants.hoster_db: the path of the hoster database file (created on the first start)"))
    elif hoster_db == db_path:
        error.append(
            _t(
                config,
                "tenants.hoster_db is db_path: the hoster database is a file of its own, db_path is "
                "the database of the tenant main",
            )
        )
    directory = tenants.get("directory", "")
    if not isinstance(directory, str):
        error.append(_t(config, "tenants.directory: the folder of the tenant databases (a path)"))
    open_max = tenants.get("open_max", 64)
    if isinstance(open_max, bool) or not isinstance(open_max, int) or not 1 <= open_max <= OPEN_MAX_LIMIT:
        error.append(
            _t(config, "tenants.open_max={v!r}: a whole number from 1 to {limit}", v=open_max, limit=OPEN_MAX_LIMIT)
        )
    budgets = {}
    for key in ("hoster_api_per_address_minute", "hoster_api_per_key_minute"):
        value = tenants.get(key)
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= BUDGET_LIMIT:
            error.append(
                _t(
                    config,
                    "tenants.{key}={v!r}: requests per minute, a whole number from 1 to {limit}",
                    key=key,
                    v=value,
                    limit=BUDGET_LIMIT,
                )
            )
        else:
            budgets[key] = value
    for key, limit in TRANSFER_LIMITS.items():
        value = tenants.get(key)
        if value is not None and (isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= limit):
            error.append(
                _t(config, "tenants.{key}={v!r}: a whole number from 1 to {limit}", key=key, v=value, limit=limit)
            )
    if len(budgets) == 2 and budgets["hoster_api_per_key_minute"] > budgets["hoster_api_per_address_minute"]:
        error.append(
            _t(
                config,
                "tenants.hoster_api_per_key_minute={k} is above hoster_api_per_address_minute={a}: "
                "the address is counted first, so a key never gets more than its address",
                k=budgets["hoster_api_per_key_minute"],
                a=budgets["hoster_api_per_address_minute"],
            )
        )
    provider_hosts = tenants.get("provider_hosts", [])
    if not isinstance(provider_hosts, list) or not all(
        isinstance(h, str) and h.strip() and "/" not in h and ":" not in h for h in provider_hosts
    ):
        error.append(
            _t(
                config,
                'tenants.provider_hosts: the hosts a tenant\'s own provider may have, like "idp.example.com" or '
                '"*.example.com" (T-239) — a list, empty for any public host',
            )
        )
    hoster_host = tenants.get("hoster_host", "")
    from ._hoster_store import host_form

    if hoster_host != "" and (
        not isinstance(hoster_host, str)
        or not host_form(hoster_host)
        or host_form(hoster_host) != hoster_host.strip().lower().rstrip(".")
    ):
        error.append(
            _t(
                config,
                "tenants.hoster_host={v!r}: a host name without scheme or port — the host of the "
                "hoster API and the hoster panel (the reserved tenant hoster)",
                v=hoster_host,
            )
        )
    elif hoster_host and host_form(hoster_host) == host_form(security.host_name(getattr(config, "base_url", "") or "")):
        error.append(
            _t(
                config,
                "tenants.hoster_host is the host of base_url: the tenant hoster needs a host of its "
                "own, the host of base_url belongs to the tenant main",
            )
        )
    if str(getattr(config, "cookie_domain", "") or "").strip():
        error.append(
            _t(
                config,
                "tenants: cookie_domain={v!r} would carry one session cookie across the hosts of "
                "different tenants — with tenants the session cookies are host-only per tenant host; "
                "leave cookie_domain empty",
                v=config.cookie_domain,
            )
        )
    from ._tenant_hosts import foreign_targets

    for field, value in foreign_targets(config):
        error.append(
            _t(
                config,
                "tenants: {field} names {value!r} — with tenants an absolute target lies on the host of "
                "base_url (every tenant gets it on its primary host) or is a path; a target on another "
                "host belongs to the tenant main alone, and no other tenant could follow it",
                field=field,
                value=value,
            )
        )
    if not db_path or db_path == ":memory:":
        error.append(_t(config, "tenants: db_path must be a file — it is the database of the tenant main"))
    base_host = security.host_name(getattr(config, "base_url", "") or "")
    if not host_form(base_host):
        error.append(
            _t(
                config,
                "tenants: base_url with a host name is required — its host is the primary host name of "
                "the tenant main, and every tenant's base_url takes its scheme, port and path",
            )
        )
    return error
