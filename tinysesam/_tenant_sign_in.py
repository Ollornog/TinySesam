"""The sign-in of a tenant (T-174, ADR-20 point 7): what the hoster allows, what the tenant chose within it, and the
configuration that follows from both.

Two levels. The **hoster** allows methods per tenant (`sign_in_methods` in the hoster database; `[]` = no
restriction). The **tenant's choice** — its methods within that list and its own OIDC provider or LDAP directory — is
kept in the tenant's own database (setting `tenant_sign_in`), the provider's secret encrypted with the tenant's key
(its vault; `main`: the instance key), never in the hoster database. `Tenants` builds a tenant's configuration from the
instance configuration with `overrides(...)`: a method the hoster does not allow is off whatever was chosen, a chosen
method is on only when allowed; nothing switches a method on by being allowed alone. Without an allowance and a choice
the configuration stays exactly as configured — `main` of an existing installation signs in as before.

SAML stays per instance (ADR-20, settled 2026-11-28).
"""

from __future__ import annotations

import copy
import json
from typing import Any, Optional

from . import vault as _vault
from ._hoster_store import SIGN_IN_METHODS, Refused, checked_sign_in_methods

#: The setting in the tenant's database that holds its choice.
SETTING = "tenant_sign_in"

#: The keys of a tenant's own provider and their type; each becomes the configuration field `oidc_<key>` / `ldap_<key>`.
OIDC_KEYS = {
    "name": str,
    "issuer": str,
    "client_id": str,
    "client_secret": str,
    "scopes": str,
    "group_claim": str,
    "group_role_map": dict,
    "allowed_groups": list,
    "auto_create": bool,
}
LDAP_KEYS = {
    "url": str,
    "start_tls": bool,
    "user_dn_template": str,
    "bind_dn": str,
    "bind_password": str,
    "user_base": str,
    "user_filter": str,
    "attr_email": str,
    "attr_name": str,
    "group_attr": str,
    "group_role_map": dict,
    "allowed_groups": list,
    "auto_create": bool,
}
PROVIDERS = {"oidc": OIDC_KEYS, "ldap": LDAP_KEYS}

#: The secret of each provider: stored encrypted, shown only as `<key>_set`.
SECRETS = {"oidc": "client_secret", "ldap": "bind_password"}

#: The marker of a provider the tenant's administrators set (T-239): `"set_by": "tenant"` — every connection to it
#: passes the outbound guard (`oidc_outbound_guard` / `ldap_outbound_guard`). A provider the hoster set carries none.
SET_BY = "set_by"

#: The key of each provider that names where the instance connects: a new address never keeps a stored secret.
ADDRESS = {"oidc": "issuer", "ldap": "url"}

#: The methods a person signs in with (at least one must be chosen); `totp`, `signup` and `trusted_browser` come on
#: top.
FIRST_FACTORS = ("passkey", "password", "oidc", "ldap")


def _context(tenant_id: str, kind: str, key: str) -> str:
    return _vault.context("setting.tenant_sign_in", tenant_id, kind, key)


def checked(methods, oidc, ldap, allowed: list, by_tenant: bool = False, hosts: tuple = ()) -> Optional[dict]:
    """A tenant's choice, checked: `None` (back to the configured sign-in) or `{"methods", "oidc"?, "ldap"?}`.
    `not_allowed` for a method the hoster does not allow, `invalid` for anything malformed. `by_tenant`: the tenant's
    administrators set it (T-239) — a provider must be reachable under the outbound guard (`address_refused`; `hosts`:
    the hoster's allow list) and is marked `set_by: tenant`."""
    if methods is None:
        if oidc or ldap:
            raise Refused("invalid", "sign-in: a provider needs the methods it belongs to")
        return None
    methods = checked_sign_in_methods(methods)
    refused = [m for m in methods if allowed and m not in allowed]
    if refused:
        raise Refused("not_allowed", f"sign-in: the hoster does not allow {', '.join(refused)} for this tenant")
    if not any(m in FIRST_FACTORS for m in methods):
        raise Refused("invalid", "sign-in: at least one of " + ", ".join(FIRST_FACTORS))
    if "totp" in methods and not ({"password", "ldap"} & set(methods)):
        raise Refused("invalid", "sign-in: totp is the second factor after a password (password or ldap)")
    if "trusted_browser" in methods and "totp" not in methods:
        raise Refused("invalid", "sign-in: trusted_browser skips the totp step — it needs totp")
    out: dict = {"methods": methods}
    for kind, given in (("oidc", oidc), ("ldap", ldap)):
        if given is None:
            continue
        keys = PROVIDERS[kind]
        if not isinstance(given, dict):
            raise Refused("invalid", f"sign-in: {kind} is an object of " + ", ".join(keys))
        if kind not in methods:
            raise Refused("invalid", f"sign-in: an {kind} provider without the method {kind}")
        for key, value in given.items():
            if key not in keys:
                raise Refused("invalid", f"sign-in: {kind}.{str(key)[:40]} is unknown — known are " + ", ".join(keys))
            if keys[key] is bool and not isinstance(value, bool) or not isinstance(value, keys[key]):
                raise Refused("invalid", f"sign-in: {kind}.{key} is a {keys[key].__name__}")
        out[kind] = dict(given)
        if by_tenant:
            why = address_refused(kind, out[kind], hosts)
            if why:
                raise Refused("invalid", f"sign-in: {kind}: {why}")
            out[kind][SET_BY] = "tenant"
    return out


def address_refused(kind: str, provider: dict, hosts=()) -> Optional[str]:
    """Why the outbound guard could never connect to this provider (T-239) — checked when it is saved; the address
    it resolves to is checked again at every connection (`_outbound`). None when it may be tried."""
    import ipaddress
    from urllib.parse import urlsplit

    from . import _outbound

    value = str(provider.get(ADDRESS[kind]) or "")
    parts = urlsplit(value)
    if kind == "oidc" and (parts.scheme != "https" or parts.query or parts.fragment):
        return "the issuer is an https address (no query, no fragment)"
    if kind == "ldap" and not (
        parts.scheme == "ldaps" or (parts.scheme == "ldap" and provider.get("start_tls") is True)
    ):
        return "the directory is reached over ldaps:// or ldap:// with start_tls only"
    if parts.username or parts.password or not parts.hostname:
        return "an address with a host name and nothing before it"
    try:
        parts.port  # noqa: B018 — a port out of range raises here
    except ValueError:
        return "the port is out of range"
    try:
        literal = ipaddress.ip_address(parts.hostname)
    except ValueError:
        literal = None
    why = _outbound.blocked(literal) if literal is not None else None
    if why:
        return f"{literal} is a {why}"
    if not _outbound.host_allowed(parts.hostname, hosts):
        return f"{parts.hostname} is not on the hoster's list of provider hosts"
    return None


def keep_stored(choice: Optional[dict], stored: Optional[dict], cfg) -> Optional[dict]:
    """What a change leaves out stays: a provider not given keeps the stored one — also while its method is not chosen
    (T-187: switching `ldap` off and on again keeps the directory the hoster set), a provider's secret not given keeps
    the stored secret — a form need not show either to change something else. A chosen `oidc` or `ldap` without a
    provider of the tenant's or the instance's is `invalid`. A provider the tenant sets (T-239) keeps a stored secret
    only for the same address: a new issuer or directory never receives the secret the hoster (or anyone) stored for
    the old one — `invalid` until the secret is given again."""
    if choice is None:
        return choice
    stored = stored or {}
    for kind, key in SECRETS.items():
        old = stored.get(kind) or {}
        if kind not in choice and old:
            choice[kind] = dict(old)
        elif kind in choice and key not in choice[kind] and old.get(key):
            moved = choice[kind].get(ADDRESS[kind]) != old.get(ADDRESS[kind])
            if choice[kind].get(SET_BY) == "tenant" and moved:
                raise Refused("invalid", f"sign-in: {kind}: a new {ADDRESS[kind]} needs its {key} again")
            choice[kind][key] = old[key]
        if kind not in choice["methods"]:
            continue
        if kind not in choice and not getattr(cfg, f"{kind}_enabled"):
            raise Refused(
                "invalid", f"sign-in: {kind} needs a provider — the tenant's own ({kind}: …) or the instance's"
            )
    return choice


def provider_changes(stored: Optional[dict], choice: Optional[dict]) -> list:
    """What changed of the tenant's own providers (T-239), one entry per kind: `{"kind", "host", "secret", "set_by"}`
    — `host` the provider's host (empty when it is gone), `secret` `changed`, `kept`, `removed` or `none`. Never a
    secret, never the rest of the address."""
    from urllib.parse import urlsplit

    out = []
    for kind, key in SECRETS.items():
        old, new = (stored or {}).get(kind) or {}, (choice or {}).get(kind) or {}
        if old == new:
            continue
        if not new:
            secret = "removed" if old.get(key) else "none"
        elif not new.get(key):
            secret = "none"
        else:
            secret = "kept" if new.get(key) == old.get(key) else "changed"
        host = urlsplit(str(new.get(ADDRESS[kind]) or "")).hostname or ""
        out.append({"kind": kind, "host": host, "secret": secret, "set_by": new.get(SET_BY, "hoster") if new else ""})
    return out


def change_text(change: dict) -> str:
    """One change as the detail of the audit event `provider_changed`."""
    return " ".join(f"{k}={change[k] or '-'}" for k in ("kind", "host", "secret", "set_by"))


def write(store, tenant_id: str, choice: Optional[dict]) -> None:
    """Store a tenant's choice in its database, the secrets encrypted with its vault; `None` removes it."""
    if choice is None:
        store.set_setting(SETTING, "")
        return
    data = copy.deepcopy(choice)
    for kind, key in SECRETS.items():
        if data.get(kind, {}).get(key):
            data[kind][key] = store.vault.encrypt(data[kind][key], _context(tenant_id, kind, key))
    store.set_setting(SETTING, json.dumps(data, sort_keys=True))


def secret_paths() -> list:
    """The JSON paths of the encrypted values in the setting (`$.oidc.client_secret`, `$.ldap.bind_password`) — for
    counting the key IDs they name (`Store.ciphertext_counts`, the restore check of a backup)."""
    return [f"$.{kind}.{key}" for kind, key in SECRETS.items()]


def reencrypt(store, tenant_id: str) -> int:
    """Rewrite the secrets of a tenant's stored choice with the ACTIVE vault key (B-24) — `tinysesam keys reencrypt`
    after a rotation, so retiring the previous key leaves the provider secret readable. A choice the service changed
    meanwhile (read again just before the write) stays. Returns the number of secrets rewritten."""
    raw = store.get_setting("tenant_sign_in")
    if not raw:
        return 0
    data = json.loads(raw)
    done = 0
    for kind, key in SECRETS.items():
        value = (data.get(kind) or {}).get(key)
        if value and store.vault.needs_rewrite(value):
            context = _context(tenant_id, kind, key)
            data[kind][key] = store.vault.encrypt(store.vault.decrypt(value, context), context)
            done += 1
    if done and store.get_setting("tenant_sign_in") == raw:  # changed meanwhile: it stays, the next run takes it
        store.set_setting(SETTING, json.dumps(data, sort_keys=True))
        return done
    return 0


def read(path: str, tenant_id: str, vault) -> Optional[dict]:
    """A tenant's choice from its database (read-only, before its `TinySesam` is built), the secrets decrypted —
    None when it has none."""
    from .store import read_setting

    value = read_setting(path, SETTING)
    if not value:
        return None
    data = json.loads(value)
    for kind, key in SECRETS.items():
        if data.get(kind, {}).get(key):
            data[kind][key] = vault.decrypt(data[kind][key], _context(tenant_id, kind, key))
    return data


def shown(choice: Optional[dict]) -> dict:
    """A choice as it is shown: the secrets only as `<key>_set`."""
    if choice is None:
        return {"methods": None, "oidc": None, "ldap": None}
    out: dict = {"methods": list(choice["methods"])}
    for kind, key in SECRETS.items():
        given = choice.get(kind)
        if given is None:
            out[kind] = None
            continue
        out[kind] = {k: v for k, v in given.items() if k != key}
        out[kind][f"{key}_set"] = bool(given.get(key))
    return out


def overrides(cfg, allowed: list, choice: Optional[dict]) -> dict:
    """The configuration fields a tenant's sign-in changes: `{}` without allowance and choice (exactly as configured)."""
    chosen = None if choice is None else set(choice["methods"])
    if not allowed and chosen is None:
        return {}

    def on(method: str, configured) -> bool:
        if allowed and method not in allowed:
            return False
        if chosen is not None:
            return method in chosen
        return bool(configured)

    totp = on("totp", cfg.totp_enabled)
    out: dict[str, Any] = {
        "passkey_enabled": on("passkey", cfg.passkey_enabled),
        "password_enabled": on("password", cfg.password_enabled),
        "totp_enabled": totp,
        "allow_signup": on("signup", cfg.allow_signup),
        # T-209: the trusted browser — the instance's days when on, 0 when off (a tenant sets no number).
        "mfa_remember_days": int(cfg.mfa_remember_days) if on("trusted_browser", cfg.mfa_remember_days > 0) else 0,
    }
    if chosen is not None:
        # Chosen, TOTP is the required second factor after a password (password + TOTP) — the factor chain; without
        # it no chain (the tenant chose its methods, not the instance's chain).
        out["login_chain"] = ["password", "totp"] if totp and "password" in chosen else []
        out["login_chain_strict"] = True
    elif not totp:
        out["login_chain"] = [step for step in (cfg.login_chain or []) if step != "totp"]
    for kind in ("oidc", "ldap"):
        enabled = on(kind, getattr(cfg, f"{kind}_enabled"))
        out[f"{kind}_enabled"] = enabled
        own = (choice or {}).get(kind)
        if enabled and own:
            out.update({f"{kind}_{k}": v for k, v in own.items() if k != SET_BY})
            if own.get(SET_BY) == "tenant":
                # T-239: set by the tenant's administrators — every connection to it passes the outbound guard, with
                # the hoster's allow list.
                out[f"{kind}_outbound_guard"] = True
                out["outbound_guard_hosts"] = list(((getattr(cfg, "tenants", None) or {}).get("provider_hosts")) or [])
    return out


def effective(cfg) -> list:
    """The methods a configuration offers, in the order of `SIGN_IN_METHODS`."""
    flags = {
        "passkey": cfg.passkey_enabled,
        "password": cfg.password_enabled,
        "totp": cfg.totp_enabled,
        "oidc": cfg.oidc_enabled,
        "ldap": cfg.ldap_enabled,
        "signup": cfg.allow_signup,
        "trusted_browser": cfg.mfa_remember_days > 0,
    }
    return [m for m in SIGN_IN_METHODS if flags[m]]
