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

#: The methods a person signs in with (at least one must be chosen); `totp`, `signup` and `trusted_browser` come on
#: top.
FIRST_FACTORS = ("passkey", "password", "oidc", "ldap")


def _context(tenant_id: str, kind: str, key: str) -> str:
    return _vault.context("setting.tenant_sign_in", tenant_id, kind, key)


def checked(methods, oidc, ldap, allowed: list) -> Optional[dict]:
    """A tenant's choice, checked: `None` (back to the configured sign-in) or `{"methods", "oidc"?, "ldap"?}`.
    `not_allowed` for a method the hoster does not allow, `invalid` for anything malformed."""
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
    return out


def keep_stored(choice: Optional[dict], stored: Optional[dict], cfg) -> Optional[dict]:
    """What a change leaves out stays: a provider not given keeps the stored one — also while its method is not chosen
    (T-187: switching `ldap` off and on again keeps the directory the hoster set), a provider's secret not given keeps
    the stored secret — a form need not show either to change something else. A chosen `oidc` or `ldap` without a
    provider of the tenant's or the instance's is `invalid`."""
    if choice is None:
        return choice
    stored = stored or {}
    for kind, key in SECRETS.items():
        if kind not in choice and stored.get(kind):
            choice[kind] = dict(stored[kind])
        elif kind in choice and key not in choice[kind] and (stored.get(kind) or {}).get(key):
            choice[kind][key] = stored[kind][key]
        if kind not in choice["methods"]:
            continue
        if kind not in choice and not getattr(cfg, f"{kind}_enabled"):
            raise Refused(
                "invalid", f"sign-in: {kind} needs a provider — the tenant's own ({kind}: …) or the instance's"
            )
    return choice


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
            out.update({f"{kind}_{k}": v for k, v in own.items()})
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
