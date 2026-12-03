"""What a tenant trusts (T-192, ADR-20 point 10): its own host names, never another tenant's.

The instance configuration is `main`'s. A tenant built from it used to inherit its host lists as they were:
`trusted_redirect_hosts` (every `next=` target and redirect), `oidc_clients` and `forward_apps` (keyed by application
host) and the absolute page targets `totp_path`, `reset_path` and the top bar links. A tenant then accepted a redirect
to a host of `main`, sent its second sign-in step or its reset links to `main`'s pages and offered `main`'s
applications in its frame.

A tenant other than `main` now trusts exactly its host names from the hoster database (the primary one and its
aliases): the hoster extends that circle with `set_tenant_hosts`, the same list its gate tokens are issued for (T-176)
and the forward-auth decision is routed by. Entries of the host-keyed tables stay only for its own hosts; an absolute
page target on the host of `base_url` follows the tenant to its primary host, as `base_url` itself does. `main` keeps
the configured lists and gains its aliases. The instance check (`findings`) refuses, with tenants, an absolute page
target on any other host: no tenant could follow it, and every tenant must start with the configuration it derives.

OAuth resources (T-193) follow the same circle: a tenant other than `main` gets the path of every configured resource
on each of its alias hosts (`resources`) — the hosts forward auth routes to it, so its access tokens are checked by
its own store. The hoster adds a resource host with `set_tenant_hosts`; there is no list per tenant to keep. A tenant
without an alias has no resource, and OAuth is off for it (T-203, `oauth_off`): no authorization server, no token that
no resource would accept — until the hoster gives it an application host.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit, urlunsplit

from . import security
from ._hoster_store import host_form

#: The settings whose absolute values must lie on an own host (`config_check`): one target each.
PAGE_FIELDS = ("totp_path", "reset_path")
#: The settings whose entries are (title, target[, visibility]) links with the same rule.
LINK_FIELDS = ("topbar_links", "topbar_menu_links")
#: OAuth of a tenant without a resource (T-203): the server and the switches that need it, all off.
OAUTH_OFF = {
    "oauth_enabled": False,
    "oauth_service_clients": False,
    "oauth_pairing_consent_enabled": False,
    "oauth_resources": [],
}


def _host_of(value: Any) -> str:
    """The host form of an absolute http(s) address, else "" (a path, anything else)."""
    if not isinstance(value, str) or "://" not in value:
        return ""
    try:
        return host_form(urlsplit(value).hostname or "")
    except ValueError:
        return ""


def _rebase(value: Any, main_host: str, primary: str) -> Any:
    """An absolute address on the host of `base_url` moved to the tenant's primary host — scheme, port, path stay."""
    if not main_host or _host_of(value) != main_host:
        return value
    parts = urlsplit(value)
    port = f":{parts.port}" if parts.port else ""
    return urlunsplit((parts.scheme, primary + port, parts.path, parts.query, parts.fragment))


def _links(links: Any, main_host: str, primary: str) -> Any:
    if not isinstance(links, (list, tuple)):
        return links
    out = []
    for link in links:
        if isinstance(link, (list, tuple)) and len(link) >= 2:
            link = type(link)([link[0], _rebase(link[1], main_host, primary), *link[2:]])
        out.append(link)
    return out


def overrides(cfg, tenant_id: str, hosts: list, main_tenant: str) -> dict:
    """The configuration fields that bind a tenant to its host names (`hosts`, the primary one first)."""
    own = [h for h in hosts if h]
    if tenant_id == main_tenant:
        configured = list(cfg.trusted_redirect_hosts or [])
        known = {host_form(security.host_name(h)) for h in configured}
        return {"trusted_redirect_hosts": configured + [h for h in own if h not in known]}
    keep = set(own)

    def mine(table: Any) -> dict:
        return {k: v for k, v in (table or {}).items() if host_form(security.host_name(k)) in keep}

    main_host = host_form(security.host_name(cfg.base_url or ""))
    apps = mine(cfg.forward_apps)
    out: dict = {
        "trusted_redirect_hosts": own,
        "oidc_clients": mine(cfg.oidc_clients),
        "forward_apps": apps,
        "oauth_resources": resources(cfg.oauth_resources, own[1:]),
    }
    if oauth_off(cfg, tenant_id, own, main_tenant):
        out.update(OAUTH_OFF)
    for name in PAGE_FIELDS:
        out[name] = _rebase(getattr(cfg, name), main_host, own[0])
    for name in LINK_FIELDS:
        out[name] = _links(getattr(cfg, name), main_host, own[0])
    frame = host_form(str(cfg.forward_frame_default or ""))
    if frame and frame not in {host_form(security.host_name(k)) for k in apps}:
        out["forward_frame_default"] = ""
    return out


def oauth_off(cfg, tenant_id: str, hosts: list, main_tenant: str) -> bool:
    """True when OAuth is on for the instance but a tenant other than `main` has no alias host (T-203): it has no
    resource (`resources`), so its OAuth server is off — with it on, every token it issued would be accepted nowhere,
    and the configuration check demands a resource while OAuth is on."""
    return bool(cfg.oauth_enabled) and tenant_id != main_tenant and len([h for h in hosts if h]) < 2


def resources(configured: Any, aliases: list) -> list:
    """A tenant's OAuth resources (T-193): the path of every configured resource on every alias host of the tenant —
    scheme, port and path stay, the host is the alias. The primary host is TinySesam's own address (`base_url`), never a
    resource. Without an alias there is none (T-203: OAuth is off for that tenant, `oauth_off`)."""
    out: list = []
    for value in configured or []:
        if not isinstance(value, str) or "://" not in value:
            continue
        try:
            parts = urlsplit(value)
            port = f":{parts.port}" if parts.port else ""
        except ValueError:
            continue
        for host in aliases:
            moved = urlunsplit((parts.scheme, host + port, parts.path, parts.query, parts.fragment))
            if moved not in out:
                out.append(moved)
    return out


def foreign_targets(config) -> list:
    """With tenants: the absolute page targets and top bar link targets on a host other than that of `base_url`, as
    `(field, value)` — no tenant but `main` could follow them."""
    main_host = host_form(security.host_name(getattr(config, "base_url", "") or ""))
    found = []
    for name in PAGE_FIELDS:
        value = getattr(config, name, None)
        host = _host_of(value)
        if host and host != main_host:
            found.append((name, value))
    for name in LINK_FIELDS:
        links = getattr(config, name, None) or []
        for link in links if isinstance(links, (list, tuple)) else []:
            if isinstance(link, (list, tuple)) and len(link) >= 2:
                host = _host_of(link[1])
                if host and host != main_host:
                    found.append((name, link[1]))
    return found
