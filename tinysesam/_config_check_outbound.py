"""Configuration rules of the outbound guard (T-239): `oidc_outbound_guard`, `ldap_outbound_guard`,
`outbound_guard_hosts`. Split from `config_check` like the other feature rules (T-112); called from its provider checks.

A guarded provider is checked again at every connection (`_outbound`); these rules refuse a configuration whose
guard could never let a connection through or would have to weaken a check: an OIDC issuer that is not https, a
directory without TLS, a directory whose certificate is not verified, an allow list that is not a list of host names.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from ._config_check_base import _an, _t


def outbound_findings(config, error: list) -> None:
    hosts = getattr(config, "outbound_guard_hosts", None) or []
    if not isinstance(hosts, (list, tuple)) or not all(
        isinstance(h, str) and h.strip() and "/" not in h and ":" not in h.strip("[]") for h in hosts
    ):
        error.append(_t(config, 'outbound_guard_hosts: a list of host names like "idp.example.com" or "*.example.com"'))
    if _an(config, "oidc_enabled") and _an(config, "oidc_outbound_guard"):
        parts = urlsplit(str(getattr(config, "oidc_issuer", "") or ""))
        if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
            error.append(
                _t(
                    config,
                    "oidc_outbound_guard: the issuer {issuer!r} is no https address with a host name — a guarded "
                    "provider is reached over https only.",
                    issuer=str(getattr(config, "oidc_issuer", "")),
                )
            )
    if _an(config, "ldap_enabled") and _an(config, "ldap_outbound_guard"):
        url = str(getattr(config, "ldap_url", "") or "")
        parts = urlsplit(url)
        tls = parts.scheme.lower() == "ldaps" or (parts.scheme.lower() == "ldap" and _an(config, "ldap_start_tls"))
        if not tls or not parts.hostname:
            error.append(
                _t(
                    config,
                    "ldap_outbound_guard: the directory {url!r} is reached over ldaps:// or ldap:// with "
                    "ldap_start_tls only, with a host name.",
                    url=url,
                )
            )
        if not _an(config, "ldap_tls_verify"):
            error.append(
                _t(
                    config,
                    "ldap_outbound_guard with ldap_tls_verify=False: the guard verifies the directory's certificate "
                    "against its host name — set ldap_tls_verify=True (and ldap_tls_ca_file for an own CA).",
                )
            )
