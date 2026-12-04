"""The outbound guard for a provider a tenant's administrators set themselves (T-239).

A tenant's own OIDC provider or LDAP directory is a server this instance connects to. When the hoster lets a tenant's
administrators set it (`Tenants.set_tenant_own_providers`), a customer chooses where the instance connects — and could
point it into the hoster's network (SSRF: the discovery fetch, an LDAP bind to loopback, a private range or a cloud
metadata address). A check when the address is saved leaves DNS rebinding open (the name resolves to a public address
at the check, to a private one at the connection), so the check happens **when the connection is made**:

1. the host name is resolved once;
2. every address it resolves to must be a public one — refused: loopback, private ranges, the shared address space
   (100.64.0.0/10, also a cloud metadata range), link-local (169.254.0.0/16 with the metadata address, fe80::/10),
   ULA (fc00::/7), unspecified, multicast, reserved; an IPv6 address that embeds an IPv4 one (`::ffff:127.0.0.1`,
   6to4, Teredo, NAT64) is judged by the embedded one;
3. the connection goes to exactly that address — no second lookup;
4. TLS is checked against the host name (SNI and certificate), never the address.

OIDC: every request to such a provider — discovery, JWKS, token, refresh, userinfo — goes through `http_client()`:
https only, no redirects followed, no proxy from the environment. LDAP: `ldap_target()` gives the address and the
TLS settings for every connection (`ldaps://` or StartTLS only, certificate always verified). A refusal is
`OutboundRefused` — for the sign-in an unreachable provider, never a wrong password — and a warning on
`tinysesam.security` (host and reason, never a secret).

The hoster's own providers (set through `set_tenant_sign_in` or the hoster API) and the instance's are not guarded:
the hoster trusts itself.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
from typing import Optional

from . import security

#: The shared address space (RFC 6598, carrier-grade NAT) — a cloud's metadata service may answer in it, too.
_SHARED = ipaddress.ip_network("100.64.0.0/10")
#: NAT64 prefixes (RFC 6052, RFC 8215): the last 32 bits are an IPv4 address the gateway connects to.
_NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))


class OutboundRefused(ConnectionError):
    """The guard refused a connection to a tenant's provider: the host, and why."""


def blocked(address) -> Optional[str]:
    """Why a connection to this address is refused — None for a public address."""
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if embedded is None and any(ip in net for net in _NAT64):
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if embedded is not None:
            inner = blocked(embedded)
            return f"{inner} (embedded in {ip})" if inner else None
    for test, why in (
        (ip.is_unspecified, "unspecified address"),
        (ip.is_loopback, "loopback"),
        (ip.is_link_local, "link-local (cloud metadata)"),
        (ip.is_multicast, "multicast"),
        (ip.version == 4 and ip in _SHARED, "shared address space (cloud metadata)"),
        (ip.is_reserved, "reserved range"),
        (ip.is_private, "private range"),
        (not ip.is_global, "not a public address"),
    ):
        if test:
            return why
    return None


def resolve(host: str, port: int) -> list:
    """Every address `host` resolves to (a test replaces this to play DNS)."""
    return sorted({info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})


def host_allowed(host: str, allowed) -> bool:
    """Is `host` on the hoster's allow list (`outbound_guard_hosts`; empty = any public host)? `*.example.com` takes
    the subdomains of example.com, not example.com itself."""
    host = host.strip("[]").rstrip(".").lower()
    for entry in allowed or ():
        entry = str(entry).strip().rstrip(".").lower()
        if entry.startswith("*.") and host.endswith(entry[1:]) and len(host) > len(entry) - 1:
            return True
        if host == entry:
            return True
    return not allowed


def address(host: str, port: int, allowed=()) -> str:
    """Resolve `host` once and check every address: the one to connect to, or `OutboundRefused`."""
    host = host.strip("[]")
    if not host_allowed(host, allowed):
        raise OutboundRefused(f"provider {host}: not on the hoster's list of provider hosts")
    try:
        found = [str(ipaddress.ip_address(host))]  # a literal address is checked as it is
    except ValueError:
        found = None
    try:
        found = found or resolve(host, port)
    except OSError as e:
        raise OutboundRefused(f"provider {host}: does not resolve ({e})") from None
    if not found:
        raise OutboundRefused(f"provider {host}: resolves to nothing")
    for ip in found:
        why = blocked(ip.split("%", 1)[0])
        if why:
            security.seclog.warning(
                "Outbound guard: refused the provider %s → %s (%s) — a tenant's own provider connects only to public "
                "addresses",
                security.for_log(host),
                ip,
                why,
            )
            raise OutboundRefused(f"provider {host}: {ip} is a {why}")
    return found[0]


def route(ip: str, port: int) -> tuple:
    """Where a checked address is dialled — the address itself (a test replaces this to reach its local server)."""
    return ip, port


def tls_context() -> ssl.SSLContext:
    """The TLS context of a guarded connection: certificate and host name verified (a test replaces this to trust its
    own throwaway CA)."""
    return ssl.create_default_context()


# ---------- OIDC: an httpx client whose every connection passes the guard ----------
def http_client(allowed=(), timeout: float = 15.0):
    """An `httpx.Client` for a guarded provider: https only, the guard at every connection, no redirects followed, no
    proxy or certificate setting from the environment. `allowed`: the hoster's allow list of provider hosts."""
    import httpx

    return httpx.Client(
        transport=_transport(tuple(allowed or ())), follow_redirects=False, trust_env=False, timeout=timeout
    )


def _transport(allowed: tuple):
    import httpcore
    import httpx

    class Backend(httpcore.NetworkBackend):
        """httpcore's own backend, but it connects to the checked address instead of resolving the name again."""

        def __init__(self):
            self._inner = httpcore.SyncBackend()

        def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
            ip, dial = route(address(host, port, allowed), port)
            return self._inner.connect_tcp(ip, dial, timeout, local_address, socket_options)

        def connect_unix_socket(self, path, timeout=None, socket_options=None):
            raise OutboundRefused("provider: no Unix sockets")

        def sleep(self, seconds):
            self._inner.sleep(seconds)

    class Stream(httpx.SyncByteStream):
        def __init__(self, inner):
            self._inner = inner

        def __iter__(self):
            yield from self._inner

        def close(self):
            if hasattr(self._inner, "close"):
                self._inner.close()

    class Transport(httpx.BaseTransport):
        def __init__(self):
            self._pool = httpcore.ConnectionPool(ssl_context=tls_context(), network_backend=Backend(), retries=0)

        def handle_request(self, request):
            if request.url.scheme != "https":
                raise OutboundRefused(f"provider {request.url.host}: https only, not {request.url.scheme}")
            core = httpcore.Request(
                method=request.method,
                url=httpcore.URL(
                    scheme=request.url.raw_scheme,
                    host=request.url.raw_host,
                    port=request.url.port,
                    target=request.url.raw_path,
                ),
                headers=request.headers.raw,
                content=request.stream,
                extensions=request.extensions,
            )
            try:
                response = self._pool.handle_request(core)
            except httpcore.TimeoutException as e:
                raise httpx.TimeoutException(str(e)) from e
            except httpcore.ConnectError as e:
                raise httpx.ConnectError(str(e)) from e
            except (httpcore.NetworkError, httpcore.ProtocolError) as e:
                raise httpx.TransportError(str(e)) from e
            return httpx.Response(
                status_code=response.status,
                headers=response.headers,
                stream=Stream(response.stream),
                extensions=response.extensions,
            )

        def close(self):
            self._pool.close()

    return Transport()


# ---------- LDAP: the address and TLS settings of every connection ----------
def ldap_target(url: str, start_tls: bool, ca_file: Optional[str], allowed=()) -> dict:
    """The keywords of `ldap3.Server` for a guarded directory: the checked address, the port, `use_ssl`, and a `Tls`
    that verifies the certificate against the host name (`valid_names`, SNI). `ldaps://` or `ldap://` with StartTLS
    only."""
    import ldap3
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("ldaps", "ldap") or not parts.hostname:
        raise OutboundRefused(f"directory {url!r}: an ldaps:// or ldap:// address with a host name")
    if scheme == "ldap" and not start_tls:
        raise OutboundRefused(f"directory {parts.hostname}: ldaps:// or StartTLS only")
    port = parts.port or (636 if scheme == "ldaps" else 389)
    tls = ldap3.Tls(
        validate=ssl.CERT_REQUIRED, ca_certs_file=ca_file or None, valid_names=[parts.hostname], sni=parts.hostname
    )
    ip, dial = route(address(parts.hostname, port, allowed), port)
    return {"host": ip, "port": dial, "use_ssl": scheme == "ldaps", "tls": tls}
