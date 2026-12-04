"""T-239: tenant administrators set their own OIDC/LDAP provider — under the outbound guard.

A provider is a server the instance connects to; a customer who sets its address could point the instance into the
hoster's network. The guard (`tinysesam/_outbound.py`) checks **when the connection is made**: the host resolved once,
every address public, the connection to exactly that address, TLS against the host name. What it proves:

- the addresses: loopback, the private ranges, the shared address space (with the cloud metadata range), link-local
  (with the metadata address), ULA, unspecified, multicast, reserved and documentation addresses are refused, also as
  IPv4 inside IPv6 (`::ffff:…`, 6to4, NAT64, Teredo); public ones pass;
- OIDC: discovery, JWKS, token, refresh and userinfo all pass the guard — each refused for a host that resolves to a
  private address, the provider's server never reached; DNS rebinding (public at the first connection, private at the
  next) is refused at the next connection; a mixed answer (public and private) is refused; a redirect to a private
  address is not followed; a JWKS address over http or at a private literal is refused; a proxy of the environment is
  not used; the hoster's allow list (`tenants.provider_hosts`) narrows the hosts; TLS is checked against the host name;
- LDAP: every connection gets the checked address with a `Tls` that verifies the certificate against the host name;
  `ldap://` without StartTLS, a private address and rebinding are refused as an unreachable directory, never as a wrong
  password; the TLS handshake fails for a certificate of another name;
- the hoster's switch: without it a tenant administrator's provider is refused (400, `not_allowed`); with it the
  provider is stored with `set_by: tenant`, its configuration guarded, its secret never shown; a new address needs its
  secret again; http, `ldap://` without StartTLS and a non-public literal (`[::1]`, `[::ffff:127.0.0.1]`) are refused
  when saved; the tenant's sign-in reaches the guard; a provider the hoster sets is not guarded; every provider change is
  an event `tenant.provider` and `provider_changed` in the tenant's audit log without the secret;
- a hoster database of schema 2 takes the step to 3 (`own_providers` 0 for every tenant);
- the configuration check refuses a guard it could never satisfy.

Skipped without the extras [oidc] (httpx) and [ldap] (ldap3).
"""

from __future__ import annotations

import base64
import datetime
import http.server
import ipaddress
import json
import logging
import os
import re
import sqlite3
import ssl
import sys
import tempfile
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from voraussetzung import braucht_modul  # noqa: E402

braucht_modul("httpx", extra="oidc")
braucht_modul("httpcore", extra="oidc")
braucht_modul("joserfc", extra="oidc")
braucht_modul("ldap3", extra="ldap")

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import Tenants, TinySesamConfig  # noqa: E402
from tinysesam import _outbound as OB  # noqa: E402
from tinysesam import _tenant_sign_in as SI  # noqa: E402
from tinysesam.config_check import check_config  # noqa: E402
from tinysesam.ldap_ import DirectoryNotReachable, LDAPClient  # noqa: E402
from tinysesam.oidc import OIDCClients  # noqa: E402

PW = "a long tenant password 4711"
PROVIDER_PROBE = "probe-client-4711"  # the provider secret of the tests: it must never show
PUBLIC = "8.8.8.8"  # stands for the provider's public address; `route` sends it to the local server


def ok(name):
    print(f"  ✓ {name}")


def host_of(cidr: str, index: int = 1) -> str:
    """An address of a range, named by the range (the repository names no single private host address)."""
    return str(ipaddress.ip_network(cidr)[index])


# ---------- 1. the addresses ----------
REFUSED = {
    "loopback": ["127.0.0.1", host_of("127.0.0.0/8", -2), "::1"],
    "private range": [host_of("10.0.0.0/8"), host_of("172.16.0.0/12", -2), host_of("192.168.0.0/16"), "fd00::1"],
    "shared address space (cloud metadata)": [host_of("100.64.0.0/10"), host_of("100.64.0.0/10", -2)],
    "link-local (cloud metadata)": ["169.254.169.254", "fe80::1"],
    "unspecified address": ["0.0.0.0", "::"],
    "multicast": ["224.0.0.1", "ff02::1"],
    "reserved range": ["240.0.0.1", "255.255.255.255"],
}
REFUSED["private range"] += ["192.0.2.10", "2001:db8::1", "198.18.0.1"]  # documentation, benchmarking
EMBEDDED = {
    "::ffff:127.0.0.1": "loopback",  # IPv4-mapped
    f"::ffff:{host_of('10.0.0.0/8')}": "private range",
    "2002:7f00:1::": "loopback",  # 6to4 of 127.0.0.1
    "64:ff9b::a9fe:a9fe": "link-local (cloud metadata)",  # NAT64 of 169.254.169.254
    "2001:0:4136:e378:8000:63bf:80ff:fffe": "loopback",  # Teredo, client 127.0.0.1 (inverted bits)
}
for why, addresses in REFUSED.items():
    for a in addresses:
        assert OB.blocked(a) == why, (a, OB.blocked(a), why)
for a, why in EMBEDDED.items():
    got = OB.blocked(a)
    assert got and got.startswith(why), (a, got)
for a in (PUBLIC, "2001:4860:4860::8888", "::ffff:8.8.8.8"):
    assert OB.blocked(a) is None, (a, OB.blocked(a))
assert OB.host_allowed("idp.example.com", []) and OB.host_allowed("idp.example.com", ["*.example.com"])
assert not OB.host_allowed("example.com", ["*.example.com"]) and not OB.host_allowed(
    "badexample.test", ["*.example.test"]
)
assert OB.host_allowed("IDP.example.com.", ["idp.example.com"]) and not OB.host_allowed(
    "idp.example.org", ["idp.example.com"]
)
ok(
    "addresses: loopback, private, shared (metadata), link-local (metadata), ULA, unspecified, multicast, reserved and "
    "documentation refused — also inside IPv6 (::ffff:, 6to4, NAT64, Teredo); public ones pass; the allow list matches "
    "exact hosts and *.subdomains"
)

# ---------- the provider: a local TLS server of a throwaway CA, reached through the guard's seams ----------
NOW = datetime.datetime.now(datetime.timezone.utc)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


CA_KEY = ec.generate_private_key(ec.SECP256R1())
CA = (
    x509.CertificateBuilder()
    .subject_name(_name("throwaway provider CA"))
    .issuer_name(_name("throwaway provider CA"))
    .public_key(CA_KEY.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(NOW - datetime.timedelta(minutes=5))
    .not_valid_after(NOW + datetime.timedelta(hours=2))
    .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
    .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
    .add_extension(x509.SubjectKeyIdentifier.from_public_key(CA_KEY.public_key()), critical=False)
    .sign(CA_KEY, hashes.SHA256())
)
CA_PEM = CA.public_bytes(serialization.Encoding.PEM)
D = tempfile.mkdtemp()
CA_FILE = os.path.join(D, "ca.pem")
with open(CA_FILE, "wb") as fh:
    fh.write(CA_PEM)


def server_context(hosts: list) -> ssl.SSLContext:
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(hosts[0]))
        .issuer_name(CA.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - datetime.timedelta(minutes=5))
        .not_valid_after(NOW + datetime.timedelta(hours=2))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in hosts]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(CA_KEY.public_key()), critical=False)
        .sign(CA_KEY, hashes.SHA256())
    )
    folder = tempfile.mkdtemp()
    cert_file, key_file = os.path.join(folder, "c.pem"), os.path.join(folder, "k.pem")
    with open(cert_file, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_file, "wb") as fh:
        fh.write(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # CodeQL py/insecure-protocol: no TLS 1.0/1.1, also in a test
    ctx.load_cert_chain(cert_file, key_file)
    return ctx


ISSUER = "https://idp.example.com"
JWK_KEY = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()


def _b64(n: int) -> str:
    return base64.urlsafe_b64encode(n.to_bytes(32, "big")).rstrip(b"=").decode()


DOC = {}
SEEN = []  # (method, path, Host) the provider received


def reset_doc(**changes):
    DOC.clear()
    DOC.update(
        issuer=ISSUER,
        authorization_endpoint=ISSUER + "/authorize",
        token_endpoint=ISSUER + "/token",
        userinfo_endpoint=ISSUER + "/userinfo",
        jwks_uri=ISSUER + "/jwks",
        **changes,
    )


class Provider(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _answer(self, status, body, headers=()):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802 — the name http.server calls
        SEEN.append(("GET", self.path, self.headers.get("Host")))
        if self.path == "/.well-known/openid-configuration":
            self._answer(200, DOC)
        elif self.path == "/jwks":
            jwk = {"kty": "EC", "crv": "P-256", "x": _b64(JWK_KEY.x), "y": _b64(JWK_KEY.y), "kid": "k1", "use": "sig"}
            self._answer(200, {"keys": [jwk]})
        elif self.path == "/userinfo":
            self._answer(200, {"sub": "ann"})
        elif self.path == "/hop/userinfo":  # a redirect to a public host: a client that follows asks a second time
            self._answer(302, {}, [("Location", ISSUER + "/userinfo")])
        elif self.path.startswith("/elsewhere"):
            self._answer(302, {}, [("Location", f"https://{host_of('10.0.0.0/8')}/.well-known/openid-configuration")])
        else:
            self._answer(404, {})

    def do_POST(self):  # noqa: N802
        SEEN.append(("POST", self.path, self.headers.get("Host")))
        self._answer(400, {"error": "invalid_grant"})


SERVER = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Provider)
SERVER.socket = server_context(["idp.example.com", "keys.example.com", "dir.example.com"]).wrap_socket(
    SERVER.socket, server_side=True
)
threading.Thread(target=SERVER.serve_forever, daemon=True).start()
PORT = SERVER.server_address[1]

DNS = {}  # host → list of answers, one per lookup (the last one stays)
DIALED = []  # (checked address, port) of every connection


def fake_resolve(host, port):
    answers = DNS.get(host)
    if answers is None:
        raise OSError("unknown host")
    return list(answers.pop(0) if len(answers) > 1 else answers[0])


def fake_route(ip, port):
    DIALED.append((ip, port))
    assert ip == PUBLIC, f"the guard dialled {ip} — only the checked public address may be dialled"
    return "127.0.0.1", PORT


OB.resolve = fake_resolve
OB.route = fake_route
OB.tls_context = lambda: ssl.create_default_context(cadata=CA_PEM.decode())


def oidc(**kw):
    cfg = TinySesamConfig(
        db_path=os.path.join(tempfile.mkdtemp(), "x.db"),
        oidc_enabled=True,
        oidc_issuer=ISSUER,
        oidc_client_id="acme",
        oidc_client_secret=PROVIDER_PROBE,
        oidc_outbound_guard=True,
        **kw,
    )
    return OIDCClients(cfg)["*"]


def fresh(**dns):
    DNS.clear()
    DNS.update({h: [list(a) for a in v] for h, v in dns.items()})
    SEEN.clear()
    DIALED.clear()
    reset_doc()


def refused(fn) -> str:
    try:
        fn()
    except Exception as e:  # noqa: BLE001 — any refusal; its kind is checked by the caller
        return f"{type(e).__name__}: {e}"
    return ""


# ---------- 2. OIDC: every request passes the guard ----------
fresh(**{"idp.example.com": [[PUBLIC]]})
c = oidc()
assert c.meta()["issuer"] == ISSUER and c._jwkset() is not None
assert c.refresh("rt", "ann")[0] == "rejected", "the refresh did not reach the provider"
assert c.userinfo("at", "ann") == {"sub": "ann"}
assert refused(lambda: c.exchange("code", "https://auth.example.com/cb", "nonce")), "the token exchange passed"
paths = [(m, p) for m, p, _ in SEEN]
assert paths == [
    ("GET", "/.well-known/openid-configuration"),
    ("GET", "/jwks"),
    ("POST", "/token"),
    ("GET", "/userinfo"),
    ("POST", "/token"),
], paths
assert all(h == "idp.example.com" for _, _, h in SEEN), SEEN
assert DIALED and all(d == (PUBLIC, 443) for d in DIALED), DIALED
ok(
    "OIDC: discovery, JWKS, refresh, userinfo and token go through the guard to the checked address, TLS to the host name"
)

for name, call in (
    ("discovery", lambda c: c.meta()),
    ("JWKS", lambda c: c._jwkset()),
    ("token", lambda c: c.exchange("code", "https://auth.example.com/cb", "nonce")),
    ("refresh", lambda c: c.refresh("rt", "ann")),
    ("userinfo", lambda c: c.userinfo("at", "ann")),
):
    fresh(**{"idp.example.com": [[host_of("10.0.0.0/8")]]})
    c = oidc()
    if name != "discovery":
        c._meta, c._meta_when = dict(DOC), 0.0  # the document already known: the request itself must be refused
    outcome = refused(lambda c=c, call=call: call(c))
    if name == "refresh":
        assert c.refresh("rt", "ann")[0] == "error", "a refused refresh must not sign anybody out"
    elif name == "userinfo":
        assert c.userinfo("at", "ann") == {}
    else:
        assert "private range" in outcome, (name, outcome)
    assert SEEN == [] and DIALED == [], (name, SEEN, DIALED)
ok("OIDC: each of discovery, JWKS, token, refresh and userinfo is refused for a private address — nothing dialled")

# DNS rebinding: the first connection public, the next one private (the server closes every connection).
fresh(**{"idp.example.com": [[PUBLIC], [host_of("169.254.0.0/16", 169 * 256 + 254)]]})
c = oidc()
c.meta()
outcome = refused(lambda: c._jwkset())
assert "link-local" in outcome and [p for _, p, _ in SEEN] == ["/.well-known/openid-configuration"], (outcome, SEEN)
fresh(**{"idp.example.com": [[PUBLIC, "::ffff:127.0.0.1"]]})
assert "loopback" in refused(lambda: oidc().meta()) and SEEN == []
fresh(**{"idp.example.com": [["::1"]]})
assert "loopback" in refused(lambda: oidc().meta()) and SEEN == []
ok("OIDC: DNS rebinding refused at the next connection; a mixed answer and [::1] / ::ffff:127.0.0.1 refused")

# A redirect is not followed; a JWKS address over http or at a private literal is refused.
fresh(**{"idp.example.com": [[PUBLIC]]})
c = oidc()
c.issuer = ISSUER + "/elsewhere"
outcome = refused(lambda: c.meta())
assert "302" in outcome and [p for _, p, _ in SEEN] == ["/elsewhere/.well-known/openid-configuration"], (outcome, SEEN)
for jwks, why in (("http://idp.example.com/jwks", "https only"), ("https://[fd00::1]/jwks", "private range")):
    fresh(**{"idp.example.com": [[PUBLIC]]})
    c = oidc()
    DOC["jwks_uri"] = jwks
    c.meta()
    outcome = refused(lambda c=c: c._jwkset())
    assert why in outcome and [p for _, p, _ in SEEN] == ["/.well-known/openid-configuration"], (jwks, outcome, SEEN)
fresh(**{"idp.example.com": [[PUBLIC]]})
c = oidc()
c._meta, c._meta_when = {**DOC, "userinfo_endpoint": ISSUER + "/hop/userinfo"}, 0.0
assert c.userinfo("at", "ann") == {} and [p for _, p, _ in SEEN] == ["/hop/userinfo"], SEEN
ok(
    "OIDC: a redirect is not followed — neither to a private address (discovery) nor to a public one (userinfo); a JWKS "
    "address over http or at [fd00::1] is refused"
)

# No proxy of the environment (the guard's own transport takes none; `trust_env=False` keeps the rest of the
# environment out too); the hoster's allow list.
os.environ["HTTPS_PROXY"] = "http://127.0.0.1:9"
try:
    fresh(**{"idp.example.com": [[PUBLIC]]})
    assert oidc().meta()["issuer"] == ISSUER, "the guarded client used the proxy of the environment"
finally:
    del os.environ["HTTPS_PROXY"]
fresh(**{"idp.example.com": [[PUBLIC]]})
assert "not on the hoster's list" in refused(lambda: oidc(outbound_guard_hosts=["*.example.org"]).meta())
assert oidc(outbound_guard_hosts=["*.example.com"]).meta()["issuer"] == ISSUER
# TLS against the host name: the provider's certificate does not name this host.
fresh(**{"other.example.net": [[PUBLIC]]})
c = oidc()
c.issuer = "https://other.example.net"
assert "CERTIFICATE_VERIFY_FAILED" in refused(lambda: c.meta()) or "certificate" in refused(lambda: c.meta()).lower()
ok("OIDC: no proxy from the environment; the allow list narrows the hosts; a certificate of another name fails")

# ---------- 3. LDAP ----------


def ldap(**kw):
    cfg = dict(
        db_path=os.path.join(tempfile.mkdtemp(), "x.db"),
        ldap_enabled=True,
        ldap_url="ldaps://dir.example.com",
        ldap_bind_dn="cn=svc",
        ldap_bind_password=PROVIDER_PROBE,
        ldap_user_base="ou=people,dc=example",
        ldap_tls_ca_file=CA_FILE,
        ldap_outbound_guard=True,
    )
    cfg.update(kw)
    return LDAPClient(TinySesamConfig(**cfg))


fresh(**{"dir.example.com": [[PUBLIC]]})
server = ldap()._server()
assert (server.host, server.port, server.ssl) == ("127.0.0.1", PORT, True), (server.host, server.port, server.ssl)
assert DIALED == [(PUBLIC, 636)], DIALED
assert server.tls.validate == ssl.CERT_REQUIRED and server.tls.valid_names == ["dir.example.com"], server.tls
assert server.tls.sni == "dir.example.com", server.tls.sni
fresh(**{"dir.example.com": [[PUBLIC]]})
start = ldap(ldap_url="ldap://dir.example.com", ldap_start_tls=True)._server()
assert start.ssl is False and DIALED == [(PUBLIC, 389)] and start.tls.valid_names == ["dir.example.com"]
for kw, dns, why in (
    ({"ldap_url": "ldap://dir.example.com"}, [[PUBLIC]], "StartTLS only"),
    ({}, [[host_of("192.168.0.0/16")]], "private range"),
    ({}, [["fe80::1"]], "link-local"),
):
    fresh(**{"dir.example.com": dns})
    client = ldap(**kw)
    for name, call in (
        ("bind", lambda client=client: client.authenticate("ann", PW)),
        ("search", lambda client=client: client.entry_search("ann")),
    ):
        try:
            call()
        except DirectoryNotReachable as e:
            assert why in str(e), (kw, name, str(e))
        else:
            raise AssertionError(f"{kw} {name}: not refused as an unreachable directory")
    assert DIALED == [], (kw, DIALED)
fresh(**{"dir.example.com": [[PUBLIC], [host_of("100.64.0.0/10")]]})
client = ldap()
client._server()
try:
    client._server()
except DirectoryNotReachable as e:
    assert "shared address space" in str(e), str(e)
else:
    raise AssertionError("the rebound directory was not refused")
ok(
    "LDAP: every connection to the checked address with a Tls checked against the host name (ldaps and StartTLS); "
    "ldap:// without StartTLS, a private or link-local address and rebinding refused for bind and search, never as a "
    "wrong password"
)

# The TLS handshake of a real connection: the name of the certificate decides, not the address.
import ldap3  # noqa: E402

fresh(**{"dir.example.com": [[PUBLIC]], "elsewhere.example.net": [[PUBLIC]]})
conn = ldap3.Connection(ldap()._server(), auto_bind=ldap3.AUTO_BIND_NONE)
conn.open()  # TLS to 127.0.0.1 with the certificate of dir.example.com
assert conn.closed is False
conn.unbind()
other = ldap(ldap_url="ldaps://elsewhere.example.net")._server()
mismatch = refused(lambda: ldap3.Connection(other, auto_bind=ldap3.AUTO_BIND_NONE).open())
assert mismatch, "the handshake passed with a certificate of another name"
ok("LDAP: the handshake to the checked address succeeds for the directory's name and fails for another name")

# ---------- 4. the hoster's switch, the tenant's administrators, the events ----------
PROXY = ("127.0.0.1", 50000)
OIDC = {"issuer": ISSUER, "client_id": "acme", "client_secret": PROVIDER_PROBE}
API = "/auth/admin/api/sign_in"


def factory(auth):
    app = FastAPI()
    app.include_router(auth.router())
    return app


def config(folder, **tenants):
    return TinySesamConfig(
        db_path=os.path.join(folder, "main.db"),
        base_url="https://auth.example.com",
        cookie_secure=False,
        csrf_enabled=True,
        passkey_enabled=False,
        lang="en",
        apikey_enabled=True,
        trusted_proxies=["127.0.0.1/32"],
        tenants={"hoster_db": os.path.join(folder, "hoster.db"), "hoster_host": "hoster.example.com", **tenants},
    )


def signed_in(asgi, host, username):
    cl = TestClient(asgi, base_url=f"http://{host}", client=PROXY)
    page = cl.get("/auth/login")
    token = re.search(r"name=_csrf value='([^']+)'", page.text)
    r = cl.post(
        "/auth/login", data={"username": username, "password": PW, "_csrf": token.group(1)}, follow_redirects=False
    )
    assert r.status_code == 303, (r.status_code, r.text[:200])
    return cl


T = tempfile.mkdtemp()
tenants = Tenants(config(T, provider_hosts=["*.example.com"]))
asgi = tenants.app(factory)
tenants.create_tenant("acme", ["acme.example.com"])
with tenants.open("acme") as a:
    a.create_user("ann", password=PW, is_admin=True)
    csrf_name = a.csrf_cookie_name
with tenants.open("hoster") as h:
    key = {"X-API-Key": h.create_api_key(h.create_service("tool"), name="api")["key"]}
hoster = TestClient(asgi, base_url="http://hoster.example.com", client=PROXY)
ann = signed_in(asgi, "acme.example.com", "ann")
csrf = {"X-CSRF-Token": ann.cookies.get(csrf_name) or ""}

r = ann.post(API, json={"methods": ["password", "oidc"], "oidc": OIDC}, headers=csrf)
assert r.status_code == 400, ("an own provider without the hoster's switch", r.status_code, r.text[:200])
assert ann.get(API).json()["own_providers"] is False
try:
    tenants._set_sign_in("acme", ["password", "oidc"], OIDC, None, "admin:ann", by_tenant=True)
except Exception as e:  # noqa: BLE001
    assert getattr(e, "code", "") == "not_allowed", e
else:
    raise AssertionError("set_tenant_sign_in(by_tenant=True) without the switch")
assert tenants.get_tenant_sign_in("acme")["oidc"] is None
r = hoster.put("/auth/hoster/api/tenants/acme/own_providers", json={"own_providers": "yes"}, headers=key)
assert r.status_code == 400, r.text
r = hoster.put("/auth/hoster/api/tenants/acme/own_providers", json={"own_providers": True}, headers=key)
assert r.status_code == 200 and r.json()["own_providers"] is True, (r.status_code, r.text[:200])
ok(
    "without the hoster's switch a tenant administrator's provider is refused (400, not_allowed); the hoster API sets it"
)

# The check when saved, on its own (the configuration check behind it refuses some of the same).
for kind, provider, why in (
    ("oidc", {"issuer": "http://idp.example.com"}, "https"),
    ("oidc", {"issuer": "https://idp.example.com?x=1"}, "https"),
    ("oidc", {"issuer": "https://[::ffff:127.0.0.1]"}, "loopback"),
    ("oidc", {"issuer": "https://169.254.169.254"}, "link-local"),
    ("oidc", {"issuer": "https://idp.example.com:99999"}, "port"),
    ("ldap", {"url": "ldap://dir.example.com"}, "ldaps://"),
    ("ldap", {"url": "ldap://dir.example.com", "start_tls": False}, "ldaps://"),
    ("ldap", {"url": "ldaps://[::1]"}, "loopback"),
    ("oidc", {"issuer": "https://idp.example.org"}, "hoster's list"),
):
    got = SI.address_refused(kind, provider, ["*.example.com"]) or ""
    assert why in got, (provider, got)
assert SI.address_refused("oidc", {"issuer": ISSUER}, ["*.example.com"]) is None
assert SI.address_refused("ldap", {"url": "ldap://dir.example.com", "start_tls": True}, []) is None

for body, why in (
    ({**OIDC, "issuer": "http://idp.example.com"}, "https"),
    ({**OIDC, "issuer": "https://127.0.0.1"}, "loopback"),
    ({**OIDC, "issuer": "https://[::1]"}, "loopback"),
    ({**OIDC, "issuer": "https://[::ffff:127.0.0.1]"}, "loopback"),
    ({**OIDC, "issuer": "https://user@idp.example.com"}, "host name"),
    ({**OIDC, "issuer": "https://idp.example.org"}, "hoster's list"),
):
    r = ann.post(API, json={"methods": ["password", "oidc"], "oidc": body}, headers=csrf)
    assert r.status_code == 400 and why in r.json()["detail"], (body["issuer"], r.status_code, r.text[:300])
for ldap_body, why in (
    ({"url": "ldap://dir.example.com", "user_dn_template": "uid={username},ou=p"}, "ldaps://"),
    ({"url": "ldaps://[fd00::1]", "user_dn_template": "uid={username},ou=p"}, "private range"),
):
    r = ann.post(API, json={"methods": ["password", "ldap"], "ldap": ldap_body}, headers=csrf)
    assert r.status_code == 400 and why in r.json()["detail"], (ldap_body, r.status_code, r.text[:300])
assert tenants.get_tenant_sign_in("acme")["oidc"] is None and tenants.get_tenant_sign_in("acme")["ldap"] is None
ok(
    "refused when saved: http, a loopback literal ([::1], ::ffff:127.0.0.1), user info, a host off the allow list, "
    "ldap:// without StartTLS, a private literal — nothing stored"
)

r = ann.post(API, json={"methods": ["password", "oidc"], "oidc": OIDC}, headers=csrf)
assert r.status_code == 200, (r.status_code, r.text[:300])
view = r.json()
assert (
    view["oidc"]["issuer"] == ISSUER and view["oidc"]["client_secret_set"] is True and PROVIDER_PROBE not in r.text
), view
assert view["oidc"]["set_by"] == "tenant", view
with tenants.open("acme") as a:
    assert a.cfg.oidc_outbound_guard is True and a.cfg.outbound_guard_hosts == ["*.example.com"], (
        a.cfg.oidc_outbound_guard
    )
    assert a.cfg.oidc_client_secret == PROVIDER_PROBE and "set_by" not in json.dumps(
        SI.overrides(tenants.cfg, [], None)
    )
    audit = [e for e in a.store.recent_audit(50) if e["event"] == "provider_changed"]
assert audit and "kind=oidc host=idp.example.com secret=changed set_by=tenant" in audit[0]["detail"], audit
events = [e for e in tenants.tenant_events(after=0, limit=1000) if e["event"] == "tenant.provider"]
assert events[-1]["data"] == {"kind": "oidc", "host": "idp.example.com", "secret": "changed", "set_by": "tenant"}, (
    events
)
assert events[-1]["actor"] == "admin:ann" and PROVIDER_PROBE not in json.dumps(events) + str(
    [dict(e) for e in audit]
), events
ok(
    "with the switch: stored with set_by tenant, the tenant's configuration guarded with the allow list, the secret "
    "never shown; tenant.provider and provider_changed name host and secret state, never the secret"
)

r = ann.post(
    API,
    json={"methods": ["password", "oidc"], "oidc": {"issuer": "https://login.example.com", "client_id": "x"}},
    headers=csrf,
)
assert r.status_code == 400 and "needs its client_secret again" in r.json()["detail"], r.text
r = ann.post(
    API, json={"methods": ["password", "oidc"], "oidc": {"issuer": ISSUER, "client_id": "acme2"}}, headers=csrf
)
assert r.status_code == 200 and r.json()["oidc"]["client_id"] == "acme2", r.text
with tenants.open("acme") as a:
    assert a.cfg.oidc_client_secret == PROVIDER_PROBE, "the same issuer keeps its secret"
ok("a new issuer never keeps the stored secret (invalid until it is given again); the same issuer keeps it")

# The tenant's sign-in reaches the guard: its provider resolves to a private address, the sign-in never dials it.
fresh(**{"idp.example.com": [[host_of("172.16.0.0/12")]]})
records = []
handler = logging.Handler()
handler.emit = records.append
logging.getLogger("tinysesam.security").addHandler(handler)
try:
    r = TestClient(asgi, base_url="http://acme.example.com", client=PROXY, raise_server_exceptions=False).get(
        "/auth/oidc/start", follow_redirects=False
    )
finally:
    logging.getLogger("tinysesam.security").removeHandler(handler)
assert r.status_code >= 400 or "idp.example.com" not in r.headers.get("location", ""), (r.status_code, r.headers)
assert SEEN == [] and DIALED == [], (SEEN, DIALED)
assert any("Outbound guard" in rec.getMessage() and "private range" in rec.getMessage() for rec in records), records
ok("the tenant's sign-in reaches the guard: a provider resolving to a private address is never dialled, logged")

# A provider the hoster sets is not guarded; going back drops the tenant's provider (an event).
tenants.set_tenant_sign_in("acme", ["password", "oidc"], oidc=OIDC, actor="hoster:test")
with tenants.open("acme") as a:
    assert a.cfg.oidc_outbound_guard is False, "the hoster's own provider is guarded"
info = tenants.get_tenant_sign_in("acme")
assert "set_by" not in info["oidc"], info
last = [e for e in tenants.tenant_events(after=0, limit=1000) if e["event"] == "tenant.provider"][-1]
assert last["data"]["set_by"] == "hoster" and last["actor"] == "hoster:test", last
tenants.set_tenant_own_providers("acme", False)
r = ann.post(API, json={"methods": ["password", "oidc"], "oidc": OIDC}, headers=csrf)
assert r.status_code == 400, "the switch is off again"
tenants.close()
ok("a provider the hoster sets stays unguarded (set_by hoster in its event); the switch off refuses again")

# ---------- 5. hoster schema 2 → 3 ----------
G = tempfile.mkdtemp()
t2 = Tenants(config(G))
t2.create_tenant("beta", ["beta.example.com"])
t2.close()
raw = sqlite3.connect(os.path.join(G, "hoster.db"))
raw.execute("ALTER TABLE tenant DROP COLUMN own_providers")
raw.execute("PRAGMA user_version=2")
raw.commit()
raw.close()
t2 = Tenants(config(G))
assert t2.get_tenant_sign_in("beta")["own_providers"] is False
t2.close()
raw = sqlite3.connect(os.path.join(G, "hoster.db"))
assert raw.execute("PRAGMA user_version").fetchone()[0] == 3
assert {r[0] for r in raw.execute("SELECT own_providers FROM tenant")} == {0}
raw.close()
ok("a hoster database of schema 2 takes the step to 3: own_providers 0 for every tenant")

# ---------- 6. the configuration check ----------


def errors_of(**kw):
    base = dict(db_path=os.path.join(tempfile.mkdtemp(), "x.db"), base_url="https://auth.example.com")
    return [e for e in check_config(TinySesamConfig(**{**base, **kw}))[0] if "outbound" in e or "provider_hosts" in e]


oidc_kw = dict(oidc_enabled=True, oidc_client_id="a", oidc_client_secret="b", oidc_outbound_guard=True)
assert errors_of(**oidc_kw, oidc_issuer="https://idp.example.com") == []
assert errors_of(**oidc_kw, oidc_issuer="http://idp.example.com")
ldap_kw = dict(ldap_enabled=True, ldap_user_dn_template="uid={username}", ldap_outbound_guard=True)
assert errors_of(**ldap_kw, ldap_url="ldaps://dir.example.com") == []
assert errors_of(**ldap_kw, ldap_url="ldap://dir.example.com", ldap_start_tls=True) == []
assert errors_of(**ldap_kw, ldap_url="ldap://dir.example.com", ldap_allow_plaintext=True)
assert errors_of(**ldap_kw, ldap_url="ldaps://dir.example.com", ldap_tls_verify=False)
assert errors_of(outbound_guard_hosts=["idp.example.com/x"])
assert errors_of(outbound_guard_hosts=["*.example.com"]) == []
assert errors_of(tenants={"hoster_db": "/tmp/h.db", "provider_hosts": "idp.example.com"})
assert errors_of(**oidc_kw, oidc_issuer="http://idp.example.com", lang="de")[0].startswith("oidc_outbound_guard: der")
ok("configuration: an http issuer, ldap:// without StartTLS, ldap_tls_verify=False, a malformed allow list → errors")

SERVER.shutdown()
print("test_outbound_guard: all green")
