"""T-241: related origin requests (T-191) in a real browser, over TLS.

T-191 is proven by subject tests (tests/test_passkey_related_origins.py) that sign the ceremony as a browser signs it.
This suite lets Chrome do it: Chrome fetches `/.well-known/webauthn` only over https and refuses WebAuthn on a page
with a certificate error, so the server speaks TLS with a certificate of a throwaway CA made here, and Chrome trusts
exactly that CA — `--ignore-certificate-errors-spki-list` with the hash of the CA's public key, nothing else. No
certificate check is switched off: a server with a certificate of another CA stays refused (R1).

  R1 the trust is narrow: a host whose certificate comes from another throwaway CA does not load
     (ERR_CERT_AUTHORITY_INVALID); the hosts of the trusted CA load as secure pages (`securityState` secure, a secure
     context) — WebAuthn sees no certificate error.
  R2 the alias of another domain that `passkey_related_origins` lists (login.example.org): its sign-in page's passkey
     button signs in with the passkey of the RP ID auth.example.com — Chrome fetched the document from the RP ID's host
     first, the server accepted the related origin, the account is signed in.
  R3 an alias the document does not list (other.example.net): Chrome fetches the document, finds no match and refuses
     (`SecurityError` in the page's own dialog, no system dialog); nobody is signed in.
  R4 on the RP ID's own host the same passkey signs in as always.

The passkey sits in a CDP virtual authenticator (`WebAuthn.addCredential`, resident, P-256) and is registered in the
store directly. Host names reach the server through `--host-resolver-rules`. Strict CSP and no console error on every
page. Skipped without Chrome, `websockets`, `uvicorn` or the extra [passkey].
"""

from __future__ import annotations

import asyncio
import base64
import datetime
import hashlib
import os
import pathlib
import socket
import sys
import tempfile
import threading
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

from voraussetzung import braucht, braucht_modul, find_chrome  # noqa: E402

braucht_modul("websockets")
braucht_modul("uvicorn")
braucht_modul("webauthn", extra="passkey")
braucht_modul("cbor2", extra="passkey")
CHROME = find_chrome()
braucht(CHROME, "no Chrome found")

import cbor2  # noqa: E402
import uvicorn  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402
from fastapi import FastAPI, Request  # noqa: E402

from _cdp import Chrome, Page  # noqa: E402
from tinysesam import TinySesam, TinySesamConfig  # noqa: E402

PW = "a long passkey password 4711"
RP = "auth.example.com"
ALIAS = "login.example.org"  # listed in the document
UNLISTED = "other.example.net"  # served by the same server, not listed
STRANGER = "stranger.example.com"  # a certificate of another CA


def ok(name):
    print(f"  ✓ {name}")


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


# ---------- the throwaway CAs and certificates ----------
NOW = datetime.datetime.now(datetime.timezone.utc)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _valid(builder: x509.CertificateBuilder) -> x509.CertificateBuilder:
    return (
        builder.serial_number(x509.random_serial_number())
        .not_valid_before(NOW - datetime.timedelta(minutes=5))
        .not_valid_after(NOW + datetime.timedelta(hours=2))
    )


def make_ca(cn: str):
    key = ec.generate_private_key(ec.SECP256R1())
    usage = x509.KeyUsage(False, False, False, False, False, True, True, False, False)
    cert = (
        _valid(x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(cn)).public_key(key.public_key()))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(usage, critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def make_leaf(ca_key, ca_cert, hosts: list, folder: str, label: str) -> tuple:
    """(certificate file with the chain, key file) for `hosts`, issued by the CA."""
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        _valid(x509.CertificateBuilder().subject_name(_name(hosts[0])).issuer_name(ca_cert.subject))
        .public_key(key.public_key())
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(h) for h in hosts]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    cert_file, key_file = os.path.join(folder, f"{label}.pem"), os.path.join(folder, f"{label}.key")
    with open(cert_file, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM))
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
    return cert_file, key_file


def unarmored(pem: bytes) -> bytes:
    """The binary form of a PEM block (its base64 body)."""
    return base64.b64decode(b"".join(line for line in pem.splitlines() if not line.startswith(b"-----")))


def spki_hash(cert) -> str:
    """What `--ignore-certificate-errors-spki-list` takes: base64 of SHA-256 over the binary SubjectPublicKeyInfo."""
    pem = cert.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return b64(hashlib.sha256(unarmored(pem)).digest())


def serve_tls(app, cert_file: str, key_file: str):
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    server = uvicorn.Server(uvicorn.Config(app, log_level="critical", ssl_certfile=cert_file, ssl_keyfile=key_file))
    threading.Thread(target=lambda: server.run(sockets=[sock]), daemon=True).start()
    deadline = time.monotonic() + 30
    while not server.started:
        assert time.monotonic() < deadline, "the TLS server does not start"
        time.sleep(0.05)
    return sock.getsockname()[1], server


D = tempfile.mkdtemp()
trusted_key, trusted_ca = make_ca("TinySesam throwaway test CA")
stranger_key, stranger_ca = make_ca("another throwaway CA")
main_cert = make_leaf(trusted_key, trusted_ca, [RP, ALIAS, UNLISTED], D, "main")
stranger_cert = make_leaf(stranger_key, stranger_ca, [STRANGER], D, "stranger")

# ---------- the server ----------
auth = TinySesam(
    TinySesamConfig(
        db_path=os.path.join(D, "a.db"),
        base_url=f"https://{RP}",
        rp_id=RP,
        origin=f"https://{RP}",
        passkey_enabled=True,
        passkey_related_origins=[f"https://{ALIAS}"],
        lang="en",
    )
)
uid = auth.create_user("ann", password=PW)
seen = []  # (host, path) of every request the server got
app = FastAPI()


@app.middleware("http")
async def record(request: Request, call_next):
    seen.append((request.headers.get("host", ""), request.url.path))
    return await call_next(request)


app.include_router(auth.router())
port, server = serve_tls(app, *main_cert)
stranger_app = FastAPI()
stranger_app.get("/")(lambda: {"stranger": True})
stranger_port, stranger_server = serve_tls(stranger_app, *stranger_cert)

# The passkey: registered in the store, its private key in the virtual authenticator.
cred_key = ec.generate_private_key(ec.SECP256R1())
_n = cred_key.public_key().public_numbers()
cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: _n.x.to_bytes(32, "big"), -3: _n.y.to_bytes(32, "big")})
cred_id = os.urandom(32)
auth.store.add_webauthn(uid, b64u(cred_id), b64u(cose), 0, ["internal"], "phone")
pkcs8 = unarmored(
    cred_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
)

rules = ",".join(
    [f"MAP {h} 127.0.0.1:{port}" for h in (RP, ALIAS, UNLISTED)] + [f"MAP {STRANGER} 127.0.0.1:{stranger_port}"]
)
chrome = Chrome(
    CHROME, extra=(f"--host-resolver-rules={rules}", f"--ignore-certificate-errors-spki-list={spki_hash(trusted_ca)}")
)

# No system dialog may open (the page's own dialogs only).
NO_SYSTEM_DIALOG = (
    "window.__sysdlg=0;for(const n of ['alert','confirm','prompt'])"
    "window[n]=function(){window.__sysdlg++;return n==='confirm'?false:null};"
)


class TlsPage(Page):
    """A page that also keeps the security state of every document it loads."""

    def __init__(self, ws, ignore=()):
        super().__init__(ws, ignore=ignore)
        self.security = {}

    def _event(self, m: dict) -> None:
        super()._event(m)
        if m.get("method") == "Network.responseReceived" and m["params"].get("type") == "Document":
            r = m["params"]["response"]
            self.security[r["url"]] = r.get("securityState")


async def signed_in_as(p) -> str:
    return await p.js("fetch('/auth/me',{credentials:'same-origin'}).then(r=>r.ok?r.json():{}).then(j=>j.username||'')")


async def clean(p, where: str) -> None:
    assert not p.console, (where, p.console[:3])
    assert await p.csp() == [], (where, await p.csp())
    assert await p.js("window.__sysdlg") == 0, (where, "a system dialog was called")


async def main() -> None:
    async with chrome.tab(script=NO_SYSTEM_DIALOG, page=TlsPage, ignore=("/auth/me",)) as p:
        # R1: another CA's certificate is refused; the trusted CA's hosts are secure pages.
        nav = await p.cmd("Page.navigate", url=f"https://{STRANGER}/")
        assert nav.get("errorText") == "net::ERR_CERT_AUTHORITY_INVALID", ("another CA's certificate loaded", nav)
        p.console.clear()
        for host in (RP, ALIAS, UNLISTED):
            await p.go(f"https://{host}/auth/login", "!!document.getElementById('pkbtn')")
            state = p.security.get(f"https://{host}/auth/login")
            assert state == "secure", (host, state)
            assert await p.js("window.isSecureContext") is True, host
        ok(
            "R1 only the throwaway CA is trusted (its public key's hash, no switched-off check): a host with another "
            "CA's certificate does not load, the three hosts of the trusted CA are secure pages"
        )

        await p.cmd("WebAuthn.enable")
        authenticator = (
            await p.cmd(
                "WebAuthn.addVirtualAuthenticator",
                options={
                    "protocol": "ctap2",
                    "transport": "internal",
                    "hasResidentKey": True,
                    "hasUserVerification": True,
                    "isUserVerified": True,
                    "automaticPresenceSimulation": True,
                },
            )
        )["authenticatorId"]
        await p.cmd(
            "WebAuthn.addCredential",
            authenticatorId=authenticator,
            credential={
                "credentialId": b64(cred_id),
                "isResidentCredential": True,
                "rpId": RP,
                "privateKey": b64(pkcs8),
                "userHandle": b64(str(uid).encode()),
                "signCount": 0,
            },
        )

        # R2: the listed alias signs in with the RP ID's passkey.
        before = len(seen)
        await p.go(f"https://{ALIAS}/auth/login", "!!document.getElementById('pkbtn')")
        await p.js("document.getElementById('pkbtn').click();true")
        await p.until("location.pathname!=='/auth/login'", "the listed alias did not sign in with the passkey")
        assert await signed_in_as(p) == "ann", "not signed in on the alias"
        fetched = [s for s in seen[before:] if s == (RP, "/.well-known/webauthn")]
        assert fetched, ("Chrome did not fetch the document from the RP ID's host", seen[before:])
        events = [e for e in auth.store.recent_audit(20) if e["event"] == "login"]
        assert events and events[0]["username"] == "ann" and "passkey" in events[0]["detail"], events[:1]
        await clean(p, "R2")
        ok(
            f"R2 the listed alias {ALIAS}: the sign-in page's passkey button signs in with the passkey of {RP} — Chrome "
            "fetched /.well-known/webauthn from the RP ID's host over TLS first"
        )

        # R3: an alias the document does not list is refused by the browser.
        await p.switch_account()
        before = len(seen)
        await p.go(f"https://{UNLISTED}/auth/login", "!!document.getElementById('pkbtn')")
        await p.js("document.getElementById('pkbtn').click();true")
        await p.until("!!document.querySelector('dialog.tsdlg[open]')", "no message for the unlisted alias")
        text = await p.js("document.querySelector('dialog.tsdlg[open]').innerText")
        assert "SecurityError" in text and "no listed origin matched" in text, text
        await p.answer()
        assert await p.js("location.pathname") == "/auth/login"
        assert await signed_in_as(p) == "", "the unlisted alias signed in"
        # The document came from the RP ID's host (R2's fetch, or a new one: Chrome may reuse it for a while).
        assert (RP, "/.well-known/webauthn") in seen, ("the document was never fetched", seen)
        assert not [s for s in seen[before:] if s[1] == "/auth/passkey/login/finish"], "a signature reached the server"
        await clean(p, "R3")
        ok(
            f"R3 the unlisted alias {UNLISTED}: Chrome fetched the document, found no match and refused (SecurityError "
            "in the page's own dialog); no signature reached the server, nobody signed in"
        )

        # R4: the RP ID's own host.
        await p.switch_account()
        await p.go(f"https://{RP}/auth/login", "!!document.getElementById('pkbtn')")
        await p.js("document.getElementById('pkbtn').click();true")
        await p.until("location.pathname!=='/auth/login'", "the RP ID's host did not sign in with the passkey")
        assert await signed_in_as(p) == "ann"
        await clean(p, "R4")
        ok(f"R4 on {RP} itself the same passkey signs in")


try:
    asyncio.run(main())
finally:
    chrome.close()
    server.should_exit = True
    stranger_server.should_exit = True
    auth.close()

print("test_related_origins_browser: all green")
