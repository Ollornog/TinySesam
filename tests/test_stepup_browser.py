"""B-33 and B-35 in a real browser: the reauth page's passkey, and the account page after a refused action.

  S1 (B-33) a session whose confirmation is old opens the reauth page: next to the password field it offers
     "Confirm with a passkey"; the button fetches options bound to this session, Chrome's virtual authenticator signs,
     the form goes to POST /auth/reauth, and the browser lands on `next` with a fresh session (audit `stepup`,
     `amr=passkey`, a new session token).
  S2 (B-33) an account with a passkey only gets the same button instead of "sign in again", and confirms with it.
  S3 (B-35) deleting a passkey from a stale session: the account page goes to the reauth page, the password confirms,
     the browser is back on the account page — which says that the deletion was NOT carried out, with the marker taken
     out of the address; the passkey is still there, and the next click deletes it.

The passkeys sit in a CDP virtual authenticator (`WebAuthn.addCredential`, resident, P-256) and are registered in the
store directly; the server is plain http on localhost (a secure context, RP ID `localhost`). Strict CSP, no console
error and no system dialog on every page. Skipped without Chrome, `websockets`, `uvicorn` or the extra [passkey].
"""

from __future__ import annotations

import asyncio
import base64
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
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from _cdp import Chrome  # noqa: E402
from tinysesam import TinySesam, TinySesamConfig  # noqa: E402

PW = "a long step-up password 4711"


def ok(name):
    print(f"  ✓ {name}")


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


sock = socket.socket()
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("127.0.0.1", 0))
sock.listen(128)
PORT = sock.getsockname()[1]
BASE = f"http://localhost:{PORT}"

auth = TinySesam(
    TinySesamConfig(
        db_path=os.path.join(tempfile.mkdtemp(), "s.db"),
        base_url=BASE,
        rp_id="localhost",
        origin=BASE,
        passkey_enabled=True,
        cookie_secure=False,
        lang="en",
    )
)
ann = auth.create_user("ann", password=PW)
otto = auth.create_user("otto")  # a passkey only
app = FastAPI()
app.include_router(auth.router())
server = uvicorn.Server(uvicorn.Config(app, log_level="critical"))
threading.Thread(target=lambda: server.run(sockets=[sock]), daemon=True).start()
_deadline = time.monotonic() + 30
while not server.started:
    assert time.monotonic() < _deadline, "the server does not start"
    time.sleep(0.05)


def passkey(uid: int) -> dict:
    """A passkey for `uid`: registered in the store, its private key for the virtual authenticator."""
    key = ec.generate_private_key(ec.SECP256R1())
    n = key.public_key().public_numbers()
    cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
    cred_id = os.urandom(32)
    auth.store.add_webauthn(uid, b64u(cred_id), b64u(cose), 0, ["internal"], "phone")
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    pkcs8 = base64.b64decode(b"".join(line for line in pem.splitlines() if not line.startswith(b"-----")))
    return {
        "credentialId": b64(cred_id),
        "isResidentCredential": True,
        "rpId": "localhost",
        "privateKey": b64(pkcs8),
        "userHandle": b64(str(uid).encode()),
        "signCount": 0,
    }


def stale(uid: int) -> None:
    """Every session of `uid`: signed in and last confirmed long ago."""
    then = int(time.time()) - 100000
    auth.store._exec("UPDATE session SET mfa_at=?, created_at=? WHERE user_id=?", (then, then, uid))


def stepups(username: str) -> list:
    return [a for a in auth.store.recent_audit(200) if a["event"] == "stepup" and a["username"] == username]


def tokens(uid: int) -> set:
    return {r["token_hash"] for r in auth.store._all("SELECT token_hash FROM session WHERE user_id=?", (uid,))}


NO_SYSTEM_DIALOG = (
    "window.__sysdlg=0;for(const n of ['alert','confirm','prompt'])"
    "window[n]=function(){window.__sysdlg++;return n==='confirm'?false:null};"
)
chrome = Chrome(CHROME)


async def clean(p, where: str) -> None:
    assert not p.console, (where, p.console[:3])
    assert await p.csp() == [], (where, await p.csp())
    assert await p.js("window.__sysdlg") == 0, (where, "a system dialog was called")


async def sign_in_with_password(p) -> None:
    await p.go(BASE + "/auth/login", "!!document.querySelector('input[name=password]')")
    await p.js(
        "document.querySelector('input[name=username]').value='ann';"
        f"document.querySelector('input[name=password]').value='{PW}';"
        "document.querySelector('input[name=password]').form.submit();true"
    )
    await p.until("location.pathname!=='/auth/login' && document.readyState==='complete'", "the sign-in did not land")


async def main() -> None:
    async with chrome.tab(script=NO_SYSTEM_DIALOG, ignore=("/auth/me", "/auth/passkey/delete")) as p:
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
        creds = {uid: passkey(uid) for uid in (ann, otto)}
        for cred in creds.values():
            await p.cmd("WebAuthn.addCredential", authenticatorId=authenticator, credential=cred)

        # S1: password and passkey on the reauth page; the passkey confirms.
        await sign_in_with_password(p)
        stale(ann)
        before, old = len(stepups("ann")), tokens(ann)
        await p.go(BASE + "/auth/reauth?next=%2Fauth%2Faccount", "!!document.getElementById('reauthpk')")
        assert await p.js("!!document.querySelector('input[name=password]')"), "the password field is gone"
        await p.js("document.getElementById('reauthpk').click();true")
        await p.until("location.pathname==='/auth/account'", "the passkey did not confirm the session")
        lines = stepups("ann")
        assert len(lines) == before + 1 and lines[0]["detail"] == "amr=passkey", lines[:2]
        assert tokens(ann) - old, "no new session token after the step-up"
        await clean(p, "S1")
        ok(
            "S1 the reauth page offers the passkey beside the password; Chrome's authenticator confirms, the browser "
            "lands on next with a new token, audit stepup amr=passkey"
        )

        # S3 (B-35): a refused deletion is not replayed, and the page says so.
        stale(ann)
        await p.go(BASE + "/auth/account", "!!document.querySelector('[data-act=delpk]')")
        await p.js("document.querySelector('[data-act=delpk]').click();true")
        # Wait for the field, not only the address: the address changes when Chrome commits the new document, while
        # its parser may not have reached the form yet (CI run 49336364865, querySelector gave null).
        await p.until(
            "location.pathname==='/auth/reauth' && !!document.querySelector('input[name=password]')",
            "the refused deletion did not lead to the reauth page",
        )
        assert "ts_again" in await p.js("decodeURIComponent(location.search)"), await p.js("location.search")
        await p.js(
            f"document.querySelector('input[name=password]').value='{PW}';"
            "document.querySelector('input[name=password]').form.submit();true"
        )
        await p.until(
            "location.pathname==='/auth/account' && !!document.getElementById('ts_again')",
            "no notice on the account page after the confirmation",
        )
        text = await p.js("document.getElementById('ts_again').textContent")
        assert text == "Confirmed — but the action was not carried out. Please do it again.", text
        assert await p.js("document.getElementById('ts_again').getAttribute('role')") == "status"
        assert "ts_again" not in await p.js("location.search"), "the marker stayed in the address"
        assert len(auth.store.list_webauthn(ann)) == 1, "the deletion was replayed behind the person's back"
        await p.until("!!document.querySelector('[data-act=delpk]')", "the passkey list did not load")
        await p.js("document.querySelector('[data-act=delpk]').click();true")
        await p.until("document.querySelector('#pklist')?.textContent.includes('none')", "the second click failed")
        assert auth.store.list_webauthn(ann) == [], "the second click did not delete the passkey"
        await clean(p, "S3")
        ok(
            "S3 a passkey deletion refused for step-up: reauth with the password, back on the account page with the "
            "notice 'not carried out' (role=status, marker out of the address), the passkey still there; the next "
            "click deletes it"
        )

        # S2: a passkey-only account gets the passkey instead of "sign in again".
        await p.switch_account()
        # ann's passkey is deleted on the server (S3): out of the authenticator too, so the sign-in picks otto's.
        await p.cmd("WebAuthn.removeCredential", authenticatorId=authenticator, credentialId=creds[ann]["credentialId"])
        await p.go(BASE + "/auth/login", "!!document.getElementById('pkbtn')")
        await p.js("document.getElementById('pkbtn').click();true")
        await p.until("location.pathname!=='/auth/login'", "otto did not sign in with the passkey")
        stale(otto)
        await p.go(BASE + "/auth/reauth?next=%2Fauth%2Faccount", "!!document.getElementById('reauthpk')")
        assert not await p.js("!!document.querySelector('input[name=password]')")
        assert auth.t("err.stepup_relogin") not in await p.js("document.body.innerText")
        await p.js("document.getElementById('reauthpk').click();true")
        await p.until("location.pathname==='/auth/account'", "the passkey-only account did not confirm")
        assert stepups("otto") and stepups("otto")[0]["detail"] == "amr=passkey"
        await clean(p, "S2")
        ok("S2 a passkey-only account gets the passkey button instead of 'sign in again' and confirms with it")


try:
    asyncio.run(main())
finally:
    chrome.close()
    server.should_exit = True
    auth.close()

print("test_stepup_browser: all green")
