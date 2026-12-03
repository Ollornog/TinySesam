"""T-209 in a real browser (headless Chrome, strict CSP): "trust this browser" on the TOTP page and the account page's
list of trusted browsers.

  U1 sign-in with password and code, the box "trust this browser" ticked: the cookie arrives HttpOnly and SameSite=Lax;
     the page has no CSP violation, no console error, no sideways scrolling at 375 and 1280 px.
  U2 the session ended, the next sign-in with the password alone lands on the target — no TOTP page.
  U4 (T-208) the trust is bound to a non-extractable WebCrypto key: the row carries its public key; the same cookie
     without the key (IndexedDB cleared, as in a copied cookie) gets the TOTP page.
  U5 (T-213) the README's recipe "Trust this browser on your own pages", run as written (own /login and /totp on the
     building blocks, the script /auth/trusted-browsers.js with the page's nonce under a strict CSP): the own TOTP page
     grants a key-bound trust, the own sign-in page proves the key and skips the code; without the key the code is
     asked again.
  U3 the account page lists the browser ("this browser") with its own revoke form and "revoke all"; "revoke all"
     ends it — the list says none, the next sign-in asks for the code again.

Skipped without Chrome, `websockets` or `uvicorn` — a skip is not a green: CI runs it in the browser job.
"""

from __future__ import annotations

import asyncio
import json
import os
import pathlib
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

from voraussetzung import braucht, braucht_modul, find_chrome  # noqa: E402

braucht_modul("websockets")
braucht_modul("uvicorn")
CHROME = find_chrome()
braucht(CHROME, "no Chrome found")

import pyotp  # noqa: E402
import websockets  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.responses import HTMLResponse  # noqa: E402

from _browser_stack import SIZES, clean, free_port  # noqa: E402
from _cdp import Chrome, Page  # noqa: E402
from tinysesam import TinySesam, TinySesamConfig  # noqa: E402

PW = "a long probe password 4711"
PORT = free_port()
BASE = f"http://127.0.0.1:{PORT}"


def ok(name):
    print(f"  ✓ {name}", flush=True)


auth = TinySesam(
    TinySesamConfig(
        db_path=os.path.join(tempfile.mkdtemp(), "ui.db"),
        cookie_secure=False,
        lang="en",
        passkey_enabled=False,
        base_url=BASE,
        mfa_remember_days=30,
    )
)
UID = auth.create_user("tia", password=PW)
SECRET = pyotp.random_base32()
auth.store.set_totp(UID, SECRET, confirmed=True)
app = FastAPI()
app.include_router(auth.router())


@app.get("/", include_in_schema=False)
def home():
    return HTMLResponse('<!doctype html><link rel=icon href="data:,"><title>home</title><p id=home>home</p>')


import socket  # noqa: E402
import threading  # noqa: E402
import uvicorn  # noqa: E402

_sock = socket.socket()
_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
_sock.bind(("127.0.0.1", PORT))
_sock.listen(64)
_server = uvicorn.Server(uvicorn.Config(app, log_level="critical"))
threading.Thread(target=lambda: _server.run(sockets=[_sock]), daemon=True).start()


def fresh_code() -> str:
    auth.store._exec("UPDATE totp_cred SET last_step=NULL WHERE user_id=?", (UID,))
    return pyotp.TOTP(SECRET).now()


async def password(p) -> None:
    await p.go(BASE + "/auth/login?next=/", "!!document.querySelector('input[name=password]')")
    await p.js(
        f"document.querySelector('input[name=username]').value='tia';"
        f"document.querySelector('input[name=password]').value={json.dumps(PW)};"
        "window.__old=true;document.querySelector('input[name=password]').form.requestSubmit();true"
    )
    await p.until("window.__old===undefined&&document.readyState==='complete'", "the sign-in did not finish")


def recipe():
    """The README's recipe (section "Trust this browser on your own pages") as an application, run as written — only
    the database moved into a throwaway directory, plain HTTP for the test, and a strict CSP with a nonce around it."""
    import re

    text = (HERE.parent / "README.md").read_text(encoding="utf-8")
    section = text[text.index("### Trust this browser on your own pages") :]
    block = re.search(r"```python\n(.*?)```", section, re.S).group(1)
    assert "trust=(trust_key or True)" in block and "data-ts-trust=prove" in block, "the recipe changed its shape"
    space: dict = {}
    exec(
        compile(
            block.replace('db_path="app.db"', f"db_path={os.path.join(tempfile.mkdtemp(), 'own.db')!r}"),
            "README.md recipe",
            "exec",
        ),
        space,
    )
    own_auth, own_app = space["auth"], space["app"]
    own_auth.cfg.cookie_secure = False  # plain HTTP on 127.0.0.1 in this test

    @own_app.get("/", include_in_schema=False)
    def own_home():
        return HTMLResponse("<!doctype html><title>own</title><p id=home>home</p>")

    @own_app.middleware("http")
    async def strict_csp(request, call_next):
        # The page's own CSP: scripts only with this response's nonce — the recipe's script tag gets it.
        import secrets as _s

        nonce = _s.token_urlsafe(16)
        response = await call_next(request)
        if response.headers.get("content-type", "").startswith("text/html"):
            body = b"".join([chunk async for chunk in response.body_iterator])
            body = body.replace(b"<script ", f"<script nonce='{nonce}' ".encode())
            headers = {k: v for k, v in response.headers.items() if k.lower() != "content-length"}
            headers["Content-Security-Policy"] = f"default-src 'self'; script-src 'nonce-{nonce}'"
            return HTMLResponse(body, status_code=response.status_code, headers=headers)
        return response

    return own_auth, own_app


async def own_pages(p) -> None:
    own_auth, own_app = recipe()
    port = free_port()
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    sock.listen(64)
    server = uvicorn.Server(uvicorn.Config(own_app, log_level="critical"))
    threading.Thread(target=lambda: server.run(sockets=[sock]), daemon=True).start()
    own = f"http://127.0.0.1:{port}"
    uid = own_auth.create_user("ole", password=PW)
    secret = pyotp.random_base32()
    own_auth.store.set_totp(uid, secret, confirmed=True)
    try:
        for _ in range(100):
            if server.started:
                break
            await asyncio.sleep(0.1)

        async def own_password():
            await p.go(own + "/login", "!!document.querySelector('input[name=password]')")
            await p.js(
                "document.querySelector('input[name=username]').value='ole';"
                f"document.querySelector('input[name=password]').value={json.dumps(PW)};"
                "window.__old=true;document.querySelector('form').requestSubmit();true"
            )
            await p.until("window.__old===undefined&&document.readyState==='complete'", "the own sign-in did not end")

        await own_password()
        assert await p.js("location.pathname") == "/totp", await p.js("location.href")
        own_auth.store._exec("UPDATE totp_cred SET last_step=NULL WHERE user_id=?", (uid,))
        await p.js(
            f"document.querySelector('input[name=code]').value={json.dumps(pyotp.TOTP(secret).now())};"
            "document.querySelector('input[name=trust]').checked=true;"
            "window.__old=true;document.querySelector('form').requestSubmit();true"
        )
        await p.until(
            "window.__old===undefined&&document.readyState==='complete'&&!!document.getElementById('home')",
            "the own TOTP page did not lead home",
        )
        (row,) = own_auth.store.trust_list(uid)
        assert row["public_key"], "the own TOTP page granted no key-bound trust"
        await p.switch_account(clear=False, delete=(dict(name=own_auth.session_cookie_name, url=own),))
        await own_password()
        assert await p.js("!!document.getElementById('home')"), "the own sign-in did not skip the code"
        assert await p.csp() == [], "CSP violation on the own pages"
        assert not p.console, f"console errors on the own pages: {p.console[:2]}"
        await p.switch_account(clear=False, delete=(dict(name=own_auth.session_cookie_name, url=own),))
        await p.go(own + "/login", "!!document.querySelector('input[name=password]')")
        await p.js(
            "new Promise(r=>{const q=indexedDB.deleteDatabase('tinysesam-trust');q.onsuccess=q.onerror=()=>r(1)})"
        )
        await own_password()
        assert await p.js("location.pathname") == "/totp", "the cookie without the key skipped the code"
        ok(
            "U5 the README recipe for own pages, run as written under a strict CSP with a nonce: the own TOTP page grants "
            "a key-bound trust (login_totp(trust=…)), the own sign-in page proves the key (data-ts-trust=prove) and skips "
            "the code; without the key the code is asked"
        )
    finally:
        server.should_exit = True


async def main() -> None:
    for _ in range(100):
        if _server.started:
            break
        await asyncio.sleep(0.1)
    chrome = Chrome(CHROME)
    try:
        async with websockets.connect(chrome.new_tab(), max_size=30_000_000) as ws:
            p = Page(ws)
            await p.start()
            await password(p)
            assert await p.js("location.pathname") == "/auth/totp", await p.js("location.href")
            assert await p.js("!!document.getElementById('trust')&&!document.getElementById('trust').checked"), (
                "no box, or ticked by default"
            )
            for width, height in SIZES:
                await p.cmd(
                    "Emulation.setDeviceMetricsOverride",
                    width=width,
                    height=height,
                    deviceScaleFactor=1,
                    mobile=width < 500,
                )
                await clean(p, f"the TOTP page at {width}px", 0, 0)
            await p.cmd("Emulation.clearDeviceMetricsOverride")
            await p.js(
                f"document.querySelector('input[name=code]').value={json.dumps(fresh_code())};"
                "document.getElementById('trust').checked=true;"
                "window.__old=true;document.querySelector('input[name=code]').form.requestSubmit();true"
            )
            await p.until(
                "window.__old===undefined&&document.readyState==='complete'&&!!document.getElementById('home')",
                "not on the target after the code",
            )
            cookies = {c["name"]: c for c in (await p.cmd("Network.getCookies", urls=[BASE]))["cookies"]}
            trust = cookies.get(auth._trust_cookie())
            assert trust and trust["httpOnly"] and trust["sameSite"] == "Lax" and trust["path"] == "/", cookies.keys()
            assert auth._trust_cookie() not in (await p.js("document.cookie")), "the script reads the trust cookie"
            ok(
                "U1 the TOTP page offers 'trust this browser' (not ticked), clean at 375 and 1280 px; ticked, the cookie "
                "arrives HttpOnly, SameSite=Lax, path /"
            )

            await p.switch_account(clear=False, delete=(dict(name=auth.session_cookie_name, url=BASE),))
            await password(p)
            assert await p.js("!!document.getElementById('home')"), await p.js("location.href")
            ok("U2 the next sign-in: the password alone lands on the target, no TOTP page")

            (row,) = auth.store.trust_list(UID)
            assert row["public_key"], "no key bound to the trust"
            await p.switch_account(clear=False, delete=(dict(name=auth.session_cookie_name, url=BASE),))
            await p.go(BASE + "/auth/login?next=/", "!!document.querySelector('input[name=password]')")
            ext = await p.js(
                "tsTrustDb('get').then(k=>k?[k.type,k.extractable,k.algorithm.name,k.algorithm.namedCurve]:null)"
            )
            assert ext == ["private", False, "ECDSA", "P-256"], ext
            await p.js(
                "new Promise(r=>{const q=indexedDB.deleteDatabase('tinysesam-trust');q.onsuccess=q.onerror=()=>r(1)})"
            )
            await password(p)
            assert await p.js("location.pathname") == "/auth/totp", "the cookie without the key skipped the code"
            await p.js(
                f"document.querySelector('input[name=code]').value={json.dumps(fresh_code())};"
                "window.__old=true;document.querySelector('input[name=code]').form.requestSubmit();true"
            )
            await p.until(
                "window.__old===undefined&&document.readyState==='complete'&&!!document.getElementById('home')",
                "not on the target after the code",
            )
            ok(
                "U4 the trust is bound to a non-extractable ECDSA P-256 key in IndexedDB (public key on the row); the "
                "cookie without the key gets the TOTP page"
            )

            await p.go(BASE + "/auth/account", "!!document.getElementById('trusted')")
            items = json.loads(
                await p.js("JSON.stringify([...document.querySelectorAll('#tblist li')].map(li=>li.textContent))")
            )
            assert len(items) == 1 and "this browser" in items[0] and "Chrome" in items[0], items
            assert await p.js("!!document.querySelector('#tblist form button')&&!!document.getElementById('tb_all')")
            for width, height in SIZES:
                await p.cmd(
                    "Emulation.setDeviceMetricsOverride",
                    width=width,
                    height=height,
                    deviceScaleFactor=1,
                    mobile=width < 500,
                )
                await clean(p, f"the account page at {width}px", 0, 0)
            await p.cmd("Emulation.clearDeviceMetricsOverride")
            await p.js("window.__old=true;document.getElementById('tb_all').click();true")
            await p.until(
                "window.__old===undefined&&document.readyState==='complete'&&!!document.getElementById('trusted')",
                "not back on the account page",
            )
            assert await p.js("document.querySelectorAll('#tblist li form').length") == 0
            assert not auth.store.trust_list(UID), "revoke all left a row"
            await p.switch_account(clear=False, delete=(dict(name=auth.session_cookie_name, url=BASE),))
            await password(p)
            assert await p.js("location.pathname") == "/auth/totp", "trust survived the revocation"
            await clean(p, "after the revocation", 0, 0)
            ok(
                "U3 the account page lists the browser ('this browser', its own form, revoke all); revoke all ends it — "
                "the next sign-in asks for the code; no CSP violation, console error or broken request on the way"
            )
            await own_pages(p)
    finally:
        chrome.close()


try:
    asyncio.run(main())
    print("OK test_trusted_pages_browser")
finally:
    _server.should_exit = True
