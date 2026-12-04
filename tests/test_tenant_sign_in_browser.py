"""T-187 in a real browser: a tenant's administrator chooses its sign-in in the tab "Sign-in" of its admin panel.

The stack in one process: `Tenants.app` with the server's tenant application (`gateway._app_for`) on a bound socket,
host names under example.test (Chrome resolves them to 127.0.0.1, the trusted proxy). The hoster allows acme
password, TOTP and passkeys; ann is acme's administrator.

  S1 the tab at 375 and 1280 px, light and dark: the methods the hoster allows (no other), the choice "as configured"
     and what is offered now; strict CSP, no console error, no broken request, no sideways scrolling.
  S2 an own choice: password and TOTP, saved after the panel's own question (Cancel stores nothing), the sign-in
     configuration of acme then chains the one-time code after the password; back to "as configured". No system dialog.
  S3 a choice the configuration refuses (TOTP alone) comes back with its reason in the panel's dialog, nothing stored.
  S4 (T-245) the hoster lets acme set its own providers: the form for an OIDC provider and an LDAP directory at 375 and
     1280 px; an own OIDC provider saved after the tab's question, which names the host; its secret never back in the
     page, only "set"; a new issuer without the secret: the field says so, the server refuses, nothing stored; an LDAP
     directory over StartTLS with its bind password.

Skipped without Chrome, `websockets` or `uvicorn`. `TINYSESAM_SCREENSHOTS=<dir>` keeps a screenshot of every state.
"""

from __future__ import annotations

import asyncio
import json
import os
import pathlib
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from voraussetzung import braucht, braucht_modul, find_chrome  # noqa: E402

braucht_modul("websockets")
braucht_modul("uvicorn")
CHROME = find_chrome()
braucht(CHROME, "no Chrome found")

import websockets  # noqa: E402

from _browser_stack import SIZES, clean, serve, shot, view  # noqa: E402
from _cdp import Chrome, Page  # noqa: E402
from tinysesam import Tenants, TinySesamConfig, gateway  # noqa: E402

PW = "a long tenant password 4711"
PROVIDER_PW = "a long provider password 4711"


def ok(name):
    print(f"  ✓ {name}", flush=True)


D = tempfile.mkdtemp(prefix="tenant-sign-in-")
HOLD: dict = {}


async def late(scope, receive, send):
    """Bound first (the port goes into base_url), the tenants' application set right after."""
    if scope["type"] == "lifespan":
        while True:
            message = await receive()
            await send({"type": message["type"] + ".complete"})
            if message["type"] == "lifespan.shutdown":
                return
    await HOLD["app"](scope, receive, send)


PORT, server = serve(late)
tenants = Tenants(
    TinySesamConfig(
        db_path=os.path.join(D, "main.db"),
        base_url=f"http://auth.example.test:{PORT}",
        cookie_secure=False,
        csrf_enabled=True,
        passkey_enabled=False,
        totp_enabled=True,
        lang="en",
        trusted_proxies=["127.0.0.1/32"],
        https_mode="off",
        tenants={"hoster_db": os.path.join(D, "hoster.db")},
    )
)
tenants.create_tenant("acme", ["acme.example.test"], name="ACME")
tenants.set_tenant_sign_in_methods("acme", ["passkey", "password", "totp"])
with tenants.open("acme") as a:
    ANN = int(a.create_user("ann", password=PW, is_admin=True))
    TOKEN = a.start_session(ANN, "password")[0]
    COOKIE = a.session_cookie_name
HOLD["app"] = tenants.app(lambda auth: gateway._app_for(auth, tenant=True))
ACME = f"http://acme.example.test:{PORT}"
CARD = "!!document.getElementById('tsi-card')"


async def open_tab(p: Page) -> None:
    await p.go(ACME + "/auth/admin", "!!document.querySelector('#tabs [data-on=go]')")
    await p.js("[...document.querySelectorAll('#tabs .tab')].find(t=>t.textContent==='Sign-in').click();true")
    await p.until(CARD, "the tab Sign-in does not open")


DIALOG = "document.querySelector('dialog.tsdlg[open]')"


async def fill(p: Page, kind: str, values: dict) -> None:
    """Fill the provider form of `kind` (T-245): text fields by value, a checkbox by True/False."""
    await p.js(
        f"{{const fs=document.querySelector('fieldset[data-kind={kind}]');const v={json.dumps(values)};"
        "for(const [k,x] of Object.entries(v)){const el=fs.querySelector(`[data-k=${k}]`);"
        "if(el.type==='checkbox')el.checked=x;else{el.value=x;el.dispatchEvent(new Event('input'))}}}true"
    )


async def provider_part(p: Page, console_before: int, failed_before: int) -> None:
    """S4 — T-245: acme's own OIDC provider and LDAP directory through the tab's form."""
    tenants.set_tenant_sign_in_methods("acme", ["passkey", "password", "totp", "oidc", "ldap"])
    tenants.set_tenant_own_providers("acme", True)
    for width, height in SIZES:
        where = f"provider form {width}px"
        await open_tab(p)
        await view(p, width, height, "light")
        await open_tab(p)
        kinds = await p.js(
            "[...document.querySelectorAll('#tsi-card fieldset[data-kind]')].map(f=>f.dataset.kind).join()"
        )
        assert kinds == "oidc,ldap", f"{where}: {kinds}"
        keys = await p.js("[...document.querySelectorAll('#tsi-card [data-k]')].map(x=>x.dataset.k).join()")
        assert keys == "issuer,client_id,client_secret,url,bind_dn,bind_password,user_base,start_tls", (
            f"{where}: {keys}"
        )
        assert "public addresses" in await p.js("document.getElementById('tsi-card').innerText"), where
        await clean(p, where, console_before, failed_before)
        await shot(p, f"tenant-sign-in-provider-{width}")
    # An own OIDC provider: the question names the host, the secret goes to the server and never comes back.
    await p.js(
        "document.querySelector('input[name=tsi-mode][value=own]').click();"
        "for(const x of document.querySelectorAll('input[name=tsi]'))x.checked=['password','oidc'].includes(x.value);"
        "true"
    )
    await fill(p, "oidc", {"issuer": "https://idp.example.com", "client_id": "acme-app", "client_secret": PROVIDER_PW})
    await p.js("document.getElementById('tsi-save').click();true")
    await p.until(f"!!{DIALOG}", "no question before saving the provider")
    asked = await p.js(f"{DIALOG}.innerText")
    assert "connect to idp.example.com for every sign-in" in asked and PROVIDER_PW not in asked, asked
    await p.answer()
    await p.until(f"!!{DIALOG}&&{DIALOG}.innerText.startsWith('Saved')", "no message after saving the provider")
    await p.answer()
    info = tenants.get_tenant_sign_in("acme")
    assert info["methods"] == ["password", "oidc"], info
    assert info["oidc"]["issuer"] == "https://idp.example.com" and info["oidc"]["client_id"] == "acme-app", info
    assert info["oidc"]["client_secret_set"] is True and info["oidc"]["set_by"] == "tenant", info
    await open_tab(p)
    assert PROVIDER_PW not in await p.js("document.documentElement.outerHTML"), "the secret came back into the page"
    shown = await p.js(
        "const fs=document.querySelector('fieldset[data-kind=oidc]');"
        "[fs.querySelector('[data-k=issuer]').value,fs.querySelector('[data-k=client_secret]').value,"
        "fs.querySelector('[data-secret]').textContent].join('|')"
    )
    assert shown == "https://idp.example.com||A secret is set — leave the field empty to keep it.", shown
    # A new issuer without the secret: the field says so at once, the server refuses, nothing is stored.
    await fill(p, "oidc", {"issuer": "https://other.example.com"})
    hint = await p.js("document.querySelector('fieldset[data-kind=oidc] [data-secret]').textContent")
    assert hint == "A new address needs its secret again.", hint
    await p.js("document.getElementById('tsi-save').click();true")
    await p.answer()
    await p.until(f"!!{DIALOG}&&{DIALOG}.innerText.includes('needs its client_secret again')", "no reason")
    await p.answer()
    assert tenants.get_tenant_sign_in("acme")["oidc"]["issuer"] == "https://idp.example.com", "stored without secret"
    p.failed = [f for f in p.failed if not (f[0] == 400 and "/api/sign_in" in f[1])]
    # An LDAP directory over StartTLS, its bind password set; the OIDC provider stays as it was.
    await open_tab(p)
    await p.js(
        "for(const x of document.querySelectorAll('input[name=tsi]'))x.checked=['password','oidc','ldap'].includes(x.value);"
        "true"
    )
    await fill(
        p,
        "ldap",
        {
            "url": "ldap://dir.example.com",
            "start_tls": True,
            "bind_dn": "cn=reader,dc=example,dc=com",
            "bind_password": PROVIDER_PW,
            "user_base": "ou=people,dc=example,dc=com",
        },
    )
    await p.js("document.getElementById('tsi-save').click();true")
    await p.until(f"!!{DIALOG}&&{DIALOG}.innerText.includes('dir.example.com')", "the question names no host")
    await p.answer()
    await p.answer()
    info = tenants.get_tenant_sign_in("acme")
    assert info["ldap"]["url"] == "ldap://dir.example.com" and info["ldap"]["start_tls"] is True, info
    assert info["ldap"]["bind_password_set"] is True and info["ldap"]["user_base"] == "ou=people,dc=example,dc=com"
    assert info["oidc"]["issuer"] == "https://idp.example.com" and info["oidc"]["client_secret_set"] is True, info
    await open_tab(p)
    assert PROVIDER_PW not in await p.js("document.documentElement.outerHTML"), "a secret came back into the page"
    assert await p.js("window.__sysdlg") == 0, "a system dialog was called"
    await clean(p, "the tab after the providers", console_before, failed_before)
    ok(
        "S4 (T-245) acme's own providers in the tab: the form at 375 and 1280 px; an OIDC provider saved after the "
        "question that names its host, its secret never back in the page; a new issuer without the secret said at "
        "once and refused, nothing stored; an LDAP directory over StartTLS with its bind password"
    )


async def main_part(p: Page) -> None:
    console_before, failed_before = len(p.console), len(p.failed)
    await p.switch_account(dict(name=COOKIE, value=TOKEN, domain="acme.example.test", path="/"))
    await p.cmd(
        "Page.addScriptToEvaluateOnNewDocument",
        source=(
            "window.__sysdlg=0;for(const n of ['alert','confirm','prompt'])window[n]=()=>{window.__sysdlg++;return null};"
        ),
    )

    # S1 — sizes and themes
    for width, height in SIZES:
        for theme in ("light", "dark"):
            where = f"sign-in tab {width}px {theme}"
            await open_tab(p)
            await view(p, width, height, theme)
            await open_tab(p)
            boxes = await p.js("[...document.querySelectorAll('input[name=tsi]')].map(x=>x.value).join()")
            assert boxes == "passkey,password,totp", f"{where}: {boxes}"
            assert await p.js("document.querySelector('input[name=tsi-mode][value=configured]').checked"), where
            assert await p.js("[...document.querySelectorAll('input[name=tsi]')].every(x=>x.disabled)"), where
            offered = await p.js("document.getElementById('tsi-offered').innerText")
            assert "Password" in offered, f"{where}: {offered}"
            await clean(p, where, console_before, failed_before)
            await shot(p, f"tenant-sign-in-{width}-{theme}")
    ok(
        "S1 the tab at 375 and 1280 px, light and dark: only the methods the hoster allows, 'as configured' chosen, "
        "what is offered now; strict CSP, no console error, no broken request, no sideways scrolling"
    )

    # S2 — an own choice
    await open_tab(p)
    await p.js(
        "document.querySelector('input[name=tsi-mode][value=own]').click();"
        "for(const x of document.querySelectorAll('input[name=tsi]'))x.checked=['password','totp'].includes(x.value);"
        "true"
    )
    assert not await p.js("document.querySelector('input[name=tsi][value=totp]').disabled"), "own choice stays off"
    await p.js("document.getElementById('tsi-save').click();true")
    await p.answer(ok=False)
    assert tenants.get_tenant_sign_in("acme")["methods"] is None, "Cancel stored the choice"
    await p.js("document.getElementById('tsi-save').click();true")
    await p.answer()
    await p.until("!!document.querySelector('dialog.tsdlg[open]')", "no message after saving")
    await p.answer()
    assert tenants.get_tenant_sign_in("acme")["methods"] == ["password", "totp"]
    await p.until(
        "document.querySelector('input[name=tsi-mode][value=own]')?.checked===true", "the tab does not show the choice"
    )
    offered = await p.js("document.getElementById('tsi-offered').innerText")
    assert "One-time code" in offered and "Passkey" not in offered, offered
    with tenants.open("acme") as a:
        assert a.cfg.totp_enabled and a.cfg.login_chain == ["password", "totp"], a.cfg.login_chain
    ok("S2 an own choice (password + TOTP) after the panel's own question — Cancel stores nothing — takes effect")

    # S3 — a refused choice
    await p.js(
        "for(const x of document.querySelectorAll('input[name=tsi]'))x.checked=x.value==='totp';"
        "document.getElementById('tsi-save').click();true"
    )
    await p.answer()
    await p.until("!!document.querySelector('dialog.tsdlg[open]')", "no reason for the refused choice")
    reason = await p.js("document.querySelector('dialog.tsdlg[open]').innerText")
    assert "at least one of" in reason, reason
    await p.answer()
    assert tenants.get_tenant_sign_in("acme")["methods"] == ["password", "totp"], "a refused choice was stored"
    p.failed = [f for f in p.failed if not (f[0] == 400 and "/api/sign_in" in f[1])]
    # back to the configured sign-in
    await p.js("document.querySelector('input[name=tsi-mode][value=configured]').click();true")
    await p.js("document.getElementById('tsi-save').click();true")
    await p.answer()
    await p.answer()
    await p.until(
        "document.querySelector('input[name=tsi-mode][value=configured]')?.checked===true", "not back to configured"
    )
    assert tenants.get_tenant_sign_in("acme")["methods"] is None
    assert await p.js("window.__sysdlg") == 0, "a system dialog was called"
    await clean(p, "the tab after the changes", console_before, failed_before)
    ok("S3 a refused choice comes back with its reason, nothing stored; back to 'as configured'; no system dialog")

    await provider_part(p, console_before, failed_before)


async def main() -> None:
    chrome = Chrome(CHROME, ("--host-resolver-rules=MAP *.example.test 127.0.0.1",))
    try:
        async with websockets.connect(chrome.new_tab(), max_size=30_000_000) as ws:
            p = Page(ws)
            await p.start()
            await main_part(p)
    finally:
        chrome.close()


try:
    asyncio.run(main())
    print("OK test_tenant_sign_in_browser")
finally:
    server.should_exit = True
    tenants.close()
    import shutil

    shutil.rmtree(D, ignore_errors=True)
