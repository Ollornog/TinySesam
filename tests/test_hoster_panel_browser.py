"""T-173 in a real browser: the hoster panel on the host of the reserved tenant `hoster`.

The stack in one process: `Tenants.app` with the server's tenant application (`gateway._app_for`) on a bound socket,
host names under example.test (Chrome resolves them to 127.0.0.1, which is the trusted proxy). A hoster administrator
comes by session cookie; a customer tenant `acme` holds accounts whose names must never show.

  P1 the panel at 375 and 1280 px, light and dark: the tenants with name, state (as a word, not a colour alone), host
     names and the two numbers; strict CSP, no console error, no broken request, no sideways scrolling, tap targets
     of 44 px; nothing of acme's accounts on the page.
  P2 create a tenant with the form (own dialog says so), rename it, allow it sign-in methods (T-188: an unknown one
     refused with its reason), lock it, archive it, delete it with its typed ID —
     every question in the panel's own dialogs, none of the browser's; the hoster database follows each step.
  P3 a hoster session in the browser does not open acme: acme's account page sends it to acme's sign-in.
  P4 (T-243) acme's own sign-in choice in the panel's dialog — its methods and its directory, never the secret; Cancel
     changes nothing; with a confirmation gone stale OK leads to the confirmation page and nothing changes; fresh, OK sets
     acme back to the configured sign-in (event `tenant.sign_in` by `panel:hana`), and the dialog then says so.
  P5 (T-245) the switch for acme's own providers: Cancel changes nothing, OK allows them (a word in the row, not a
     colour), OK again takes them back; the events name the hoster administrator.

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

PW = "a long hoster password 4711"


def ok(name):
    print(f"  ✓ {name}", flush=True)


D = tempfile.mkdtemp(prefix="hoster-panel-")
HOLD: dict = {}


async def late(scope, receive, send):
    """Bound first (the port goes into base_url), the tenants' application set right after; the lifespan is this
    suite's (it closes the tenants itself)."""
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
        lang="en",
        trusted_proxies=["127.0.0.1/32"],
        https_mode="off",
        tenants={"hoster_db": os.path.join(D, "hoster.db"), "hoster_host": "hoster.example.test"},
    )
)
tenants.create_tenant("acme", ["acme.example.test"], name="ACME", quotas={"max_accounts": 20})
with tenants.open("acme") as a:
    a.create_user("ann-secret", password=PW, email="ann-secret@acme.example", is_admin=True)
    a.create_user("bob-secret", password=PW)
with tenants.open("hoster") as h:
    HANA = int(h.create_user("hana", password=PW, is_admin=True))
    TOKEN = h.start_session(HANA, "password")[0]
    COOKIE = h.session_cookie_name
HOLD["app"] = tenants.app(lambda auth: gateway._app_for(auth, tenant=True))
HOSTER = f"http://hoster.example.test:{PORT}"
ACME = f"http://acme.example.test:{PORT}"
ROWS = "document.querySelectorAll('#rows tr').length>0"


def row(tenant_id: str) -> str:
    return f"document.querySelector('#rows tr[data-tenant={json.dumps(tenant_id)}]')"


async def click(p: Page, tenant_id: str, action: str) -> None:
    await p.js(f"{row(tenant_id)}.querySelector('[data-on={action}]').click();true")


def fresh_session() -> str:
    """A new session of hana, confirmed just now."""
    with tenants.open("hoster") as h:
        return h.start_session(HANA, "password")[0]


def age_sessions() -> None:
    """Every session of hana signed in and confirmed ten hours ago: a change behind `_require_fresh` asks again."""
    with tenants.open("hoster") as h:
        h.store._exec(
            "UPDATE session SET mfa_at = mfa_at - 36000, created_at = created_at - 36000 WHERE user_id = ?", (HANA,)
        )


DIALOG = "document.querySelector('dialog.tsdlg[open]')"


async def choice_part(p: Page, console_before: int, failed_before: int) -> None:
    """P4 — T-243: acme's own sign-in choice and the hoster's way back."""
    tenants.set_tenant_sign_in(
        "acme",
        ["password", "ldap"],
        ldap={
            "url": "ldaps://dir.example.com",
            "bind_dn": "cn=reader",
            "bind_password": "bind-secret-4711",
            "user_base": "ou=people,dc=example,dc=com",
        },
    )
    await p.go(HOSTER + "/auth/hoster", ROWS)
    await click(p, "acme", "choice")
    await p.until(f"!!{DIALOG}", "no dialog with acme's choice")
    shown = await p.js(f"{DIALOG}.innerText")
    for part in ("acme's administrators chose: password, ldap", "Own LDAP directory: ldaps://dir.example.com"):
        assert part in shown, f"{part!r} not in {shown!r}"
    assert "bind-secret-4711" not in shown and "Set acme back" in shown, shown
    await p.answer(ok=False)
    assert tenants.get_tenant_sign_in("acme")["methods"] == ["password", "ldap"], "Cancel reset the choice"
    # A confirmation gone stale while the dialog is open: OK leads to the confirmation page, nothing changes (the
    # reset's own bolt — the panel's step-up let the list and the question through a moment before).
    await click(p, "acme", "choice")
    await p.until(f"!!{DIALOG}", "no dialog with acme's choice")
    age_sessions()
    await p.answer()
    await p.until("location.pathname==='/auth/reauth'", "a stale confirmation does not lead to the reauth page")
    assert "next=" in await p.js("location.search"), await p.js("location.href")
    assert tenants.get_tenant_sign_in("acme")["methods"] == ["password", "ldap"], "reset without a fresh confirmation"
    p.failed = [f for f in p.failed if not (f[0] == 403 and "/panel/tenants/acme/sign_in" in f[1])]
    # Fresh: OK sets acme back to the configured sign-in.
    await p.switch_account(dict(name=COOKIE, value=fresh_session(), domain="hoster.example.test", path="/"))
    await p.go(HOSTER + "/auth/hoster", ROWS)
    await click(p, "acme", "choice")
    await p.answer()
    await p.until(f"!!{DIALOG}&&{DIALOG}.innerText.includes('as configured again')", "no message after the reset")
    await p.answer()
    info = tenants.get_tenant_sign_in("acme")
    assert info["methods"] is None and info["ldap"] is None, info
    last = [e for e in tenants.tenant_events(after=0, limit=1000) if e["tenant_id"] == "acme"][-1]
    assert last["event"] == "tenant.sign_in" and last["actor"] == "panel:hana", last
    await click(p, "acme", "choice")
    await p.until(f"!!{DIALOG}&&{DIALOG}.innerText.includes('signs in as configured')", "no word on no own choice")
    await p.answer()
    assert await p.js("window.__sysdlg") == 0, "a system dialog was called"
    await clean(p, "the panel after the reset", console_before, failed_before)
    await shot(p, "hoster-panel-choice")
    ok(
        "P4 (T-243) acme's own choice in the panel's dialog — methods and directory, never the secret; Cancel changes "
        "nothing; stale, OK leads to the confirmation page and nothing changes; fresh, OK sets acme back to the "
        "configured sign-in (event tenant.sign_in by panel:hana)"
    )


async def own_part(p: Page, console_before: int, failed_before: int) -> None:
    """P5 — T-245: the switch for acme's own providers."""
    badge = f"{row('acme')}.querySelector('td.signin .badge.own')"
    await p.go(HOSTER + "/auth/hoster", ROWS)
    assert await p.js(f"!{badge}"), "own providers shown before they are allowed"
    await click(p, "acme", "own")
    await p.until(f"!!{DIALOG}", "no question for the own providers")
    assert "public addresses" in await p.js(f"{DIALOG}.innerText")
    await p.answer(ok=False)
    assert tenants.get_tenant_sign_in("acme")["own_providers"] is False, "Cancel allowed them"
    await click(p, "acme", "own")
    await p.answer()
    await p.until(f"{badge}?.textContent==='own providers'", "the row does not say own providers")
    assert tenants.get_tenant_sign_in("acme")["own_providers"] is True
    await click(p, "acme", "own")
    await p.until(f"!!{DIALOG}&&{DIALOG}.innerText.includes('Take back')", "no question to take them back")
    await p.answer()
    await p.until(f"!{badge}", "still shown after taking them back")
    assert tenants.get_tenant_sign_in("acme")["own_providers"] is False
    actors = {e["actor"] for e in tenants.tenant_events(after=0, limit=1000) if e["event"] == "tenant.own_providers"}
    assert actors == {"panel:hana"}, actors
    assert await p.js("window.__sysdlg") == 0, "a system dialog was called"
    await clean(p, "the panel after the switch", console_before, failed_before)
    ok(
        "P5 (T-245) acme's own providers: Cancel changes nothing, OK allows them (the row says so in words), OK again "
        "takes them back; the events name panel:hana"
    )


async def main_part(p: Page) -> None:
    console_before, failed_before = len(p.console), len(p.failed)
    await p.switch_account(dict(name=COOKIE, value=TOKEN, domain="hoster.example.test", path="/"))
    # The browser's own dialogs would block the page: count every attempt instead.
    await p.cmd(
        "Page.addScriptToEvaluateOnNewDocument",
        source=(
            "window.__sysdlg=0;for(const n of ['alert','confirm','prompt'])window[n]=()=>{window.__sysdlg++;return null};"
        ),
    )

    # P1 — sizes and themes
    for width, height in SIZES:
        for theme in ("light", "dark"):
            where = f"hoster panel {width}px {theme}"
            await p.go(HOSTER + "/auth/hoster", ROWS)
            await view(p, width, height, theme)
            await p.go(HOSTER + "/auth/hoster", ROWS)
            assert await p.js("document.documentElement.classList.contains('dark')") == (theme == "dark"), where
            ids = await p.js("[...document.querySelectorAll('#rows tr')].map(r=>r.dataset.tenant).join()")
            assert ids == "acme,hoster,main", f"{where}: {ids}"
            acme = await p.js(f"{row('acme')}.innerText")
            for part in ("ACME", "active", "acme.example.test", "20", "as configured"):
                assert part in acme, f"{where}: {part!r} not in {acme!r}"
            nums = await p.js(f"[...{row('acme')}.querySelectorAll('td.num')].map(t=>t.textContent).join()")
            assert nums == "2,0,20", f"{where}: numbers {nums}"
            text = await p.js("document.body.innerText")
            assert "ann-secret" not in text and "bob-secret" not in text, f"{where}: a tenant's account shows"
            small = await p.js(
                "[...document.querySelectorAll('.tshoster button,.tshoster input')]"
                ".filter(e=>e.offsetHeight&&e.getBoundingClientRect().height<44).length"
            )
            assert small == 0, f"{where}: tap targets under 44 px"
            await clean(p, where, console_before, failed_before)
            await shot(p, f"hoster-panel-{width}-{theme}")
    ok(
        "P1 the panel at 375 and 1280 px, light and dark: tenants with name, state as a word, host names, accounts, "
        "service accounts and quota; strict CSP, no console error, no broken request, no sideways scrolling, tap "
        "targets ≥ 44 px; nothing of acme's accounts on the page"
    )

    # P2 — the actions through the panel's own dialogs
    await p.go(HOSTER + "/auth/hoster", ROWS)
    await p.js(
        "const f=document.getElementById('new-form');f.elements.namedItem('id').value='beta';"
        "f.elements.namedItem('hosts').value='beta.example.test, www.beta.example.test';"
        "f.elements.namedItem('name').value='Beta';f.elements.namedItem('max').value='5';"
        "f.requestSubmit();true"
    )
    await p.until("!!document.querySelector('dialog.tsdlg[open]')", "no message after creating")
    assert "beta" in await p.js("document.querySelector('dialog.tsdlg[open]').innerText")
    await p.answer()
    await p.until(f"!!{row('beta')}", "the new tenant is not listed")
    assert tenants.get_tenant("beta")["hosts"] == ["beta.example.test", "www.beta.example.test"]
    assert tenants.get_tenant("beta")["quotas"] == {"max_accounts": 5}
    await click(p, "beta", "rename")
    await p.answer(value="Beta GmbH")
    await p.until(f"{row('beta')}.innerText.includes('Beta GmbH')", "the new name does not show")
    # T-188: the sign-in methods the hoster allows — the question names the known ones; an unknown one is refused with
    # the hoster API's reason and nothing is stored; the allowed ones show in the row.
    await click(p, "beta", "signin")
    await p.until("!!document.querySelector('dialog.tsdlg[open]')", "no question for the sign-in methods")
    asked = await p.js("document.querySelector('dialog.tsdlg[open]').innerText")
    assert "beta" in asked and "passkey, password, totp" in asked, asked
    await p.answer(value="password, fax")
    await p.until("!!document.querySelector('dialog.tsdlg[open]')", "no reason for the refused method")
    reason = await p.js("document.querySelector('dialog.tsdlg[open]').innerText")
    assert "unknown 'fax'" in reason, reason
    await p.answer()
    assert tenants.get_tenant("beta")["sign_in_methods"] == [], "a refused list was stored"
    p.failed = [f for f in p.failed if not (f[0] == 400 and "/panel/tenants/beta/sign_in_methods" in f[1])]
    await click(p, "beta", "signin")
    await p.answer(value="totp, password")
    await p.until(
        f"[...{row('beta')}.querySelectorAll('td.signin code')].map(c=>c.textContent).join()==='password,totp'",
        "the allowed sign-in methods do not show",
    )
    assert tenants.get_tenant("beta")["sign_in_methods"] == ["password", "totp"]
    await click(p, "beta", "lock")
    await p.answer(ok=False)
    assert tenants.get_tenant("beta")["state"] == "active", "Cancel locked the tenant"
    await click(p, "beta", "lock")
    await p.answer()
    await p.until(f"{row('beta')}.querySelector('.badge.locked')?.textContent==='locked'", "not shown as locked")
    assert tenants.get_tenant("beta")["state"] == "locked"
    await click(p, "beta", "archive")
    await p.answer()
    await p.until(f"!!{row('beta')}.querySelector('[data-on=del]')", "no delete button for the archived tenant")
    await click(p, "beta", "del")
    await p.answer(value="Beta")  # the wrong ID: refused, the panel says why
    await p.until("!!document.querySelector('dialog.tsdlg[open]')", "no reason for the refusal")
    await p.answer()
    assert tenants.get_tenant("beta") is not None, "deleted with a wrong typed ID"
    p.failed = [f for f in p.failed if not (f[0] == 409 and "/panel/tenants/beta" in f[1])]
    await click(p, "beta", "del")
    await p.answer(value="beta")
    await p.until("!!document.querySelector('dialog.tsdlg[open]')", "no message after deleting")
    await p.answer()
    await p.until(f"!{row('beta')}", "the deleted tenant is still listed")
    assert tenants.get_tenant("beta") is None
    assert await p.js("window.__sysdlg") == 0, "a system dialog was called"
    assert await p.js(f"!{row('main')}.querySelector('[data-on=del],[data-on=lock],[data-on=archive]')"), (
        "the reserved tenant main offers a state change"
    )
    await clean(p, "the panel after the actions", console_before, failed_before)
    actors = {e["actor"] for e in tenants.tenant_events(after=0, limit=1000) if e["tenant_id"] == "beta"}
    assert actors == {"panel:hana"}, actors
    ok(
        "P2 create (with the form), rename, sign-in methods (T-188, an unknown one refused with its reason), lock "
        "(Cancel changes nothing), archive and delete with the typed ID (a "
        "wrong one refused with its reason) — all in the panel's own dialogs, never the browser's; the reserved tenants "
        "offer no state change; the events name the hoster administrator"
    )

    await choice_part(p, console_before, failed_before)
    await own_part(p, console_before, failed_before)

    # P3 — the hoster session does not open a tenant
    await p.switch_account(dict(name=COOKIE, value=TOKEN, domain="acme.example.test", path="/"))
    await p.go(ACME + "/auth/account", "!!document.querySelector('input[name=username]')")
    assert (await p.js("location.pathname")) == "/auth/login", await p.js("location.href")
    await clean(p, "acme with the hoster's session", console_before, failed_before)
    ok(
        "P3 the hoster's session on acme's host (planted under acme's name) opens nothing: acme's account page sends it "
        "to acme's sign-in"
    )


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
    print("OK test_hoster_panel_browser")
finally:
    server.should_exit = True
    tenants.close()
    import shutil

    shutil.rmtree(D, ignore_errors=True)
