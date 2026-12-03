"""T-216: the escaping of the script-rendered pages in a real browser (headless Chrome, strict CSP).

The fuzz target `templates` (T-121) parses the server's HTML. The account page and the admin panel build most of their
rows in the browser from JSON — a value that reaches `innerHTML` unescaped there is invisible to a server-side parser.
Here every marker of `tests/_fuzz.py` (`MARKERS`: an element or attribute named `zq…` once it becomes markup) is stored
through TinySesam's own API in every field these pages render, the pages are opened, and the live DOM — shadow roots
included — is searched:

  E1 the account page of an account whose display name, API keys, app passwords, passkeys, sessions (user agent) and
     a connected program carry the markers: no element or attribute out of a value, every marker shown as text, no
     console error, no CSP violation, no broken request.
  E2 the admin panel: the account list (user names, display names, roles), the detail page of that account (keys,
     passkeys, sessions, roles), the tabs sessions, connected programs, app passwords and audit log, and the role
     catalog — the same checks.
  E3 self-probe: with an escape planted out of the page's own script (`esc0(k.name)` → `k.name` on the account page,
     `esc(u.display_name)` → `u.display_name` on the panel's detail page) the search finds the injected element.

A fixed set of inputs (Chrome is slow for many rounds): the nine markers, each in every field.
Skipped without Chrome, `websockets`, `uvicorn` or the extra [passkey].
"""

import asyncio
import json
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
braucht_modul("webauthn", extra="passkey")  # the passkey list is one of the fields
CHROME = find_chrome()
braucht(CHROME, "no Chrome found")

import uvicorn  # noqa: E402
import websockets  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from _browser_stack import clean, free_port  # noqa: E402
from _cdp import Chrome, Page  # noqa: E402
from _markers import MARKERS  # noqa: E402
from fastapi.responses import Response  # noqa: E402
from tinysesam import TinySesam, TinySesamConfig  # noqa: E402

PW = "a long probe password 4711"
PORT = free_port()
BASE = f"http://localhost:{PORT}"
DAV = "dav.example.com"


def ok(name):
    print(f"  ✓ {name}", flush=True)


auth = TinySesam(
    TinySesamConfig(
        db_path=os.path.join(tempfile.mkdtemp(), "esc.db"),
        cookie_secure=False,
        lang="en",
        base_url=BASE,
        passkey_enabled=True,
        rp_id="localhost",
        origin=BASE,
        apikey_enabled=True,
        admin_require_mfa=False,
        forward_auth_enabled=True,
        trusted_redirect_hosts=[DAV],
        forward_apps={DAV: {"app_passwords": True}},
        oauth_enabled=True,
        oauth_resources=[f"https://{DAV}/mcp"],
        available_roles=["staff"] + [f"r{m}" for m in MARKERS],
    )
)
app = FastAPI()
app.include_router(auth.router())
#: The self-probe's planted errors: (text in the page's own script, its replacement) — applied to the pages the server
#: sends while the probe runs. Through the answer, not by rebinding a module constant (other suites import those).
PLANTED: list = []


@app.middleware("http")
async def plant(request, call_next):
    response = await call_next(request)
    if not PLANTED or not response.headers.get("content-type", "").startswith("text/html"):
        return response
    body = b"".join([chunk async for chunk in response.body_iterator]).decode("utf-8")
    for old, new in PLANTED:
        body = body.replace(old, new, 1)
    headers = {k: v for k, v in response.headers.items() if k.lower() != "content-length"}
    return Response(body, status_code=response.status_code, headers=headers)


# ── the inputs: every marker in every field, stored through TinySesam's own calls ───────────────────────────────────
ADA = int(auth.create_user("ada", password=PW, is_admin=True))
MIA = int(auth.create_user("mia", password=PW, display_name="Mia " + " ".join(MARKERS), roles=["staff"]))
for i, m in enumerate(MARKERS):
    auth.create_api_key(MIA, name=f"key{i} {m}")
    auth.create_app_password(MIA, f"pw{i} {m}", hosts=[DAV], expires_days=30)
    auth.store.add_webauthn(MIA, f"credential-{i}".encode(), b"public-key", 0, ["usb"], f"pk{i} {m}")
    auth.start_session(MIA, "password", ua=f"Mozilla/5.0 (X11; Linux x86_64) Probe/{i} {m}")
    # An account per marker: its user name, display name and role carry it (the list, the roles, the audit log).
    marked = auth.create_user(f"u{i}{m}", password=PW, display_name=f"D{i} {m}", roles=[f"r{m}"])
    LAST = int(marked)
    auth.start_session(marked, "password")  # the panel's session list names the account
_now = int(time.time())
for i, m in enumerate(MARKERS[:3]):
    auth.store.oauth_add_client(f"probe-cli-{i}", f"Program {m}", ["http://127.0.0.1/cb"], _now, "192.0.2.1")
    auth.store.oauth_create_grant(
        f"probe-code-{i}",
        f"probe-cli-{i}",
        MIA,
        f"https://{DAV}/mcp",
        "mcp",
        _now,
        "192.0.2.1",
        _now + 3600,
        [(f"probe-token-{i}", "refresh", "mcp", _now + 3600)],
    )
MIA_SESSION = auth.store.create_session(MIA, 86400, True, "password", factors=["password"])
ADA_SESSION = auth.store.create_session(ADA, 86400, True, "password", factors=["password"])

_sock = socket.socket()
_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
_sock.bind(("127.0.0.1", PORT))
_sock.listen(64)
_server = uvicorn.Server(uvicorn.Config(app, log_level="critical"))
threading.Thread(target=lambda: _server.run(sockets=[_sock]), daemon=True).start()

#: Every element and attribute named `zq…` in the live DOM, shadow roots included.
INJECTED = """(()=>{const out=[];const walk=root=>{for(const el of root.querySelectorAll('*')){
  const t=el.tagName.toLowerCase();if(t.startsWith('zq'))out.push('<'+t+'>');
  for(const a of el.attributes)if(a.name.startsWith('zq'))out.push(t+'['+a.name+']');
  if(el.shadowRoot)walk(el.shadowRoot)}};walk(document);return JSON.stringify(out)})()"""
#: Everything a person reads on the page: text and form values, shadow roots included.
SHOWN = """(()=>{let s=document.body?document.body.innerText:'';const walk=root=>{for(const el of root.querySelectorAll('*')){
  if('value' in el&&typeof el.value==='string')s+='\\n'+el.value;if(el.shadowRoot){s+='\\n'+el.shadowRoot.textContent;
  walk(el.shadowRoot)}}};walk(document);return s})()"""


async def scan(p: Page, where: str, wanted=MARKERS) -> list:
    """The injected names on the page now; asserts that every marker of `wanted` is shown as text."""
    found = json.loads(await p.js(INJECTED))
    shown = await p.js(SHOWN)
    missing = [m for m in wanted if m not in shown]
    assert not missing, f"{where}: not shown as text, so not checked: {missing}"
    return found


async def check(p: Page, where: str, wanted=MARKERS, fields=()) -> None:
    """No markup out of a value; every marker of `wanted` shown, and each field of `fields` (a text only that field
    carries) with its last marker — so the page rendered the field, not only another one."""
    shown = await p.js(SHOWN)
    gone = [f for f in fields if f + " " + MARKERS[int(f[-1])] not in shown]
    assert not gone, f"{where}: these fields are not on the page: {gone}"
    found = await scan(p, where, wanted)
    assert found == [], f"{where}: markup out of a value: {found}"
    await clean(p, where, 0, 0)


async def account_page(p: Page) -> None:
    await p.go(
        BASE + "/auth/account",
        "document.querySelectorAll('#keylist li').length>=9&&document.querySelectorAll('#pklist li').length>=9"
        "&&document.querySelectorAll('#sesslist li').length>=9",
    )


async def panel(p: Page, hash_: str, ready: str) -> None:
    """A fresh load of the panel at `hash_` (a hash change alone would keep the document)."""
    await p.go("about:blank")
    await p.go(BASE + "/auth/admin" + hash_, ready)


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
            await p.cmd("Network.setCookie", name=auth.session_cookie_name, value=MIA_SESSION, url=BASE)
            await account_page(p)
            await check(p, "the account page", fields=("key8", "pw8", "pk8", "Probe/8"))
            shown = await p.js(SHOWN)
            assert "Mia <zq>" in shown and "Program <zq>" in shown, "the display name or the programs are not shown"
            ok(
                "E1 the account page: display name, API keys, app passwords, passkeys, sessions and connected programs "
                "with every marker — shown as text, no element or attribute out of a value, no console error, no CSP "
                "violation"
            )

            await p.cmd("Network.setCookie", name=auth.session_cookie_name, value=ADA_SESSION, url=BASE)
            view = "!!document.getElementById('view')&&document.getElementById('view').innerText"
            await panel(p, "", f"{view}.includes('u8')")
            await check(p, "the panel's account list")
            await panel(p, f"#user/{MIA}", f"{view}.includes('key8')&&{view}.includes('pk8')")
            await check(p, "the panel's account page of mia", fields=("key8", "pk8"))
            await panel(p, f"#user/{LAST}", f"{view}.includes('D8')")
            await check(p, "the panel's account page of the last marked account", (MARKERS[8],), fields=("D8",))
            for tab, needle, wanted in (
                ("sessions", "u8", MARKERS),
                ("devices", "Program", MARKERS[:3]),
                ("apppw", "pw8", MARKERS),
                ("audit", "u8", MARKERS),
            ):
                await panel(p, "", f"{view}.includes('u8')")
                # A sentinel in the view: the tab's own content replaces it (the list shows the same names).
                await p.js(
                    "document.getElementById('view').append(Object.assign(document.createElement('i'),"
                    f"{{id:'old_view'}}));go({json.dumps(tab)});true"
                )
                await p.until(
                    f"!document.getElementById('old_view')&&{view}.includes({json.dumps(needle)})",
                    f"the panel's tab {tab} did not load",
                )
                await check(p, f"the panel's tab {tab}", wanted)
            await panel(p, "#roles", f"{view}.includes('r<zq>')")
            await check(p, "the panel's role catalog")
            ok(
                "E2 the panel: the account list, mia's account page, the tabs sessions, connected programs, app "
                "passwords and audit log, the role catalog — every marker shown as text, no element or attribute out of "
                "a value, no console error, no CSP violation"
            )

            # E3 — the self-probe: one escape taken out of each page's own script, the search must find the markup.
            try:
                PLANTED[:] = [("esc0(k.name)", "k.name"), ("${esc(u.display_name)||", "${u.display_name||")]
                await p.cmd("Network.setCookie", name=auth.session_cookie_name, value=MIA_SESSION, url=BASE)
                await account_page(p)
                assert "esc0(k.name)" not in await p.js("document.documentElement.outerHTML"), "the probe missed"
                assert await scan(p, "the account page (planted)"), "the planted innerHTML went unnoticed"
                await p.cmd("Network.setCookie", name=auth.session_cookie_name, value=ADA_SESSION, url=BASE)
                await panel(p, f"#user/{MIA}", f"{view}.includes('key8')")
                assert "${esc(u.display_name)||" not in await p.js("document.documentElement.outerHTML"), (
                    "the probe missed"
                )
                assert await scan(p, "the panel (planted)", ()), "the planted innerHTML went unnoticed"
            finally:
                PLANTED.clear()
            ok(
                "E3 self-probe: an escape taken out of the account page's key list and of the panel's display name — "
                "the search finds the injected element"
            )
    finally:
        chrome.close()


try:
    asyncio.run(main())
    print("OK test_escaping_browser")
finally:
    _server.should_exit = True
