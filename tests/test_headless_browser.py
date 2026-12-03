"""T-105 acceptance in a real browser: example Ex4, surface "headless" — a single-page application behind the server.

The stack of deploy/ex4 in one process: the server built from deploy/ex4/tinysesam.toml (host names moved to
example.test, which Chrome resolves to 127.0.0.1), the Node program of clients/js/examples/ex4, and in front the
forward-auth proxy of `_browser_stack` — here one that also keeps every request it hands to the application, so the
suite can show that no secret ever reached it.

  X1 a local account signs in through TinySesam's page and lands on the application's settings page, drawn in the
     browser from /.tinysesam/account.json; the application's pages have no password field.
  X2 at 375 and 1280 px, light and dark: a link of the settings page opens TinySesam's action page in the application's
     frame (name, icon, heading, ‹ Documents), never framed itself; "Back to Documents" returns with
     ts_result=cancelled, the settings page shows it and clears the address. Strict CSP everywhere, no console error,
     no broken request, no sideways scrolling, tap targets ≥ 44 px.
  X3 every write goes over an action page and back with done: the password (changed on TinySesam's page, the new one
     signs in), an API key (shown once in TinySesam's dialog), one other session ended by its handle (with the
     confirmation dialog), a connected program disconnected (the form sent by script, the page reloads as done).
  X4 a result the settings page did not ask for (a forged `state`) is ignored; the gate client's parser (T-158), which
     the page carries, refuses an action no action page gives; an ordinary visit shows no notice.
  X5 no secret in the application: the passwords, the API key, the TOTP secret, the recovery codes, the app password,
     the pairing code and the links of the mail and the sign-in link are in no request the application received and
     nowhere on its pages or in their storage.
  X7 the remaining own action pages (T-149), each from the settings page and back with done: the user name (and back),
     the address (the link in the mail confirms it), the PIN, the authenticator app (set up from the page and back to
     it), recovery codes, an app password, a service's pairing code (both shown once in TinySesam's dialog) and a
     passkey (a virtual authenticator).
  X6 administration (T-147, T-106): an administrator sees the application's administration section, drawn from
     TinySesam's administration data (/.tinysesam/admin/accounts.json, named by account.json), and drives every admin
     action on another account from its links — roles, authenticator reset, key, program, one session, a sign-in link
     shown once, lock, unlock — each confirmed with the password on TinySesam's page, back with done.
  X8 a delegate of the application's area (role docs-admin, T-106) sees only the accounts of its scope with only the
     links TinySesam offers it (lock, unlock, roles, sign-in link), locks and unlocks one; the section reads the state
     again. A reader sees no administration section and never asks for the data. Neither the panel nor the full
     account page is ever opened (T-106 acceptance): the proxy saw no request for them.
  X10 a confirmation without a typed secret (T-156): the administrator registers a passkey on its own action page and
     confirms an administration action with it (a virtual authenticator); the provider's account, made an
     administrator, confirms one by a fresh sign-in at the provider (the page's button, the provider's page, back on
     the same action page with the confirmation waiting) — each action done once, audited with its method.
  X9 origin "mixed" (T-107): the configuration with its optional provider block switched on (T-162), the provider a
     real one (`_test_idp`); a provider's account signs in through it beside the local ones and gets the same
     application under the same rules.
  X11 trusted browsers (T-212): lou signs in with password and code and trusts this browser; the settings page lists
     the trusted browsers from account.json (`current` null on the application's host) and revokes the other one on
     the action page `trusted_browsers` (which marks this browser) and back with done.
  X1/X3 also show the account's own events and its API keys by name, from account.json (T-106).

Skipped without Chrome, `websockets`, `uvicorn`, the extra [passkey] (Ex4 offers passkeys) or [oidc] (T-107); needs `node` ≥ 22.18 (CI installs it in the jobs that run this suite).
`TINYSESAM_SCREENSHOTS=<dir>` keeps a screenshot of every state.
"""

from __future__ import annotations

import asyncio
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from voraussetzung import braucht, braucht_modul, find_chrome, pflicht_werkzeug  # noqa: E402

braucht_modul("websockets")
braucht_modul("uvicorn")
braucht_modul("webauthn", extra="passkey")  # Ex4 offers passkeys (T-149): without the extra its server cannot start
braucht_modul("joserfc", extra="oidc")  # T-107: a provider's account signs in through a real provider
CHROME = find_chrome()
braucht(CHROME, "no Chrome found")

import websockets  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from _browser_stack import SIZES, ForwardProxy, clean, free_port, serve, shot, sign_in_with_provider, view  # noqa: E402
from _cdp import Chrome, Page  # noqa: E402

PW = "a long probe password 4711"
NEW_PW = "another long probe password 0815"
NODE = pflicht_werkzeug("node", "example Ex4 (Node) behind the proxy")


def ok(name):
    print(f"  ✓ {name}", flush=True)


class RecordingProxy(ForwardProxy):
    """The proxy of `_browser_stack`, keeping every request it hands to the application (target, headers, body)."""

    seen: list = []
    auth_seen: list = []

    async def _upstream(self, port, method, target, headers, body):  # type: ignore[override]
        if port == self.ts_port:
            # The browser's kind of request: `navigate` for a page it opens, `cors`/`same-origin` for a script's fetch.
            mode = next((v for k, v in headers if k.lower() == "sec-fetch-mode"), "")
            self.auth_seen.append((mode, target))
        if port == self.app_port:
            self.seen.append(
                f"{method} {target}\n" + "\n".join(f"{k}: {v}" for k, v in headers) + "\n" + body.decode("latin-1")
            )
        return await ForwardProxy._upstream(port, method, target, headers, body)


if NODE:
    _version = subprocess.run([NODE, "--version"], capture_output=True, text=True, timeout=30).stdout.strip()
    _major, _minor = (int(x) for x in _version.lstrip("v").split(".")[:2])
    assert (_major, _minor) >= (22, 18), f"Ex4 needs Node >= 22.18 (type stripping), found {_version}"

    from _test_idp import TestIdP, deploy_provider

    # T-107, origin "mixed": deploy/ex4 with its optional provider block switched on (T-162) — the provider a real one
    # on a loopback port (`_test_idp`); the block maps a group of the provider to the local role docs-reader.
    _tmp = tempfile.mkdtemp(prefix="ex4-")
    toml, provider = deploy_provider(
        (ROOT / "deploy" / "ex4" / "tinysesam.toml").read_text(encoding="utf-8"), "deploy/ex4/tinysesam.toml"
    )
    _groups = [g for g, role in provider["oidc_group_role_map"].items() if role == "docs-reader"]
    assert _groups, f"deploy/ex4/tinysesam.toml: no group of the provider maps to docs-reader: {provider}"
    _secret_env = provider["oidc_client_secret"].removeprefix("env:")
    idp = TestIdP(
        {"ivy": {"email": "ivy@example.test", "email_verified": True, "groups": _groups[:1]}},
        client_id=provider["oidc_client_id"],
        client_secret="probe-secret",
    )
    proxy = RecordingProxy(0, 0, auth_name="auth.example.test", app_name="app.example.test")
    AUTH, EX4 = f"http://auth.example.test:{proxy.port}", f"http://app.example.test:{proxy.port}"
    toml = (
        toml.replace("https://auth.example.com", AUTH)
        .replace("example.com", "example.test")
        .replace('trusted_proxies = ["172.31.0.0/16"]', 'trusted_proxies = ["127.0.0.1/32"]')
        .replace('https_mode = "warn"', 'https_mode = "warn"\ncookie_secure = false\ncookie_domain = ".example.test"')
        .replace(
            f'oidc_issuer = "{provider["oidc_issuer"].replace("example.com", "example.test")}"',
            f'oidc_issuer = "{idp.issuer}"',
        )
    )
    assert "example.com" not in toml and "cookie_domain" in toml and idp.issuer in toml, (
        "deploy/ex4/tinysesam.toml changed its shape"
    )
    with open(os.path.join(_tmp, "tinysesam.toml"), "w", encoding="utf-8") as fh:
        fh.write(toml)
    _saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("TINYSESAM_")}
    os.environ.update(
        {
            "TINYSESAM_CONFIG": os.path.join(_tmp, "tinysesam.toml"),
            "TINYSESAM_DB": os.path.join(_tmp, "ex4.db"),
            _secret_env: idp.client_secret,
        }
    )
    try:
        from tinysesam import gateway

        ex4_app = gateway.build_app()
    finally:
        for _k in ("TINYSESAM_CONFIG", "TINYSESAM_DB", _secret_env):
            os.environ.pop(_k, None)
        os.environ.update(_saved)
    auth = ex4_app.state.auth
    ICON = auth.cfg.apps["docs"]["icon"]
    TS_PORT, ts_server = serve(ex4_app)
    LOU = int(auth.create_user("lou", password=PW, roles=["docs-reader"]))
    auth.grant_permission("docs-reader", "docs.read", app="docs", by="test")

    # T-168: Ex4's page imports the gate client's functions from the client's build — built here with the locked
    # TypeScript (`npm ci` in clients/js, as the CI job does) into the sandbox, never into the tree (`TS_GATE_DIST`).
    _tsc = ROOT / "clients" / "js" / "node_modules" / ".bin" / "tsc"
    assert _tsc.exists(), (
        f"{_tsc} missing — run `npm ci --ignore-scripts` in clients/js (Ex4 serves the client's build)"
    )
    GATE_DIST = os.path.join(_tmp, "gate-dist")
    _built = subprocess.run(
        [
            str(_tsc),
            "-p",
            "tsconfig.build.json",
            "--outDir",
            GATE_DIST,
            "--declaration",
            "false",
            "--sourceMap",
            "false",
        ],
        cwd=ROOT / "clients" / "js",
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert _built.returncode == 0, f"building the gate client failed:\n{_built.stdout}{_built.stderr}"
    APP_PORT = free_port()
    _node_log = open(os.path.join(_tmp, "ex4.log"), "w", encoding="utf-8")
    node_proc = subprocess.Popen(
        [NODE, "examples/ex4/main.ts"],
        cwd=ROOT / "clients" / "js",
        env={**os.environ, "TS_LISTEN": f"127.0.0.1:{APP_PORT}", "TS_GATE_DIST": GATE_DIST},
        stdout=_node_log,
        stderr=subprocess.STDOUT,
    )
    import socket

    for _ in range(200):
        if node_proc.poll() is not None:
            raise RuntimeError(f"ex4 ended at start (exit {node_proc.returncode})")
        try:
            socket.create_connection(("127.0.0.1", APP_PORT), timeout=1).close()
            break
        except OSError:
            time.sleep(0.1)  # not listening yet
    else:
        raise RuntimeError("ex4 does not listen")
    proxy.ts_port, proxy.app_port = TS_PORT, APP_PORT

SETTINGS = "document.getElementById('settings')&&document.getElementById('settings').dataset.loaded==='1'"
ACTION = "!!document.getElementById('ts_back')"
SECRETS: list = [PW, NEW_PW]
TOTP: list = []  # lou's authenticator secret, once X7 has set it up (X11 signs in with it)


async def on_settings(p: Page) -> None:
    await p.until(
        f"location.origin==={json.dumps(EX4)}&&location.pathname==='/settings'&&{SETTINGS}",
        "not back on the settings page",
    )


async def to_action(p: Page, act: str, path: str) -> None:
    """Follow the settings page's own link (with return and state) to TinySesam's action page."""
    await p.js(f"window.__old=true;document.querySelector('a.act[data-act={json.dumps(act)[1:-1]}]').click();true")
    await p.until(
        f"window.__old===undefined&&document.readyState==='complete'&&location.origin==={json.dumps(AUTH)}"
        f"&&location.pathname==={json.dumps(path)}&&{ACTION}",
        f"no action page {path}",
    )
    q = await p.js("JSON.stringify(Object.fromEntries(new URLSearchParams(location.search)))")
    q = json.loads(q)
    assert (
        q.get("app") == "app.example.test" and q.get("return") == f"{EX4}/settings" and len(q.get("state", "")) == 24
    ), q


async def back_with(p: Page, result: str, action: str) -> None:
    state = await p.js("document.getElementById('ts_back').dataset.state")
    assert state == result, f"the way back says {state}, not {result}"
    href = await p.js("document.getElementById('ts_back').href")
    assert all(s not in href for s in SECRETS), "a secret in the way back"
    await p.js("window.__old=true;document.getElementById('ts_back').click();true")
    await p.until("window.__old===undefined&&document.readyState==='complete'", "the way back did not load")
    await on_settings(p)
    notice = json.loads(
        await p.js(
            "JSON.stringify({...document.getElementById('notice').dataset,"
            "hidden:document.getElementById('notice').hidden,search:location.search})"
        )
    )
    # On a mismatch the message names the state the way back carried and the states the page kept (localStorage).
    assert notice == {"result": result, "action": action, "hidden": False, "search": ""}, (
        notice,
        href.split("state=")[-1][:30],
        await p.js("localStorage.getItem('ex4.states')"),
    )


async def secret_dialog(p: Page) -> str:
    """The value TinySesam shows once in its dialog (tsSecret), then the dialog closed with OK."""
    await p.until("!!document.querySelector('dialog.tsdlg[open] textarea')", "no dialog with the secret")
    value = await p.js("document.querySelector('dialog.tsdlg[open] textarea').value")
    await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-ok').click();true")
    await p.until("!document.querySelector('dialog.tsdlg[open]')", "the dialog did not close")
    return value


async def own_action(p: Page, act: str, script: str, *, check, secret: bool = False, offer: bool = False) -> None:
    """One own action from the settings page: TinySesam's action page, `script` does it there, the page marks the way
    back as done (a reload of the page keeps it), back with done — and its effect in the database. `offer`: a new
    factor offers to end the other sessions (TinySesam's dialog) — declined here."""
    await to_action(p, act, f"/auth/act/{act}")
    await p.js(script + ";true")
    if offer:
        await p.until("!!document.querySelector('dialog.tsdlg[open] .tsdlg-cancel')", "no offer to end the others")
        await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-cancel').click();true")
    if secret:
        SECRETS.append(await secret_dialog(p))
    try:
        await p.until(
            "document.readyState==='complete'&&!!document.getElementById('ts_back')"
            "&&document.getElementById('ts_back').dataset.state==='done'",
            f"{act} was not done",
        )
    except AssertionError:
        print("   page says:", await p.js("[...document.querySelectorAll('.msg')].map(e=>e.textContent).join(' | ')"))
        raise
    assert check(), f"{act}: no effect"
    await back_with(p, "done", act)


async def part_own(p: Page) -> None:
    """T-149: the remaining own action pages, each driven from the settings page and back with done."""
    mails: list = []
    auth.set_mailer(lambda to, subject, text, html=None: mails.append((to, text)))
    await p.go(EX4 + "/settings", SETTINGS)
    await own_action(
        p,
        "username",
        "document.getElementById('un_new').value='lou2';document.querySelector('[data-act=setname]').click()",
        check=lambda: auth.store.get_user(LOU)["username"] == "lou2",
    )
    await own_action(
        p,
        "username",
        "document.getElementById('un_new').value='lou';document.querySelector('[data-act=setname]').click()",
        check=lambda: auth.store.get_user(LOU)["username"] == "lou",
    )
    ok("X7 the user name: changed on its action page and back (twice, to lou2 and back to lou)")

    await own_action(
        p,
        "email",
        "document.getElementById('mail_new').value='lou@example.test';"
        "document.querySelector('[data-act=setmail]').click()",
        check=lambda: any(to == "lou@example.test" for to, _ in mails),
    )
    import re

    link = re.search(
        r"https?://\S+/auth/email/\S+", next(text for to, text in mails if to == "lou@example.test")
    ).group(0)
    SECRETS.append(link.rsplit("/", 1)[1])
    await p.go(link, "document.readyState==='complete'")
    # T-152: the confirmation page stands in the frame the change was asked for in (the action page's `app`).
    assert await p.js("document.querySelector('header').className") == "tsbar tsframe", "the confirmation is unframed"
    if await p.js("!!document.querySelector('form[method=post] button')"):
        await p.js("window.__old=true;document.querySelector('form[method=post] button').click();true")
        await p.until("window.__old===undefined&&document.readyState==='complete'", "the confirmation did not load")
    assert auth.store.get_user(LOU)["email"] == "lou@example.test", "the new address is not confirmed"
    # T-106: the confirmation leads back to the application — the frame's home, an https address on the application's
    # host without this test's port, which the browser cannot reach here; the address it went to tells.
    history = await p.cmd("Page.getNavigationHistory")
    went = history["entries"][history["currentIndex"]]["url"]
    assert went == "https://app.example.test/settings", f"the confirmation led to {went}"
    await p.go(EX4 + "/settings", SETTINGS)
    ok(
        "X7 the address: requested on its action page and back with done; the link in the mail opens in the "
        "application's frame (T-152), confirms it and leads back to the application (T-106)"
    )

    await own_action(
        p,
        "pin",
        "document.getElementById('pin_new').value='482913';document.querySelector('[data-act=setpin]').click()",
        check=lambda: auth.store.has_pin(LOU),
        offer=True,
    )
    ok("X7 the PIN: set on its action page (the page reloads as done) and back")

    await to_action(p, "totp", "/auth/act/totp")
    await p.js("window.__old=true;document.querySelector(\"a.btnlink[href*='/auth/totp/setup']\").click();true")
    await p.until(
        "window.__old===undefined&&!!document.querySelector(\"form[action*='/auth/totp/setup/start'] button\")",
        "no TOTP start page",
    )
    await p.js(
        "window.__old=true;document.querySelector(\"form[action*='/auth/totp/setup/start'] button\").click();true"
    )
    await p.until(
        "window.__old===undefined&&document.readyState==='complete'&&!!document.getElementById('tstotp')",
        "no TOTP setup form",
    )
    import pyotp

    secret = await p.js("document.querySelector('.mono').textContent")
    SECRETS.append(secret)
    TOTP.append(secret)
    await p.js(
        f"document.querySelector('#tstotp [name=code]').value={pyotp.TOTP(secret).now()!r};"
        "document.querySelector('#tstotp button').click();true"
    )
    shown = "!!document.getElementById('rcbox')&&!document.getElementById('rcbox').hidden"
    await p.until(f"({shown})||!!document.querySelector('dialog.tsdlg[open] .tsdlg-cancel')", "no recovery codes")
    if await p.js("!!document.querySelector('dialog.tsdlg[open] .tsdlg-cancel')"):  # end the others? — no
        await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-cancel').click();true")
    await p.until(shown, "no recovery codes")
    SECRETS.extend((await p.js("document.getElementById('rccodes').textContent")).split("\n"))
    await p.js("window.__old=true;document.getElementById('rcdone').click();true")
    await p.until(
        "window.__old===undefined&&document.readyState==='complete'&&location.pathname==='/auth/act/totp'"
        "&&document.getElementById('ts_back').dataset.state==='done'",
        "not back on the action page as done",
    )
    assert auth.store.has_confirmed_totp(LOU)
    await back_with(p, "done", "totp")
    ok("X7 the authenticator app: set up from its action page (codes shown once), back on it as done, then back")

    before = auth.recovery_codes_remaining(LOU)
    auth.store.delete_recovery_codes(LOU)
    await p.go(EX4 + "/settings", SETTINGS)
    await to_action(p, "recovery_codes", "/auth/act/recovery_codes")
    await p.js("document.querySelector('[data-act=recovery]').click();true")
    await p.until("!!document.querySelector('dialog.tsdlg[open]')", "no confirmation dialog")
    await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-ok').click();true")
    SECRETS.extend((await secret_dialog(p)).split("\n"))
    await p.until("document.getElementById('ts_back').dataset.state==='done'", "recovery codes not done")
    assert auth.recovery_codes_remaining(LOU) == before
    await back_with(p, "done", "recovery_codes")
    ok("X7 recovery codes: new ones on their action page, shown once in TinySesam's dialog, back with done")

    await own_action(
        p,
        "app_passwords",
        "document.getElementById('ap_name').value='calendar';"
        "document.querySelector('input[name=ap_host]').checked=true;"
        "document.querySelector('[data-act=mkap]').click()",
        secret=True,
        check=lambda: any(not x["revoked"] for x in auth.list_app_passwords(LOU)),
    )
    ok("X7 an app password: created on its action page, shown once in TinySesam's dialog, back with done")

    await own_action(
        p,
        "services",
        "document.getElementById('sv_name').value='backup';"
        "document.querySelector('input[name=sv_res]').checked=true;"
        "document.querySelector('[data-act=mksv]').click()",
        secret=True,
        check=lambda: any(e["event"] == "oauth_pairing_issued" for e in auth.store.recent_audit(30)),
    )
    ok("X7 a service: a pairing code on its action page, shown once in TinySesam's dialog, back with done")

    await p.cmd("WebAuthn.enable")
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
    await own_action(
        p,
        "passkeys",
        "document.querySelector('[data-act=addpk]').click()",
        check=lambda: bool(auth.store.list_webauthn(LOU)),
    )
    ok("X7 a passkey: registered on its action page (a virtual authenticator), back with done")
    await part_trusted(p)


async def part_trusted(p: Page) -> None:
    """X11 (T-212): lou signs in again with password and code and trusts this browser; the settings page shows the
    trusted browsers from account.json, and one is revoked on the action page `trusted_browsers` and back with done."""
    import pyotp

    assert TOTP, "X7 set up no authenticator app"
    await p.switch_account()
    await p.go(EX4 + "/settings", "!!document.querySelector('input[name=username]')")
    await p.js(
        f"document.querySelector('input[name=username]').value='lou';"
        f"document.querySelector('input[name=password]').value={json.dumps(NEW_PW)};"
        "window.__old=true;document.querySelector('input[name=password]').form.requestSubmit();true"
    )
    await p.until(
        "window.__old===undefined&&document.readyState==='complete'&&location.pathname==='/auth/totp'"
        "&&!!document.getElementById('trust')",
        "no TOTP page offering trust",
    )
    # The step of the setup code is used up: allow this window's code again (as test_trusted_pages_browser does).
    auth.store._exec("UPDATE totp_cred SET last_step=NULL WHERE user_id=?", (LOU,))
    await p.js(
        f"document.querySelector('input[name=code]').value={json.dumps(pyotp.TOTP(TOTP[0]).now())};"
        "document.getElementById('trust').checked=true;"
        "window.__old=true;document.querySelector('input[name=code]').form.requestSubmit();true"
    )
    await p.until(
        f"window.__old===undefined&&location.origin==={json.dumps(EX4)}&&{SETTINGS}",
        "not back on the settings page after the code",
    )
    rows = auth.store.trust_list(LOU)
    assert len(rows) == 1 and rows[0]["public_key"], "no key-bound trust for this browser"
    far = int(time.time()) + 20 * 86400
    auth.store.trust_add(
        LOU, auth.store.token_digest("x11-another-browser-0123456789abcdef", "trusted"), far, "Firefox · Android", ""
    )
    await p.go(EX4 + "/settings", SETTINGS)
    assert await p.js("document.querySelector('#row-trusted_browsers span').textContent") == "Trusted browsers: 2"
    shown = json.loads(
        await p.js("JSON.stringify([0,1].map(i=>document.querySelector('#row-trusted-'+i+' span').textContent))")
    )
    assert shown[0].startswith("Firefox · Android · until ") and not shown[0].endswith("(this browser)"), shown
    # On the application's host the browser never sends the host-only trust cookie: account.json cannot tell which
    # one this is (`current` null), so the page marks none.
    assert shown[1].startswith("Chrome · Linux · until ") and "(this browser)" not in shown[1], shown
    assert (
        await p.js(
            "fetch('/.tinysesam/account.json').then(r=>r.json()).then(j=>JSON.stringify("
            "j.sign_in.trusted_browsers.items.map(i=>i.current)))"
        )
        == "[null,null]"
    )
    await to_action(p, "trusted_browsers", "/auth/act/trusted_browsers")
    assert await p.js("document.querySelectorAll('#tblist li form.tbrevoke').length") == 2
    # TinySesam's own page sees the trust cookie: it marks this browser.
    assert "Chrome" in await p.js("document.querySelector('#tblist li .badge').closest('li').textContent")
    await p.js(
        "window.__old=true;[...document.querySelectorAll('#tblist li')].find(li=>!li.querySelector('.badge'))"
        ".querySelector('form.tbrevoke button').click();true"
    )
    await p.until(
        "window.__old===undefined&&document.readyState==='complete'"
        "&&document.querySelectorAll('#tblist li form.tbrevoke').length===1"
        "&&document.getElementById('ts_back').dataset.state==='done'",
        "the browser was not revoked",
    )
    assert await p.js("location.pathname") == "/auth/act/trusted_browsers", "the page left the action page"
    assert [r["label"] for r in auth.store.trust_list(LOU)] == [rows[0]["label"]], "not the other browser revoked"
    await back_with(p, "done", "trusted_browsers")
    assert await p.js("document.querySelector('#row-trusted_browsers span').textContent") == "Trusted browsers: 1"
    assert (await p.js("document.querySelector('#row-trusted-0 span').textContent")).startswith("Chrome · Linux")
    ok(
        "X11 trusted browsers (T-212): lou signs in with password and code and trusts this browser; the settings page "
        "lists both browsers from account.json (on the application's host `current` is null), TinySesam's action page "
        "marks this one and revokes the other (sent by its script, the page reloads as done), back with done — the "
        "settings show only this browser"
    )


async def admin_action(p: Page, name: str, *, roles: tuple = (), check=None) -> None:
    """One administration action on lou: the application's link, TinySesam's page (the account named, the
    confirmation typed there), the action done, back with done — and its effect in the database."""
    await to_action(p, f"{name}-lou", f"/auth/act/{name}")
    assert "lou" in await p.js("document.getElementById('act_target').textContent"), name
    for role in roles:
        await p.js(f"document.querySelector('input[name=roles][value={json.dumps(role)}]').checked=true;true")
    await p.js(
        f"document.querySelector('#actform input[name=password]').value={json.dumps(PW)};"
        "window.__old=true;document.getElementById('act_confirm').click();true"
    )
    await p.until(
        "window.__old===undefined&&document.readyState==='complete'&&!!document.getElementById('ts_back')"
        "&&document.getElementById('ts_back').dataset.state==='done'",
        f"{name} was not done",
    )
    if check is not None:
        assert check(), f"{name}: no effect"
    await back_with(p, "done", name)


async def part_admin(p: Page) -> None:
    ada = int(auth.create_user("ada", password=PW))
    # More accounts than one page of the administration data holds (100, T-167): the last by name is on the second.
    for n in range(100):
        auth.create_user(f"page-{n:03d}")
    last_page = int(auth.create_user("zz-second-page"))
    auth.store.set_admin(ada, True)
    auth.store.set_totp(LOU, "JBSWY3DPEHPK3PXP", confirmed=True)
    now = int(time.time())
    auth.store.oauth_create_grant(
        "probe-code-admin",
        "probe-cli",
        LOU,
        "https://app.example.test/mcp",
        "mcp",
        now,
        "192.0.2.1",
        now + 3600,
        [("probe-token-hash-2", "refresh", "mcp", now + 3600)],
    )
    auth.start_session(LOU, "password", ua="Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")
    await p.switch_account()
    await p.go(EX4 + "/settings", "!!document.querySelector('input[name=username]')")
    await p.js(
        f"document.querySelector('input[name=username]').value='ada';"
        f"document.querySelector('input[name=password]').value={json.dumps(PW)};"
        "window.__old=true;document.querySelector('input[name=password]').form.requestSubmit();true"
    )
    await p.until("window.__old===undefined&&document.readyState==='complete'", "ada's sign-in did not finish")
    await on_settings(p)
    assert await p.js(f"!!document.getElementById('admin-{LOU}')"), "no administration row for lou"
    assert await p.js(f"!!document.getElementById('admin-{ada}')"), "the administrator's list lacks an account"
    # T-235: the administration data pages at 100 accounts (T-167); the last account by name is on the second page, so
    # the section shows it only when the page follows `links.next`.
    # (Mutation: `page < 1` instead of `page < 50` in ex4/app.js, the loop stops after the first page → red.)
    assert await p.js(f"!!document.getElementById('admin-{last_page}')"), (
        "the administration section lacks the account of the second page — links.next was not followed",
        await p.js("document.querySelectorAll('[id^=admin-]').length"),
    )
    assert any(t.startswith("/.tinysesam/admin/accounts.json?") and "after=" in t for _, t in proxy.auth_seen), (
        "the second page was never asked for"
    )
    assert await p.js("document.querySelectorAll('input[type=password],form').length") == 0, "a form in the app"
    user = lambda: auth.store.get_user(LOU)  # noqa: E731
    await admin_action(
        p,
        "admin_roles",
        roles=("docs-admin",),
        check=lambda: sorted(auth.user_roles(user())) == ["docs-admin", "docs-reader"],
    )
    await admin_action(p, "admin_totp_reset", check=lambda: not auth.store.has_confirmed_totp(LOU))
    await admin_action(p, "admin_key_revoke", check=lambda: all(k["revoked"] for k in auth.list_api_keys(LOU)))
    await admin_action(p, "admin_program_revoke", check=lambda: not auth._oauth_server().devices(LOU))
    sessions = len(auth.store.list_sessions(LOU))
    await admin_action(p, "admin_session_end", check=lambda: len(auth.store.list_sessions(LOU)) == sessions - 1)
    await to_action(p, "admin_signin_link-lou", "/auth/act/admin_signin_link")
    await p.js(
        f"document.querySelector('#actform input[name=password]').value={json.dumps(PW)};"
        "window.__old=true;document.getElementById('act_confirm').click();true"
    )
    await p.until(
        "window.__old===undefined&&document.readyState==='complete'&&!!document.getElementById('act_link')",
        "no sign-in link shown",
    )
    link = await p.js("document.getElementById('act_link').textContent")
    assert link.startswith(f"{AUTH}/auth/magic/"), link
    SECRETS.append(link)
    await back_with(p, "done", "admin_signin_link")
    await admin_action(p, "admin_lock", check=lambda: user()["disabled"] == 2)
    await admin_action(p, "admin_unlock", check=lambda: not user()["disabled"])
    assert [a["detail"].split()[0] for a in auth.store.recent_audit(50) if a["event"] == "admin_action"][::-1] == [
        f"act={n}"
        for n in (
            "admin_roles",
            "admin_totp_reset",
            "admin_key_revoke",
            "admin_program_revoke",
            "admin_session_end",
            "admin_signin_link",
            "admin_lock",
            "admin_unlock",
        )
    ]
    # X10: a passkey of the administrator, registered on its own action page, confirms one administration action.
    await own_action(
        p,
        "passkeys",
        "document.querySelector('[data-act=addpk]').click()",
        check=lambda: bool(auth.store.list_webauthn(ada)),
    )
    await confirmed_without_secret(p, "admin_lock", "lou", "passkey", check=lambda: user()["disabled"] == 2)
    await admin_action(p, "admin_unlock", check=lambda: not user()["disabled"])
    assert "amr=passkey" in [a["detail"] for a in auth.store.recent_audit(50) if a["event"] == "admin_action"][1]
    ok(
        "X10 passkey: the administrator registers a passkey on its own action page (virtual authenticator) and "
        "confirms an administration action with it — no secret typed, audited amr=passkey"
    )
    ok(
        "X6 administration: an administrator drives every admin action on another account from the application's "
        "own links — roles, authenticator reset, key, program, one session, a sign-in link shown once, lock, unlock — "
        "each confirmed with the password on TinySesam's page and back with done; audited in that order; the section "
        "drawn from TinySesam's administration data"
    )


async def confirmed_without_secret(p: Page, name: str, who: str, via: str, *, check) -> None:
    """X10: one administration action on account `who`, confirmed by a passkey (`via="passkey"`) or a fresh sign-in at
    the provider (`via="provider"`, as ivy) — no secret typed."""
    await to_action(p, f"{name}-{who}", f"/auth/act/{name}")
    assert await p.js("!document.querySelector('#actform input[name=password]')") or via == "passkey"
    if via == "passkey":
        await p.js("window.__old=true;document.getElementById('act_passkey').click();true")
    else:
        await p.js("window.__old=true;document.getElementById('act_oidc').click();true")
        await p.until("window.__old===undefined&&!!document.getElementById('idp-ivy')", "no provider page")
        await p.js("window.__old=true;document.getElementById('idp-ivy').click();true")
        await p.until(
            f"window.__old===undefined&&document.readyState==='complete'&&location.origin==={json.dumps(AUTH)}"
            "&&!!document.getElementById('act_oidc_ok')",
            "not back on the action page, confirmed",
        )
        await p.js("window.__old=true;document.getElementById('act_confirm').click();true")
    await p.until(
        "window.__old===undefined&&document.readyState==='complete'&&!!document.getElementById('ts_back')"
        "&&document.getElementById('ts_back').dataset.state==='done'",
        f"{name} by {via} was not done",
    )
    assert check(), f"{name} by {via}: no effect"
    await back_with(p, "done", name)


async def part_delegate(p: Page) -> None:
    """X8: a delegate of the application's area — only its scope, only the links TinySesam offers it."""
    dora = int(auth.create_user("dora", password=PW, roles=["docs-admin"]))
    max_ = int(auth.create_user("max", password=PW, roles=["docs-reader"]))
    await p.switch_account()
    await p.go(EX4 + "/settings", "!!document.querySelector('input[name=username]')")
    await p.js(
        "document.querySelector('input[name=username]').value='dora';"
        f"document.querySelector('input[name=password]').value={json.dumps(PW)};"
        "window.__old=true;document.querySelector('input[name=password]').form.requestSubmit();true"
    )
    await p.until("window.__old===undefined&&document.readyState==='complete'", "dora's sign-in did not finish")
    await on_settings(p)
    rows = json.loads(await p.js("JSON.stringify([...document.querySelectorAll('#admin li')].map(li=>li.id))"))
    assert rows == [f"admin-{max_}"], f"the delegate's section lists {rows}"
    links = json.loads(
        await p.js(f"JSON.stringify([...document.querySelectorAll('#admin-{max_} a.act')].map(a=>a.dataset.act))")
    )
    assert links == ["admin_lock-max", "admin_roles-max", "admin_signin_link-max"], links
    await to_action(p, "admin_lock-max", "/auth/act/admin_lock")
    await p.js(
        f"document.querySelector('#actform input[name=password]').value={json.dumps(PW)};"
        "window.__old=true;document.getElementById('act_confirm').click();true"
    )
    await p.until(
        "window.__old===undefined&&document.readyState==='complete'&&!!document.getElementById('ts_back')"
        "&&document.getElementById('ts_back').dataset.state==='done'",
        "the delegate's lock was not done",
    )
    assert auth.store.get_user(max_)["disabled"] == 2
    await back_with(p, "done", "admin_lock")
    assert await p.js(f"document.querySelector('#admin-{max_} span').dataset.state") == "locked", "state not read again"
    assert await p.js(f"!!document.querySelector('#admin-{max_} a[data-act=admin_unlock-max]')"), "no unlock link"
    await admin_action_named(p, "admin_unlock", "max", check=lambda: not auth.store.get_user(max_)["disabled"])
    assert await p.js(f"document.querySelector('#admin-{max_} span').dataset.state") == "active"
    assert dora not in (
        int(x)
        for x in json.loads(
            await p.js("JSON.stringify([...document.querySelectorAll('#admin li')].map(li=>li.id.slice(6)))")
        )
    )
    ok(
        "X8 a delegate of the application's area: only the account of its scope, only lock, roles and sign-in link "
        "offered; locks it on TinySesam's page and back — the section reads the state again (locked, unlock offered) "
        "— and unlocks it"
    )


async def part_provider(p: Page) -> None:
    """X9: a provider's account beside the local ones — signs in through the provider and gets what a local reader
    gets: the documents (docs.read through the mapped role), the settings page with its own action pages."""
    await p.switch_account()
    await p.go(EX4 + "/settings", "!!document.querySelector('input[name=username]')")
    await sign_in_with_provider(p, "ivy", f"location.origin==={json.dumps(EX4)}&&{SETTINGS}")
    assert idp.signed_in == ["ivy"], idp.signed_in
    ivy = auth.store.get_user_by_name("ivy")
    assert auth.user_roles(ivy) == ["docs-reader"], "the provider's group did not map to docs-reader"
    assert auth.store.account_sources([int(ivy["id"])])[int(ivy["id"])] == ["oidc"], "not a provider's account"
    assert await p.js("document.querySelector('#row-username span').textContent") == "User name: ivy"
    assert await p.js("!document.getElementById('admin')"), "a reader sees an administration section"
    assert await p.js("!!document.querySelector('#row-sessions a.act')"), "no action page for the sessions"
    await p.go(EX4 + "/", "!!document.getElementById('doc-d1')")
    assert await p.js("document.getElementById('who').textContent") == "Signed in as ivy."
    # X10: the provider's account as an administrator — no local secret; it confirms by a fresh sign-in there.
    auth.store.set_admin(int(ivy["id"]), True)
    await p.go(EX4 + "/settings", SETTINGS)
    await confirmed_without_secret(
        p, "admin_lock", "lou", "provider", check=lambda: auth.store.get_user(LOU)["disabled"] == 2
    )
    await confirmed_without_secret(
        p, "admin_unlock", "lou", "provider", check=lambda: not auth.store.get_user(LOU)["disabled"]
    )
    assert idp.signed_in == ["ivy"] * 3, idp.signed_in
    assert [a["detail"].split()[2] for a in auth.store.recent_audit(50) if a["event"] == "admin_action"][:2] == [
        "amr=oidc",
        "amr=oidc",
    ]
    ok(
        "X10 provider: the provider's account, made an administrator, confirms lock and unlock each by a fresh sign-in "
        "at the provider (its button, the provider's page, back on the same action page) — audited amr=oidc"
    )
    ok(
        "X9 mixed: a provider's account beside the local ones signs in through the provider (TinySesam's page, the "
        "provider's page, the callback; its group mapped to docs-reader), lands on the settings page drawn from "
        "account.json with its own action pages and reads the documents — the same application, the same rules "
        "[ex4/idp] [ex4/mixed]"
    )


async def admin_action_named(p: Page, name: str, who: str, *, check) -> None:
    await to_action(p, f"{name}-{who}", f"/auth/act/{name}")
    await p.js(
        f"document.querySelector('#actform input[name=password]').value={json.dumps(PW)};"
        "window.__old=true;document.getElementById('act_confirm').click();true"
    )
    await p.until(
        "window.__old===undefined&&document.readyState==='complete'&&!!document.getElementById('ts_back')"
        "&&document.getElementById('ts_back').dataset.state==='done'",
        f"{name} was not done",
    )
    assert check(), f"{name}: no effect"
    await back_with(p, "done", name)


async def part_x(p: Page) -> None:
    console_before, failed_before = len(p.console), len(p.failed)

    # X1 ─ the local account signs in through TinySesam's page and lands on the settings page.
    await p.switch_account()
    await p.go(EX4 + "/settings", "!!document.querySelector('input[name=username]')")
    assert (await p.js("location.href")).startswith(f"{AUTH}/auth/login"), await p.js("location.href")
    await p.js(
        f"document.querySelector('input[name=username]').value='lou';"
        f"document.querySelector('input[name=password]').value={json.dumps(PW)};"
        "window.__old=true;document.querySelector('input[name=password]').form.requestSubmit();true"
    )
    await p.until("window.__old===undefined&&document.readyState==='complete'", "the sign-in did not finish")
    await on_settings(p)
    assert await p.js("document.querySelectorAll('input[type=password],form').length") == 0, "a form in the app"
    assert await p.js("document.querySelector('#row-username span').textContent") == "User name: lou"
    assert await p.js("!document.getElementById('admin')"), "a reader sees an administration section"
    assert "login" in await p.js("document.querySelector('#row-event-0 span').textContent"), "no own events"
    await clean(p, "Ex4 settings after the sign-in", console_before, failed_before)
    ok(
        "X1 the local account signs in on TinySesam's page and lands on the application's settings page, drawn in the "
        "browser from account.json; no password field and no form in the application [ex4/local]"
    )

    # X2 ─ an action page in the application's frame and back, at both sizes, light and dark.
    for width, height in SIZES:
        for theme in ("light", "dark"):
            where = f"Ex4 {width}px {theme}"
            await view(p, width, height, theme)
            await p.go(EX4 + "/settings", SETTINGS)
            assert await p.js("document.documentElement.classList.contains('dark')") == (theme == "dark"), where
            small = await p.js(
                "[...document.querySelectorAll('a.act,nav.nav a')].filter(e=>e.offsetHeight&&"
                "e.getBoundingClientRect().height<44).length"
            )
            assert small == 0, f"{where}: tap targets under 44 px on the settings page"
            await clean(p, f"{where}: the settings page", console_before, failed_before)
            await to_action(p, "password", "/auth/act/password")
            # The theme lives in each origin's own storage: set it on TinySesam's origin too, and load the page again.
            await view(p, width, height, theme)
            await p.go(await p.js("location.href"), ACTION)
            assert await p.js("document.documentElement.classList.contains('dark')") == (theme == "dark"), where
            assert await p.js("document.querySelector('header').className") == "tsbar tsframe", f"{where}: no frame"
            assert (
                await p.js("document.querySelector('a.tsbar-back').getAttribute('aria-label')") == "Back to Documents"
            ), where
            assert await p.js("document.querySelector('.area-app span').textContent") == "Documents", where
            assert await p.js("document.querySelector('h1').textContent") == "Password", where
            assert await p.js(
                f"[...document.querySelectorAll('img.app-icon')].every(i=>i.getAttribute('src')==="
                f"{json.dumps(ICON)}&&i.naturalWidth>0)"
            ), f"{where}: the icon"
            assert await p.js("document.getElementById('ts_back').textContent") == "Back to Documents", where
            assert await p.js("!!document.getElementById('pw_cur')&&!document.getElementById('key_name')"), where
            small = await p.js(
                "[...document.querySelectorAll('#ts_back,.sec button,.tsbar-btn,.tsbar-item,"
                ".tsbar-links a')].filter(e=>e.offsetHeight&&e.getBoundingClientRect().height<44)"
                ".map(e=>e.id||e.className||e.tagName)"
            )
            assert small == [], f"{where}: tap targets under 44 px on the action page: {small}"
            await clean(p, f"{where}: the action page", console_before, failed_before)
            await shot(p, f"headless-action-{width}-{theme}")
            await back_with(p, "cancelled", "password")
            assert "nothing changed" in await p.js("document.getElementById('notice').textContent"), where
            await clean(p, f"{where}: back on the settings page", console_before, failed_before)
            await shot(p, f"headless-settings-{width}-{theme}")
    ok(
        "X2 at 375 and 1280 px, light and dark: the settings page's link opens TinySesam's action page in the "
        "application's frame (‹ Documents, the icon, the name above the heading); back with ts_result=cancelled, "
        "shown and cleared from the address; strict CSP, no console error, no broken request, tap targets ≥ 44 px"
    )

    # X3 ─ writing: password, API key, one session, a connected program — each over its action page and back done.
    await view(p, 1280, 900, "light")
    await p.go(EX4 + "/settings", SETTINGS)
    await to_action(p, "password", "/auth/act/password")
    await p.js(
        f"document.getElementById('pw_cur').value={json.dumps(PW)};"
        f"document.getElementById('pw_new').value={json.dumps(NEW_PW)};"
        "document.querySelector('[data-act=changepw]').click();true"
    )
    await p.until(
        "document.getElementById('pw_msg').classList.contains('good')"
        "&&document.getElementById('ts_back').dataset.state==='done'",
        "the password did not change",
    )
    assert await p.js("document.getElementById('ts_back').textContent") == "Done — back to Documents"
    await back_with(p, "done", "password")
    check = TestClient(ex4_app, base_url=AUTH, follow_redirects=False)
    check.get("/auth/login")
    r = check.post(
        "/auth/login", data={"username": "lou", "password": NEW_PW, "_csrf": check.cookies.get(auth.csrf_cookie_name)}
    )
    assert r.status_code == 303, "the new password does not sign in"
    ok("X3 the password: changed on TinySesam's action page, back with done; the new one signs in")

    await to_action(p, "api_keys", "/auth/act/api_keys")
    await p.js("document.getElementById('key_name').value='ci';document.querySelector('[data-act=mkkey]').click();true")
    await p.until("!!document.querySelector('dialog.tsdlg[open] textarea')", "no dialog with the new API key")
    key = await p.js("document.querySelector('dialog.tsdlg[open] textarea').value")
    assert key.startswith("tsk_"), key
    SECRETS.append(key)
    await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-ok').click();true")
    await p.until(
        "!document.querySelector('dialog.tsdlg')&&document.getElementById('ts_back').dataset.state==='done'",
        "the key dialog did not close",
    )
    await back_with(p, "done", "api_keys")
    assert await p.js("document.querySelector('#row-api_keys span').textContent") == "API keys: 1"
    assert (await p.js("document.querySelector('#row-api_key-0 span').textContent")).startswith("Key ci · automation")
    assert any(
        e["event"] == "apikey_create"
        for e in json.loads(
            await p.js("fetch('/.tinysesam/account.json').then(r=>r.json()).then(j=>JSON.stringify(j.events))")
        )
    ), "no event"
    ok(
        "X3 an API key: created and shown once in TinySesam's dialog, back with done; the settings count it and name it "
        "(T-106), the own events list its creation"
    )

    auth.start_session(LOU, "password", ua="Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")
    await p.go(EX4 + "/settings", SETTINGS)
    sessions = len(auth.store.list_sessions(LOU))  # this browser, the probe sign-in above, the new one
    count = await p.js("document.querySelector('#row-sessions span').textContent")
    assert sessions == 3 and count == f"{sessions} session(s)", count
    other = await p.js("document.querySelector('a.act[data-act^=session-]').dataset.act")
    await to_action(p, other, "/auth/act/session_end")
    await p.js("document.querySelector('[data-act=endsess]').click();true")
    await p.until("!!document.querySelector('dialog.tsdlg[open]')", "no confirmation dialog")
    await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-ok').click();true")
    await p.until(
        "document.getElementById('se_msg').classList.contains('good')"
        "&&document.getElementById('ts_back').dataset.state==='done'",
        "the session did not end",
    )
    await back_with(p, "done", "session_end")
    assert await p.js("document.querySelector('#row-sessions span').textContent") == f"{sessions - 1} session(s)"
    assert len(auth.store.list_sessions(LOU)) == sessions - 1
    ok(
        "X3 one session: its own End link (the session handle) opens the action page, TinySesam's dialog confirms, back "
        "with done; the settings list one session less"
    )

    now = int(time.time())
    auth.store.oauth_add_client("probe-cli", "Probe CLI", ["http://127.0.0.1/cb"], now, "192.0.2.1")
    auth.store.oauth_create_grant(
        "probe-code",
        "probe-cli",
        LOU,
        "https://app.example.test/mcp",
        "mcp",
        now,
        "192.0.2.1",
        now + 3600,
        [("probe-token-hash", "refresh", "mcp", now + 3600)],
    )
    await p.go(EX4 + "/settings", SETTINGS)
    assert await p.js("document.querySelector('#row-programs span').textContent") == "Connected programs: 1"
    await to_action(p, "programs", "/auth/act/programs")
    await p.js("window.__old=true;document.querySelector('form.devrevoke button').click();true")
    await p.until(
        "window.__old===undefined&&document.readyState==='complete'&&!document.querySelector('form.devrevoke')"
        "&&document.getElementById('ts_back').dataset.state==='done'",
        "the program was not disconnected",
    )
    assert await p.js("location.pathname") == "/auth/act/programs", "the page left the action page"
    await back_with(p, "done", "programs")
    assert await p.js("document.querySelector('#row-programs span').textContent") == "Connected programs: 0"
    await clean(p, "Ex4 after the writes", console_before, failed_before)
    ok(
        "X3 a connected program: disconnected on the action page (the form sent by script, the page reloads as done), "
        "back with done; the settings count none"
    )

    # X7 ─ the remaining own action pages (T-149).
    await part_own(p)
    await clean(p, "Ex4 after the own action pages", console_before, failed_before)

    # X4 ─ a result the page did not ask for.
    await p.go(EX4 + "/settings?ts_action=password&ts_result=done&state=forged0000000000000000", SETTINGS)
    assert await p.js("document.getElementById('notice').dataset.result") == "foreign"
    assert await p.js("location.search") == ""
    # The gate client's parser (T-158) reads the way back: an action no action page gives is refused as invalid.
    await p.go(EX4 + "/settings?ts_action=admin_delete&ts_result=done&state=forged0000000000000000", SETTINGS)
    assert await p.js("document.getElementById('notice').dataset.result") == "invalid"
    assert await p.js("location.search") == ""
    await p.go(EX4 + "/settings?tab=1", SETTINGS)
    assert await p.js("document.getElementById('notice').hidden") is True, "an ordinary visit shows a notice"
    ok(
        "X4 a result with a state the settings page did not issue is ignored; an unknown action is refused by the "
        "client's parser; an ordinary visit shows nothing"
    )

    # X6 ─ administration (T-147): an administrator drives every admin action on lou from the application and back.
    await part_admin(p)
    await clean(p, "Ex4 after the administration", console_before, failed_before)

    # X8 ─ a delegate of the application's area (T-106).
    await part_delegate(p)
    await clean(p, "Ex4 after the delegate", console_before, failed_before)
    # Opened = a page the browser navigated to. (A program's revocation on its action page is a script's POST whose
    # redirect the fetch follows to /auth/account without showing it — no page is opened.)
    opened = [
        t
        for m, t in proxy.auth_seen
        if m == "navigate" and (t.split("?")[0] == "/auth/account" or t.startswith(("/auth/admin", "/auth/area")))
    ]
    assert not opened, f"the panel or the full account page was opened: {opened[:3]}"
    assert sum(m == "navigate" for m, _ in proxy.auth_seen) > 20, "the proxy saw no page views (probe)"
    assert any(t == "/.tinysesam/admin/accounts.json" for _, t in proxy.auth_seen), "the admin data was never read"
    views = sum(m == "navigate" for m, _ in proxy.auth_seen)
    # T-168: the page reads through the gate client's own functions, imported from the client's build on this host.
    gate = sorted({r.split("\n", 1)[0].split(" ")[1] for r in proxy.seen if r.startswith("GET /assets/gate/")})
    assert {"/assets/gate/account.js", "/assets/gate/admin-accounts.js", "/assets/gate/action-return.js"} <= set(
        gate
    ), f"the settings page did not import the client's functions: {gate}"
    ok(
        f"X8 headless: of the {views} page views on TinySesam's origin none opened the panel, the area or the full "
        "account page; the administration section read /.tinysesam/admin/accounts.json; the page imported the gate "
        f"client's build ({len(gate)} modules)"
    )

    # X9 ─ the provider's account (T-107): through the provider, the same application, the same rules.
    await part_provider(p)
    await clean(p, "Ex4 after the provider's account", console_before, failed_before)

    # X5 ─ no secret in the application.
    assert proxy.seen, "the proxy saw no request to the application"
    leaked = [s for s in SECRETS if any(s in req for req in proxy.seen)]
    assert not leaked, "a secret reached the application"
    page_text = await p.js(
        "document.documentElement.outerHTML+JSON.stringify(Object.assign({},sessionStorage))"
        "+JSON.stringify(Object.assign({},localStorage))"
    )
    assert not any(s in page_text for s in SECRETS), "a secret on the application's page or in its storage"
    assert not any("tinysesam_session" in req for req in proxy.seen), "TinySesam's session cookie reached the app"
    assert not any("tinysesam_trust" in req for req in proxy.seen), "TinySesam's trust cookie reached the app"
    ok(
        f"X5 no secret in the application: {len(SECRETS)} secrets (passwords, API key, TOTP secret, recovery codes, "
        f"app password, pairing code, mail and sign-in links) are in none of the "
        f"{len(proxy.seen)} requests the application received, nor on its page or in its storage; nor the session cookie"
    )


async def main() -> None:
    # WebAuthn wants a secure context: TinySesam's origin of this test is plain http on a test name.
    chrome = Chrome(
        CHROME,
        ("--host-resolver-rules=MAP *.example.test 127.0.0.1", f"--unsafely-treat-insecure-origin-as-secure={AUTH}"),
    )
    try:
        async with websockets.connect(chrome.new_tab(), max_size=30_000_000) as ws:
            p = Page(ws)
            await p.start()
            await proxy.start()
            try:
                await part_x(p)
            finally:
                proxy.close()
    finally:
        chrome.close()


if NODE:
    try:
        asyncio.run(main())
        print("OK test_headless_browser")
    finally:
        node_proc.terminate()
        node_proc.wait(timeout=10)
        _node_log.close()
        ts_server.should_exit = True
        idp.close()
        import shutil

        shutil.rmtree(_tmp, ignore_errors=True)
