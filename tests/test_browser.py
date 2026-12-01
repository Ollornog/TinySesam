"""Check the pages in a REAL browser — design and behaviour, not just HTML strings.

Starts the showcase with uvicorn, drives headless Chrome over the DevTools protocol and measures
what the user sees: console errors, broken requests, widths, language switching, light/dark down to
the preview iframes, the login and the error handling of empty forms.

Skipped when Chrome or `websockets` are missing (`run_all.py` knows about that).
So no developer setup breaks, but CI runs it.
"""
import asyncio
import json
import shutil
import socket
import subprocess
import os
import sys
import tempfile
import threading
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pathlib  # noqa: E402
from voraussetzung import braucht, braucht_modul, find_chrome, prewarm_chrome  # noqa: E402

# Three prerequisites, all three declared by THIS suite — not a guessing game for the runner.
# It used to piece this together from stderr and could not tell „the test is missing something" from
# „the library crashes".
braucht_modul("websockets")
braucht_modul("uvicorn")

import websockets            # noqa: E402
import uvicorn               # noqa: E402

# `CHROME` (set by CI to setup-chrome's Chrome) wins over the name lookup, see `find_chrome` (B-13).
CHROME = find_chrome()
braucht(CHROME, "no Chrome found")
# The showcase lives in the repo, not in the sdist — skip there instead of going red.
braucht((pathlib.Path(__file__).resolve().parent.parent / "examples").is_dir(),
        "no `examples/` — the browser test runs the showcase from the repo")
braucht((pathlib.Path(__file__).resolve().parent.parent / "web").is_dir(),
        "no `web/` — the showcase renders the pages of the website generator")


def _server_socket():
    """Open a listening socket for the test server — and **keep it bound**.

    The obvious version (bind, close, remember the number, start uvicorn with it) has a
    window: between closing and binding again another process can take the same port.
    On a runner with parallel jobs that is no thought experiment, and the test then goes red
    rarely and inexplicably. uvicorn accepts ready-made sockets (`run(sockets=…)`),
    so we never give this one up again — that way the window does not exist.

    Chrome solves the same problem its own way: `--remote-debugging-pplace=0` and the actual
    number from `DevToolsActivePort` (see `_cdp_port`).
    """
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(128)
    return s


_app_sock = _server_socket()
APP_PORT = _app_sock.getsockname()[1]
BASE = f"http://127.0.0.1:{APP_PORT}"

# Own DB so that a running demo showcase does not interfere
_db = os.path.join(tempfile.mkdtemp(), "t.db")
os.environ["TINYSESAM_SHOWCASE_DB"] = _db
import examples.showcase as showcase   # noqa: E402

_server = uvicorn.Server(uvicorn.Config(showcase.app, log_level="critical"))
# Pass the already bound socket, not host/port — otherwise uvicorn binds anew and the
# gap from above would be back (even as "Address already in use").
threading.Thread(target=lambda: _server.run(sockets=[_app_sock]), daemon=True).start()
for _ in range(100):
    try:
        urllib.request.urlopen(f"{BASE}/demo", timeout=1)
        break
    except Exception:
        time.sleep(0.1)
else:
    raise RuntimeError("Showcase does not start")

# T-33: a second, small app for the sign-in alternatives — cross-device sign-in and the admin's
# sign-in link need switches the showcase (and the website built from the same config) does not
# carry. Real CSRF, strict CSP, its own cookie prefix: both servers live on 127.0.0.1, and cookies
# do not tell ports apart — without the prefix this app's sign-in would replace the showcase's.
from fastapi import FastAPI as _FastAPI          # noqa: E402
from tinysesam import TinySesam as _TinySesam, TinySesamConfig as _TinySesamConfig   # noqa: E402

_t33_sock = _server_socket()
T33 = f"http://127.0.0.1:{_t33_sock.getsockname()[1]}"
_t33_db = os.path.join(tempfile.mkdtemp(), "t33.db")
t33 = _TinySesam(_TinySesamConfig(
    db_path=_t33_db, cookie_secure=False, cookie_prefix="tst33_", passkey_enabled=False, lang="en",
    magiclink_enabled=True, magiclink_self_request=False, qr_login_enabled=True, base_url=T33,
    topbar_links=[("Home", "/"), ("Docs", "/docs")], topbar_menu_links=[("My things", "/things")],
    # The accounts here have no second factor; the default refusal for them (T-44) is measured in
    # tests/test_h2_hardening.py — the browser measures the page, the number and the step-up.
    qr_login_require_second_factor=False,
    # Approvals (T-89): the page, the badge, light/dark and the phone width are measured in `approvals_page`.
    approvals_enabled=True))
t33.set_security("password_min_length_single_factor", 8)
t33.ensure_admin("boss", "boss-pw-12345")
t33.create_user("carol", password="carol-pw-12345")
_t33_app = _FastAPI()
_t33_app.include_router(t33.router())


@_t33_app.get("/", include_in_schema=False)
def _t33_home():
    from fastapi.responses import HTMLResponse
    return HTMLResponse("<!doctype html><link rel=icon href=\"data:,\"><title>t33</title><p>home</p>")


_t33_server = uvicorn.Server(uvicorn.Config(_t33_app, log_level="critical"))
threading.Thread(target=lambda: _t33_server.run(sockets=[_t33_sock]), daemon=True).start()
for _ in range(100):
    try:
        urllib.request.urlopen(f"{T33}/auth/login", timeout=1)
        break
    except Exception:
        time.sleep(0.1)
else:
    raise RuntimeError("T-33 app does not start")

# T-34: a third app for the setup pass after a sign-in link — it needs a chain, which the other two do
# not carry. Own cookie prefix for the same reason as above.
_t34_sock = _server_socket()
T34 = f"http://127.0.0.1:{_t34_sock.getsockname()[1]}"
_t34_db = os.path.join(tempfile.mkdtemp(), "t34.db")
t34 = _TinySesam(_TinySesamConfig(
    db_path=_t34_db, cookie_secure=False, cookie_prefix="tst34_", passkey_enabled=False, lang="en",
    magiclink_enabled=True, magiclink_self_request=False, magiclink_first_login_only=True, base_url=T34,
    login_chain=["password", "totp"]))
t34.set_security("password_min_length_single_factor", 8)
_t34_app = _FastAPI()
_t34_app.include_router(t34.router())


@_t34_app.get("/", include_in_schema=False)
def _t34_home():
    from fastapi.responses import HTMLResponse
    return HTMLResponse("<!doctype html><link rel=icon href=\"data:,\"><title>t34</title><p>home</p>")


_t34_server = uvicorn.Server(uvicorn.Config(_t34_app, log_level="critical"))
threading.Thread(target=lambda: _t34_server.run(sockets=[_t34_sock]), daemon=True).start()
for _ in range(100):
    try:
        urllib.request.urlopen(f"{T34}/auth/login", timeout=1)
        break
    except Exception:
        time.sleep(0.1)
else:
    raise RuntimeError("T-34 app does not start")

# T-36: a fourth app with the OAuth authorization server — consent page and device list in a real browser.
# The "program" is played by a small loopback listener that only records the callback.
_t36_sock = _server_socket()
# `localhost`, not 127.0.0.1: cookies do not tell ports apart, and a gateway keeps the cookie prefix `tinysesam_`
# (forward auth) — on its own host name it shares no cookie with the other apps of this test.
T36 = f"http://localhost:{_t36_sock.getsockname()[1]}"
_t36_db = os.path.join(tempfile.mkdtemp(), "t36.db")
t36 = _TinySesam(_TinySesamConfig(
    db_path=_t36_db, cookie_secure=False, passkey_enabled=False, lang="en", base_url=T36,
    forward_auth_enabled=True, oauth_enabled=True, oauth_resources=["http://127.0.0.1:9/mcp"],
    # T-66: two applications that take app passwords — the account page offers the section.
    forward_apps={"files.example.com": {"name": "Files", "app_passwords": True},
                  "git.example.com": {"name": "Git", "app_passwords": True},
                  # T-95: the consent page names the application of the resource and shows its frame (T-91).
                  "127.0.0.1": {"name": "Doc Hub", "home": "/"}},
    # T-60: services — the account page offers a pairing code (needs the extra [services], part of [all]).
    oauth_service_clients=True,
    # T-95 (ADR-14): the pairing code for people's programs — account page, redemption, straight back to the program.
    oauth_pairing_consent_enabled=True))
t36.set_security("password_min_length_single_factor", 8)
_t36_app = _FastAPI()
_t36_app.include_router(t36.router())
_t36_server = uvicorn.Server(uvicorn.Config(_t36_app, log_level="critical"))
threading.Thread(target=lambda: _t36_server.run(sockets=[_t36_sock]), daemon=True).start()
_t36_cb_seen: list = []


class _T36Callback(__import__("http.server").server.BaseHTTPRequestHandler):
    def do_GET(self):
        _t36_cb_seen.append(self.path)
        body = b"<!doctype html><link rel=icon href='data:,'><title>cb</title><p id=cb>callback received</p>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


_t36_cb = __import__("http.server").server.ThreadingHTTPServer(("127.0.0.1", 0), _T36Callback)
T36_CB = f"http://127.0.0.1:{_t36_cb.server_address[1]}/callback"
threading.Thread(target=_t36_cb.serve_forever, daemon=True).start()
for _ in range(100):
    try:
        urllib.request.urlopen(f"{T36}/auth/login", timeout=1)
        break
    except Exception:
        time.sleep(0.1)
else:
    raise RuntimeError("T-36 app does not start")

_profile = tempfile.mkdtemp()

# B-13: read Chrome's files once BEFORE the timed start. On a fresh CI runner they are cold on the image disk, and Chrome
# faulted them in page by page (state D, `folio_wait_bit_common`) while the 30 s ran. The limit below stays.
_warm_binary, _warm_files, _warm_bytes, _warm_s = prewarm_chrome(CHROME)
print(f"  info Chrome {CHROME} -> {_warm_binary}: {_warm_files} files, {_warm_bytes / 1e6:.0f} MB read before the start "
      f"in {_warm_s:.1f} s (B-13)", flush=True)

# Do NOT send Chrome's output to DEVNULL: if it dies at startup, the error message used to
# be gone and the test only reported "Chrome does not respond" — without a reason.
# Into a file (not PIPE): a full pipe buffer would block Chrome.
_chrome_log = tempfile.NamedTemporaryFile(prefix="chrome-", suffix=".log", delete=False)
_chrome_started = time.monotonic()
_chrome = subprocess.Popen(
    # --disable-dev-shm-usage: CI containers have a tiny /dev/shm, otherwise the renderer dies.
    # --enable-logging=stderr: Chrome's own INFO lines go into the log as well — once (2026-11-20)
    # Chrome hung at startup in CI and its log was empty, so nothing said how far it had come.
    [CHROME, "--headless=new", "--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage",
     "--enable-logging=stderr", "--window-size=1280,900", f"--user-data-dir={_profile}",
     "--remote-debugging-port=0", "about:blank"],
    stdout=_chrome_log, stderr=subprocess.STDOUT)

# On a cold CI runner the first Chrome start regularly takes longer than
# the earlier 10 s — hence the more generous cap. The test only waits while
# Chrome is actually starting: if the process is dead, it aborts immediately.
CHROME_START_TIMEOUT = float(os.environ.get("CHROME_START_TIMEOUT", "30"))


def _chrome_output():
    try:
        _chrome_log.flush()
        with open(_chrome_log.name, encoding="utf-8", errors="replace") as fh:
            return fh.read().strip()[-2000:]
    except OSError:
        return "(no output)"


def _chrome_state():
    """Where a Chrome that does not answer is standing — for the error message, not for the check.

    2026-11-20 in CI: “Chrome wrote no DevTools port (after 30s)”, the process alive, its log empty.
    Measured locally, Chrome writes the port after 0.2 s, under full CPU load (16 busy loops, four
    Chromes at once) after at most 1.3 s — 30 s is not a slow start, Chrome was stuck. Where, the
    message did not say. Now it names: time since the start, load and free memory of the machine, the
    content of the profile (how far the start got) and, for every Chrome process, its state and the
    kernel function it waits in (`wchan`), for the main process per thread."""
    lines = [f"since start: {time.monotonic() - _chrome_started:.1f}s"]
    try:
        lines.append("load: " + " ".join(f"{x:.2f}" for x in os.getloadavg()))
        with open("/proc/meminfo", encoding="utf-8") as fh:
            lines += [z.strip() for z in fh if z.startswith(("MemAvailable", "MemTotal"))]
    except OSError:
        lines.append("load/memory: not readable (no /proc)")
    try:
        lines.append("profile: " + (", ".join(sorted(os.listdir(_profile))) or "(empty)"))
    except OSError as e:
        lines.append(f"profile: {e}")

    def read(path):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                return fh.read().strip()
        except OSError:
            return "?"

    def parent(pid):
        stat = read(f"/proc/{pid}/stat")
        return stat.rsplit(")", 1)[-1].split()[1] if ")" in stat else ""

    family, pids = {str(_chrome.pid)}, []
    try:
        pids = sorted((z for z in os.listdir("/proc") if z.isdigit()), key=int)
    except OSError:
        lines.append("processes: /proc not readable — only the Chrome process itself")
    for _ in range(4):                   # children, grandchildren … (zygote → renderer)
        family |= {z for z in pids if parent(z) in family}
    for pid in sorted(family, key=int):
        stat = read(f"/proc/{pid}/stat")
        state = stat.rsplit(")", 1)[-1].split()[0] if ")" in stat else "?"
        lines.append(f"pid {pid} {read(f'/proc/{pid}/comm')} state={state} wchan={read(f'/proc/{pid}/wchan')}")
    try:
        tasks = sorted(os.listdir(f"/proc/{_chrome.pid}/task"), key=int)
    except OSError:
        tasks = []
    for tid in tasks[:40]:
        base = f"/proc/{_chrome.pid}/task/{tid}"
        lines.append(f"  thread {tid} {read(base + '/comm')} wchan={read(base + '/wchan')}")
    return "\n".join(lines)


def _cdp_port():
    """Chrome picks the port itself and writes it into the profile.

    A port reserved in advance is a race: between closing the probe socket
    and starting Chrome another process can claim it. On a CI runner with
    parallel jobs that is no thought experiment.
    """
    port_file = os.path.join(_profile, "DevToolsActivePort")
    deadline = time.time() + CHROME_START_TIMEOUT
    while time.time() < deadline:
        if _chrome.poll() is not None:
            raise RuntimeError(
                f"Chrome died at startup (exit {_chrome.returncode}).\n"
                f"--- Chrome output ---\n{_chrome_output()}")
        try:
            with open(port_file, encoding="utf-8", errors="replace") as fh:
                first = fh.readline().strip()
            if first.isdigit():
                return int(first)
        except OSError:
            pass  # Port file not there yet — Chrome is still starting
        time.sleep(0.1)
    raise RuntimeError(
        f"Chrome wrote no DevTools port (after {CHROME_START_TIMEOUT:.0f}s).\n"
        f"--- Chrome state ---\n{_chrome_state()}\n"
        f"--- Chrome output ---\n{_chrome_output()}")


def _ws_url():
    port = _cdp_port()
    deadline = time.time() + CHROME_START_TIMEOUT
    while time.time() < deadline:
        if _chrome.poll() is not None:
            raise RuntimeError(
                f"Chrome died at startup (exit {_chrome.returncode}).\n"
                f"--- Chrome output ---\n{_chrome_output()}")
        try:
            tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json"))
            return [t for t in tabs if t["type"] == "page"][0]["webSocketDebuggerUrl"]
        except Exception:
            time.sleep(0.1)
    raise RuntimeError(
        f"Chrome does not respond (after {CHROME_START_TIMEOUT:.0f}s on port {port}).\n"
        f"--- Chrome state ---\n{_chrome_state()}\n"
        f"--- Chrome output ---\n{_chrome_output()}")


class Page:
    """A very small CDP client: navigate, evaluate JS, record console and network."""

    def __init__(self, ws):
        self.ws, self._id = ws, 0
        self.console, self.failed = [], []

    async def cmd(self, method, **params):
        self._id += 1
        await self.ws.send(json.dumps({"id": self._id, "method": method, "params": params}))
        while True:
            m = json.loads(await self.ws.recv())
            if m.get("method") == "Runtime.consoleAPICalled" and m["params"]["type"] == "error":
                self.console.append(m["params"])
            if m.get("method") == "Runtime.exceptionThrown":
                self.console.append(m["params"])
            if m.get("method") == "Network.responseReceived":
                r = m["params"]["response"]
                if r["status"] >= 400 and "/gibtsnicht" not in r["url"] and "/boom" not in r["url"]:
                    self.failed.append((r["status"], r["url"]))
            if m.get("id") == self._id:
                return m.get("result", {})

    async def js(self, expr):
        r = await self.cmd("Runtime.evaluate", expression=expr, returnByValue=True)
        if "exceptionDetails" in r:
            raise AssertionError(f"JS error: {r['exceptionDetails'].get('text')} — {expr[:60]}")
        return r.get("result", {}).get("value")

    async def go(self, path, wait=1.4):
        await self.cmd("Page.navigate", url=BASE + path)
        await asyncio.sleep(wait)
        # Not just a fixed pause: on a cold runner the first page after Chrome's start was not
        # ready after 1.4 s (PR #142, `header.shell` was missing). Wait up to 15 s for a complete document.
        for _ in range(60):
            if await self.js("document.readyState") == "complete":
                break
            await asyncio.sleep(0.25)

    async def click(self, selector):
        await self.js(f"document.querySelector({selector!r}).click()")
        await asyncio.sleep(1.2)

    async def until(self, expr, why, tries=80):
        """Wait for a condition in the page (every 0.25 s, at most `tries` times) — instead of a fixed pause.

        A JS error while waiting is tolerated (a navigation in flight takes the context away briefly), but the
        last one goes into the message: a condition that throws on every poll never becomes true, and without
        the error the message only said what was awaited, not why it never came (2026-11-21, `answer()`)."""
        error = ""
        for _ in range(tries):
            try:
                if await self.js(expr):
                    return
                error = ""
            except AssertionError as e:
                error = str(e)
            await asyncio.sleep(0.25)
        raise AssertionError(f"{why} (at {await self.js('location.href')!r})"
                             + (f" — the condition threw: {error}" if error else ""))

    async def key(self, name, shift=False):
        """A real key press (trusted event) — Escape, Enter or Tab."""
        code = {"Escape": 27, "Enter": 13, "Tab": 9}[name]
        extra = {"text": "\r"} if name == "Enter" else {}
        await self.cmd("Input.dispatchKeyEvent", type="keyDown" if extra else "rawKeyDown", key=name, code=name,
                       windowsVirtualKeyCode=code, nativeVirtualKeyCode=code, modifiers=8 if shift else 0, **extra)
        await self.cmd("Input.dispatchKeyEvent", type="keyUp", key=name, code=name,
                       windowsVirtualKeyCode=code, nativeVirtualKeyCode=code, modifiers=8 if shift else 0)

    async def answer(self, ok=True, value=None):
        """Answer the page's own dialog (T-35): wait for it, fill in `value`, click OK or Cancel, wait until it is gone."""
        await self.until("!!document.querySelector('dialog.tsdlg[open]')", "no dialog opened")
        if value is not None:
            await self.js(f"document.querySelector('dialog.tsdlg[open] input').value={json.dumps(value)};true")
        button = ".tsdlg-ok" if ok else ".tsdlg-cancel"
        # Wait for THIS dialog to leave the document, not for “no dialog at all”: a page that opens the
        # next one right after the answer (confirm → secret with the new recovery codes) did so before
        # the first poll whenever the request was quick, and the wait ran out although everything
        # worked — red in CI job `repeat` 2026-11-20 (“the dialog did not close”).
        # And a new document counts as “closed”: when the answer makes the page navigate (a 403 that sends it to
        # the reauth page), the next document has no `__tsAnswered`. The old condition threw there on every poll
        # and ran out — whenever the navigation was quicker than the first poll, which under load it was (CI job
        # `repeat` 2026-11-21; locally 4 of 40 runs under load: “the dialog did not close (at …/auth/reauth…)”).
        await self.js(f"{{const d=document.querySelector('dialog.tsdlg[open]');window.__tsAnswered=d;"
                      f"d.querySelector('{button}').click()}}true")
        await self.until("!(window.__tsAnswered && window.__tsAnswered.isConnected)", "the dialog did not close")



#: T-110: "svg" when the QR image under `sel` is an SVG data address that the browser decoded and drew at its size.
QR_DRAWN = ("(q=>!q?'missing':!q.complete?'loading':q.naturalWidth<21?'not drawn ('+q.naturalWidth+')':"
            "q.getBoundingClientRect().width<100?'too small':q.src.indexOf('data:image/svg+xml;base64,')===0?'svg':"
            "'other: '+q.src.slice(0,30))(document.querySelector('{sel}'))")

async def until_py(cond, why, tries=80):
    """Wait for a condition on the server side (a store value) — the browser answers asynchronously."""
    for _ in range(tries):
        if cond():
            return
        await asyncio.sleep(0.25)
    raise AssertionError(why)


PAGES = ["/", "/demo", "/demo/flows", "/legal", "/auth/login", "/auth/register", "/gibtsnicht"]


async def run():
    async with websockets.connect(_ws_url(), max_size=30_000_000) as ws:
        p = Page(ws)
        await p.cmd("Page.enable")
        await p.cmd("Runtime.enable")
        await p.cmd("Network.enable")

        # CSP violations do NOT go through the JS console (Runtime); they must be caught in the
        # document. The listener is installed fresh on EVERY new document
        # (window.__csp starts empty) → after loading it is the proof whether
        # the strict nonce CSP of the built-in pages blocked a <script>/<style>.
        await p.cmd("Page.addScriptToEvaluateOnNewDocument", source=(
            "window.__csp=[];addEventListener('securitypolicyviolation',function(e){"
            "window.__csp.push(e.effectiveDirective+' blocked '+(e.blockedURI||'inline'))})"))

        # ---------- 1) Every page loads, without console errors and without broken requests ----------
        for path in PAGES:
            await p.go(path)
            assert await p.js("document.querySelectorAll('header.shell').length") == 1, path
            assert await p.js("document.querySelectorAll('nav.row').length") == 2, path
            assert await p.js("document.querySelectorAll('footer').length") == 1, path
        assert not p.console, f"console errors: {p.console[:2]}"
        assert not p.failed, f"broken requests: {p.failed[:3]}"
        print("  every page: one header, two nav rows, one footer; no console errors")

        # ---------- CSP: the built-in auth pages run under a strict nonce CSP ----------
        # No violation = the browser accepted every <script>/<style> via nonce; a
        # wrong/missing nonce would have blocked them and produced an entry here.
        for path in ("/auth/login", "/auth/register"):
            await p.go(path)
            viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
            assert viol == "[]", f"CSP violation on {path}: {viol}"
        print("  auth pages under strict CSP: no violation (nonce accepted)")

        # ---------- 2) Header, content and footer are equally wide ----------
        for path in ("/demo", "/legal", "/demo/flows"):
            await p.go(path)
            w = json.loads(await p.js("""JSON.stringify({
                nav:Math.round(document.querySelector('nav.row').getBoundingClientRect().width),
                main:Math.round(document.querySelector('main').getBoundingClientRect().width),
                foot:Math.round(document.querySelector('footer .inner').getBoundingClientRect().width)})"""))
            assert w["nav"] == w["main"] == w["foot"], (path, w)
        print("  widths: nav = content = footer, on every page")

        # ---------- 3) Icons as large as intended (not squeezed by the nav padding) ----------
        await p.go("/demo")
        box = json.loads(await p.js("""JSON.stringify((function(){
            const a=document.querySelector('.ilink'), s=a.querySelector('svg');
            const rs=s.getBoundingClientRect(), ra=a.getBoundingClientRect();
            const rp=document.querySelector('.pill2').getBoundingClientRect();
            return {svg:[Math.round(rs.width),Math.round(rs.height)],
                    icon_h:Math.round(ra.height), pill_h:Math.round(rp.height)};})())"""))
        assert box["svg"] == [20, 20], box
        assert box["icon_h"] == box["pill_h"], box
        print(f"  icons {box['svg']} in {box['icon_h']}px frame = pill height {box['pill_h']}px")

        # ---------- 4) One language system: `?lang=` on every page ----------
        for path in ("/", "/demo", "/demo/flows", "/legal"):
            await p.cmd("Network.clearBrowserCookies")
            await p.go(path + "?lang=en")
            en = await p.js("document.title")
            await p.go(path + "?lang=de")
            de = await p.js("document.title")
            assert en != de, (path, en)
            assert await p.js("document.documentElement.lang") == "de", path
        print("  language: `?lang=` switches on all pages, `<html lang>` follows")

        # ---------- 4b) …and down into the panels ----------
        # The admin panel builds its UI in the browser. Only here can one see whether the texts
        # really arrive — in the source they are JSON, not markup.
        panel = """(function(){const f=[...document.querySelectorAll('.frame iframe')]
            .find(f=>f.src.includes('admin'));
            const d=f&&f.contentDocument; if(!d||!d.body) return '';
            return d.documentElement.lang + '|' + d.body.innerText;})()"""
        for lang, want, nope in (("en", "Hardening", "Härtung"), ("de", "Härtung", "Hardening")):
            await p.cmd("Network.clearBrowserCookies")
            await p.go(f"/demo?lang={lang}", wait=2.4)
            got = await p.js(panel)
            assert got, f"admin preview not readable ({lang})"
            head, text = got.split("|", 1)
            assert head == lang, (lang, head)
            assert want in text and nope not in text, (lang, text[:120])
        print("  admin panel follows `?lang=` like any other page (tabs, cards, `<html lang>`)")

        # ---------- 5) Light/dark down to the preview iframes ----------
        await p.go("/demo")
        await p.js("localStorage.setItem('ts-theme','dark')")
        await p.go("/demo", wait=3.0)
        assert await p.js("document.documentElement.dataset.theme") == "dark"
        frames = json.loads(await p.js("""JSON.stringify([...document.querySelectorAll('.frame iframe')]
            .map(f=>{try{const d=f.contentDocument;
              return {theme:d.documentElement.dataset.theme, bg:getComputedStyle(d.body).backgroundColor};}
              catch(e){return {err:''+e};}}))"""))
        assert len(frames) == 3, frames
        for f in frames:
            assert f.get("theme") == "dark", frames
            assert f["bg"] != "rgb(246, 241, 236)", "iframe stayed light"
        print("  dark mode also applies in all three preview iframes")

        # ---------- 5b) Code blocks follow the theme and can be copied ----------
        # The button needs `navigator.clipboard`; we replace it to see WHAT arrives.
        # What gets copied must be the plain text — without the syntax-colour spans.
        # Measured on `.cw`: the box (background, border) sits there, `.code` is
        # transparent — only that way can the copy button sit on its own line in the block.
        lum = """(function(s){const m=getComputedStyle(document.querySelector(s)).backgroundColor
            .match(/\\d+/g).map(Number); return (m[0]*.299+m[1]*.587+m[2]*.114)/255;})('.cw')"""
        for theme, light in (("light", True), ("dark", False)):
            await p.js(f"localStorage.setItem('ts-theme','{theme}')")
            await p.go("/", wait=1.6)
            assert await p.js("document.querySelectorAll('.cw .copy').length") == 2, theme
            brightness = await p.js(lum)
            assert (brightness > 0.85 if light else brightness < 0.2), \
                f"code block in the {theme} theme: brightness {brightness:.2f}"
            # The button sits on its own line above the code — it does not overlap it.
            over = await p.js("""(function(){
                const b=document.querySelector('.cw .copy').getBoundingClientRect(),
                      c=document.querySelector('.cw .code').getBoundingClientRect();
                return b.bottom <= c.top + 1;})()""")
            assert over, f"copy button overlaps the code ({theme})"
        # The click — in the dark theme, no matter, it is about the clipboard.
        await p.js("window.__copied=null;"
                   "navigator.clipboard.writeText=t=>{window.__copied=t;return Promise.resolve();}")
        await p.js("document.querySelector('.cw .copy').click()")
        await asyncio.sleep(0.3)          # below the 1.6 s the checkmark stays
        got = await p.js("window.__copied")
        assert got and got.startswith("pip install "), f"copied: {got!r}"
        assert "<span" not in got, "the markup was copied along"
        assert await p.js("document.querySelector('.cw .copy').classList.contains('done')")
        # Second block: multi-line — proves that `white-space:pre` preserves the line breaks.
        await p.js("document.querySelectorAll('.cw .copy')[1].click()")
        await asyncio.sleep(0.2)
        code2 = await p.js("window.__copied")
        assert code2.count("\n") >= 4, f"line breaks lost: {code2!r}"
        assert code2.startswith("auth = TinySesam("), code2[:40]
        await p.js("localStorage.removeItem('ts-theme')")
        print("  code blocks: light in the light theme, dark in the dark one; copy button delivers plain text")

        # ---------- 6) The previews are locked and carry no demo notice ----------
        await p.go("/demo/preview/login")
        assert await p.js("getComputedStyle(document.documentElement).pointerEvents") == "none"
        assert await p.js("!document.querySelector('.demobar')"), "the notice belongs on the real page"
        print("  previews: read-only, without demo notice")

        # ---------- 7) Empty form → error message, no JSON ----------
        # From here on exactly one 400 is expected (the empty form) — everything else remains an error.
        p.failed.clear()
        await p.js("localStorage.removeItem('ts-theme')")
        await p.cmd("Network.clearBrowserCookies")
        await p.go("/auth/login")
        assert await p.js("!document.querySelector('form').checkValidity()"), "required is missing"
        await p.js("document.querySelectorAll('form [required]').forEach(e=>e.removeAttribute('required'));"
                   "document.querySelector('form').submit()")
        await asyncio.sleep(1.5)
        assert not await p.js("!!document.querySelector('pre')"), "422 JSON instead of a page"
        # Since 0.24.6 errors appear as a message BELOW the card (own box with an icon), no longer inside it.
        err = (await p.js("(document.querySelector('.notices .notice.error')||{textContent:''}).textContent")).strip()
        assert err, "no error message"
        assert await p.js("!document.querySelector('.card .notice') && !!document.querySelector('.notice.error svg')"), \
            "message inside the card or without an icon"
        print(f"  empty form: {err!r} instead of JSON")

        # ---------- 8) Login works — even when the browser fills in a password ----------
        autofill = await p.cmd("Page.addScriptToEvaluateOnNewDocument", source="""
            (function(){var n=0,iv=setInterval(function(){var f=document.querySelector('[name=password]');
              if(f){f.value='wrongOldPasswort';clearInterval(iv);} if(++n>40)clearInterval(iv);},5);})();""")
        await p.go("/auth/login", wait=2.0)
        assert await p.js("document.querySelector('[name=password]').value") == "", "autofill not discarded"
        await p.click(".demofill[data-u=demoadmin]")
        assert await p.js("document.querySelector('[name=username]').value") == "demoadmin"
        await p.js("document.querySelector('form').submit()")
        # Wait for the signed-in page, not for a fixed time: until 2026-11-22 a pause of 2 s, and under load (the pre-push
        # container next to a dozen suites) the response to the sign-in came later — the check read the still empty
        # page ("not signed in: ''"). `until` polls up to 20 s and names the address it ended on.
        await p.until("(document.querySelector('.dd.r summary')||{textContent:''}).textContent.trim()==='demoadmin'",
                      "not signed in after the demo sign-in")
        who = (await p.js("(document.querySelector('.dd.r summary')||{textContent:''}).textContent")).strip()
        assert who == "demoadmin", f"not signed in: {who!r}"
        await p.go("/app")
        assert "demoadmin" in await p.js("document.querySelector('h1').textContent")
        print("  login: autofill discarded, button fills, signed in, /app reachable")
        # The fake autofill runs on EVERY new document of this page until removed. Left in place, it reached the reauth
        # page of `h2_stepup_qr` much later: under load its first timer tick came after the test had typed the right
        # password and overwrote it ("field held 'wrongOldPasswort' at the click", B-14 "not reproduced").
        await p.cmd("Page.removeScriptToEvaluateOnNewDocument", identifier=autofill["identifier"])

        # ---------- 8b) Admin panel under strict CSP: the buttons work anyway ----------
        # R8-1: The panel only got the CSP once its inline handlers were gone. Whether the
        # delegated `data-on` buttons really work, only a browser with a real policy shows.
        await p.go("/auth/admin", wait=1.5)
        assert await p.js("document.querySelectorAll('table.ulist tbody tr').length") > 1, "user list empty"
        # 7f: the list is slim — no button bar per account; everything lives on the account's own page.
        assert await p.js("document.querySelectorAll('table.ulist tbody button').length") == 0, "buttons in the list"
        _st = showcase.auth.store
        _demo = _st.get_user_by_name("demo")["id"]
        await p.js(f"document.querySelector('table.ulist a[href=\"#user/{_demo}\"]').click();true")
        await p.until("!!document.querySelector('#view #kn')", "the account page shows no API keys")
        assert await p.js("location.hash") == f"#user/{_demo}", "the address does not name the account"
        # G13/G3: „Rename“ and „Make owner“ work in the browser. The owner button was never
        # wired up (missing in ACT, the click did nothing), and its label did not arrive.
        # The questions come in the panel's own dialog (T-35) — answered like a person would.
        await p.js(f"document.querySelector('[data-on=ren][data-a^=\"[{_demo},\"]').click();true")
        await p.answer(value="demo-probe")
        await until_py(lambda: _st.get_user(_demo)["username"] == "demo-probe",
                       f"rename without effect: {_st.get_user(_demo)['username']!r}")
        # The page reloads with the new name — only then does the button carry it (otherwise „demo“ = the old name).
        await p.until(f"[...document.querySelectorAll('[data-on=ren]')].some(b=>b.dataset.a==="
                      f"JSON.stringify([{_demo},'demo-probe']))", "the page did not reload after renaming")
        await p.js(f"document.querySelector('[data-on=ren][data-a^=\"[{_demo},\"]').click();true")
        await p.answer(value="demo")
        await until_py(lambda: _st.get_user(_demo)["username"] == "demo", "renaming back without effect")
        # Only an owner can grant the owner role (the panel shows the button to owners only) — the demo admin is not
        # one, so for this probe it is made one and afterwards reset to its previous state.
        _demoadmin = _st.get_user_by_name("demoadmin")["id"]
        _was_owner = bool(_st.get_user(_demoadmin)["is_owner"])
        _st.set_owner(_demoadmin, True)
        try:
            # The same address with its fragment would be a same-document navigation — reload for the owner view.
            await p.cmd("Page.reload")
            await asyncio.sleep(1.5)
            await p.until(f"!!document.querySelector('[data-on=own][data-a^=\"[{_demo},\"]')", "no owner button")
            _button = await p.js(f"document.querySelector('[data-on=own][data-a^=\"[{_demo},\"]').textContent.trim()")
            assert _button, "owner button without label"
            await p.js(f"document.querySelector('[data-on=own][data-a^=\"[{_demo},\"]').click();true")
            await p.answer()
            await until_py(lambda: _st.get_user(_demo)["is_owner"], "„Make owner“ without effect")
            await p.until(f"!!document.querySelector('[data-on=own][data-a^=\"[{_demo},false\"]')",
                          "the page did not reload after „Make owner“")
            await p.js(f"document.querySelector('[data-on=own][data-a^=\"[{_demo},\"]').click();true")
            await p.answer()
            await until_py(lambda: not _st.get_user(_demo)["is_owner"], "„Give up owner“ without effect")
        finally:
            _st.set_owner(_demoadmin, _was_owner)
        print("  admin panel: slim list, the account page by address, rename and owner button work (7f, G13, G3)")
        await p.click(".tab[data-on=go]:nth-child(2)")
        await asyncio.sleep(0.6)
        assert await p.js("document.querySelector('.tab.on').textContent") != \
            await p.js("document.querySelector('.tab').textContent"), "tab switch without effect"
        viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
        assert viol == "[]", f"CSP violation in the admin panel: {viol}"
        print("  admin panel under strict CSP: buttons and tabs work, no violation")

        # ---------- 9) Expired step-up freshness: the button sends the user to reauth ----------
        # R3-3 put factor management behind `require_mfa()`. Since then
        # /auth/totp/disable answers with 403 + `X-TinySesam-Reauth` once the step-up freshness
        # has expired — and the button on the account page failed **silently**: the page simply
        # reloaded, the factor was still there. The switch in the account JS is the only
        # UI change of this round; only in the browser is it measurable at all.
        before_fresh = showcase.auth.cfg.stepup_max_age_sec
        demoadmin_id = showcase.auth.store.get_user_by_name("demoadmin")["id"]
        # Set up a second factor so that the account page shows the „disable 2FA" button at all
        # — it is the path that R3-3 put behind the freshness check.
        showcase.auth.totp_begin(demoadmin_id)
        showcase.auth.store.confirm_totp(demoadmin_id)
        try:
            showcase.auth.cfg.stepup_max_age_sec = 1        # artificially age the freshness
            await p.go("/auth/account", wait=1.6)
            assert await p.js("!!document.querySelector('[data-act=deltotp]')"), \
                "no 2FA button on the account page — then the test measures nothing"
            await asyncio.sleep(1.5)                        # … now the confirmation is too old
            await p.js("document.querySelector('[data-act=deltotp]').click();true")
            await p.answer()                                # confirm the button's question
            await p.until("location.pathname.startsWith('/auth/reauth') && document.readyState==='complete'",
                          "the 403 fails silently, the page merely reloads")
            destination = await p.js("location.pathname + location.search")
            assert destination.startswith("/auth/reauth"), \
                f"stayed on {destination!r} — the 403 fails silently, the page merely reloads"
            assert "auth%2Faccount" in destination or "/auth/account" in destination, destination
            assert await p.js("!!document.querySelector('form')"), "reauth page without a form"
            assert showcase.auth.store.has_confirmed_totp(demoadmin_id), \
                "the second factor was removed without fresh confirmation"
        finally:
            showcase.auth.cfg.stepup_max_age_sec = before_fresh
        print("  account page: expired freshness → reauth page instead of a silent 403")

        # ---------- 10) Offer after a factor change: actually execute `offer()` (B1-7, A-5) ----------
        # Previously only a string test checked that `offer(` is in the HTML. Here we measure what
        # the user experiences: consent ends the other session — and with expired
        # freshness it is not lost but comes back as a prompt after the reauth.
        response = "new Response(JSON.stringify({ok:true,other_sessions:1}),{status:200})"
        other, _ = showcase.auth.start_session(demoadmin_id, "password")
        await p.go("/auth/account", wait=1.6)
        await p.js(f"offer({response}).then(()=>{{window.__offer_done=true}});1")
        await p.answer()
        await p.until("window.__offer_done===true", "offer() did not return")
        assert showcase.auth.store.get_session(other) is None, \
            "offer confirmed, yet the other session keeps running"
        # Freshness expired: detour via reauth, the consent travels along as ?revoke_others=1.
        other, _ = showcase.auth.start_session(demoadmin_id, "password")
        try:
            showcase.auth.cfg.stepup_max_age_sec = 1
            await asyncio.sleep(1.5)
            await p.js(f"offer({response});1")
            await p.answer()
            await p.until("location.pathname.startsWith('/auth/reauth') && document.readyState==='complete'",
                          "the consent would be lost")
            destination = await p.js("location.pathname + decodeURIComponent(location.search)")
            assert destination.startswith("/auth/reauth") and "/auth/account?revoke_others=1" in destination, \
                f"stayed on {destination!r} — the consent would be lost"
            assert showcase.auth.store.get_session(other) is not None, "ended without freshness"
        finally:
            showcase.auth.cfg.stepup_max_age_sec = before_fresh   # ≙ reauth passed
        await p.go("/auth/account?revoke_others=1", wait=0.2)
        await p.answer()                                    # asked once more after the reauth
        await until_py(lambda: showcase.auth.store.get_session(other) is None,
                       "not asked/ended after the reauth — the consent is lost")
        assert await p.js("location.search") == "", "?revoke_others stays in the address"
        print("  account page: offer ends the other sessions, also via the reauth detour")

        assert not p.console, f"console errors: {p.console[:2]}"
        # Exactly three failures are expected: the empty form (400) and the 403s with which
        # factor management and ending sessions reject the expired freshness (sections 9, 10).
        unexpected = [f for f in p.failed
                      if not (f[0] == 400 and f[1].endswith("/auth/login"))
                      and not (f[0] == 403 and f[1].endswith("/auth/totp/disable"))
                      and not (f[0] == 403 and f[1].endswith("/auth/sessions/revoke"))]
        assert not unexpected, f"broken requests: {unexpected[:3]}"

        await t33_alternatives(p)
        await h2_stepup_qr(p)
        await h4_activity(p)
        await own_dialogs(p)
        await c22_adapter(p)
        await top_bar(p)
        await delegate_panel(p)
        await accounts_panel(p)
        await role_catalog_page(p)
        await idp_import_panel(p)
        await provisioning_panel(p)
        await approvals_page(p)
        await app_frame(p)


async def t33_alternatives(p):
    """T-33 in a real browser: the polling script of the new device, the approval page and the
    admin's sign-in link — each under the strict nonce CSP, with real CSRF."""
    import re
    from fastapi.testclient import TestClient

    async def go(path, wait=1.4):
        await p.cmd("Page.navigate", url=T33 + path)
        await asyncio.sleep(wait)
        for _ in range(60):
            if await p.js("document.readyState") == "complete":
                break
            await asyncio.sleep(0.25)

    async def me():
        r = await p.cmd("Runtime.evaluate", awaitPromise=True, returnByValue=True, expression=(
            "fetch('/auth/me',{headers:{Accept:'application/json'}})"
            ".then(r=>r.ok?r.json():{}).then(j=>j.username||'')"))
        return r.get("result", {}).get("value")

    failed_before = len(p.failed)
    # The QR image needs the extra `[qr]`; the browser job installs the core only. Then the page
    # must show the short code (and the panel the link) without an image — measured either way.
    try:
        import qrcode  # noqa: F401
        has_qr = True
    except ImportError:
        has_qr = False
    boss = t33.store.get_user_by_name("boss")

    # 1) The browser is the NEW device: start, the script polls; the other device approves.
    await go("/auth/login")
    assert await p.js("!!document.querySelector('form.qrstart button')"), "no cross-device button"
    assert not await p.js("!!document.querySelector('a[href*=\"/auth/magic/request\"]')"), \
        "self-request is off — the link button must be gone"
    await p.click("form.qrstart button")
    await asyncio.sleep(0.6)
    code = await p.js("document.querySelector('#tsqr [name=code]').value")
    assert re.fullmatch(r"[A-Z0-9]{8}", code or ""), code
    assert await p.js("!!document.querySelector('img.qr')") == has_qr, \
        f"QR image {'missing although [qr] is installed' if has_qr else 'without the extra [qr]'}"
    if has_qr:
        # T-110: the QR is an SVG data address now — it must decode and draw, not only stand in the page.
        drawn = await p.js(QR_DRAWN.format(sel="img.qr"))
        assert drawn == "svg", f"QR image not drawn as SVG: {drawn}"
    shown = await p.js("document.querySelector('.qrcode').textContent")
    assert shown == f"{code[:4]}-{code[4:]}", shown
    assert await p.js("document.body.innerText.indexOf(document.querySelector('#tsqr [name=secret]').value)") == -1, \
        "the device secret must never be visible"
    # T-44: the number on this screen is what the other device has to type.
    match = await p.js("(document.getElementById('qrmatch')||{}).textContent||''")
    assert re.fullmatch(r"\d\d", match or ""), f"no number shown on the new device: {match!r}"
    assert t33._qr_approve(code, boss, match) == "ok", "approval (other device) failed"
    for _ in range(30):                      # the script polls every 2 s and then submits by itself
        await asyncio.sleep(0.5)
        if await p.js("location.pathname") != "/auth/qr/start":
            break
    await asyncio.sleep(0.8)
    assert await me() == "boss", f"new device not signed in: {await me()!r} at {await p.js('location.href')!r}"
    viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
    assert viol == "[]", f"CSP violation on the cross-device page: {viol}"
    print(f"  cross-device: {'QR' if has_qr else 'short-code'} page, the poll script signs the new device in by "
          "itself, strict CSP")

    # 2) The browser is the APPROVING device: a second device opens a request, the page names it.
    other = TestClient(_t33_app)
    page = other.get("/auth/login").text
    tok = re.search(r"name=_csrf value='([^']+)'", page).group(1)
    r = other.post("/auth/qr/start", data={"_csrf": tok, "next": "/"}, headers={"User-Agent": "T33-Probe/2.0"})
    code2 = re.search(r"name=code value='([A-Z0-9]{8})'", r.text).group(1)
    await go(f"/auth/qr/approve?code={code2}")
    assert "T33-Probe/2.0" in await p.js("document.querySelector('table.qrinfo').innerText"), \
        "the approval page must name the asking device"
    match2 = re.search(r"id=qrmatch>(\d\d)<", r.text).group(1)
    await p.js(f"document.getElementById('qrmatchin').value={match2!r};true")
    await p.click("form[action$='/auth/qr/approve'] button")
    assert t33._qr_peek(code2)["user_id"] == boss["id"], "approve button without effect"
    viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
    assert viol == "[]", f"CSP violation on the approval page: {viol}"
    print("  cross-device: the approval page names the device, the button approves (CSRF, CSP)")

    # 3) Admin panel: the sign-in link button shows link and QR code once.
    carol = t33.store.get_user_by_name("carol")["id"]
    await go(f"/auth/admin#user/{carol}", wait=1.5)
    await p.until(f"!!document.querySelector('[data-on=link][data-a^=\"[{carol},\"]')", "no sign-in link button")
    await p.js(f"document.querySelector('[data-on=link][data-a^=\"[{carol},\"]').click();true")
    await p.answer(value="30")
    await p.until(f"!!document.getElementById('lk{carol}')", "no link shown")
    url = await p.js(f"(document.getElementById('lk{carol}')||{{}}).value||''")
    assert url.startswith(T33 + "/auth/magic/"), f"no link shown: {url!r}"
    assert await p.js("!!document.querySelector('#view img.qr')") == has_qr, \
        f"panel QR image {'missing although [qr] is installed' if has_qr else 'without the extra [qr]'}"
    if has_qr:
        drawn = await p.js(QR_DRAWN.format(sel="#view img.qr"))
        assert drawn == "svg", f"panel QR image not drawn as SVG: {drawn}"
    assert t33.store.open_token(carol, "login"), "no open sign-in token for the account"
    viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
    assert viol == "[]", f"CSP violation in the admin panel: {viol}"
    assert not p.console, f"console errors: {p.console[:2]}"
    assert p.failed[failed_before:] == [], f"broken requests: {p.failed[failed_before:][:3]}"
    print(f"  admin panel: sign-in link button shows the link{' + QR code' if has_qr else ''} once (strict CSP)")

    await account_setup(p, go)


async def h2_stepup_qr(p):
    """H2 in a real browser on the T-33 app (strict CSP, real CSRF): a stale session that wants new access
    (B-12) goes through the reauth page and comes back to where it was — the account page's API key, and the
    approval page with its code; the approval wants the number from the other screen (T-44).
    `TINYSESAM_SCREENSHOTS=<dir>` keeps screenshots at 390 and 1280 px."""
    import base64
    import re
    from fastapi.testclient import TestClient

    failed_before = len(p.failed)
    shots = os.environ.get("TINYSESAM_SCREENSHOTS", "")

    async def go(path):
        await p.cmd("Page.navigate", url=T33 + path)
        await asyncio.sleep(0.4)
        await p.until("document.readyState==='complete'", f"{path} did not load")

    async def shot(name):
        if not shots:
            return
        os.makedirs(shots, exist_ok=True)
        data = (await p.cmd("Page.captureScreenshot", format="png", captureBeyondViewport=True))["data"]
        with open(os.path.join(shots, name), "wb") as fh:
            fh.write(base64.b64decode(data))

    async def both_widths(name, check=""):
        for width in (390, 1280):
            await p.cmd("Emulation.setDeviceMetricsOverride", width=width, height=900, deviceScaleFactor=1,
                        mobile=width < 500)
            await p.cmd("Page.reload")
            await p.until("document.readyState==='complete'" + (f" && {check}" if check else ""), f"{name}: no reload")
            over = await p.js("document.documentElement.scrollWidth - window.innerWidth")
            assert over <= 0, f"{name} scrolls sideways at {width}px ({over}px)"
            await shot(f"{name}-{width}.png")
        await p.cmd("Emulation.clearDeviceMetricsOverride")

    uid = t33.create_user("hanna", password="hanna-pw-12345")
    token, _ = t33.start_session(uid, "password")
    await p.cmd("Network.setCookie", name=t33.session_cookie_name, value=token, url=T33)

    def age():
        old = int(time.time()) - 100000
        t33.store._exec("UPDATE session SET mfa_at=?, created_at=? WHERE user_id=?", (old, old, uid))

    async def reauth(back):
        await p.until("location.pathname==='/auth/reauth' && document.readyState==='complete' && "
                      "!!document.querySelector(\"form[action$='/auth/reauth'] [name=password]\")",
                      "no detour over the reauth page")
        field = "document.querySelector(\"form[action$='/auth/reauth'] [name=password]\")"
        await p.js(f"{field}.value='hanna-pw-12345';true")
        # Seen once under full-suite load (2026-11-21): the server logged a wrong password here. Say what the
        # field held at the click and what the page answered, so the next occurrence names its cause.
        held = await p.js(f"{field}.value")
        await p.click("form[action$='/auth/reauth'] button")
        try:
            await p.until(f"location.pathname==={json.dumps(back)} && document.readyState==='complete'",
                          f"the reauth page did not lead back to {back}")
        except AssertionError as e:
            shown = await p.js("(document.querySelector('main')||document.body).innerText.slice(0,300)")
            raise AssertionError(f"{e} — field held {held!r} at the click; the page says: {shown!r}") from None

    # 1) B-12 on the account page: „create API key“ with a stale session → reauth → back → the key dialog.
    age()
    await go("/auth/account")
    await p.js("document.getElementById('key_name').value='h2';true")
    await p.click("[data-act=mkkey]")
    await p.until("location.pathname==='/auth/reauth'", "a stale session did not go to the reauth page")
    assert not t33.list_api_keys(uid), "a stale session created an API key"
    await both_widths("h2-reauth", "!!document.querySelector('[name=password]')")
    await reauth("/auth/account")
    await p.js("document.getElementById('key_name').value='h2';true")
    await p.click("[data-act=mkkey]")
    await p.until("!!document.querySelector('dialog.tsdlg[open] textarea')", "no API key dialog after the reauth")
    assert len(t33.list_api_keys(uid)) == 1
    await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-ok').click();true")
    await p.until("!document.querySelector('dialog.tsdlg')", "the key dialog did not close")
    print("  B-12: API key from a stale session → reauth page → back to the account page → key dialog")

    # 2) T-44 + B-12 on the approval page: stale → reauth → back WITH the code → the number decides.
    other = TestClient(_t33_app)
    tok = re.search(r"name=_csrf value='([^']+)'", other.get("/auth/login").text).group(1)
    r = other.post("/auth/qr/start", data={"_csrf": tok, "next": "/"}, headers={"User-Agent": "H2-Probe/1.0"})
    code = re.search(r"name=code value='([A-Z0-9]{8})'", r.text).group(1)
    match = re.search(r"id=qrmatch>(\d\d)<", r.text).group(1)
    age()
    await go(f"/auth/qr/approve?code={code}")
    await reauth("/auth/qr/approve")
    assert await p.js("location.search") == f"?code={code}", await p.js("location.href")
    assert "H2-Probe/1.0" in await p.js("document.querySelector('table.qrinfo').innerText")
    assert await p.js("!!document.getElementById('qrwarn') && document.activeElement.id==='qrmatchin'"), \
        "warning or focus on the number field missing"
    await both_widths("h2-qr-approve", "!!document.getElementById('qrmatchin')")
    # The browser's own check: an empty field does not even send the form.
    await p.click("#qrapprove button")
    assert await p.js("location.pathname") == "/auth/qr/approve" and t33._qr_peek(code)["user_id"] is None
    await p.js(f"document.getElementById('qrmatchin').value={match!r};true")
    await p.click("#qrapprove button")
    await p.until("document.readyState==='complete' && !document.getElementById('qrmatchin')", "no answer page")
    assert t33._qr_peek(code)["user_id"] == uid, "the right number did not approve"
    viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
    assert viol == "[]", f"CSP violation: {viol}"
    print("  T-44: approval page after the reauth keeps the code, warns, wants the number — the right one approves")

    # 3) The new device's page with its number (guest).
    await p.cmd("Network.deleteCookies", name=t33.session_cookie_name, url=T33)
    await go("/auth/login")
    await p.click("form.qrstart button")
    await p.until("!!document.getElementById('qrmatch')", "no number on the new device")
    for width in (390, 1280):
        await p.cmd("Emulation.setDeviceMetricsOverride", width=width, height=900, deviceScaleFactor=1,
                    mobile=width < 500)
        over = await p.js("document.documentElement.scrollWidth - window.innerWidth")
        assert over <= 0, f"QR page scrolls sideways at {width}px ({over}px)"
        await shot(f"h2-qr-new-device-{width}.png")
    await p.cmd("Emulation.clearDeviceMetricsOverride")
    assert not p.console, f"console errors: {p.console[:2]}"
    # The one expected failure: the stale POST /auth/apikeys (403 + X-TinySesam-Reauth) that led to the reauth page.
    unexpected = [f for f in p.failed[failed_before:] if not (f[0] == 403 and f[1].endswith("/auth/apikeys"))]
    assert not unexpected, f"broken requests: {unexpected[:3]}"
    del p.failed[failed_before:]
    print("  T-44: the new device shows its number (390/1280 px, no sideways scroll)")


async def h4_activity(p):
    """H4 (T-63) in a real browser on the T-33 app (strict CSP): a sign-in after three failed attempts stands on the
    account page under "Recent activity" — at 390 and 1280 px, without sideways scrolling or console errors."""
    import re
    from fastapi.testclient import TestClient

    t33.create_user("henrik", password="henrik-pw-12345")
    c = TestClient(_t33_app)

    def sign_in(password):
        tok = re.search(r"name=_csrf value='([^']+)'", c.get("/auth/login").text).group(1)
        return c.post("/auth/login", data={"_csrf": tok, "username": "henrik", "password": password},
                      follow_redirects=False)

    for i in range(3):          # three DIFFERENT wrong passwords — a repeated one counts once
        assert sign_in(f"wrong-{i}-password").status_code == 401
    assert sign_in("henrik-pw-12345").status_code == 303
    await p.cmd("Network.setCookie", name=t33.session_cookie_name, value=c.cookies.get(t33.session_cookie_name),
                url=T33)
    await p.cmd("Page.navigate", url=T33 + "/auth/account")
    await p.until("document.readyState==='complete' && !!document.getElementById('eventlist')", "no account page")
    lines = await p.js("document.getElementById('eventlist').innerText")
    assert "login_after_failures" in lines and "login_fail" in lines, lines[:400]
    for width in (390, 1280):
        await p.cmd("Emulation.setDeviceMetricsOverride", width=width, height=900, deviceScaleFactor=1,
                    mobile=width < 500)
        over = await p.js("document.documentElement.scrollWidth - window.innerWidth")
        assert over <= 0, f"account page scrolls sideways at {width}px ({over}px)"
    await p.cmd("Emulation.clearDeviceMetricsOverride")
    viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
    assert viol == "[]", f"CSP violation: {viol}"
    assert not p.console, f"console errors: {p.console[:2]}"
    await p.cmd("Network.deleteCookies", name=t33.session_cookie_name, url=T33)
    print("  T-63: sign-in after three failed attempts → 'login_after_failures' under Recent activity")


async def account_setup(p, go):
    """B-8/B-9/B-10 in a real browser on the T-33 app: the TOTP setup shows the recovery codes and
    then leads on, the remainder line on the account page sits below the buttons and follows
    „generate“, and an account without a password sets its first one."""
    import pyotp

    failed_before = len(p.failed)

    async def as_user(uid):
        token, _ = t33.start_session(uid, "magic")
        await p.cmd("Network.setCookie", name=t33.session_cookie_name, value=token, url=T33)

    # 1) Voluntary setup from the account page: codes shown once, „written down“ leads back (B-8, B-9a).
    nora = t33.create_user("nora", password="nora-pw-123456")
    await as_user(nora)
    await go("/auth/account")
    await p.click("a.btnlink[href$='/auth/totp/setup']")
    await p.click("form[action$='/auth/totp/setup/start'] button")
    # The page after the POST may still be loading on a cold runner — the submit handler must be there
    # before the click, otherwise the browser sends the form natively and nothing is measured.
    for _ in range(60):
        if await p.js("document.readyState==='complete' && !!document.getElementById('tstotp')"):
            break
        await asyncio.sleep(0.25)
    secret = await p.js("document.querySelector('.mono').textContent")
    await p.js(f"document.querySelector('#tstotp [name=code]').value={pyotp.TOTP(secret).now()!r};"
               "document.querySelector('#tstotp button').click()")
    for _ in range(60):                                  # fetch + offer(): wait for the box, at most 15 s
        await asyncio.sleep(0.25)
        if await p.js("!!document.getElementById('rcbox') && !document.getElementById('rcbox').hidden"):
            break
    assert await p.js("location.pathname") == "/auth/totp/setup/start", \
        f"left the page before the recovery codes could be noted: {await p.js('location.href')!r}"
    assert await p.js("!document.getElementById('rcbox').hidden && document.getElementById('tstotp').hidden"), \
        (f"codes not shown: msg={await p.js('document.getElementById(`msg`).textContent')!r} "
         f"totp={t33.store.has_confirmed_totp(nora)} codes={t33.recovery_codes_remaining(nora)} "
         f"failed={p.failed[failed_before:][:3]} console={p.console[:2]}")
    shown = (await p.js("document.getElementById('rccodes').textContent")).split("\n")
    assert len(shown) == t33.cfg.recovery_code_count == t33.recovery_codes_remaining(nora), shown
    await p.click("#rcdone")
    assert await p.js("location.pathname") == "/auth/account", \
        f"B-8: stayed on {await p.js('location.pathname')!r} after the setup"
    print(f"  TOTP setup: {len(shown)} recovery codes shown once, „written down“ leads to the account page")

    # 2) The remainder line: own block below the buttons, one line wide, follows „generate“ (B-9b).
    t33.store.delete_recovery_codes(nora)
    geometry = """JSON.stringify((()=>{const b=document.getElementById('rc_left'),r=b.getBoundingClientRect(),
        k=[...document.querySelectorAll('.sec button')].filter(x=>x.closest('.sec')===b.closest('.sec'))
          .map(x=>x.getBoundingClientRect());
        return {text:b.textContent.trim(),top:r.top,h:r.height,
                lh:parseFloat(getComputedStyle(b).lineHeight)||(parseFloat(getComputedStyle(b).fontSize)*1.4),
                pad:parseFloat(getComputedStyle(b).paddingTop)+parseFloat(getComputedStyle(b).paddingBottom),
                below:Math.max(...k.map(x=>x.bottom))}})())"""
    for width in (1280, 390):
        await p.cmd("Emulation.setDeviceMetricsOverride", width=width, height=900, deviceScaleFactor=1,
                    mobile=width < 500)
        await go("/auth/account")
        g = json.loads(await p.js(geometry))
        assert g["text"] == t33.t("acc.recovery_none"), g
        assert g["top"] >= g["below"], f"B-9b at {width}px: the line overlaps the button row {g}"
        assert g["h"] - g["pad"] < 2 * g["lh"], f"B-9b at {width}px: the line wraps {g}"
    await p.cmd("Emulation.clearDeviceMetricsOverride")
    await go("/auth/account")
    await p.js("document.querySelector('[data-act=recovery]').click();true")
    await p.answer()                                         # „generate new codes?“
    # The codes come once, in the secret dialog (T-35); the line below the buttons is updated before.
    await p.until("!!document.querySelector('dialog.tsdlg[open] textarea')", "no recovery codes dialog")
    codes = (await p.js("document.querySelector('dialog.tsdlg[open] textarea').value")).split("\n")
    assert len(codes) == t33.cfg.recovery_code_count == t33.recovery_codes_remaining(nora), codes
    left = await p.js("document.getElementById('rc_left').textContent")
    assert left == t33.t("acc.recovery_left", n=t33.cfg.recovery_code_count), \
        f"B-9b: the line still says {left!r} after „generate“"
    await p.answer()                                         # „Done“ closes the dialog
    print("  account page: recovery line below the buttons on one line (1280/390 px), updated after „generate“")

    # 3) An account without a password sets its first one (B-10).
    olga = t33.create_user("olga")
    await as_user(olga)
    await go("/auth/account")
    assert await p.js("!!document.querySelector('[data-act=setpw]') && !document.getElementById('pw_cur')"), \
        "B-10: no „set password“ form without the current-password field"
    await p.js("document.getElementById('pw_new').value='olga-first-2468';true")
    await p.click("[data-act=setpw]")
    await asyncio.sleep(1.0)
    assert t33.store.get_password_hash(olga), \
        f"B-10: password not set: {await p.js('document.getElementById(`pw_msg`)?.textContent')!r}"
    assert await p.js("!!document.getElementById('pw_cur')"), "after setting, the regular change form is missing"
    viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
    assert viol == "[]", f"CSP violation on the account page: {viol}"
    assert not p.console, f"console errors: {p.console[:2]}"
    assert p.failed[failed_before:] == [], f"broken requests: {p.failed[failed_before:][:3]}"
    print("  account page: an account without a password sets its first one (no current-password field)")

    await link_setup_pass(p)


async def link_setup_pass(p):
    """T-34 in a real browser: the admin creates an account and hands out a link; the link leads into
    the setup pass (password, then TOTP with recovery codes), and only then is the sign-in full —
    strict CSP, real CSRF, waits on events, not on fixed pauses."""
    import pyotp

    failed_before = len(p.failed)

    async def go(path):
        await p.cmd("Page.navigate", url=T34 + path)
        await until("document.readyState==='complete'", f"page {path} did not load")

    async def until(expr, why, tries=80):
        for _ in range(tries):
            try:
                if await p.js(expr):
                    return
            except AssertionError:
                pass                                  # navigation in flight — the context is gone briefly
            await asyncio.sleep(0.25)
        raise AssertionError(f"{why} (at {await p.js('location.href')!r})")

    async def me():
        r = await p.cmd("Runtime.evaluate", awaitPromise=True, returnByValue=True, expression=(
            "fetch('/auth/me',{headers:{Accept:'application/json'}})"
            ".then(r=>r.ok?r.json():{}).then(j=>j.username||'')"))
        return r.get("result", {}).get("value")

    tess = t34.create_user("tess", email="tess@example.com")
    url = t34.create_signin_link(tess, next="/")["url"]
    await go(url[len(T34):])
    await p.js("document.querySelector('form button').click()")
    await until("location.pathname==='/auth/setup' && document.readyState==='complete'",
                "the link did not lead into the setup pass")
    assert await me() == "", "the link alone signed in fully"
    assert await p.js("!!document.getElementById('ob_password') && !document.getElementById('ob_totp')"), \
        "first step: the password, nothing else"

    # A typo in the repetition is caught on the page, nothing is sent.
    await p.js("document.getElementById('ob_pw1').value='tess-first-2468';"
               "document.getElementById('ob_pw2').value='tess-first-2469';"
               "document.querySelector('#ob_password button').click();true")
    await until("!document.getElementById('obmsg').hidden", "no message for two different passwords")
    assert not t34.store.get_password_hash(tess)
    await p.js("document.getElementById('ob_pw2').value='tess-first-2468';"
               "document.querySelector('#ob_password button').click();true")
    await until("!!document.getElementById('ob_totp') && document.readyState==='complete'",
                "after the password the page must offer the TOTP step")
    assert t34.store.get_password_hash(tess) and await me() == "", "half way, the session must stay half"

    await p.js("document.querySelector('#ob_totp a').click();true")
    await until("!!document.querySelector(\"form[action$='/auth/totp/setup/start'] button\")", "no TOTP start page")
    await p.js("document.querySelector(\"form[action$='/auth/totp/setup/start'] button\").click();true")
    await until("document.readyState==='complete' && !!document.getElementById('tstotp')", "no TOTP form")
    secret = await p.js("document.querySelector('.mono').textContent")
    await p.js(f"document.querySelector('#tstotp [name=code]').value={pyotp.TOTP(secret).now()!r};"
               "document.querySelector('#tstotp button').click();true")
    await until("!!document.getElementById('rcbox') && !document.getElementById('rcbox').hidden",
                "no recovery codes after the TOTP step")
    await p.js("document.getElementById('rcdone').click();true")
    await until("location.pathname==='/' && document.readyState==='complete'", "did not land on the target")
    assert await me() == "tess", f"not fully signed in after the pass: {await me()!r}"
    viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
    assert viol == "[]", f"CSP violation in the setup pass: {viol}"
    assert not p.console, f"console errors: {p.console[:2]}"
    # The two probes of /auth/me while the session is half answer 401 — that is the point of them.
    broken = [f for f in p.failed[failed_before:] if not (f[0] == 401 and f[1].endswith("/auth/me"))]
    assert broken == [], f"broken requests: {broken[:3]}"
    print("  setup pass: link → password (typo caught) → TOTP + recovery codes → fully signed in (strict CSP)")

    await link_setup_without_codes(p, go, until, me)
    await oauth_consent(p)
    await oauth_pairing(p)
    await app_passwords_page(p)
    await services_page(p)


async def link_setup_without_codes(p, go, until, me):
    """T-94 in a real browser, at 390 px in the light and the dark theme: `recovery_codes_enabled=False` and a
    `totp_app_hint` — the hint stands above the QR code, the TOTP step leads straight to the target without a code
    page, strict CSP, no sideways scroll. `TINYSESAM_SCREENSHOTS=<dir>` keeps the screenshots."""
    import base64
    import pyotp

    failed_before = len(p.failed)
    shots = os.environ.get("TINYSESAM_SCREENSHOTS", "")
    t34.cfg.recovery_codes_enabled = False
    t34.cfg.totp_app_hint = {"en": "Install <Example Authenticator> from your app store first.",
                             "de": "Example Authenticator (de)."}
    try:
        await p.cmd("Emulation.setDeviceMetricsOverride", width=390, height=844, deviceScaleFactor=1, mobile=True)
        backgrounds: set = set()
        for theme in ("light", "dark"):
            await p.cmd("Network.clearBrowserCookies")        # tess of the pass before is still signed in
            uid = t34.create_user(f"uma-{theme}", email=f"uma-{theme}@example.com")
            url = t34.create_signin_link(uid, next="/")["url"]
            await p.cmd("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": theme}])
            await go(url[len(T34):])
            await p.js("document.querySelector('form button').click()")
            await until("location.pathname==='/auth/setup' && document.readyState==='complete'",
                        "the link did not lead into the setup pass")
            await p.js("document.getElementById('ob_pw1').value='uma-first-24680';"
                       "document.getElementById('ob_pw2').value='uma-first-24680';"
                       "document.querySelector('#ob_password button').click();true")
            await until("!!document.getElementById('ob_totp') && document.readyState==='complete'",
                        "after the password the page must offer the TOTP step")
            await p.js("document.querySelector('#ob_totp a').click();true")
            await until("!!document.getElementById('totp_app_hint')", "no app hint on the TOTP start page")
            await p.js("document.querySelector(\"form[action$='/auth/totp/setup/start'] button\").click();true")
            await until("document.readyState==='complete' && !!document.getElementById('tstotp')", "no TOTP form")
            assert await p.js("document.documentElement.classList.contains('dark')") == (theme == "dark"), theme
            backgrounds.add(await p.js("getComputedStyle(document.body).backgroundColor"))
            hint = await p.js("document.getElementById('totp_app_hint').textContent")
            assert hint == "Install <Example Authenticator> from your app store first.", hint
            assert await p.js("(()=>{const h=document.getElementById('totp_app_hint'),q=document.querySelector("
                              "'img.qr')||document.querySelector('.mono');return !!q&&h.getBoundingClientRect().bottom"
                              "<=q.getBoundingClientRect().top})()"), "the hint must stand above the QR code"
            assert await p.js("(()=>{const s=getComputedStyle(document.getElementById('totp_app_hint'));"
                              "return s.display!=='none'&&s.visibility!=='hidden'&&s.color!==s.backgroundColor})()")
            over = await p.js("document.documentElement.scrollWidth - window.innerWidth")
            assert over <= 0, f"the TOTP page scrolls sideways at 390 px ({over}px, {theme})"
            if shots:
                os.makedirs(shots, exist_ok=True)
                data = (await p.cmd("Page.captureScreenshot", format="png", captureBeyondViewport=True))["data"]
                with open(os.path.join(shots, f"t94-totp-hint-{theme}-390.png"), "wb") as fh:
                    fh.write(base64.b64decode(data))
            secret = await p.js("document.querySelector('.mono').textContent")
            await p.js(f"document.querySelector('#tstotp [name=code]').value={pyotp.TOTP(secret).now()!r};"
                       "document.querySelector('#tstotp button').click();true")
            await until("location.pathname==='/' && document.readyState==='complete'",
                        "without recovery codes the TOTP step must lead straight to the target")
            assert await me() == f"uma-{theme}", f"not fully signed in: {await me()!r}"
            assert t34.recovery_codes_remaining(uid) == 0
            viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
            assert viol == "[]", f"CSP violation ({theme}): {viol}"
        assert len(backgrounds) == 2, f"light and dark look the same: {backgrounds}"
        assert not p.console, f"console errors: {p.console[:2]}"
        broken = [f for f in p.failed[failed_before:] if not (f[0] == 401 and f[1].endswith("/auth/me"))]
        assert broken == [], f"broken requests: {broken[:3]}"
    finally:
        t34.cfg.recovery_codes_enabled = True
        t34.cfg.totp_app_hint = {}
        await p.cmd("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": "light"}])
        await p.cmd("Emulation.clearDeviceMetricsOverride")
    print("  T-94: no recovery codes + app hint above the QR → straight to the target (390 px, light/dark, strict CSP)")


async def oauth_consent(p):
    """T-36 in a real browser: the consent page (strict CSP with frame-ancestors 'none'; the form leads to the
    program's loopback address, which Chrome checks against form-action after the POST) and the device list on
    the account page, at 390 and 1280 px. `TINYSESAM_SCREENSHOTS=<dir>` keeps the screenshots."""
    import base64
    import hashlib
    import secrets as _s
    from urllib.parse import urlencode, urlsplit, parse_qs

    failed_before = len(p.failed)
    shots = os.environ.get("TINYSESAM_SCREENSHOTS", "")

    async def go(url):
        await p.cmd("Page.navigate", url=url)
        for _ in range(80):
            if await p.js("document.readyState") == "complete":
                break
            await asyncio.sleep(0.15)
        await asyncio.sleep(0.3)

    async def shot(name):
        if not shots:
            return
        os.makedirs(shots, exist_ok=True)
        data = (await p.cmd("Page.captureScreenshot", format="png", captureBeyondViewport=True))["data"]
        with open(os.path.join(shots, name), "wb") as fh:
            fh.write(base64.b64decode(data))

    req = urllib.request.Request(f"{T36}/auth/oauth/register", method="POST",
                                 headers={"Content-Type": "application/json"},
                                 data=json.dumps({"client_name": "Claude Code", "redirect_uris": [T36_CB],
                                                  "token_endpoint_auth_method": "none"}).encode())
    cid = json.load(urllib.request.urlopen(req))["client_id"]
    uid = t36.create_user("paula", password="paula-pw-1234")
    tok, _ = t36.start_session(uid, "password")
    await p.cmd("Network.setCookie", name=t36.session_cookie_name, value=tok, url=T36 + "/")
    verifier = _s.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    q = urlencode({"response_type": "code", "client_id": cid, "redirect_uri": T36_CB, "code_challenge": challenge,
                   "code_challenge_method": "S256", "state": "st", "scope": "mcp offline_access",
                   "resource": "http://127.0.0.1:9/mcp"})
    for width in (390, 1280):
        await p.cmd("Emulation.setDeviceMetricsOverride", width=width, height=900, deviceScaleFactor=1,
                    mobile=width < 500)
        await go(f"{T36}/auth/oauth/authorize?{q}")
        assert await p.js("location.pathname") == "/auth/oauth/consent", await p.js("location.href")
        assert (await p.js("document.getElementById('oaclient').textContent")).startswith("Claude Code")
        assert "127.0.0.1" in await p.js("document.getElementById('oarhost').textContent")
        over = await p.js("document.documentElement.scrollWidth - window.innerWidth")
        assert over <= 0, f"consent page scrolls sideways at {width}px ({over}px)"
        await shot(f"consent-{width}.png")
    assert await p.js("window.top === window.self")
    await p.click("#oaallow")
    for _ in range(40):
        if _t36_cb_seen:
            break
        await asyncio.sleep(0.2)
    assert _t36_cb_seen, f"the browser did not reach the program's callback: {await p.js('location.href')}"
    cbq = parse_qs(urlsplit(_t36_cb_seen[-1]).query)
    assert cbq["state"] == ["st"] and cbq["iss"] == [T36] and cbq["code"][0].startswith("tsac_"), cbq
    tok_req = urllib.request.Request(f"{T36}/auth/oauth/token", method="POST",
                                     data=urlencode({"grant_type": "authorization_code", "code": cbq["code"][0],
                                                     "redirect_uri": T36_CB, "code_verifier": verifier,
                                                     "client_id": cid}).encode(),
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert json.load(urllib.request.urlopen(tok_req))["access_token"].startswith("tsat_")
    print("  OAuth consent: client, redirect host, strict CSP; allow leads to the loopback callback (form-action)")

    for width in (390, 1280):
        await p.cmd("Emulation.setDeviceMetricsOverride", width=width, height=900, deviceScaleFactor=1,
                    mobile=width < 500)
        await go(f"{T36}/auth/account")
        assert await p.js("document.querySelectorAll('#devlist form.devrevoke').length") == 1
        over = await p.js("document.documentElement.scrollWidth - window.innerWidth")
        assert over <= 0, f"account page scrolls sideways at {width}px ({over}px)"
        await p.js("document.getElementById('devlist').scrollIntoView();true")
        await shot(f"devices-{width}.png")
    await p.cmd("Emulation.clearDeviceMetricsOverride")
    await p.click("#devlist form.devrevoke button")
    await go(f"{T36}/auth/account")
    assert await p.js("document.querySelectorAll('#devlist form.devrevoke').length") == 0
    assert t36._oauth.devices(uid) == []
    viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
    assert viol == "[]", f"CSP violation: {viol}"
    assert not p.console, f"console errors: {p.console[:2]}"
    assert p.failed[failed_before:] == [], f"broken requests: {p.failed[failed_before:][:3]}"
    print("  OAuth devices: listed on the account page (390/1280 px), „Disconnect“ ends it at once")


async def oauth_pairing(p):
    """T-95 (ADR-14) in a real browser on the T-36 app, at 390 px: the account page creates a pairing code (own dialog,
    once), the setup script's redemption over real HTTP, then the browser opens the authorization itself and lands at
    the program's callback without a page (`Sec-Fetch-Site: none` of a browser navigation). The next authorization shows
    the consent page for laypeople — light and dark, a large "Allow", details folded, no sideways scroll, strict CSP.
    `TINYSESAM_SCREENSHOTS=<dir>` keeps the screenshots."""
    import base64
    import hashlib
    import re
    import secrets as _s
    from urllib.parse import parse_qs, urlencode, urlsplit

    failed_before = len(p.failed)
    shots = os.environ.get("TINYSESAM_SCREENSHOTS", "")

    async def shot(name):
        if not shots:
            return
        os.makedirs(shots, exist_ok=True)
        data = (await p.cmd("Page.captureScreenshot", format="png", captureBeyondViewport=True))["data"]
        with open(os.path.join(shots, name), "wb") as fh:
            fh.write(base64.b64decode(data))

    def authorize_url(cid):
        verifier = _s.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        q = urlencode({"response_type": "code", "client_id": cid, "redirect_uri": T36_CB, "code_challenge": challenge,
                       "code_challenge_method": "S256", "state": "pc", "scope": "mcp offline_access",
                       "resource": "http://127.0.0.1:9/mcp", "prompt": "consent"})
        return f"{T36}/auth/oauth/authorize?{q}", verifier

    uid = t36.create_user("pia", password="pia-pw-1234567")
    tok, _ = t36.start_session(uid, "password")
    await p.cmd("Network.setCookie", name=t36.session_cookie_name, value=tok, url=T36 + "/")
    await p.cmd("Emulation.setDeviceMetricsOverride", width=390, height=844, deviceScaleFactor=1, mobile=True)
    try:
        await p.cmd("Page.navigate", url=f"{T36}/auth/account")
        await p.until("document.readyState==='complete' && !!document.getElementById('pcsec')", "no pairing section")
        assert await p.js("document.documentElement.scrollWidth - window.innerWidth") <= 0
        await p.click("[data-act=mkpc]")
        await p.until("!!document.querySelector('dialog.tsdlg[open] textarea')", "no dialog with the pairing code")
        code = await p.js("document.querySelector('dialog.tsdlg[open] textarea').value")
        assert re.fullmatch(r"([A-HJ-NP-Z2-9]{4}-){3}[A-HJ-NP-Z2-9]{4}", code), code
        assert "15" in await p.js("document.querySelector('dialog.tsdlg[open]').innerText")
        await shot("t95-pairing-code-390.png")
        await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-ok').click();true")
        await p.until("!document.querySelector('dialog.tsdlg')", "the dialog did not close")
        # The setup script: redeem over real HTTP, without a session.
        req = urllib.request.Request(f"{T36}/auth/oauth/pairing/redeem", method="POST",
                                     headers={"Content-Type": "application/json"},
                                     data=json.dumps({"code": code}).encode())
        assert json.load(urllib.request.urlopen(req))["armed"] is True
        reg = urllib.request.Request(f"{T36}/auth/oauth/register", method="POST",
                                     headers={"Content-Type": "application/json"},
                                     data=json.dumps({"client_name": "Claude Code", "redirect_uris": [T36_CB],
                                                      "token_endpoint_auth_method": "none"}).encode())
        cid = json.load(urllib.request.urlopen(reg))["client_id"]
        # `claude mcp login`: the browser opens the authorization itself — straight to the program, no page.
        _t36_cb_seen.clear()
        url, verifier = authorize_url(cid)
        await p.cmd("Page.navigate", url=url)
        for _ in range(40):
            if _t36_cb_seen:
                break
            await asyncio.sleep(0.2)
        assert _t36_cb_seen, f"no straight return to the program: {await p.js('location.href')}"
        cbq = parse_qs(urlsplit(_t36_cb_seen[-1]).query)
        assert cbq["state"] == ["pc"] and cbq["code"][0].startswith("tsac_"), cbq
        line = next(a for a in t36.store.recent_audit(200) if a["event"] == "oauth_consent")["detail"]
        assert "via=pairing" in line and "fetch_site=none" in line, line
        tok_req = urllib.request.Request(f"{T36}/auth/oauth/token", method="POST",
                                         data=urlencode({"grant_type": "authorization_code", "code": cbq["code"][0],
                                                         "redirect_uri": T36_CB, "code_verifier": verifier,
                                                         "client_id": cid}).encode(),
                                         headers={"Content-Type": "application/x-www-form-urlencoded"})
        assert json.load(urllib.request.urlopen(tok_req))["access_token"].startswith("tsat_")
        assert [d["via"] for d in t36._oauth.devices(uid)] == ["pairing"]
        # Not signed in yet: the chain runs through the sign-in FORM. Chrome checks every redirect after a form
        # submission against that page's form-action — the return page hands over with a navigation instead (the
        # real Claude Code stopped at chrome-error with a 303 here, ADR-14).
        code2 = t36._oauth.issue_consent_pairing(t36.get_user(uid), None, None)["code"]
        req = urllib.request.Request(f"{T36}/auth/oauth/pairing/redeem", method="POST",
                                     headers={"Content-Type": "application/json"},
                                     data=json.dumps({"code": code2}).encode())
        assert json.load(urllib.request.urlopen(req))["armed"] is True
        await p.cmd("Network.clearBrowserCookies")
        _t36_cb_seen.clear()
        await p.cmd("Page.navigate", url=authorize_url(cid)[0])
        await p.until("document.readyState==='complete' && !!document.querySelector('input[name=password]')",
                      "no sign-in form on the way")
        await p.js("(()=>{document.querySelector('input[name=username]').value='pia';"
                   "document.querySelector('input[name=password]').value='pia-pw-1234567';"
                   "document.querySelector('input[name=password]').form.submit()})();true")
        for _ in range(50):
            if _t36_cb_seen:
                break
            await asyncio.sleep(0.2)
        assert _t36_cb_seen, f"after the sign-in form no return to the program: {await p.js('location.href')}"
        assert "code=tsac_" in _t36_cb_seen[-1]
        print("  T-95: account page → pairing code (dialog) → redeemed → the browser's authorization went straight to "
              "the program (Sec-Fetch-Site none, via=pairing)")

        # The next sign-in asks again — on the page for laypeople.
        tok, _ = t36.start_session(uid, "password")
        await p.cmd("Network.setCookie", name=t36.session_cookie_name, value=tok, url=T36 + "/")
        backgrounds: set = set()
        for theme in ("light", "dark"):
            await p.cmd("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": theme}])
            await p.cmd("Page.navigate", url=authorize_url(cid)[0])
            await p.until("location.pathname==='/auth/oauth/consent' && document.readyState==='complete'",
                          "the second authorization must show the consent page")
            assert await p.js("document.documentElement.classList.contains('dark')") == (theme == "dark"), theme
            backgrounds.add(await p.js("getComputedStyle(document.body).backgroundColor"))
            lead = await p.js("document.getElementById('oalead').innerText")
            assert "Claude Code" in lead and "Doc Hub" in lead and "pia" in lead, lead
            assert await p.js("document.getElementById('oadetails').open") is False, "details must start folded"
            assert await p.js("document.getElementById('oaallow').getBoundingClientRect().height") >= 48
            assert await p.js("(()=>{const a=document.getElementById('oaallow').getBoundingClientRect(),"
                              "d=document.getElementById('oadetails').getBoundingClientRect();return a.bottom<=d.top})()")
            assert await p.js("(()=>{const s=getComputedStyle(document.getElementById('oaallow'));"
                              "return s.color!==s.backgroundColor})()")
            over = await p.js("document.documentElement.scrollWidth - window.innerWidth")
            assert over <= 0, f"the consent page scrolls sideways at 390 px ({over}px, {theme})"
            await shot(f"t95-consent-{theme}-390.png")
        assert len(backgrounds) == 2, f"light and dark look the same: {backgrounds}"
        await p.js("document.querySelector('#oadetails summary').click();true")
        await p.until("document.getElementById('oadetails').open && "
                      "document.getElementById('oaclient').getBoundingClientRect().height>0", "details do not open")
        assert "127.0.0.1" in await p.js("document.getElementById('oarhost').innerText")
        assert await p.js("document.documentElement.scrollWidth - window.innerWidth") <= 0
        await shot("t95-consent-details-dark-390.png")
        viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
        assert viol == "[]", f"CSP violation: {viol}"
        assert not p.console, f"console errors: {p.console[:2]}"
        assert p.failed[failed_before:] == [], f"broken requests: {p.failed[failed_before:][:3]}"
    finally:
        await p.cmd("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": "light"}])
        await p.cmd("Emulation.clearDeviceMetricsOverride")
    print("  T-95: consent page for laypeople — one sentence with the app, large „Allow“, details folded "
          "(390 px, light/dark, strict CSP)")


async def app_passwords_page(p):
    """T-66 in a real browser on the T-36 app (strict CSP): the account page creates an app password — the dialog
    shows it once with its copy button —, lists it, and revokes it after the own confirmation dialog; the gate takes
    it by Basic auth before and refuses it after. `TINYSESAM_SCREENSHOTS=<dir>` keeps screenshots at 390 and 1280 px."""
    import base64
    import re

    failed_before = len(p.failed)
    shots = os.environ.get("TINYSESAM_SCREENSHOTS", "")

    async def shot(name):
        if not shots:
            return
        os.makedirs(shots, exist_ok=True)
        data = (await p.cmd("Page.captureScreenshot", format="png", captureBeyondViewport=False))["data"]
        with open(os.path.join(shots, name), "wb") as fh:
            fh.write(base64.b64decode(data))

    def gate(pw):
        h = {"X-Forwarded-Proto": "https", "X-Forwarded-Host": "files.example.com", "X-Forwarded-Uri": "/",
             "Authorization": "Basic " + base64.b64encode(f"ida:{pw}".encode()).decode()}
        try:
            return urllib.request.urlopen(urllib.request.Request(f"{T36}/auth/forward", headers=h)).status
        except urllib.error.HTTPError as e:
            return e.code

    uid = t36.create_user("ida", password="ida-pw-123456")
    tok, _ = t36.start_session(uid, "password")
    await p.cmd("Network.setCookie", name=t36.session_cookie_name, value=tok, url=T36 + "/")
    secrets_seen = []
    for width in (390, 1280):
        await p.cmd("Emulation.setDeviceMetricsOverride", width=width, height=900, deviceScaleFactor=1,
                    mobile=width < 500)
        await p.cmd("Page.navigate", url=f"{T36}/auth/account")
        await p.until("document.readyState==='complete' && !!document.getElementById('apsec')", "no app password section")
        assert await p.js("document.querySelectorAll('input[name=ap_host]:checked').length") == 1, "one app ticked"
        over = await p.js("document.documentElement.scrollWidth - window.innerWidth")
        assert over <= 0, f"account page scrolls sideways at {width}px ({over}px)"
        await p.js(f"document.getElementById('ap_name').value='Phone {width}';"
                   "window.scrollTo(0, document.getElementById('apsec').getBoundingClientRect().top + scrollY - 70);"
                   "true")
        await shot(f"app-passwords-form-{width}.png")
        await p.click("[data-act=mkap]")
        await p.until("!!document.querySelector('dialog.tsdlg[open] textarea')", "no dialog with the app password")
        value = await p.js("document.querySelector('dialog.tsdlg[open] textarea').value")
        assert re.fullmatch(r"([2-9a-hj-km-np-z]{5}-){4}[2-9a-hj-km-np-z]{5}", value), value
        note = await p.js("document.querySelector('dialog.tsdlg[open]').innerText")
        assert "“ida”" in note, note
        assert await p.js("!!document.querySelector('dialog.tsdlg[open] .tsdlg-copy')"), "no copy button"
        await shot(f"app-passwords-dialog-{width}.png")
        secrets_seen.append(value)
        await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-ok').click();true")
        await p.until("!document.querySelector('dialog.tsdlg')", "the dialog did not close")
        await p.until(f"document.getElementById('aplist').innerText.includes('Phone {width}')", "not in the list")
        await p.js("window.scrollTo(0, document.getElementById('apsec').getBoundingClientRect().top + scrollY - 70);true")
        await shot(f"app-passwords-list-{width}.png")
    await p.cmd("Emulation.clearDeviceMetricsOverride")
    assert len(t36.list_app_passwords(uid)) == 2 and gate(secrets_seen[-1]) == 200
    print("  app passwords: create → dialog with copy button (once) → list, 390/1280 px; the gate takes it")

    await p.js("document.querySelector('#aplist [data-act=revap]').click();true")
    await p.until("!!document.querySelector('dialog.tsdlg[open]')", "no confirmation before revoking")
    await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-ok').click();true")
    await p.until("document.querySelectorAll('#aplist [data-act=revap]').length===1", "not revoked in the list")
    await p.until("document.getElementById('aplist').innerText.includes('(revoked)')", "no „(revoked)“")
    revoked = [x for x in t36.list_app_passwords(uid) if x["revoked"]]
    assert len(revoked) == 1 and revoked[0]["name"] == "Phone 1280", revoked
    assert gate(secrets_seen[-1]) == 401 and gate(secrets_seen[0]) == 200
    await p.js("window.scrollTo(0, document.getElementById('apsec').getBoundingClientRect().top + scrollY - 70);true")
    await shot("app-passwords-revoked-1280.png")
    viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
    assert viol == "[]", f"CSP violation: {viol}"
    assert not p.console, f"console errors: {p.console[:2]}"
    assert p.failed[failed_before:] == [], f"broken requests: {p.failed[failed_before:][:3]}"
    print("  app passwords: revoke after the confirmation dialog — the list says so, the gate refuses it at once")


async def services_page(p):
    """T-60 in a real browser on the T-36 app (strict CSP): the account page creates a pairing code — the dialog shows
    it once with the command —, the reference client redeems it over real HTTP, the list shows the service, and
    revoking it after the own confirmation dialog ends its access at once."""
    import re
    from tinysesam import client as SC

    failed_before = len(p.failed)
    uid = t36.create_user("sven", password="sven-pw-123456")
    tok, _ = t36.start_session(uid, "password")
    await p.cmd("Network.setCookie", name=t36.session_cookie_name, value=tok, url=T36 + "/")
    await p.cmd("Page.navigate", url=f"{T36}/auth/account")
    await p.until("document.readyState==='complete' && !!document.getElementById('svsec')", "no services section")
    assert await p.js("document.querySelectorAll('input[name=sv_res]:checked').length") == 1, "one resource ticked"
    await p.js("document.getElementById('sv_name').value='nightly backup';true")
    await p.click("[data-act=mksv]")
    await p.until("!!document.querySelector('dialog.tsdlg[open] textarea')", "no dialog with the pairing code")
    code = await p.js("document.querySelector('dialog.tsdlg[open] textarea').value")
    assert re.fullmatch(r"([A-HJ-NP-Z2-9]{4}-){3}[A-HJ-NP-Z2-9]{4}", code), code
    note = await p.js("document.querySelector('dialog.tsdlg[open]').innerText")
    assert f"tinysesam-client pair {T36} {code}" in note, note
    await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-ok').click();true")
    await p.until("!document.querySelector('dialog.tsdlg')", "the dialog did not close")
    keyfile = os.path.join(tempfile.mkdtemp(), "svc.json")
    sc = SC.ServiceClient.pair(T36, code, keyfile)              # real HTTP, the standard library transport
    token = sc.token()
    assert token.startswith("tsat_")
    await p.cmd("Page.navigate", url=f"{T36}/auth/account")
    await p.until("document.getElementById('svlist').innerText.includes('nightly backup')", "not in the list")
    await p.js("document.querySelector('#svlist [data-act=revsv]').click();true")
    await p.until("!!document.querySelector('dialog.tsdlg[open]')", "no confirmation before revoking")
    await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-ok').click();true")
    await p.until("!document.querySelector('#svlist [data-act=revsv]')", "not revoked in the list")
    assert t36.list_service_clients(uid) == []
    u, why = t36._oauth.user_for(token, "http://127.0.0.1:9/mcp", "127.0.0.1")
    assert u is None and why in ("revoked", "unknown"), why      # revoking deletes its tokens
    viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
    assert viol == "[]", f"CSP violation: {viol}"
    assert not p.console, f"console errors: {p.console[:2]}"
    assert p.failed[failed_before:] == [], f"broken requests: {p.failed[failed_before:][:3]}"
    print("  services: pairing code in the dialog (once, with the command) → the client pairs → list → revoke")


async def own_dialogs(_first):
    """In a tab of its own — see `_own_dialogs`.

    Why a new tab: in the first one, key presses sent over CDP (`Input.dispatchKeyEvent`) stop arriving after the
    showcase login of section 8 — every later page of that tab, on either server, saw no keydown at all, while
    `Runtime.evaluate` kept working. Not tracked down further (a fresh tab of the same browser receives them, a
    standalone login form does not reproduce it); the dialog checks need real key presses, so they get a fresh tab."""
    port = _cdp_port()
    tab = json.load(urllib.request.urlopen(urllib.request.Request(
        f"http://127.0.0.1:{port}/json/new?about:blank", method="PUT")))
    async with websockets.connect(tab["webSocketDebuggerUrl"], max_size=30_000_000) as ws:
        p = Page(ws)
        await p.cmd("Page.enable")
        await p.cmd("Runtime.enable")
        await p.cmd("Network.enable")
        await p.cmd("Page.addScriptToEvaluateOnNewDocument", source=(
            "window.__csp=[];addEventListener('securitypolicyviolation',function(e){"
            "window.__csp.push(e.effectiveDirective+' blocked '+(e.blockedURI||'inline'))})"))
        await _own_dialogs(p)


async def _own_dialogs(p):
    """T-35 in a real browser on the T-33 app (strict CSP, real CSRF): the own dialog answers the keyboard like the
    system one did — Escape cancels, Enter confirms, Tab stays inside, the focus goes back — and every secret shown
    once has a copy button that writes to the clipboard, or selects the text where there is no clipboard API.
    With `TS_SHOT_DIR` set, it saves screenshots (390 + 1280 px) of the dialogs there."""
    import base64
    import pyotp

    failed_before = len(p.failed)
    shots = os.environ.get("TS_SHOT_DIR", "")

    async def go(path):
        # Mark the old document: until the new one is there, `readyState` would still answer for the old one.
        await p.js("window.__old=true")
        await p.cmd("Page.navigate", url=T33 + path)
        await p.until("window.__old===undefined && document.readyState==='complete'", f"page {path} did not load")

    async def ajs(expr):
        r = await p.cmd("Runtime.evaluate", expression=expr, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in r:
            raise AssertionError(f"JS error: {r['exceptionDetails'].get('text')} — {expr[:60]}")
        return r.get("result", {}).get("value")

    async def as_user(uid):
        token, _ = t33.start_session(uid, "password")
        await p.cmd("Network.setCookie", name=t33.session_cookie_name, value=token, url=T33)

    async def shot(name):
        if not shots:
            return
        for width in (390, 1280):
            await p.cmd("Emulation.setDeviceMetricsOverride", width=width, height=820, deviceScaleFactor=1,
                        mobile=width < 500)
            await ajs("new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))")   # layout settled
            data = (await p.cmd("Page.captureScreenshot", format="png"))["data"]
            pathlib.Path(shots, f"{name}-{width}.png").write_bytes(base64.b64decode(data))
        await p.cmd("Emulation.clearDeviceMetricsOverride")

    async def pending(call):
        """Start a dialog function; its result lands in window.__r ('pending' until then)."""
        await p.js(f"window.__r='pending';{call}.then(v=>{{window.__r=v===undefined?'(undefined)':v}});true")
        await p.until("!!document.querySelector('dialog.tsdlg[open]')", f"{call}: no dialog")

    async def result():
        await p.until("window.__r!=='pending'", "the dialog did not resolve")
        return await p.js("window.__r")

    inside = "document.querySelector('dialog.tsdlg[open]').contains(document.activeElement)"
    gone = "!document.querySelector('dialog.tsdlg')"

    # The clipboard needs permission and a focused page — headless Chrome has neither by itself.
    await go("/auth/login")
    await p.cmd("Browser.grantPermissions", origin=T33,
                permissions=["clipboardReadWrite", "clipboardSanitizedWrite"])
    await p.cmd("Emulation.setFocusEmulationEnabled", enabled=True)

    carol = t33.store.get_user_by_name("carol")["id"]
    await as_user(carol)
    await go("/auth/account")
    assert await p.js("typeof tsConfirm==='function' && typeof tsSecret==='function'"), "no dialog building block"

    # 0) `answer()` itself: a dialog that follows at once (in the same microtask) must not count as the
    #    answered one still being open. (Mutation probe: wait for “no dialog at all” in `answer()` → red.)
    await p.js("window.__r='pending';tsConfirm('first').then(()=>tsAlert('second'))"
               ".then(()=>{window.__r='done'});true")
    await p.answer()
    assert await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-text').textContent==='second'"), \
        "the follow-up dialog is not open"
    await p.answer()
    assert await result() == "done"

    # 1) Confirm: Escape cancels, Enter confirms, Cancel cancels — the focus is back on the button that asked.
    other, _ = t33.start_session(carol, "password")
    # focus() first: a scripted click() does not move the focus the way a real one does.
    await p.js("{const b=document.querySelector('[data-act=revokeothers]');b.focus();b.click()}true")
    await p.until("!!document.querySelector('dialog.tsdlg[open]')", "the button opened no dialog")
    assert await p.js("document.activeElement.classList.contains('tsdlg-ok')"), "focus not on OK"
    aria = json.loads(await p.js("""JSON.stringify((()=>{const d=document.querySelector('dialog.tsdlg[open]');
        const l=document.getElementById(d.getAttribute('aria-labelledby'));
        return {role:d.getAttribute('role'),modal:d.getAttribute('aria-modal'),label:l?l.textContent:''}})())"""))
    assert aria["role"] == "alertdialog" and aria["modal"] == "true", aria
    assert aria["label"] == "End all other sessions?", f"the dialog is not labelled by its question: {aria}"
    for shift in (False, False, False, True, True, True):          # the focus stays inside the dialog
        await p.key("Tab", shift=shift)
        assert await p.js(inside), f"Tab{' (shift)' if shift else ''} left the dialog"
    await shot("confirm")
    await p.key("Escape")
    await p.until(gone, "Escape did not close the dialog")
    assert await p.js("document.activeElement.dataset.act==='revokeothers'"), "focus not back on the button"
    await asyncio.sleep(0.5)                                         # an (unwanted) revoke would have run by now
    assert t33.store.get_session(other) is not None, "Escape confirmed: the other session was ended"

    await p.js("document.querySelector('[data-act=revokeothers]').focus();true")
    await pending("tsConfirm('Probe?')")
    await p.key("Escape")
    assert await result() is False, "Escape must cancel (false)"
    assert await p.js("document.activeElement.dataset.act==='revokeothers'"), "focus not back after Escape"
    await pending("tsConfirm('Probe?')")
    await p.key("Enter")
    assert await result() is True, "Enter on OK must confirm (true)"
    assert await p.js("document.activeElement.dataset.act==='revokeothers'"), "focus not back after Enter"
    await pending("tsConfirm('Probe?')")
    await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-cancel').click();true")
    assert await result() is False, "Cancel must yield false"

    # 2) Prompt: Enter in the field takes its value, Escape yields null. Alert: closes and resolves.
    await pending("tsPrompt('Name?','abc')")
    assert await p.js("document.activeElement.tagName==='INPUT' && document.activeElement.value==='abc'"), \
        "the prompt field is not focused with its value"
    await p.js("document.activeElement.value='xyz';true")
    await p.key("Enter")
    assert await result() == "xyz", "Enter in the field must take its value"
    await pending("tsPrompt('Name?','abc')")
    await p.key("Escape")
    assert await result() is None, "Escape on a prompt must yield null"
    await pending("tsAlert('Note')")
    await p.key("Enter")
    assert await result() == "(undefined)" and await p.js(gone), "the alert did not close"
    print("  dialog: Escape cancels, Enter confirms, Tab stays inside, focus back on the asking button (alertdialog)")

    # 3) A new API key on the account page: shown once in the secret dialog, the copy button fills the clipboard.
    await p.js("document.getElementById('key_name').value='probe';"
               "{const b=document.querySelector('[data-act=mkkey]');b.focus();b.click()}true")
    await p.until("!!document.querySelector('dialog.tsdlg[open] textarea')", "no API key dialog")
    key = await p.js("document.querySelector('dialog.tsdlg[open] textarea').value")
    assert t33.verify_api_key(key)[0]["id"] == carol, f"the dialog does not show the new key: {key[:8]!r}"
    assert await p.js("document.activeElement.classList.contains('tsdlg-copy')"), "focus not on the copy button"
    await shot("apikey-account")
    await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-copy').click();true")
    await p.until(f"document.querySelector('dialog.tsdlg[open] .tsdlg-status').textContent==={json.dumps(t33.t('dlg.copied'))}",
                  "no „Copied“ after the click")
    assert await ajs("navigator.clipboard.readText()") == key, "the clipboard does not hold the key"
    assert not await p.js(f"location.href.includes({json.dumps(key)}) || JSON.stringify(localStorage).includes("
                          f"{json.dumps(key)}) || JSON.stringify(sessionStorage).includes({json.dumps(key)})"), \
        "the key landed in the URL or in browser storage"
    await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-ok').click();true")
    await p.until(gone, "„Done“ did not close the secret dialog")
    assert await p.js("document.activeElement.dataset.act==='mkkey'"), "focus not back on „Create key“"

    # 4) Without the clipboard API (plain HTTP, old browser): the key is pre-selected, the button says Ctrl+C.
    await p.js("Object.defineProperty(navigator,'clipboard',{value:undefined,configurable:true});"
               "document.getElementById('key_name').value='probe2';"
               "document.querySelector('[data-act=mkkey]').click();true")
    await p.until("!!document.querySelector('dialog.tsdlg[open] textarea')", "no API key dialog (fallback)")
    selected = ("(()=>{const t=document.querySelector('dialog.tsdlg[open] textarea');return document.activeElement===t"
                " && t.value.length>20 && t.selectionStart===0 && t.selectionEnd===t.value.length})()")
    assert await p.js(selected), "fallback: the key is not pre-selected"
    # Selection gone and focus on the button, as after a click elsewhere — the button must select it again.
    await p.js("{const d=document.querySelector('dialog.tsdlg[open]');d.querySelector('textarea').setSelectionRange(0,0);"
               "d.querySelector('.tsdlg-copy').focus();d.querySelector('.tsdlg-copy').click()}true")
    await p.until(f"document.querySelector('dialog.tsdlg[open] .tsdlg-status').textContent==="
                  f"{json.dumps(t33.t('dlg.copy_manual'))}", "fallback: no Ctrl+C hint")
    assert await p.js(selected), "fallback: the copy button does not select the key"
    await p.key("Escape")
    await p.until(gone, "Escape did not close the secret dialog")
    print("  API key (account): secret dialog, copy → clipboard; without clipboard API pre-selected + Ctrl+C hint")

    # 5) Recovery codes on the TOTP setup page: the copy button below the codes.
    uma = t33.create_user("uma", password="uma-pw-1234567")
    await as_user(uma)
    await go("/auth/totp/setup")
    await p.js("document.querySelector(\"form[action$='/auth/totp/setup/start'] button\").click();true")
    await p.until("document.readyState==='complete' && !!document.getElementById('tstotp')", "no TOTP form")
    secret = await p.js("document.querySelector('.mono').textContent")
    await p.js(f"document.querySelector('#tstotp [name=code]').value={pyotp.TOTP(secret).now()!r};"
               "document.querySelector('#tstotp button').click();true")
    await p.until("!document.getElementById('rcbox').hidden", "no recovery codes after the TOTP setup")
    await shot("recovery-setup")
    await p.js("document.getElementById('rccopy').click();true")
    await p.until(f"document.getElementById('rcstate').textContent==={json.dumps(t33.t('dlg.copied'))}",
                  "TOTP setup: no „Copied“")
    assert await ajs("navigator.clipboard.readText()") == await p.js("document.getElementById('rccodes').textContent")
    # 6) …and on the account page („new recovery codes“), in the same session.
    await go("/auth/account")
    assert await p.js("!!document.querySelector('[data-act=recovery]')"), \
        f"no „new recovery codes“ button: {(await p.js('document.body.innerText'))[:300]!r}"
    await p.js("document.querySelector('[data-act=recovery]').click();true")
    await p.answer()
    await p.until("!!document.querySelector('dialog.tsdlg[open] textarea')", "no recovery codes dialog")
    codes = await p.js("document.querySelector('dialog.tsdlg[open] textarea').value")
    assert len(codes.split("\n")) == t33.cfg.recovery_code_count, codes
    await shot("recovery-account")
    await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-copy').click();true")
    await p.until("document.querySelector('dialog.tsdlg[open] .tsdlg-status').textContent!==''", "no copy status")
    assert await ajs("navigator.clipboard.readText()") == codes, "the clipboard does not hold the recovery codes"
    await p.key("Escape")
    await p.until(gone, "the recovery dialog did not close")

    print("  recovery codes: secret dialog on the account page, copy button on the TOTP setup page — both copy")

    # 7) Admin panel: API key in the secret dialog, the sign-in link with its copy button.
    await as_user(t33.store.get_user_by_name("boss")["id"])
    await go(f"/auth/admin#user/{carol}")
    await p.until("!!document.getElementById('kn')", "the account page shows no API keys")
    # `mkkey` refreshes the key list without waiting for it. Under load that refresh came back after the sign-in
    # link issued next and overwrote it — the link, shown once, was gone (2026-11-21, “panel: no sign-in link”
    # with two suites at once). Here the order is forced instead of hoped for: the page's own `fetch` holds the
    # refresh back until the link is on screen and only then hands it over; `__keysRefreshed` turns true once the
    # panel has done with it (a task after the reply's microtasks).
    await p.js("""{const f=window.fetch;window.__keysRefreshed=false;window.__fetch=f;
      window.fetch=function(u,o){const r=f.apply(this,arguments);
        if(!/\\/api\\/users\\/\\d+\\/keys$/.test(String(u))||(o&&o.method&&o.method!=='GET'))return r;
        return r.then(x=>new Promise(ok=>{const t=setInterval(()=>{if(!document.querySelector('[id^=lk]'))return;
          clearInterval(t);const j=x.json.bind(x);
          x.json=()=>j().then(v=>{setTimeout(()=>{window.__keysRefreshed=true},0);return v});ok(x)},20)}))}}true""")
    await p.js("document.getElementById('kn').value='panel';document.querySelector('[data-on=mkkey]').click();true")
    await p.until("!!document.querySelector('dialog.tsdlg[open] textarea')", "panel: no API key dialog")
    key = await p.js("document.querySelector('dialog.tsdlg[open] textarea').value")
    assert t33.verify_api_key(key)[0]["id"] == carol, "panel: the dialog does not show the new key"
    await shot("apikey-panel")
    await p.js("document.querySelector('dialog.tsdlg[open] .tsdlg-copy').click();true")
    await p.until("document.querySelector('dialog.tsdlg[open] .tsdlg-status').textContent!==''", "panel: no copy status")
    assert await ajs("navigator.clipboard.readText()") == key, "panel: the clipboard does not hold the key"
    await p.key("Escape")
    await p.until(gone, "panel: the secret dialog did not close")
    await p.js(f"document.querySelector('[data-on=link][data-a^=\"[{carol},\"]').click();true")
    await p.answer(value="30")
    await p.until(f"!!document.getElementById('lk{carol}')", "panel: no sign-in link")
    await p.until("window.__keysRefreshed===true", "panel: the held key list refresh never came back")
    await p.js("window.fetch=window.__fetch;true")
    assert await p.js(f"!!document.getElementById('lk{carol}')"), \
        "panel: the key list refresh that came back late overwrote the sign-in link (shown only once)"
    await p.js("document.querySelector('[data-on=copylink]').click();true")
    await p.until(f"document.getElementById('lks{carol}').textContent==={json.dumps(t33.t('dlg.copied'))}",
                  "panel: the link's copy button says nothing")
    assert await ajs("navigator.clipboard.readText()") == await p.js(f"document.getElementById('lk{carol}').value")
    print("  admin panel: API key in the secret dialog, sign-in link with copy button — both copy")

    viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
    assert viol == "[]", f"CSP violation with the dialogs: {viol}"
    assert not p.console, f"console errors: {p.console[:2]}"
    assert p.failed[failed_before:] == [], f"broken requests: {p.failed[failed_before:][:3]}"
    await p.cmd("Emulation.setFocusEmulationEnabled", enabled=False)


async def c22_adapter(p):
    """C22 adapter (tinysesam/c22.css, T-61) where CSS is actually computed. Its helpers rely on a CSS rule
    no string check can prove: a custom property that reads an undefined var() without a fallback is
    invalid, and the `var(--ts-c22-…, <default>)` reading it falls back. Measured on a blank page in
    iframes — no CSP, no app styles in between — in dark mode (`html.dark`): the adapter's fallbacks are the
    standard (dark) set; TinySesam's light values apply only without the adapter (T-64)."""
    import re as _re
    from tinysesam.theme import C22_ADAPTER, TOKENS
    names = sorted(set(_re.findall(r"(--ts-[a-z0-9-]+)\s*:", TOKENS)))
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "c22_tokens.txt"),
              encoding="utf-8") as f:
        c22 = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    fake = (":root{" + "".join(f"{n}:rgb(1,2,3);" for n in c22 if n not in ("--radius", "--font-sans", "--font-mono"))
            + "--radius:3px;--font-sans:Probe;--font-mono:ProbeMono}")
    await p.cmd("Page.navigate", url="about:blank")
    await p.until("document.readyState==='complete'", "about:blank did not load")
    measured = await p.js(
        "(function(sheets,names){return sheets.map(function(css){var f=document.createElement('iframe');"
        "document.body.appendChild(f);var d=f.contentDocument;d.open();"
        "d.write('<!doctype html><html class=dark><head><style>'+css+'</style></head><body></body></html>');d.close();"
        "var s=f.contentWindow.getComputedStyle(d.documentElement),o={};"
        "names.forEach(function(n){o[n]=s.getPropertyValue(n).trim()});f.remove();return o})})"
        f"({json.dumps([TOKENS, TOKENS + C22_ADAPTER, fake + TOKENS + C22_ADAPTER])},{json.dumps(names)})")
    base, with_adapter, themed = measured
    assert all(base.values()), [n for n, v in base.items() if not v]
    differ = {n: (base[n], with_adapter[n]) for n in names if base[n] != with_adapter[n]}
    assert not differ, f"the C22 adapter without C22 changes: {differ}"
    literal = {n for n in names if not _re.search(rf"{_re.escape(n)}:var\(", C22_ADAPTER)}
    unmoved = sorted(n for n in names if n not in literal and themed[n] == base[n])
    assert not unmoved, f"these do not follow C22: {unmoved}"
    assert themed["--ts-radius"] == "3px" and themed["--ts-bg"] == "rgb(1,2,3)", themed
    print(f"  C22 adapter: without C22 all {len(names)} tokens unchanged, with C22 "
          f"{len(names) - len(literal)} follow ({len(literal)} without counterpart)")


async def delegate_panel(_first):
    """T-74 in a real browser on the T-33 app (strict CSP, real CSRF), in a tab of its own: a delegated admin gets the
    delegate view — one tab, only the accounts in scope, no admin/service box, no buttons beyond theirs, the role
    checkboxes of their list — and the buttons work (roles, lock, create). The configuration is switched on for this
    section only and put back afterwards."""
    port = _cdp_port()
    tab = json.load(urllib.request.urlopen(urllib.request.Request(
        f"http://127.0.0.1:{port}/json/new?about:blank", method="PUT")))
    async with websockets.connect(tab["webSocketDebuggerUrl"], max_size=30_000_000) as ws:
        p = Page(ws)
        for domain in ("Page", "Runtime", "Network"):
            await p.cmd(f"{domain}.enable")
        await p.cmd("Page.addScriptToEvaluateOnNewDocument", source=(
            "window.__csp=[];addEventListener('securitypolicyviolation',function(e){"
            "window.__csp.push(e.effectiveDirective+' blocked '+(e.blockedURI||'inline'))})"))
        before = (t33.cfg.available_roles, t33.cfg.admin_delegates, t33.cfg.role_levels)
        t33.cfg.available_roles = ["A", "B", "teamlead"] + LADDER_ROLES
        t33.cfg.role_levels = [LADDER]
        # The team manages `x` up to write, `y` only up to read, `z` not at all.
        t33.cfg.admin_delegates = {"teamlead": {"roles": ["A", "B", "coll:x", "coll:x-r", "coll:y-r"],
                                                "can": ["create", "disable", "roles"]}}
        try:
            await _delegate_panel(p)
        finally:
            t33.cfg.available_roles, t33.cfg.admin_delegates, t33.cfg.role_levels = before


async def _delegate_panel(p):
    failed_before = len(p.failed)
    lead = t33.create_user("tl74", password="tl74-pw-123456", roles=["teamlead"])
    member = t33.create_user("mem74", password="mem74-pw-12345", roles=["A", "coll:x-r"])
    t33.create_user("out74", password="out74-pw-12345", roles=["teamlead", "A"])
    token, _ = t33.start_session(lead, "password")
    await p.cmd("Network.clearBrowserCookies")
    await p.cmd("Network.setCookie", name=t33.session_cookie_name, value=token, url=T33)
    await p.cmd("Page.navigate", url=T33 + "/auth/admin")
    await p.until(f"!!document.querySelector('table.ulist a[href=\"#user/{member}\"]')", "delegate view not built")
    assert await p.js("document.querySelectorAll('#tabs .tab').length") == 1, "a delegate sees more than one tab"
    users = await p.js("[...document.querySelectorAll('table.ulist tbody b')].map(b=>b.textContent).join(',')")
    assert users == "mem74", f"a delegate sees {users!r}"
    assert await p.js("[...document.querySelectorAll('[data-on=nav]')].some(b=>JSON.parse(b.dataset.a)[0]==='#new')"), \
        "no „new account“"
    assert await p.js("!!document.querySelector('.tsbar-pop a[href$=\"/auth/admin\"]')"), "no panel entry in the bar"
    # The account page: roles of the list, the levels the team may grant, no admin box, no buttons beyond theirs.
    await p.js(f"document.querySelector('table.ulist a[href=\"#user/{member}\"]').click();true")
    await p.until("!!document.getElementById('pk')", "the account page did not open")
    for action in ("pw", "ren", "mkkey", "delpk", "own", "deluser", "link"):
        assert not await p.js(f"!!document.querySelector('[data-on={action}]')"), f"button {action} for a delegate"
    assert not await p.js("!!document.getElementById('ra') || !!document.getElementById('kl')"), "admin parts"
    boxes = await p.js("[...document.querySelectorAll('#pk input[type=checkbox]')].map(c=>c.value).join(',')")
    assert boxes == "A,B", boxes
    # Levels: `x` read and write, `y` only read (write hidden, not greyed), `z` absent — the PO's choice.
    entries = await p.js("[...document.querySelectorAll('#pk .ent')].map(e=>e.dataset.q+':'+"
                         "[...e.querySelectorAll('input[type=radio]')].map(r=>r.value).join('/')).join(' ')")
    assert entries == "x:-1/0/1 y:-1/0", entries
    assert not await p.js("!!document.querySelector('#pk input[disabled]')"), "a delegate sees a greyed-out level"
    await p.js("document.querySelector('#pk .ent[data-q=x] input[value=\"1\"]').click();"
               "document.querySelector('#pk input[type=checkbox][value=B]').click();"
               "document.querySelector('[data-on=saveroles]').click();true")
    await until_py(lambda: sorted(t33.user_roles(t33.store.get_user(member))) == ["A", "B", "coll:x", "coll:x-r"],
                   f"roles not saved: {t33.user_roles(t33.store.get_user(member))}")
    # Lock through the own dialog — on the account page, rebuilt after saving.
    await p.until(f"!!document.querySelector('[data-on=dis][data-a^=\"[{member},\"]')", "page not rebuilt")
    await p.js(f"document.querySelector('[data-on=dis][data-a^=\"[{member},\"]').click();true")
    await p.answer()
    await until_py(lambda: bool(t33.store.get_user(member)["disabled"]), "lock without effect")
    # Create an account with a role and a level of the list.
    await p.js("location.hash='#new';true")
    await p.until("!!document.getElementById('nu') && !!document.getElementById('pkn')", "form gone")
    assert not await p.js("!!document.getElementById('na') || !!document.getElementById('ns')"), "admin/service box"
    await p.js("document.getElementById('nu').value='new74';document.getElementById('ne').value='new74@example.com';"
               "document.querySelector('#pkn input[type=checkbox][value=A]').click();"
               "document.querySelector('#pkn .ent[data-q=y] input[value=\"0\"]').click();"
               "document.querySelector('[data-on=mkuser]').click();true")
    await until_py(lambda: t33.store.get_user_by_name("new74") is not None, "account not created")
    assert sorted(t33.user_roles(t33.store.get_user_by_name("new74"))) == ["A", "coll:y-r"]
    viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
    assert viol == "[]", f"CSP violation in the delegate panel: {viol}"
    assert not p.console, f"console errors: {p.console[:2]}"
    assert p.failed[failed_before:] == [], f"broken requests: {p.failed[failed_before:][:3]}"
    print("  delegate panel: one tab, only the team, no admin parts, only grantable levels; roles, lock and create "
          "work (strict CSP)")


#: The ladder of the accounts sections (7f): `x` and `y` complete, `z` lacks its read role (not available).
LADDER = {"name": "coll", "label": "Collections",
          "levels": [{"name": "read", "role": "coll:{1}-r"}, {"name": "write", "role": "coll:{1}"}]}
LADDER_ROLES = ["coll:x", "coll:x-r", "coll:y", "coll:y-r", "coll:z"]


#: Save the roles on an account page: the status line is emptied first, so "saved" means the rebuilt page.
SAVE = ("document.getElementById('rs').textContent='';"
        "document.querySelector('[data-on=saveroles]').click();true")
SAVED = "!!document.getElementById('rs') && document.getElementById('rs').textContent!==''"


async def accounts_panel(_first):
    """7f in a real browser on the T-33 app (strict CSP, real CSRF), as administrator, in a tab of its own: the slim
    list with search, the account page by address (back/forward), the role levels — an incomplete entry keeps its
    roles until a level is chosen, roles outside the configuration survive a save (the old editor dropped them), a
    level stores its full set, "—" is drawn neutral, a level without its roles is struck through with the reason —,
    the new-account form with levels, and phone width plus dark mode without sideways scrolling."""
    port = _cdp_port()
    tab = json.load(urllib.request.urlopen(urllib.request.Request(
        f"http://127.0.0.1:{port}/json/new?about:blank", method="PUT")))
    async with websockets.connect(tab["webSocketDebuggerUrl"], max_size=30_000_000) as ws:
        p = Page(ws)
        for domain in ("Page", "Runtime", "Network"):
            await p.cmd(f"{domain}.enable")
        await p.cmd("Page.addScriptToEvaluateOnNewDocument", source=(
            "window.__csp=[];addEventListener('securitypolicyviolation',function(e){"
            "window.__csp.push(e.effectiveDirective+' blocked '+(e.blockedURI||'inline'))})"))
        before = (t33.cfg.available_roles, t33.cfg.role_levels)
        # Enough roles for the filter field (more than 12 choices).
        t33.cfg.available_roles = ["editor", "app:wiki", "app:mail"] + [f"app:a{i}" for i in range(8)] + LADDER_ROLES
        t33.cfg.role_levels = [LADDER]
        try:
            await _accounts_panel(p)
        finally:
            t33.cfg.available_roles, t33.cfg.role_levels = before
            await p.cmd("Emulation.clearDeviceMetricsOverride")


async def _accounts_panel(p):
    failed_before = len(p.failed)
    boss = t33.store.get_user_by_name("boss")["id"]
    # `coll:x` without `coll:x-r`: incomplete; `legacy-77` is in no configuration.
    acc = t33.create_user("lv77", password="lv77-pw-123456", roles=["coll:x", "coll:y-r", "legacy-77", "app:wiki"])
    roles = lambda: sorted(t33.user_roles(t33.store.get_user(acc)))  # noqa: E731
    token, _ = t33.start_session(boss, "password")
    await p.cmd("Network.clearBrowserCookies")
    await p.cmd("Network.setCookie", name=t33.session_cookie_name, value=token, url=T33)
    await p.cmd("Page.navigate", url=T33 + "/auth/admin")
    await p.until(f"!!document.querySelector('table.ulist a[href=\"#user/{acc}\"]')", "list not built")
    assert await p.js("document.querySelectorAll('table.ulist tbody button').length") == 0, "buttons in the list"
    chips = await p.js(f"document.querySelector('table.ulist a[href=\"#user/{acc}\"]').closest('tr')"
                       ".querySelector('td.roles').innerText")
    assert "x · incomplete" in chips and "y · read" in chips and "legacy-77" in chips, chips
    # Search: only the matching row stays.
    await p.js("{const f=document.getElementById('us');f.value='lv77';f.dispatchEvent(new Event('input',{bubbles:true}))}"
               "true")
    shown = await p.js("[...document.querySelectorAll('table.ulist tbody tr')].filter(t=>!t.hidden).length")
    assert shown == 1, f"search shows {shown} rows"
    # A click on the row opens the account page; the address names it.
    await p.js(f"document.querySelector('table.ulist a[href=\"#user/{acc}\"]').closest('tr').click();true")
    await p.until("!!document.getElementById('pk')", "the account page did not open")
    assert await p.js("location.hash") == f"#user/{acc}"
    assert await p.js("document.querySelector('h2.uname').textContent") == "lv77"
    # The incomplete entry: nothing chosen, said in words; the legacy role ticked under its own heading.
    assert await p.js("!document.querySelector('#pk .ent[data-q=x] input:checked')"), "incomplete entry preselected"
    assert "incomplete" in await p.js("document.querySelector('#pk .ent[data-q=x]').innerText")
    assert await p.js("document.querySelector('#pk input[type=checkbox][value=\"legacy-77\"]').checked")
    # `z` lacks `coll:z-r`: both levels struck through, disabled, the reason in words and in the label.
    z = await p.js("[...document.querySelectorAll('#pk .ent[data-q=z] input[disabled]')].map(r=>r.getAttribute"
                   "('aria-label')).join('|')+' || '+document.querySelector('#pk .ent[data-q=z]').innerText")
    assert "z: write — not available: coll:z-r not in the configured roles" in z and "write — not available" in \
        z.split(" || ")[1], z
    # "—" chosen is neutral, a chosen level carries the accent colour.
    colours = await p.js("(()=>{const bg=s=>getComputedStyle(document.querySelector(s)).backgroundColor;"
                         "return [bg('#pk .ent[data-q=z] input[value=\"-1\"]+span'),"
                         "bg('#pk .ent[data-q=y] input[value=\"0\"]+span')]})()")
    assert colours[0] != colours[1], f"„—“ looks like a level: {colours}"
    # Save untouched: everything stays — the incomplete entry and the legacy role too.
    await p.js(SAVE)
    await p.until(SAVED, "no „saved“")
    assert roles() == ["app:wiki", "coll:x", "coll:y-r", "legacy-77"], roles()
    # A level stores its full set: y → write; x → read normalises the incomplete entry.
    await p.js("document.querySelector('#pk .ent[data-q=y] input[value=\"1\"]').click();"
               "document.querySelector('#pk .ent[data-q=x] input[value=\"0\"]').click();"
               + SAVE)
    await until_py(lambda: roles() == ["app:wiki", "coll:x-r", "coll:y", "coll:y-r", "legacy-77"], f"{roles()}")
    await p.until(SAVED, "page not rebuilt after saving")
    # "—" removes the entry; a checkbox hidden by the filter keeps its tick.
    await p.js("{const f=document.querySelector('#pk [data-filter=roles]');f.value='y';"
               "f.dispatchEvent(new Event('input',{bubbles:true}))}true")
    assert await p.js("document.querySelector('#pk input[value=\"app:wiki\"]').closest('[data-q]').hidden"), \
        "the role filter hides nothing"
    await p.js("document.querySelector('#pk .ent[data-q=y] input[value=\"-1\"]').click();" + SAVE)
    await until_py(lambda: roles() == ["app:wiki", "coll:x-r", "legacy-77"], f"{roles()}")
    # Back to the list, and forward again by history.
    await p.js("document.querySelector('a.back').click();true")
    await p.until("!!document.querySelector('table.ulist')", "„All accounts“ did not lead back")
    await p.js("history.back();true")
    await p.until("!!document.getElementById('pk')", "history back did not reopen the account page")
    # New account with a level.
    await p.js("location.hash='#new';true")
    await p.until("!!document.getElementById('pkn')", "no new-account form")
    await p.js("document.getElementById('nu').value='lv78';document.getElementById('ne').value='lv78@example.com';"
               "document.querySelector('#pkn .ent[data-q=x] input[value=\"1\"]').click();"
               "document.querySelector('[data-on=mkuser]').click();true")
    await p.until("!!document.querySelector('dialog.tsdlg[open]') || /^#user\\/\\d+$/.test(location.hash)",
                  "creating gave no answer")
    refusal = await p.js("(document.querySelector('dialog.tsdlg[open]')||{innerText:''}).innerText")
    assert not refusal, f"creating was refused: {refusal!r}"
    await until_py(lambda: t33.store.get_user_by_name("lv78") is not None, "account not created")
    new = t33.store.get_user_by_name("lv78")
    assert sorted(t33.user_roles(new)) == ["coll:x", "coll:x-r"], t33.user_roles(new)
    await p.until(f"location.hash==='#user/{new['id']}'", "the new account's page did not open")
    # Phone width, light and dark: no sideways scrolling on the list and the account page.
    await p.cmd("Emulation.setDeviceMetricsOverride", width=390, height=844, deviceScaleFactor=1, mobile=True)
    for theme in ("light", "dark"):
        await p.js(f"localStorage.setItem('themeMode','{theme}');true")
        for where in ("", f"#user/{acc}"):
            await p.cmd("Page.navigate", url=T33 + "/auth/admin" + where)
            await p.until("!!document.querySelector('table.ulist') || !!document.getElementById('pk')", "not built")
            await asyncio.sleep(0.3)
            assert await p.js("document.documentElement.classList.contains('dark')") == (theme == "dark")
            width = await p.js("document.documentElement.scrollWidth")
            assert width <= 390, f"{theme} {where or 'list'}: {width}px wide at 390px"
    viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
    assert viol == "[]", f"CSP violation in the accounts panel: {viol}"
    assert not p.console, f"console errors: {p.console[:2]}"
    assert p.failed[failed_before:] == [], f"broken requests: {p.failed[failed_before:][:3]}"
    print("  accounts panel: slim list, search, account page by address, levels (incomplete kept, legacy role kept, "
          "full set, neutral „—“, reason for a missing level), new account, 390px light/dark (strict CSP)")


async def role_catalog_page(_first):
    """The role catalog (T-92) in a real browser on the T-33 app (strict CSP, real CSRF), as administrator, in a tab of
    its own: "Roles" from the account list, add a role (it appears in the role picker after the reload), a refused name
    answered in the own dialog, a role in use cannot be deleted and says why, the account count leads to the list
    filtered by exactly that role, a role level entry added and deleted as a whole, a role deleted after the dialog —
    and 390 px light and dark without sideways scrolling. `TINYSESAM_SCREENSHOTS=<dir>` keeps screenshots."""
    port = _cdp_port()
    tab = json.load(urllib.request.urlopen(urllib.request.Request(
        f"http://127.0.0.1:{port}/json/new?about:blank", method="PUT")))
    async with websockets.connect(tab["webSocketDebuggerUrl"], max_size=30_000_000) as ws:
        p = Page(ws)
        for domain in ("Page", "Runtime", "Network"):
            await p.cmd(f"{domain}.enable")
        await p.cmd("Page.addScriptToEvaluateOnNewDocument", source=(
            "window.__csp=[];addEventListener('securitypolicyviolation',function(e){"
            "window.__csp.push(e.effectiveDirective+' blocked '+(e.blockedURI||'inline'))})"))
        before = (t33.cfg.available_roles, t33.cfg.role_levels)
        t33.cfg.available_roles = ["editor"] + LADDER_ROLES
        t33.cfg.role_levels = [LADDER]
        try:
            await _role_catalog_page(p)
        finally:
            t33.cfg.available_roles, t33.cfg.role_levels = before
            await p.cmd("Emulation.clearDeviceMetricsOverride")


async def _role_catalog_page(p):
    import base64
    failed_before = len(p.failed)
    shots = os.environ.get("TINYSESAM_SCREENSHOTS", "")

    async def shot(name):
        if not shots:
            return
        os.makedirs(shots, exist_ok=True)
        data = (await p.cmd("Page.captureScreenshot", format="png", captureBeyondViewport=True))["data"]
        with open(os.path.join(shots, name), "wb") as fh:
            fh.write(base64.b64decode(data))

    def act(name, *args):
        """The button with `data-on=name` and exactly these arguments (JSON in `data-a`), as a JS expression."""
        return (f"[...document.querySelectorAll('[data-on={name}]')]"
                f".find(b=>b.dataset.a==={json.dumps(json.dumps(list(args)))})")

    boss = t33.store.get_user_by_name("boss")["id"]
    holder = t33.create_user("rc90", password="rc90-pw-123456", roles=["editor"])
    t33.create_role("rc-used")
    t33.set_roles(holder, ["editor", "rc-used"])
    other = t33.create_user("rc91", password="rc91-pw-123456", roles=["rc-used-more"])
    token, _ = t33.start_session(boss, "password")
    await p.cmd("Network.clearBrowserCookies")
    await p.cmd("Network.setCookie", name=t33.session_cookie_name, value=token, url=T33)
    await p.cmd("Page.navigate", url=T33 + "/auth/admin")
    await p.until("!!document.querySelector('table.ulist')", "list not built")
    await p.js(act("nav", "#roles") + ".click();true")
    await p.until("location.hash==='#roles' && !!document.getElementById('nr')", "„Roles“ did not open the page")
    text = await p.js("document.getElementById('view').innerText")
    assert "from the configuration" in text and "catalog" in text and "In use" in text, text[:400]
    # A role only accounts hold is offered for the catalog; a configured one has no delete button.
    assert await p.js("!!" + act("mkrole", "rc-used-more"))
    assert not await p.js("!!" + act("delrole", "editor"))
    assert not await p.js("!!" + act("delrole", "rc-used"))
    await shot("roles-1280.png")
    # Add a role: the page reloads, the role is listed and the role picker of an account offers it.
    await p.js("document.getElementById('nr').value='rc-new';document.querySelector('[data-on=mkrole]').click();true")
    await until_py(lambda: "rc-new" in t33.known_roles(), "role not added")
    await p.until("!!" + act("delrole", "rc-new"), "new role not listed")
    # A refused name: the reason in the own dialog, nothing added.
    await p.js("document.getElementById('nr').value='a,b';document.querySelector('[data-on=mkrole]').click();true")
    await p.until("!!document.querySelector('dialog.tsdlg[open]')", "no dialog for a refused name")
    said = await p.js("document.querySelector('dialog.tsdlg[open]').innerText")
    assert "Role name not allowed" in said and "a,b" in said, said
    await p.answer(True)
    assert "a,b" not in t33.known_roles()
    # The account count leads to the list filtered by exactly that role (`rc-used`, not `rc-used-more`).
    await p.js("document.querySelector('a[href=\"#role/rc-used\"]').click();true")
    await p.until("location.hash==='#role/rc-used' && !!document.querySelector('table.ulist')", "no filtered list")
    shown = await p.js("[...document.querySelectorAll('table.ulist tbody tr')].filter(t=>!t.hidden)"
                       ".map(t=>t.querySelector('b').textContent)")
    assert shown == ["rc90"], shown
    await p.js(f"location.hash='#user/{holder}';true")
    await p.until("!!document.getElementById('pk')", "account page did not open")
    assert await p.js("!!document.querySelector('#pk input[type=checkbox][value=\"rc-new\"]')"), \
        "the role picker does not offer the new catalog role"
    # A role level entry: added with both level roles, offered in the picker, deleted as a whole.
    await p.js("location.hash='#roles';true")
    await p.until("!!document.getElementById('ek_coll')", "no entry field for the ladder")
    await p.js("document.getElementById('ek_coll').value='w';document.querySelector('[data-on=mkentry]').click();true")
    await until_py(lambda: {"coll:w", "coll:w-r"} <= set(t33.known_roles()), "entry not added")
    await p.until("!!document.querySelector('[data-on=delentry]')", "entry not listed")
    await shot("roles-entry-1280.png")
    # Each change reloads the page: mark the old document, so the next step waits for the NEW one — the old page still
    # shows the buttons, and a click there lands in a dialog the reload throws away (red in CI, 2026-11-23).
    await p.js("window.__old=true;document.querySelector('[data-on=delentry]').click();true")
    await p.answer(True)
    await until_py(lambda: not {"coll:w", "coll:w-r"} & set(t33.known_roles()), "entry not deleted")
    # Delete a role after the own dialog.
    await p.until("!window.__old && !document.querySelector('[data-on=delentry]') && !!" + act("delrole", "rc-new"),
                  "page not rebuilt")
    await p.js(act("delrole", "rc-new") + ".click();true")
    await p.answer(True)
    await until_py(lambda: "rc-new" not in t33.known_roles(), "role not deleted")
    # Phone width, light and dark: no sideways scrolling.
    await p.cmd("Emulation.setDeviceMetricsOverride", width=390, height=844, deviceScaleFactor=1, mobile=True)
    for theme in ("light", "dark"):
        await p.js(f"localStorage.setItem('themeMode','{theme}');true")
        await p.cmd("Page.navigate", url="about:blank")             # the same address with a hash would not reload
        await asyncio.sleep(0.2)
        await p.cmd("Page.navigate", url=T33 + "/auth/admin#roles")
        await p.until("!!document.getElementById('nr')", "roles page not built")
        await asyncio.sleep(0.3)
        assert await p.js("document.documentElement.classList.contains('dark')") == (theme == "dark")
        width = await p.js("document.documentElement.scrollWidth")
        assert width <= 390, f"{theme} roles: {width}px wide at 390px"
        await shot(f"roles-390-{theme}.png")
    viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
    assert viol == "[]", f"CSP violation on the roles page: {viol}"
    assert not p.console, f"console errors: {p.console[:2]}"
    # The refused name is the one expected failure (409/400 from the catalog route).
    unexpected = [f for f in p.failed[failed_before:] if not f[1].endswith("/api/roles")]
    assert unexpected == [], f"broken requests: {unexpected[:3]}"
    t33.set_roles(holder, ["editor"])
    t33.set_roles(other, [])
    t33.delete_role("rc-used")
    print("  role catalog: add (picker offers it), refused name in the own dialog, in use says why, count → list "
          "filtered by exactly that role, role level entry added and deleted whole, delete after the dialog, 390px "
          "light/dark (strict CSP)")


async def idp_import_panel(_first):
    """The group import (T-102) in a real browser on the T-33 app (strict CSP, real CSRF), as administrator, in a tab of
    its own: an imported role on the role page says "⇄ from IdP" (symbol AND word) with its source, the last delivery and
    its display name; the import card lists a skipped group with its reason and a sign-in without the claim; the
    permission matrix marks the imported role's column, and a tick there gives the person the permission — 390 px light
    and dark without sideways scrolling. `TINYSESAM_SCREENSHOTS=<dir>` keeps screenshots."""
    port = _cdp_port()
    tab = json.load(urllib.request.urlopen(urllib.request.Request(
        f"http://127.0.0.1:{port}/json/new?about:blank", method="PUT")))
    carol = t33.store.get_user_by_name("carol")["id"]
    before = (t33.cfg.available_roles, t33.cfg.apps, t33.cfg.oidc_group_import, t33.cfg.idp_group_labels)
    t33.cfg.available_roles = ["editor"]
    t33.cfg.apps = {"docs": {"name": "Docs", "permissions": [{"name": "docs.read", "label": {"en": "Read documents"}}]}}
    t33.cfg.oidc_group_import = True
    t33.cfg.idp_group_labels = {"team-docs": "Docs team"}
    t33._register_config_permissions()
    t33.store.set_roles(carol, ["editor"])          # T-135: one role by hand beside the imported one
    t33._import_idp_groups(carol, "oidc", ["team-docs", "editor"])
    t33.store.note_idp_groups("saml", missing=True)
    async with websockets.connect(tab["webSocketDebuggerUrl"], max_size=30_000_000) as ws:
        p = Page(ws)
        for domain in ("Page", "Runtime", "Network"):
            await p.cmd(f"{domain}.enable")
        await p.cmd("Page.addScriptToEvaluateOnNewDocument", source=(
            "window.__csp=[];addEventListener('securitypolicyviolation',function(e){"
            "window.__csp.push(e.effectiveDirective+' blocked '+(e.blockedURI||'inline'))})"))
        try:
            await _idp_import_panel(p, carol)
        finally:
            t33._import_idp_groups(carol, "oidc", [])
            t33.store.set_roles(carol, [])
            t33.cfg.available_roles, t33.cfg.apps, t33.cfg.oidc_group_import, t33.cfg.idp_group_labels = before
            t33._register_config_permissions()
            t33.store.delete_orphaned_permission("docs", "docs.read")
            t33.store.delete_catalog_roles_if_unused(["team-docs"])
            t33.store._exec("DELETE FROM setting WHERE key='idp_group_notes'")
            await p.cmd("Emulation.clearDeviceMetricsOverride")


async def _idp_import_panel(p, carol):
    import base64
    shots = os.environ.get("TINYSESAM_SCREENSHOTS", "")

    async def shot(name):
        if shots:
            os.makedirs(shots, exist_ok=True)
            data = (await p.cmd("Page.captureScreenshot", format="png", captureBeyondViewport=True))["data"]
            with open(os.path.join(shots, name), "wb") as fh:
                fh.write(base64.b64decode(data))

    boss = t33.store.get_user_by_name("boss")["id"]
    token, _ = t33.start_session(boss, "password")
    await p.cmd("Network.clearBrowserCookies")
    await p.cmd("Network.setCookie", name=t33.session_cookie_name, value=token, url=T33)
    await p.cmd("Page.navigate", url=T33 + "/auth/admin#roles")
    await p.until("!!document.getElementById('nr') && !!document.querySelector('.importcard')", "roles page not built")
    line = await p.js("[...document.querySelectorAll('.rolecard .line')].map(l=>l.innerText)"
                      ".find(t=>t.startsWith('team-docs'))||''")
    assert "⇄ from IdP (OIDC) — last delivered" in line and "Docs team" in line and "In use" in line, line
    card = await p.js("document.querySelector('.importcard').innerText")
    assert "group import" in card.lower(), card          # the h2 is upper-cased by the stylesheet
    assert "⚠ Not imported: editor (OIDC) — a role of the configuration has this name" in card, card
    assert "⚠ SAML: the last sign-in carried no group claim" in card, card
    await shot("idp-roles-1280.png")
    # The permission matrix marks the imported role's column; a tick assigns, and the person holds the permission.
    await p.js("location.hash='#perms';true")
    await p.until("!!document.querySelector('table.permgrid')", "permission matrix not built")
    heads = await p.js("[...document.querySelectorAll('table.permgrid thead th')].map(t=>t.innerText)")
    marked = [h for h in heads if h.startswith("team-docs")]
    assert marked and "⇄ from IdP" in marked[0], heads
    assert not [h for h in heads if h.startswith("editor") and "from IdP" in h], heads
    col = heads.index(marked[0])
    await p.js(f"document.querySelector('table.permgrid tbody tr').children[{col}]"
               ".querySelector('input[type=checkbox]').click();true")
    await until_py(lambda: t33.has_permission(t33.get_user(carol), "docs.read", app="docs"), "tick did not assign")
    await shot("idp-perms-1280.png")
    # B-19: an assignment of a role that left the configuration and the catalog — suspended at start — has a column of
    # its own, marked with the symbol AND the word; its cell says "suspended" and the button withdraws it.
    t33.store._exec("INSERT INTO role_permission(role, app, name, active, granted_at, granted_by) "
                    "VALUES ('gone-role', 'docs', 'docs.read', 1, 1, 'boss')")
    assert [r["role"] for r in t33._suspend_removed_role_permissions()] == ["gone-role"]
    await p.js("permsview();true")
    await p.until("!!document.querySelector('table.permgrid th.removedrole')", "no column for the removed role")
    head = await p.js("document.querySelector('table.permgrid th.removedrole').innerText")
    assert head.startswith("gone-role") and "⊘ Role removed — grants nothing" in head, head
    cell = await p.js("document.querySelector('table.permgrid td.removedcell').innerText")
    assert "⏸ suspended" in cell and "Withdraw" in cell, cell
    await shot("removed-role-perms-1280.png")
    await p.js("document.querySelector('table.permgrid td.removedcell button').click();true")
    await until_py(lambda: "gone-role" not in t33.app_permissions("docs")[0]["suspended_roles"],
                   "the withdraw button did not withdraw")
    await p.until("!document.querySelector('table.permgrid th.removedrole')", "the removed role's column stayed")
    # T-135: the account page lists each held role with where it comes from — the imported one "⇄ from IdP (OIDC)"
    # with its last delivery, the one given by hand "✋ assigned by hand" (symbol AND word).
    sources_js = ("JSON.stringify(Object.fromEntries([...document.querySelectorAll('ul.rolesrc li')]"
                  ".map(li=>[li.dataset.role,li.querySelector('.muted').innerText])))")

    async def role_sources():
        await p.until("!!document.querySelector('ul.rolesrc li')", "no role sources on the account page")
        return json.loads(await p.js(sources_js))

    await p.js(f"location.hash='#user/{carol}';true")
    got = await role_sources()
    assert set(got) == {"editor", "team-docs"}, got
    assert got["editor"] == "✋ assigned by hand", got
    assert got["team-docs"].startswith("⇄ from IdP (OIDC) — last delivered ") and "by hand" not in got["team-docs"], got
    await shot("role-sources-1280.png")
    await p.cmd("Emulation.setDeviceMetricsOverride", width=390, height=844, deviceScaleFactor=1, mobile=True)
    for theme in ("light", "dark"):
        await p.js(f"localStorage.setItem('themeMode','{theme}');true")
        await p.cmd("Page.navigate", url="about:blank")
        await asyncio.sleep(0.2)
        await p.cmd("Page.navigate", url=T33 + "/auth/admin#roles")
        await p.until("!!document.querySelector('.importcard')", "roles page not built")
        await asyncio.sleep(0.3)
        width = await p.js("document.documentElement.scrollWidth")
        assert width <= 390, f"{theme} roles with the import card: {width}px wide at 390px"
        await shot(f"idp-roles-390-{theme}.png")
        await p.js(f"location.hash='#user/{carol}';true")
        assert (await role_sources())["editor"] == "✋ assigned by hand", theme
        assert await p.js("document.documentElement.classList.contains('dark')") == (theme == "dark"), theme
        width = await p.js("document.documentElement.scrollWidth")
        assert width <= 390, f"{theme} account page with the role sources: {width}px wide at 390px"
        await shot(f"role-sources-390-{theme}.png")
    viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
    assert viol == "[]", f"CSP violation on the import panel: {viol}"
    assert not p.console, f"console errors: {p.console[:2]}"
    print("  group import: role page marks the imported role (⇄ symbol and word, source, last delivery, label), the "
          "import card lists a skipped group and a missing claim, the matrix marks the column and a tick assigns, 390px "
          "light/dark (strict CSP); the account page lists each role with its source — ⇄ from IdP (OIDC) with the last "
          "delivery, ✋ assigned by hand (T-135)")


async def provisioning_panel(_first):
    """Account API, stage B, in a real browser on the T-33 app (strict CSP, real CSRF), as administrator: the type column
    marks an application's account ("App: Example"), the filter by application, the account page names the managing
    application (also "(not configured)") and the end of a pending deletion; "Cancel deletion", "Take over for …" and
    "Release" work; light and dark at 375 and 390 px without sideways scrolling. `TINYSESAM_SCREENSHOTS=<dir>` keeps
    screenshots."""
    port = _cdp_port()
    tab = json.load(urllib.request.urlopen(urllib.request.Request(
        f"http://127.0.0.1:{port}/json/new?about:blank", method="PUT")))
    async with websockets.connect(tab["webSocketDebuggerUrl"], max_size=30_000_000) as ws:
        p = Page(ws)
        for domain in ("Page", "Runtime", "Network"):
            await p.cmd(f"{domain}.enable")
        await p.cmd("Page.addScriptToEvaluateOnNewDocument", source=(
            "window.__csp=[];addEventListener('securitypolicyviolation',function(e){"
            "window.__csp.push(e.effectiveDirective+' blocked '+(e.blockedURI||'inline'))})"))
        before = (t33.cfg.available_roles, t33.cfg.apps)
        t33.cfg.available_roles = list(t33.cfg.available_roles) + ["example-member", "example-editor"]
        t33.cfg.apps = {"example": {"account": "svc-example", "name": {"en": "Example", "de": "Beispiel"},
                                    "provisioning": {"roles": ["example-member", "example-editor"],
                                                     "scopes": ["users:read", "users:delete"]}}}
        try:
            await _provisioning_panel(p)
        finally:
            t33.cfg.available_roles, t33.cfg.apps = before
            await p.cmd("Emulation.clearDeviceMetricsOverride")


async def _provisioning_panel(p):
    import base64
    failed_before = len(p.failed)
    shots = os.environ.get("TINYSESAM_SCREENSHOTS", "")
    st = t33.store
    boss = st.get_user_by_name("boss")["id"]
    managed = t33.create_user("app-lena", roles=["example-member"])
    st.adopt_account(managed, "example")
    st.schedule_deletion(managed, int(time.time()) + 7 * 86400)
    orphan = t33.create_user("app-old", roles=["example-member"])
    st._exec("UPDATE users SET managed_by='retired' WHERE id=?", (orphan,))
    cand = t33.create_user("app-cand", roles=["example-editor"])
    bare = t33.create_user("app-bare", roles=[])
    token, _ = t33.start_session(boss, "password")
    await p.cmd("Network.clearBrowserCookies")
    await p.cmd("Network.setCookie", name=t33.session_cookie_name, value=token, url=T33)

    async def shot(name):
        if not shots:
            return
        os.makedirs(shots, exist_ok=True)
        data = (await p.cmd("Page.captureScreenshot", format="png", captureBeyondViewport=True))["data"]
        with open(os.path.join(shots, name), "wb") as fh:
            fh.write(base64.b64decode(data))

    async def open_admin(where=""):
        await p.cmd("Page.navigate", url=T33 + "/auth/admin" + where)
        await p.until("!!document.querySelector('table.ulist') || !!document.querySelector('h2.uname')", "not built")

    await open_admin()
    row = f"document.querySelector('table.ulist a[href=\"#user/{managed}\"]').closest('tr')"
    await p.until(f"!!document.querySelector('table.ulist a[href=\"#user/{managed}\"]')", "list without the account")
    assert await p.js(f"{row}.querySelector('td.type').innerText.includes('App: Example')"), "no application mark"
    assert "deleted on" in await p.js(f"{row}.innerText"), "no end of the deletion in the list"
    # The filter by application: configured ones, a retired one marked, and "no application".
    options = await p.js("[...document.querySelectorAll('#uf option')].map(o=>o.value+'='+o.textContent).join('|')")
    assert "example=App: Example" in options and "retired=App: retired (not configured)" in options, options
    assert "=No application" in options and "*=All applications" in options, options
    visible = "[...document.querySelectorAll('table.ulist tbody tr')].filter(t=>!t.hidden).map(t=>t.dataset.app)"
    await p.js("{const f=document.getElementById('uf');f.value='example';f.dispatchEvent(new Event('change',"
               "{bubbles:true}))}true")
    assert await p.js(f"{visible}.join(',')") == "example", await p.js(f"{visible}.join(',')")
    await p.js("{const f=document.getElementById('uf');f.value='';f.dispatchEvent(new Event('change',{bubbles:true}))}"
               "true")
    assert await p.js(f"!{visible}.some(a=>a) && {visible}.length>1"), "the filter 'no application' shows app accounts"
    # The account page: managed by, the deletion and its cancellation.
    await open_admin(f"#user/{managed}")
    await p.until("!!document.querySelector('dd.managed')", "no 'Managed by' on the account page")
    assert "Example" in await p.js("document.querySelector('dd.managed').innerText")
    assert await p.js("!!document.querySelector('.appcard [data-on=restore]')"), "no 'Cancel deletion'"
    await p.js("document.querySelector('.appcard [data-on=restore]').click();true")
    await until_py(lambda: st.get_user(managed)["delete_after"] is None, "„Cancel deletion“ without effect")
    await p.until("!document.querySelector('.appcard [data-on=restore]')", "the page did not reload after cancelling")
    await open_admin(f"#user/{orphan}")
    await p.until("!!document.querySelector('dd.managed')", "no 'Managed by' for the retired application")
    assert "(not configured)" in await p.js("document.querySelector('dd.managed').innerText")
    # The hint: an account without a role, no application can take it over (a note, no block); a fitting one has none.
    await open_admin(f"#user/{bare}")
    await p.until("!!document.querySelector('.appcard .noappfits')", "no hint for an account without a role")
    assert "No application can take over" in await p.js("document.querySelector('.appcard .noappfits').innerText")
    await open_admin(f"#user/{cand}")
    await p.until("!!document.querySelector('.appcard [data-on=adopt]')", "no 'Take over for' for a fitting account")
    assert await p.js("!document.querySelector('.appcard .noappfits')"), "a fitting account got the hint"
    # Take over for … and release.
    await open_admin(f"#user/{cand}")
    await p.until("!!document.querySelector('.appcard [data-on=adopt]')", "no 'Take over for'")
    await p.js("document.querySelector('.appcard [data-on=adopt]').click();true")
    await until_py(lambda: st.get_user(cand)["managed_by"] == "example", "„Take over for“ without effect")
    await p.until("!!document.querySelector('.appcard [data-on=release]')", "no 'Release' after taking over")
    await p.js("document.querySelector('.appcard [data-on=release]').click();true")
    await p.answer()
    await until_py(lambda: st.get_user(cand)["managed_by"] is None, "„Release“ without effect")
    st.schedule_deletion(managed, int(time.time()) + 7 * 86400)
    # Phone widths, light and dark: no sideways scrolling on the list and the account page.
    for width in (375, 390):
        await p.cmd("Emulation.setDeviceMetricsOverride", width=width, height=844, deviceScaleFactor=1, mobile=True)
        for theme in ("light", "dark"):
            await p.js(f"localStorage.setItem('themeMode','{theme}');true")
            for where, name in (("", "list"), (f"#user/{managed}", "account"), (f"#user/{bare}", "hint")):
                await open_admin(where)
                await asyncio.sleep(0.3)
                assert await p.js("document.documentElement.classList.contains('dark')") == (theme == "dark")
                over = await p.js("document.documentElement.scrollWidth - window.innerWidth")
                assert over <= 0, f"{theme} {name} at {width}px scrolls sideways ({over}px)"
                await shot(f"provisioning-{name}-{theme}-{width}.png")
    viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
    assert viol == "[]", f"CSP violation in the accounts panel: {viol}"
    assert not p.console, f"console errors: {p.console[:2]}"
    assert p.failed[failed_before:] == [], f"broken requests: {p.failed[failed_before:][:3]}"
    print("  account API in the panel: „App: Example“, filter by application, „Managed by“ (also not configured), "
          "cancel deletion, take over, release; 375/390 px light/dark (strict CSP)")


async def top_bar(_first):
    """T-64 in a real browser on the T-33 app (strict CSP, real CSRF), in a tab of its own (real key presses, see
    `own_dialogs`): the account menu opens and closes by click, outside click and Escape (focus back on the button),
    the admin entry only for admins, Light/Dark/System switch the class `dark` before the first paint and survive a
    reload, sign-out works, and at phone width the links sit in the menu without sideways scrolling."""
    port = _cdp_port()
    tab = json.load(urllib.request.urlopen(urllib.request.Request(
        f"http://127.0.0.1:{port}/json/new?about:blank", method="PUT")))
    async with websockets.connect(tab["webSocketDebuggerUrl"], max_size=30_000_000) as ws:
        p = Page(ws)
        for domain in ("Page", "Runtime", "Network"):
            await p.cmd(f"{domain}.enable")
        # CSP listener, and the state of <html> at the moment <body> is parsed — before the first paint. Is the class
        # already right there, nothing flashes.
        await p.cmd("Page.addScriptToEvaluateOnNewDocument", source=(
            "window.__csp=[];addEventListener('securitypolicyviolation',function(e){"
            "window.__csp.push(e.effectiveDirective+' blocked '+(e.blockedURI||'inline'))});"
            "new MutationObserver(function(m,o){if(document.body){window.__darkAtBody="
            "document.documentElement.classList.contains('dark');o.disconnect()}})"
            ".observe(document,{childList:true,subtree:true})"))
        await _top_bar(p)


async def _top_bar(p):
    failed_before = len(p.failed)

    async def go(path):
        await p.js("window.__old=true")
        await p.cmd("Page.navigate", url=T33 + path)
        await p.until("window.__old===undefined && document.readyState==='complete'", f"page {path} did not load")

    async def as_user(name):
        await p.cmd("Network.clearBrowserCookies")
        token, _ = t33.start_session(t33.store.get_user_by_name(name)["id"], "password")
        await p.cmd("Network.setCookie", name=t33.session_cookie_name, value=token, url=T33)

    async def is_open():
        return await p.js("document.querySelector('.tsbar-btn').getAttribute('aria-expanded')==='true'"
                          " && !document.querySelector('.tsbar-pop').hidden")

    async def no_csp(where):
        viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
        assert viol == "[]", f"CSP violation on {where}: {viol}"

    await p.cmd("Emulation.setDeviceMetricsOverride", width=1280, height=820, deviceScaleFactor=1, mobile=False)
    await p.cmd("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": "light"}])

    # 1) Sign-in page: logo and name, no menu.
    await p.cmd("Network.clearBrowserCookies")
    await go("/auth/login")
    assert await p.js("document.querySelectorAll('header.tsbar').length") == 1, "no top bar on the sign-in page"
    assert await p.js("!document.querySelector('.tsbar-btn') && !document.querySelector('.tsbar-links')"), \
        "the sign-in page must show logo and name only"
    await no_csp("the sign-in page")

    # 2) Menu: click, outside click, Escape — for a non-admin without the admin entry.
    await as_user("carol")
    await go("/auth/account")
    await no_csp("the account page")
    assert not await is_open(), "menu open on load"
    assert await p.js("[...document.querySelectorAll('.tsbar-links a')].map(a=>a.textContent).join()") == "Home,Docs"
    await p.js("document.querySelector('.tsbar-btn').click();true")
    assert await is_open(), "click does not open the menu"
    assert not await p.js("!!document.querySelector('.tsbar-pop a[href$=\"/auth/admin\"]')"), \
        "admin entry shown to a non-admin"
    await p.js("document.querySelector('.tsmain h1').click();true")
    assert not await is_open(), "a click outside does not close the menu"
    await p.js("document.querySelector('.tsbar-btn').focus();document.querySelector('.tsbar-btn').click();"
               "document.querySelector('.tsbar-pop a').focus();true")
    await p.key("Escape")
    assert not await is_open(), "Escape does not close the menu"
    assert await p.js("document.activeElement===document.querySelector('.tsbar-btn')"), \
        "Escape does not put the focus back on the menu button"
    print("  top bar: menu opens by click, closes by outside click and Escape (focus back), no admin entry for a user")

    # 3) Light/dark/system: the C22 switch, before the first paint, kept over a reload.
    async def pick(mode):
        if not await is_open():
            await p.js("document.querySelector('.tsbar-btn').click();true")
        await p.js(f"document.querySelector('[data-theme-mode={mode}]').click();true")

    async def dark():
        return await p.js("document.documentElement.classList.contains('dark')")
    await pick("dark")
    assert await dark() and await p.js("localStorage.getItem('themeMode')") == "dark", "Dark does not switch"
    assert await p.js("document.querySelector('[data-theme-mode=dark]').getAttribute('aria-pressed')") == "true"
    await go("/auth/account")
    assert await dark(), "Dark is not kept over a reload"
    assert await p.js("window.__darkAtBody") is True, "the class `dark` comes only after the first paint (flash)"
    assert await p.js("getComputedStyle(document.body).backgroundColor") == "rgb(15, 17, 21)", "dark tokens not applied"
    await pick("light")
    assert not await dark() and await p.js("localStorage.getItem('themeMode')") == "light"
    await go("/auth/account")
    assert await p.js("window.__darkAtBody") is False and not await dark(), "Light is not kept over a reload"
    assert await p.js("getComputedStyle(document.body).backgroundColor") == "rgb(246, 247, 249)", \
        "light tokens not applied"
    await pick("system")
    assert await p.js("localStorage.getItem('themeMode')") is None, "System must remove the stored choice"
    await p.cmd("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": "dark"}])
    await p.until("document.documentElement.classList.contains('dark')", "System does not follow a dark system setting")
    await p.cmd("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": "light"}])
    await p.until("!document.documentElement.classList.contains('dark')", "System does not follow back to light")
    print("  top bar: Light/Dark/System switch `dark` on <html>, set before the first paint, kept over a reload")

    # 4) Admin: the entry is there and leads to the panel, whose bar marks it.
    await as_user("boss")
    await go("/auth/account")
    assert await p.js("!!document.querySelector('.tsbar-pop a[href$=\"/auth/admin\"]')"), "no admin entry for an admin"
    await go("/auth/admin")
    assert await p.js("document.querySelector('.tsbar-pop a[href$=\"/auth/admin\"]').getAttribute('aria-current')") \
        == "page", "the panel does not mark its own entry"
    await no_csp("the admin panel")

    # 5) Phone width: links in the menu, tap targets ≥ 44 px, no sideways scrolling (account page and panel).
    await p.cmd("Emulation.setDeviceMetricsOverride", width=390, height=844, deviceScaleFactor=1, mobile=True)
    for path in ("/auth/account", "/auth/admin"):
        await go(path)
        await p.js("new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))")
        assert await p.js("document.documentElement.scrollWidth<=innerWidth"), f"sideways scrolling on {path}"
        assert await p.js("getComputedStyle(document.querySelector('.tsbar-links')).display") == "none", path
        await p.js("document.querySelector('.tsbar-btn').click();true")
        assert await p.js("[...document.querySelectorAll('.tsbar-mlinks a')].filter(a=>a.offsetHeight).length") == 2, \
            f"the links are not in the menu on {path}"
        small = await p.js("[...document.querySelectorAll('.tsbar-btn,.tsbar-brand,.tsbar-item,.tsbar-theme button')]"
                           ".filter(e=>e.offsetHeight&&e.getBoundingClientRect().height<44).map(e=>e.className||e.tagName)")
        assert not small, f"tap targets under 44 px on {path}: {small}"
        pop = await p.js("JSON.stringify(document.querySelector('.tsbar-pop').getBoundingClientRect())")
        box = json.loads(pop)
        assert box["left"] >= 0 and box["right"] <= 390, f"the menu leaves the screen on {path}: {box}"
        # topbar_menu_links: below "Signed in as", after the bar links, before "Account" — in the rendered order.
        order = await p.js("[...document.querySelectorAll('.tsbar-pop a')].filter(a=>a.offsetHeight)"
                           ".map(a=>a.textContent.trim()).join()")
        assert order.startswith("Home,Docs,My things,Account"), f"menu order at 390 px on {path}: {order}"
    print("  top bar at 390 px: links in the menu (bar links, then menu links, then Account), tap targets ≥ 44 px, "
          "menu on screen, no sideways scrolling")
    await p.cmd("Emulation.setDeviceMetricsOverride", width=1280, height=820, deviceScaleFactor=1, mobile=False)
    await go("/auth/account")
    await p.js("document.querySelector('.tsbar-btn').click();true")
    order = await p.js("[...document.querySelectorAll('.tsbar-pop a')].filter(a=>a.offsetHeight)"
                       ".map(a=>a.textContent.trim()).join()")
    assert order.startswith("My things,Account"), f"menu order at 1280 px: {order}"
    print("  top bar at 1280 px: the menu link comes right after “Signed in as”, before Account")

    # 6) Sign out through the menu: a POST with the CSRF field, the session is gone.
    await go("/auth/account")
    await p.js("window.__old=true;document.querySelector('.tsbar-btn').click();"
               "document.querySelector('.tsbar-pop form button[type=submit]').click();true")
    await p.until("window.__old===undefined && document.readyState==='complete'", "sign-out did not navigate")
    r = await p.cmd("Runtime.evaluate", awaitPromise=True, returnByValue=True, expression=(
        "fetch('/auth/me',{headers:{Accept:'application/json'}}).then(r=>r.status)"))
    assert r["result"]["value"] == 401, f"still signed in after the menu's sign-out: {r}"
    await p.js("localStorage.removeItem('themeMode');true")
    await p.cmd("Emulation.setEmulatedMedia", features=[])
    assert not p.console, f"console errors: {p.console[:2]}"
    broken = [f for f in p.failed[failed_before:] if f != (401, T33 + "/auth/me")]   # the probe above answers 401
    assert not broken, f"broken requests: {broken[:3]}"
    print("  top bar: sign-out from the menu ends the session (POST with CSRF)")


async def approvals_page(_first):
    """T-89 in a real browser on the T-33 app (strict CSP, real CSRF), in a tab of its own: the account menu shows
    "Approvals (n)" with the number on the menu button, the list leads to the approval page, which shows the summary,
    the match code and the ⚠ for a permanent action, stays on screen at 375 px in light and dark without sideways
    scrolling, and confirms with the password of THIS approval (a POST with CSRF) — no CSP violation, no console
    error. The page is never framed: `frame-ancestors 'none'`."""
    port = _cdp_port()
    tab = json.load(urllib.request.urlopen(urllib.request.Request(
        f"http://127.0.0.1:{port}/json/new?about:blank", method="PUT")))
    async with websockets.connect(tab["webSocketDebuggerUrl"], max_size=30_000_000) as ws:
        p = Page(ws)
        for domain in ("Page", "Runtime", "Network"):
            await p.cmd(f"{domain}.enable")
        await p.cmd("Page.addScriptToEvaluateOnNewDocument", source=(
            "window.__csp=[];addEventListener('securitypolicyviolation',function(e){"
            "window.__csp.push(e.effectiveDirective+' blocked '+(e.blockedURI||'inline'))})"))
        try:
            await _approvals_page(p)
            await _reset_access_page(p)
            await _app_action_page(p)
        finally:
            await p.cmd("Emulation.clearDeviceMetricsOverride")
            await p.js("localStorage.removeItem('themeMode');true")


async def _approvals_page(p):
    failed_before = len(p.failed)
    boss = t33.store.get_user_by_name("boss")["id"]
    victim = t33.create_api_key(boss, name="old-ci")
    asker = t33.create_api_key(boss, name="claude")["key"]
    created = urllib.request.urlopen(urllib.request.Request(
        T33 + "/auth/api/approvals", method="POST", headers={"X-Api-Key": asker, "Content-Type": "application/json"},
        data=json.dumps({"type": "tinysesam.apikey.revoke", "fields": {"key": str(victim["id"])}}).encode()))
    approval = json.load(created)
    assert created.status == 201 and approval["state"] == "pending", approval
    token, _ = t33.start_session(boss, "password")
    await p.cmd("Network.clearBrowserCookies")
    await p.cmd("Network.setCookie", name=t33.session_cookie_name, value=token, url=T33)
    # 1) The account menu: number and word, the number on the menu button too.
    await p.cmd("Page.navigate", url=T33 + "/auth/account")
    await p.until("!!document.querySelector('.tsbar-btn')", "account page without the top bar")
    entry = await p.js("(document.querySelector('.tsbar-pop a[href$=\"/auth/approvals\"]')||{}).textContent||''")
    assert entry.strip() == "Approvals (1)", f"menu entry: {entry!r}"
    assert await p.js("document.querySelector('.tsbar-btn .tsbar-count').textContent") == "1"
    assert "Approvals (1)" in await p.js("document.querySelector('.tsbar-btn').getAttribute('aria-label')")
    # 2) The list leads to the page.
    await p.cmd("Page.navigate", url=T33 + "/auth/approvals")
    await p.until(f"!!document.querySelector('a[data-apv=\"{approval['id']}\"]')", "the request is not listed")
    await p.js(f"document.querySelector('a[data-apv=\"{approval['id']}\"]').click();true")
    await p.until("!!document.getElementById('apvform')", "the approval page did not open")
    assert await p.js("document.getElementById('apvcode').textContent") == approval["match_code"]
    assert "old-ci" in await p.js("document.getElementById('apvsum').textContent")
    assert "⚠" in await p.js("document.getElementById('apvirrev').textContent"), "no ⚠ for a permanent action"
    r = await p.cmd("Runtime.evaluate", awaitPromise=True, returnByValue=True, expression=(
        "fetch(location.href).then(r=>[r.headers.get('content-security-policy'),r.headers.get('x-frame-options')])"))
    policy, xfo = r["result"]["value"]
    assert "frame-ancestors 'none'" in policy and xfo == "DENY", (policy, xfo)
    # 3) 375 px, light and dark: on screen, no sideways scrolling, the theme applied.
    await p.cmd("Emulation.setDeviceMetricsOverride", width=375, height=812, deviceScaleFactor=1, mobile=True)
    for theme in ("light", "dark"):
        await p.js(f"localStorage.setItem('themeMode','{theme}');true")
        await p.cmd("Page.navigate", url=T33 + f"/auth/approvals/{approval['id']}")
        await p.until("!!document.getElementById('apvform')", "page not built")
        await p.js("new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))")
        assert await p.js("document.documentElement.classList.contains('dark')") == (theme == "dark")
        width = await p.js("document.documentElement.scrollWidth")
        assert width <= 375, f"{theme}: {width}px wide at 375px"
        buttons = await p.js("[...document.querySelectorAll('#apvyes,#apvno')].map(b=>b.getBoundingClientRect().height)")
        assert all(h >= 44 for h in buttons), f"{theme}: buttons too small {buttons}"
    # 4) Confirm with the password: the key is revoked, the page says so.
    await p.js("document.querySelector('input[name=password]').value='boss-pw-12345';"
               "document.getElementById('apvyes').click();true")
    await p.until("!!document.getElementById('apvstate')", "no result page after confirming")
    assert await p.js("document.getElementById('apvstate').dataset.state") == "consumed"
    await until_py(lambda: t33.store.get_api_key(victim["id"])["revoked"], "the key was not revoked")
    assert t33.store.get_approval(approval["id"])["result"] == "ok"
    viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
    assert viol == "[]", f"CSP violation on the approval pages: {viol}"
    assert not p.console, f"console errors: {p.console[:2]}"
    assert p.failed[failed_before:] == [], f"broken requests: {p.failed[failed_before:][:3]}"
    print("  approvals: menu 'Approvals (1)' with the number on the button, list → page (code, ⚠, summary), "
          "frame-ancestors 'none', 375px light/dark without sideways scrolling, confirmed with the password (strict CSP)")


async def _reset_access_page(p):
    """The approval type `tinysesam.account.reset_access` on the T-33 app: an application (its service account) asks,
    the team admin holding `approver_role` sees the summary in words ("Reset the access of … for Example: …"), the ⚠
    warning with its own text and the sign-in methods, at 375 px in light and dark without sideways scrolling, and
    confirms with the password; the application then picks up the new link exactly once."""
    failed_before = len(p.failed)
    before = (t33.cfg.available_roles, getattr(t33.cfg, "apps", None))
    t33.cfg.available_roles = ["example-member", "example-approver"]
    t33.cfg.apps = {"example": {"account": "svc-example", "name": {"en": "Example", "de": "Beispiel"},
                                "provisioning": {"roles": ["example-member"], "scopes": ["users:reset"],
                                                 "approver_role": "example-approver"}}}
    try:
        svc = t33.store.get_user_by_name("svc-example")
        svc_id = svc["id"] if svc else t33.create_service("svc-example")
        app_key = t33.create_api_key(svc_id, name="example")["key"]
        lead = t33.create_user("lead90", password="lead90-pw-12345", roles=["example-approver"])
        member = t33._create_account("mia90", roles=["example-member"], managed_by="example")
        t33.set_password(member, "mia90-pw-123456")
        t33.store.mark_login(member, int(time.time()) - 60)
        created = urllib.request.urlopen(urllib.request.Request(
            T33 + "/auth/api/approvals", method="POST",
            headers={"X-Api-Key": app_key, "Content-Type": "application/json"},
            data=json.dumps({"type": "tinysesam.account.reset_access", "subject": str(lead),
                             "fields": {"account": str(member)}}).encode()))
        approval = json.load(created)
        assert created.status == 201 and approval["state"] == "pending", approval
        token, _ = t33.start_session(lead, "password")
        await p.cmd("Network.clearBrowserCookies")
        await p.cmd("Network.setCookie", name=t33.session_cookie_name, value=token, url=T33)
        await p.cmd("Emulation.setDeviceMetricsOverride", width=375, height=812, deviceScaleFactor=1, mobile=True)
        for theme in ("light", "dark"):
            await p.js(f"localStorage.setItem('themeMode','{theme}');true")
            await p.cmd("Page.navigate", url=T33 + f"/auth/approvals/{approval['id']}")
            await p.until("!!document.getElementById('apvform')", "reset page not built")
            await p.js("new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))")
            assert await p.js("document.documentElement.classList.contains('dark')") == (theme == "dark")
            summary = await p.js("document.getElementById('apvsum').textContent")
            assert summary.startswith(f"Reset the access of mia90 (#{member}) for Example"), summary
            warn = await p.js("document.getElementById('apvirrev').textContent")
            assert "⚠" in warn and "stop working at once" in warn, warn
            assert "password" in await p.js("document.querySelector('table.qrinfo').textContent")
            width = await p.js("document.documentElement.scrollWidth")
            assert width <= 375, f"{theme}: {width}px wide at 375px"
        await p.js("document.querySelector('input[name=password]').value='lead90-pw-12345';"
                   "document.getElementById('apvyes').click();true")
        await p.until("!!document.getElementById('apvstate')", "no result page after confirming")
        await until_py(lambda: t33.store.get_password_hash(member) is None, "the password was not deleted")
        out = json.load(urllib.request.urlopen(urllib.request.Request(
            T33 + f"/auth/api/approvals/{approval['id']}", headers={"X-Api-Key": app_key})))
        assert out["state"] == "consumed" and out["output"]["signin_url"].startswith(T33 + "/auth/magic/"), out
        again = json.load(urllib.request.urlopen(urllib.request.Request(
            T33 + f"/auth/api/approvals/{approval['id']}", headers={"X-Api-Key": app_key})))
        assert "output" not in again, again
        viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
        assert viol == "[]", f"CSP violation on the reset page: {viol}"
        assert not p.console, f"console errors: {p.console[:2]}"
        assert p.failed[failed_before:] == [], f"broken requests: {p.failed[failed_before:][:3]}"
    finally:
        t33.cfg.available_roles, t33.cfg.apps = before
    print("  reset access: summary in words, ⚠ with its own warning, methods; 375px light/dark without sideways "
          "scrolling; confirmed with the password; the application picks up the link once (strict CSP)")


async def _app_action_page(p):
    """An application action (T-89 stage B) on the T-33 app, entered from the application (browser entry): the page
    shows the application's name, the operator's text with the value of a field — `<script>` and a right-to-left run in
    it — as text in its own `<bdi>`, the ⚠ for a permanent action and the code; at 375 px in light and dark no sideways
    scrolling; confirmed with the password, the browser lands on the registered return address of ANOTHER origin (the
    page's `form-action` names it) with `approval` and `state` only, and the application picks the confirmation up once
    and checks it. `TINYSESAM_SCREENSHOTS=<dir>` keeps the page at 375 px light and dark."""
    import base64
    from urllib.parse import parse_qs, urlsplit
    from tinysesam import approval_token
    failed_before = len(p.failed)
    shots = os.environ.get("TINYSESAM_SCREENSHOTS", "")
    back = BASE + "/demo"
    before = (getattr(t33.cfg, "apps", None),)
    t33.cfg.apps = {"example": {"account": "svc-example-b", "name": {"en": "Example Team"}, "approvals": {
        "return_urls": [back],
        "types": {"example.collection.delete_permanently": {
            "fields": {"collection": {"type": "string", "max": 64, "pattern": "^[A-Za-z0-9_-]{1,64}$"},
                       "name": {"type": "string", "max": 120}},
            "title": {"en": "Delete collection permanently"},
            "summary": {"en": "Permanently delete the collection {name} ({collection}). This cannot be undone."},
            "irreversible": True}}}}}
    try:
        svc_id = t33.create_service("svc-example-b")
        app_key = t33.create_api_key(svc_id, name="example")["key"]
        owner = t33.create_user("owner89", password="own89-pw-12345")
        fields = {"collection": "c_81f2", "name": "<script>alert(1)</script> \u05e4\u05e8\u05d5\u05d9\u05e7\u05d8 Alpha"}
        created = urllib.request.urlopen(urllib.request.Request(
            T33 + "/auth/api/approvals", method="POST",
            headers={"X-Api-Key": app_key, "Content-Type": "application/json"},
            data=json.dumps({"type": "example.collection.delete_permanently", "subject": str(owner),
                             "fields": fields, "return_url": back, "state": "st-89.browser"}).encode()))
        approval = json.load(created)
        assert created.status == 201, approval
        token, _ = t33.start_session(owner, "password")
        await p.cmd("Network.clearBrowserCookies")
        await p.cmd("Network.setCookie", name=t33.session_cookie_name, value=token, url=T33)
        await p.cmd("Emulation.setDeviceMetricsOverride", width=375, height=812, deviceScaleFactor=1, mobile=True)
        for theme in ("light", "dark"):
            await p.js(f"localStorage.setItem('themeMode','{theme}');true")
            await p.cmd("Page.navigate", url=approval["approve_url"])
            await p.until("!!document.getElementById('apvform')", "application action page not built")
            await p.js("new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))")
            assert await p.js("document.documentElement.classList.contains('dark')") == (theme == "dark")
            assert await p.js("document.getElementById('apvapp').textContent") == "Example Team"
            assert await p.js("document.querySelector('h1').textContent") == "Delete collection permanently"
            values = await p.js("[...document.querySelectorAll('#apvsum bdi')].map(b=>b.textContent)")
            assert values == [fields["name"], "c_81f2"], values
            assert await p.js("document.querySelectorAll('#apvsum script, .tsmain script:not([nonce])').length") == 0
            assert "⚠" in await p.js("document.getElementById('apvirrev').textContent")
            assert await p.js("document.getElementById('apvcode').textContent") == approval["match_code"]
            width = await p.js("document.documentElement.scrollWidth")
            assert width <= 375, f"{theme}: {width}px wide at 375px"
            if shots:
                os.makedirs(shots, exist_ok=True)
                data = (await p.cmd("Page.captureScreenshot", format="png", captureBeyondViewport=True))["data"]
                with open(os.path.join(shots, f"approval-app-375-{theme}.png"), "wb") as fh:
                    fh.write(base64.b64decode(data))
        await p.js("document.querySelector('input[name=password]').value='own89-pw-12345';"
                   "document.getElementById('apvyes').click();true")
        await p.until(f"location.href.startsWith({json.dumps(back + '?')})", "not sent back to the application")
        landed = urlsplit(await p.js("location.href"))
        assert parse_qs(landed.query) == {"approval": [approval["id"]], "state": ["st-89.browser"]}, landed.query
        out = json.load(urllib.request.urlopen(urllib.request.Request(
            T33 + f"/auth/api/approvals/{approval['id']}", headers={"X-Api-Key": app_key})))
        assert out["state"] == "consumed" and "confirmation" in out, out
        keys = json.load(urllib.request.urlopen(T33 + "/auth/approvals/jwks.json"))
        claims = approval_token.verify(out["confirmation"], keys=keys, issuer=T33, app_id="example",
                                       expect_type="example.collection.delete_permanently", expect_fields=fields,
                                       expect_sub=str(owner), expect_nonce="st-89.browser",
                                       jti_store=lambda jti, until: True)
        assert claims["jti"] == approval["id"]
        again = json.load(urllib.request.urlopen(urllib.request.Request(
            T33 + f"/auth/api/approvals/{approval['id']}", headers={"X-Api-Key": app_key})))
        assert "confirmation" not in again, again
        viol = await p.js("JSON.stringify(window.__csp===undefined?['(no Listener)']:window.__csp)")
        assert viol == "[]", f"CSP violation on the application action page: {viol}"
        assert not p.console, f"console errors: {p.console[:2]}"
        assert p.failed[failed_before:] == [], f"broken requests: {p.failed[failed_before:][:3]}"
    finally:
        (t33.cfg.apps,) = before
    print("  application action: name, operator text with escaped values in <bdi>, ⚠, code; 375px light/dark without "
          "sideways scrolling; confirmed → back to the registered address of another origin with approval + state; "
          "the confirmation picked up once and verified (strict CSP)")


async def app_frame(_first):
    """T-91 in a real browser on the T-33 app (strict CSP, real CSRF), in a tab of its own: the sign-in, step-up and
    account pages in an application's frame (`forward_apps[host].home/links`, chosen by `?app=`) at 375 px and on a
    desktop, light and dark — "‹ Example" back to home, "via <gate_brand>" on the desktop only, the application's links
    in the bar (desktop) or in the menu (phone), "Security" and "Approvals" in words, tap targets ≥ 44 px, no sideways
    scrolling, no CSP violation, no console error. `TINYSESAM_SCREENSHOTS=<dir>` keeps a screenshot of every state."""
    port = _cdp_port()
    tab = json.load(urllib.request.urlopen(urllib.request.Request(
        f"http://127.0.0.1:{port}/json/new?about:blank", method="PUT")))
    saved = (t33.cfg.forward_apps, t33.cfg.gate_brand)
    t33.cfg.forward_apps = {"team.example.com": {"name": "Example Team Space", "home": "/",
                                                 "links": [("Spaces", "/spaces"), ("Members", "/members")]}}
    t33.cfg.gate_brand = "Example Gate"
    async with websockets.connect(tab["webSocketDebuggerUrl"], max_size=30_000_000) as ws:
        p = Page(ws)
        for domain in ("Page", "Runtime", "Network"):
            await p.cmd(f"{domain}.enable")
        await p.cmd("Page.addScriptToEvaluateOnNewDocument", source=(
            "window.__csp=[];addEventListener('securitypolicyviolation',function(e){"
            "window.__csp.push(e.effectiveDirective+' blocked '+(e.blockedURI||'inline'))})"))
        try:
            await _app_frame(p)
        finally:
            t33.cfg.forward_apps, t33.cfg.gate_brand = saved
            await p.cmd("Emulation.clearDeviceMetricsOverride")
            await p.js("localStorage.removeItem('themeMode');true")


async def _app_frame(p):
    import base64
    failed_before = len(p.failed)
    console_before = len(p.console)
    shots = os.environ.get("TINYSESAM_SCREENSHOTS", "")
    app_q = "app=team.example.com"
    boss = t33.store.get_user_by_name("boss")["id"]
    pages = {"login": f"/auth/login?{app_q}",
             "reauth": f"/auth/reauth?next=%2Fauth%2Faccount%3F{app_q.replace('=', '%3D')}",
             "account": f"/auth/account?{app_q}"}
    await p.cmd("Page.navigate", url=T33 + "/auth/login")          # localStorage needs the origin, not about:blank
    await p.until("document.readyState==='complete' && location.origin!=='null'", "no first page")
    for name, path in pages.items():
        await p.cmd("Network.clearBrowserCookies")
        if name != "login":
            token, _ = t33.start_session(boss, "password")
            await p.cmd("Network.setCookie", name=t33.session_cookie_name, value=token, url=T33)
        for width in (375, 1280):
            await p.cmd("Emulation.setDeviceMetricsOverride", width=width, height=812 if width < 500 else 900,
                        deviceScaleFactor=1, mobile=width < 500)
            for theme in ("light", "dark"):
                await p.js(f"localStorage.setItem('themeMode','{theme}');true")
                await p.js("window.__old=true")
                await p.cmd("Page.navigate", url=T33 + path)
                await p.until("window.__old===undefined && document.readyState==='complete'"
                              " && !!document.querySelector('header.tsframe')", f"{name}: no framed page")
                await p.js("new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))")
                where = f"{name} {width}px {theme}"
                viol = await p.js("JSON.stringify(window.__csp)")
                assert viol == "[]", f"CSP violation on {where}: {viol}"
                assert await p.js("document.documentElement.classList.contains('dark')") == (theme == "dark"), where
                over = await p.js("document.documentElement.scrollWidth - window.innerWidth")
                assert over <= 0, f"{where}: {over}px of sideways scrolling"
                bar = "document.querySelector('header.tsframe')"
                assert "Example Team Space" in await p.js(f"{bar}.textContent"), where
                via = await p.js("(()=>{const v=document.querySelector('header.tsframe .tsbar-via');"
                                 "return v?getComputedStyle(v).display:'missing'})()")
                assert (via == "none") == (width < 500) and via != "missing", f"{where}: 'via' shown={via}"
                signed_in = name != "login"
                assert await p.js(f"!!{bar}.querySelector('a.tsbar-back')") == signed_in, \
                    f"{where}: a back link {'missing' if signed_in else 'without an account'}"
                if signed_in:
                    label = await p.js(f"{bar}.querySelector('a.tsbar-back').getAttribute('aria-label')")
                    assert label == "Back to Example Team Space", (where, label)
                    nav = await p.js("getComputedStyle(document.querySelector('header.tsframe .tsbar-links')).display")
                    assert (nav == "none") == (width < 500), f"{where}: the links in the bar display={nav}"
                    await p.js(f"{bar}.querySelector('.tsbar-btn').click();true")
                    items = await p.js(f"[...{bar}.querySelectorAll('.tsbar-pop a')].filter(a=>a.offsetHeight)"
                                       ".map(a=>a.textContent.trim()).join()")
                    want = ("Spaces,Members," if width < 500 else "") + "Security,Approvals"
                    assert items.startswith(want), f"{where}: menu {items!r}, want {want!r}…"
                    assert "Home" not in items and "My things" not in items, f"{where}: gateway links in the frame"
                    small = await p.js(f"[...{bar}.querySelectorAll('.tsbar-btn,.tsbar-back,.tsbar-item,"
                                       ".tsbar-theme button')].filter(e=>e.offsetHeight&&"
                                       "e.getBoundingClientRect().height<44).map(e=>e.className||e.tagName)")
                    assert not small, f"{where}: tap targets under 44 px: {small}"
                    box = json.loads(await p.js(f"JSON.stringify({bar}.querySelector('.tsbar-pop')"
                                                ".getBoundingClientRect())"))
                    assert box["left"] >= 0 and box["right"] <= width, f"{where}: the menu leaves the screen {box}"
                if shots:
                    os.makedirs(shots, exist_ok=True)
                    data = (await p.cmd("Page.captureScreenshot", format="png", captureBeyondViewport=True))["data"]
                    with open(os.path.join(shots, f"frame-{name}-{width}-{theme}.png"), "wb") as fh:
                        fh.write(base64.b64decode(data))
                if signed_in:
                    await p.js("document.querySelector('header.tsframe .tsbar-btn').click();true")
    assert len(p.console) == console_before, f"console errors: {p.console[console_before:][:2]}"
    assert not p.failed[failed_before:], f"broken requests: {p.failed[failed_before:][:3]}"
    print("  app frame: sign-in, step-up and account page framed at 375/1280 px, light/dark — back link (not on the "
          "sign-in page), 'via' on the desktop only, links in the bar or the menu, Security and Approvals in words, "
          "tap targets ≥ 44 px, no sideways scrolling, no CSP violation (strict CSP)")


try:
    asyncio.run(run())
    print("OK test_browser")
finally:
    _chrome.terminate()
    _server.should_exit = True
    _t33_server.should_exit = True
    _t34_server.should_exit = True
    _t36_server.should_exit = True
    _t36_cb.shutdown()
    shutil.rmtree(_profile, ignore_errors=True)
    # Also clean up the Chrome log file — the test must leave nothing behind.
    try:
        _chrome_log.close()
        os.unlink(_chrome_log.name)
    except OSError:
        pass  # Log already gone — nothing to clean up
    for suffix in ("", "-wal", "-shm"):
        try:
            os.unlink(_db + suffix)
        except OSError:
            pass  # file did not exist — not an error when cleaning up
    shutil.rmtree(os.path.dirname(_t33_db), ignore_errors=True)
    shutil.rmtree(os.path.dirname(_t34_db), ignore_errors=True)
    shutil.rmtree(os.path.dirname(_t36_db), ignore_errors=True)
