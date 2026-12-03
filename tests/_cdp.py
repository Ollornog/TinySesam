"""A small headless Chrome over the DevTools protocol for every browser suite (T-103; tests/test_browser.py since T-145).

`Chrome` starts the browser the suites agree on (`voraussetzung.find_chrome`, read once before the timed start, B-13)
with a port of its own choosing (`DevToolsActivePort`, no race), `Page` drives one tab: navigate, evaluate, wait,
real key presses, and it records console errors, uncaught exceptions, CSP violations and failed requests.
`Page.switch_account` changes who the browser is without a race (T-145): it leaves the page first, then changes the
cookies.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.request

from voraussetzung import braucht_modul, prewarm_chrome

START_TIMEOUT = float(os.environ.get("CHROME_START_TIMEOUT", "30"))

#: Installed in every new document: CSP violations do not reach the console, they are collected in the page.
CSP_PROBE = (
    "window.__csp=[];addEventListener('securitypolicyviolation',function(e){"
    "window.__csp.push(e.effectiveDirective+' blocked '+(e.blockedURI||'inline'))});"
)


class Chrome:
    def __init__(self, chrome: str, extra: tuple = ()):
        """`extra`: further command-line switches, e.g. `--host-resolver-rules` for test host names."""
        self.profile = tempfile.mkdtemp(prefix="cdp-")
        #: What the warm-up read before the timed start: (binary, files, bytes, seconds) — B-13.
        self.warm = prewarm_chrome(chrome)
        self.started = time.monotonic()
        self.log = tempfile.NamedTemporaryFile(prefix="chrome-", suffix=".log", delete=False)
        self.proc = subprocess.Popen(
            [
                chrome,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--window-size=1280,900",
                f"--user-data-dir={self.profile}",
                "--remote-debugging-port=0",
                *extra,
                "about:blank",
            ],
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )
        self.port = self._port()

    def _output(self) -> str:
        try:
            self.log.flush()
            with open(self.log.name, encoding="utf-8", errors="replace") as fh:
                return fh.read().strip()[-2000:]
        except OSError:
            return "(no output)"

    def state(self) -> str:
        """Where a Chrome that does not answer is standing — for the error message, not for the check.

        2026-11-20 in CI: “Chrome wrote no DevTools port (after 30s)”, the process alive, its log empty. Measured
        locally, Chrome writes the port after 0.2 s, under full CPU load (16 busy loops, four Chromes at once) after at
        most 1.3 s — 30 s is not a slow start, Chrome was stuck. Where, the message did not say. Now it names: time
        since the start, load and free memory of the machine, the content of the profile (how far the start got) and,
        for every Chrome process, its state and the kernel function it waits in (`wchan`), for the main process per
        thread."""
        lines = [f"since start: {time.monotonic() - self.started:.1f}s"]
        try:
            lines.append("load: " + " ".join(f"{x:.2f}" for x in os.getloadavg()))
            with open("/proc/meminfo", encoding="utf-8") as fh:
                lines += [z.strip() for z in fh if z.startswith(("MemAvailable", "MemTotal"))]
        except OSError:
            lines.append("load/memory: not readable (no /proc)")
        try:
            lines.append("profile: " + (", ".join(sorted(os.listdir(self.profile))) or "(empty)"))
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

        family, pids = {str(self.proc.pid)}, []
        try:
            pids = sorted((z for z in os.listdir("/proc") if z.isdigit()), key=int)
        except OSError:
            lines.append("processes: /proc not readable — only the Chrome process itself")
        for _ in range(4):  # children, grandchildren … (zygote → renderer)
            family |= {z for z in pids if parent(z) in family}
        for pid in sorted(family, key=int):
            stat = read(f"/proc/{pid}/stat")
            state = stat.rsplit(")", 1)[-1].split()[0] if ")" in stat else "?"
            lines.append(f"pid {pid} {read(f'/proc/{pid}/comm')} state={state} wchan={read(f'/proc/{pid}/wchan')}")
        try:
            tasks = sorted(os.listdir(f"/proc/{self.proc.pid}/task"), key=int)
        except OSError:
            tasks = []
        for tid in tasks[:40]:
            base = f"/proc/{self.proc.pid}/task/{tid}"
            lines.append(f"  thread {tid} {read(base + '/comm')} wchan={read(base + '/wchan')}")
        return "\n".join(lines)

    def _port(self) -> int:
        deadline = time.time() + START_TIMEOUT
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"Chrome died at startup (exit {self.proc.returncode}):\n{self._output()}")
            try:
                with open(os.path.join(self.profile, "DevToolsActivePort"), encoding="utf-8") as fh:
                    first = fh.readline().strip()
                if first.isdigit():
                    return int(first)
            except OSError:
                pass  # not written yet: Chrome is still starting
            time.sleep(0.1)
        raise RuntimeError(
            f"Chrome wrote no DevTools port (after {START_TIMEOUT:.0f}s).\n"
            f"--- Chrome state ---\n{self.state()}\n--- Chrome output ---\n{self._output()}"
        )

    def _new_target(self) -> dict:
        deadline = time.time() + START_TIMEOUT
        while True:
            if self.proc.poll() is not None:
                raise RuntimeError(f"Chrome died (exit {self.proc.returncode}):\n{self._output()}")
            try:
                return json.load(
                    urllib.request.urlopen(
                        urllib.request.Request(f"http://127.0.0.1:{self.port}/json/new?about:blank", method="PUT"),
                        timeout=5,
                    )
                )
            except OSError as e:
                if time.time() > deadline:
                    raise RuntimeError(
                        f"Chrome opens no tab (after {START_TIMEOUT:.0f}s on port {self.port}: {e}).\n"
                        f"--- Chrome state ---\n{self.state()}\n"
                        f"--- Chrome output ---\n{self._output()}"
                    ) from e
                time.sleep(0.2)

    def new_tab(self) -> str:
        """A fresh tab; its websocket address."""
        return self._new_target()["webSocketDebuggerUrl"]

    @contextlib.asynccontextmanager
    async def tab(self, script: str = "", ignore: tuple = (), page=None):
        """A fresh tab as a started page (`script`: more JS for every new document, `ignore`: see `Page`; `page`: a
        subclass of `Page` to drive it with).

        On a clean exit the page is left (`Page.leave`) before the tab closes: a tab that stays open on a page could
        still send a request after the next section changed the cookies (T-145)."""
        braucht_modul("websockets")  # declared by every suite that drives a tab; a skip, never a crash
        import websockets

        target = self._new_target()
        try:
            async with websockets.connect(target["webSocketDebuggerUrl"], max_size=30_000_000) as ws:
                tab = (page or Page)(ws, ignore=ignore)
                await tab.start(script)
                yield tab
                await tab.leave()
        finally:
            with contextlib.suppress(OSError):
                urllib.request.urlopen(f"http://127.0.0.1:{self.port}/json/close/{target['id']}", timeout=5).close()

    def close(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        shutil.rmtree(self.profile, ignore_errors=True)
        try:
            self.log.close()
            os.unlink(self.log.name)
        except OSError:
            pass  # already gone


class Page:
    """One tab: commands, evaluation, waiting; console errors and failed requests are kept.

    `ignore`: parts of addresses whose 4xx/5xx answers are expected (a page that is meant to be missing) and do not
    count as failed."""

    def __init__(self, ws, ignore: tuple = ()):
        self.ws, self._id, self.ignore = ws, 0, tuple(ignore)
        self.console, self.failed = [], []

    async def start(self, script: str = ""):
        for domain in ("Page", "Runtime", "Network"):
            await self.cmd(f"{domain}.enable")
        await self.cmd("Page.addScriptToEvaluateOnNewDocument", source=CSP_PROBE + script)

    def _event(self, m: dict) -> None:
        method, params = m.get("method"), m.get("params", {})
        if method == "Runtime.consoleAPICalled" and params["type"] == "error":
            self.console.append(params)
        elif method == "Runtime.exceptionThrown":
            self.console.append(params)
        elif method == "Network.responseReceived":
            r = params["response"]
            if r["status"] >= 400 and not any(part in r["url"] for part in self.ignore):
                self.failed.append((r["status"], r["url"]))

    async def cmd(self, method, **params):
        self._id += 1
        await self.ws.send(json.dumps({"id": self._id, "method": method, "params": params}))
        while True:
            m = json.loads(await self.ws.recv())
            self._event(m)
            if m.get("id") == self._id:
                return m.get("result", {})

    async def leave(self) -> None:
        """Leave the page for `about:blank` and wait for the new document: the old one can send no request any more,
        and the browser cancels what it still had in flight. Otherwise a request it sends next — a panel reloading
        its list after a save — would go out with the cookies of whoever the browser is next, or with none (T-145;
        S6 #425 in tests/test_shell_browser.py).

        Waiting for the browser's own report of every request (`loadingFinished`/`loadingFailed`) does not work:
        Chrome reports neither for a request of a document that went away before it was answered (measured: three
        requests of the admin panel, still "pending" after 20 s)."""
        await Page.go(self, "about:blank")

    async def switch_account(self, *cookies: dict, clear: bool = True, delete: tuple = ()) -> None:
        """Change who the browser is, without a race (T-145).

        Leaves the page first (`leave`), then clears all cookies (`clear`), deletes single ones (`delete`: keyword
        dicts of `Network.deleteCookies`) and sets `cookies` (keyword dicts of `Network.setCookie`). No cookie and
        `clear` signs the browser out everywhere. The caller loads the next page and waits for its redraw."""
        await self.leave()
        if clear:
            await self.cmd("Network.clearBrowserCookies")
        for c in delete:
            await self.cmd("Network.deleteCookies", **c)
        for c in cookies:
            await self.cmd("Network.setCookie", **c)

    async def js(self, expr):
        r = await self.cmd("Runtime.evaluate", expression=expr, returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in r:
            raise AssertionError(f"JS error: {r['exceptionDetails'].get('text')} — {expr[:80]}")
        return r.get("result", {}).get("value")

    async def go(self, url, ready="true"):
        """Navigate and wait for the new document to be complete and `ready` (a JS condition) to hold."""
        await self.js("window.__old=true")
        await self.cmd("Page.navigate", url=url)
        await self.until(
            f"window.__old===undefined && document.readyState==='complete' && ({ready})", f"{url} did not load"
        )

    async def until(self, expr, why, tries=80):
        error = ""
        for _ in range(tries):
            try:
                if await self.js(expr):
                    return
                error = ""
            except AssertionError as e:
                error = str(e)
            await asyncio.sleep(0.25)
        raise AssertionError(
            f"{why} (at {await self.js('location.href')!r})" + (f" — the condition threw: {error}" if error else "")
        )

    async def key(self, name):
        code = {"Escape": 27, "Enter": 13, "Tab": 9}[name]
        for kind in ("rawKeyDown", "keyUp"):
            await self.cmd(
                "Input.dispatchKeyEvent",
                type=kind,
                key=name,
                code=name,
                windowsVirtualKeyCode=code,
                nativeVirtualKeyCode=code,
            )

    async def csp(self) -> list:
        return json.loads(await self.js("JSON.stringify(window.__csp===undefined?['(no listener)']:window.__csp)"))

    async def frames(self):
        await self.js("new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))")

    async def answer(self, ok=True, value=None):
        """Answer the page's own dialog (T-35): wait for it, fill in `value`, click OK or Cancel, wait until it is gone."""
        await self.until("!!document.querySelector('dialog.tsdlg[open]')", "no dialog opened")
        if value is not None:
            await self.js(f"document.querySelector('dialog.tsdlg[open] input').value={json.dumps(value)};true")
        button = ".tsdlg-ok" if ok else ".tsdlg-cancel"
        # Wait for THIS dialog to leave the document, not for “no dialog at all”: a page that opens the next one right
        # after the answer (confirm → secret with the new recovery codes) did so before the first poll whenever the
        # request was quick, and the wait ran out although everything worked — red in CI job `repeat` 2026-11-20 (“the
        # dialog did not close”). And a new document counts as “closed”: when the answer makes the page navigate (a
        # 403 that sends it to the reauth page), the next document has no `__tsAnswered`. The old condition threw there
        # on every poll and ran out whenever the navigation was quicker than the first poll, which under load it was
        # (CI job `repeat` 2026-11-21; locally 4 of 40 runs under load: “the dialog did not close (at …/auth/reauth…)”).
        await self.js(
            f"{{const d=document.querySelector('dialog.tsdlg[open]');window.__tsAnswered=d;"
            f"d.querySelector('{button}').click()}}true"
        )
        await self.until("!(window.__tsAnswered && window.__tsAnswered.isConnected)", "the dialog did not close")
