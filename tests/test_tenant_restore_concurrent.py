"""T-242: two restores of the same tenant at once — one wins, the other is refused, the tenant is one of the two.

T-240 made a single restore stop nowhere half done; nothing kept two restores apart. Both wrote the same copy beside
the file and the same marker, so a second restore — another process, or the command line while the server's hoster
API restored — overwrote the first one's copy, swapped its own file in and left the tenant with the keys of the other
package: a file whose secrets no longer opened. A restore now holds an exclusive lock on `<file>.lock` across processes
(`_tenant_files.restore_lock`); a second one is refused as `in_use` (409 over the hoster API, exit 1 on the command
line), and a start that finds a restore running leaves it to that process instead of rolling it back.

What it proves, each with a restore held after a step (`_crash_point`) while the other one runs:
- two processes through the library (`restore_tenant`): the second is refused, the first finishes;
- the command line while the hoster API restores, and the hoster API while the command line restores: the second is
  refused (exit 1, 409 `in_use`), the first finishes;
- a process that starts while another one restores leaves that restore alone;
- two processes started together, unheld, several rounds: each one restores or is refused, at least one restores;
afterwards the tenant is exactly one of the two packages — its accounts and TOTP secrets read, exactly that package's
keys — and no copy or marker stays behind.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tinysesam import Tenants, TinySesamConfig  # noqa: E402
from tinysesam import _tenant_files as TF  # noqa: E402

PW = "a long tenant password 4711"
HOSTER = dict(hoster_host="hoster.example.com", hoster_api_transfer_per_key_hour=1000)
WAIT = 90  # seconds at most for a held step or a child process
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REAL = TF._crash_point


def ok(name):
    print(f"  ✓ {name}")


for name in list(os.environ):
    if name.startswith("TINYSESAM_"):
        del os.environ[name]


def config(folder):
    return TinySesamConfig(
        db_path=os.path.join(folder, "main.db"),
        base_url="https://auth.example.com",
        cookie_secure=False,
        csrf_enabled=False,
        passkey_enabled=False,
        apikey_enabled=True,
        lang="en",
        tenants={"hoster_db": os.path.join(folder, "hoster.db"), **HOSTER},
    )


def held(step: str, signals: str):
    """A `_crash_point` that holds the restore after `step` until `<signals>/go` exists (`<signals>/held` says it got
    there) — a restore caught in the middle, while the other one runs."""

    def point(name):
        if name != step:
            return
        open(os.path.join(signals, "held"), "w").close()
        deadline = time.monotonic() + WAIT
        while not os.path.exists(os.path.join(signals, "go")):
            if time.monotonic() > deadline:
                raise SystemExit("held too long: nobody released the restore")
            time.sleep(0.02)

    return point


# ---------- the child process: one restore through the library or the command line ----------
if len(sys.argv) > 1 and sys.argv[1] == "--child":
    _mode, _folder, _source, _step, _signals = sys.argv[2:7]
    if _step != "-":
        TF._crash_point = held(_step, _signals)
    if _mode == "cli":
        sys.exit(TF.run(["restore", "--config", os.path.join(_folder, "server.toml"), "acme", _source, "--yes"]))
    from tinysesam._hoster_store import Refused

    with Tenants(config(_folder)) as _t:
        try:
            _t.restore_tenant("acme", _source)
        except Refused as e:
            print(f"refused: {e.code}: {e}")
            sys.exit(3)
    sys.exit(0)


def child(mode: str, folder: str, source: str, step: str = "-", signals: str = "-") -> subprocess.Popen:
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, [ROOT, os.environ.get("PYTHONPATH", "")]))}
    return subprocess.Popen(
        [sys.executable, os.path.abspath(__file__), "--child", mode, folder, source, step, signals],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def finished(proc: subprocess.Popen) -> tuple:
    out, _ = proc.communicate(timeout=WAIT)
    return proc.returncode, out


def wait_for(path: str, proc=None) -> None:
    deadline = time.monotonic() + WAIT
    while not os.path.exists(path):
        if proc is not None and proc.poll() is not None:
            raise AssertionError(f"the held restore ended before its step: {finished(proc)}")
        assert time.monotonic() < deadline, f"{path} never appeared"
        time.sleep(0.02)


def prepared(folder: str) -> dict:
    """Three states of the tenant, each exported as files with its own key: `one` (alpha), a key rotation, `two`
    (alpha, beta), a rotation, `three` (alpha, beta, gamma) — three stays in place, the restores go to one or two."""
    t = Tenants(config(folder))
    t.create_tenant("acme", ["acme.example.com"])
    secrets, kids, files = {}, {}, {}
    for state, user in (("one", "alpha"), ("two", "beta"), ("three", "gamma")):
        if state != "one":
            t.rotate_tenant_key("acme")
        with t.open("acme") as a:
            secrets[user] = a.totp_begin(a.create_user(user, password=PW))["secret"]
        kids[state] = t._keyring("acme").kids()
        files[state] = os.path.join(folder, "backup", f"{state}.db")
        os.makedirs(os.path.dirname(files[state]), exist_ok=True)
        t.export_tenant("acme", files[state])
    t.close()
    with open(os.path.join(folder, "server.toml"), "w", encoding="utf-8") as fh:
        fh.write(
            f'db_path = "{os.path.join(folder, "main.db")}"\nbase_url = "https://auth.example.com"\n'
            f'[tenants]\nhoster_db = "{os.path.join(folder, "hoster.db")}"\n'
        )
    return {"secrets": secrets, "kids": kids, "files": files}


USERS = {"one": {"alpha"}, "two": {"alpha", "beta"}, "three": {"alpha", "beta", "gamma"}}


def state(folder: str, p: dict) -> str:
    """A new start, then which package the tenant holds — readable, with exactly that package's keys, nothing left."""
    with Tenants(config(folder)) as t:
        kids = t._keyring("acme").kids()
        with t.open("acme") as a:
            users = {u for u in ("alpha", "beta", "gamma") if a.find_user(u) is not None}
            for u in users:
                assert a.store.get_totp(a.find_user(u)["id"])["secret"] == p["secrets"][u], f"{u}'s TOTP secret"
    left = [f for f in os.listdir(os.path.join(folder, "tenants")) if ".restore" in f]
    assert not left, f"left behind: {left}"
    for name, expected in USERS.items():
        if users == expected:
            assert kids == p["kids"][name], f"the file of {name} with the keys {kids}, not {p['kids'][name]}"
            return name
    raise AssertionError(f"no package: users {sorted(users)}, keys {kids}")


# ---------- two processes through the library: the second is refused while the first holds ----------
for step in ("copied", "both keys"):
    D = tempfile.mkdtemp()
    p = prepared(D)
    S = tempfile.mkdtemp()
    first = child("lib", D, p["files"]["one"], step, S)
    wait_for(os.path.join(S, "held"), first)
    second = child("lib", D, p["files"]["two"])
    code, out = finished(second)
    assert code == 3 and "refused: in_use" in out, (step, code, out[-600:])
    open(os.path.join(S, "go"), "w").close()
    code, out = finished(first)
    assert code == 0, (step, code, out[-600:])
    assert state(D, p) == "one", step
ok(
    "two processes through the library: while one restore holds after its copy or after both keyrings, the second is "
    "refused (in_use) — the first finishes, the tenant is its package and reads, no copy or marker left; a process "
    "that started meanwhile left the running restore alone"
)

# ---------- the command line and the hoster API, each while the other one restores ----------
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


def factory(auth):
    app = FastAPI()
    app.include_router(auth.router())
    return app


def server(folder: str, tool: str):
    t = Tenants(config(folder))
    with t.open("hoster") as h:
        head = {"X-API-Key": h.create_api_key(h.create_service(tool), name="api")["key"]}
    hc = TestClient(
        t.app(factory), base_url="http://hoster.example.com", client=("127.0.0.1", 50000), raise_server_exceptions=False
    )
    return t, hc, head


D = tempfile.mkdtemp()
p = prepared(D)
t, hc, head = server(D, "tool")
# The hoster API takes a sealed package: package `one` comes from its own export (state one restored first), then the
# tenant goes back to three — the API restores one, the command line two.
t.restore_tenant("acme", p["files"]["one"])
r = hc.post("/auth/hoster/api/tenants/acme/export", headers=head)
assert r.status_code == 200, (r.status_code, r.text[:200])
package = r.content
t.restore_tenant("acme", p["files"]["three"])

S = tempfile.mkdtemp()
cli = child("cli", D, p["files"]["two"], "both keys", S)
wait_for(os.path.join(S, "held"), cli)
r = hc.put("/auth/hoster/api/tenants/acme/restore", content=package, headers=head)
assert r.status_code == 409 and r.json().get("error") == "in_use", (r.status_code, r.text[:300])
open(os.path.join(S, "go"), "w").close()
code, out = finished(cli)
assert code == 0, (code, out[-600:])
t.close()
assert state(D, p) == "two"

t, hc, head = server(D, "tool2")
S = tempfile.mkdtemp()
TF._crash_point = held("marked", S)
answer = {}
api = threading.Thread(
    target=lambda: answer.update(r=hc.put("/auth/hoster/api/tenants/acme/restore", content=package, headers=head))
)
api.start()
try:
    wait_for(os.path.join(S, "held"))
    code, out = finished(child("cli", D, p["files"]["two"]))
    assert code == 1 and "another restore" in out, (code, out[-600:])
finally:
    open(os.path.join(S, "go"), "w").close()
    api.join(WAIT)
    TF._crash_point = REAL
assert answer["r"].status_code == 200, (answer["r"].status_code, answer["r"].text[:300])
t.close()
assert state(D, p) == "one"
ok(
    "the command line while the hoster API restores, and the API while the command line restores: the second is "
    "refused (409 in_use, exit 1), the first finishes — the tenant is its package and reads, nothing left"
)

# ---------- two processes started together, unheld: each restores or is refused, the tenant is one package ----------
outcomes = set()
for _ in range(3):
    D = tempfile.mkdtemp()
    p = prepared(D)
    procs = [child("lib", D, p["files"][name]) for name in ("one", "two")]
    results = [finished(proc) for proc in procs]
    codes = [code for code, _ in results]
    assert set(codes) <= {0, 3} and 0 in codes, results
    got = state(D, p)
    assert got in ("one", "two"), got
    if codes == [0, 3]:
        assert got == "one", (codes, got)
    elif codes == [3, 0]:
        assert got == "two", (codes, got)
    outcomes.add(tuple(codes))
ok(
    f"two processes started together (3 rounds, outcomes {sorted(outcomes)}): each restores or is refused, the tenant is "
    "exactly the package of a winner and reads, nothing left"
)

print("test_tenant_restore_concurrent: all green")
