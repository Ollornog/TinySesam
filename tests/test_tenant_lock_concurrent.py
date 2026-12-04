"""T-244: a key rotation, a retirement of keys and the deletion of a tenant never interleave with a restore of it in
another process.

T-242 put an exclusive lock across processes on a tenant's restore (`<file>.lock`). A key rotation also rewrites the
tenant's keys in the hoster database (and its file), but held only the locks of its own process: a rotation beside a
restore in another process could write its keys over the restore's — the tenant left with keys its file was not written
with. Every change of a tenant's file and keys now takes the same lock (`_tenant_files.tenant_lock`): the library's
`rotate_tenant_key` (and so the hoster API's `key/rotate`), `tinysesam keys rotate|retire --tenant` and
`delete_tenant`; the one that comes second is refused as `in_use`. A restore or rotation that waited behind a deletion
finds the tenant gone (`KeyError`) instead of writing its file or keys back.

What it proves, each change held at a point inside it (a wrapped step) while the other one runs in a second process:
- a restore holds: the library's rotation and deletion are refused (`in_use`), the command line's `keys rotate` and
  `keys retire` exit 1 — the restore finishes, the tenant is its package and reads, with exactly its keys;
- a rotation holds (library, command line `keys rotate`, `keys retire`): a restore through the library and through the
  command line is refused — the rotation finishes, the tenant reads with the rotation's keys;
- a deletion holds: a restore and a rotation are refused; a restore that read the tenant before the deletion and
  takes the lock after it finds no tenant (exit 1) and leaves no file of it behind;
- a rotation and a restore started together, unheld, several rounds: each one finishes or is refused, the tenant reads
  and its keys are exactly what its file needs.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tinysesam import Tenants  # noqa: E402
from tinysesam import _tenant_files as TF  # noqa: E402
from tinysesam._hoster_store import HosterStore, Refused  # noqa: E402

from _tenant_packages import config, holdings, prepared, state  # noqa: E402

WAIT = 90  # seconds at most for a held step or a child process
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REFUSED = "another restore, key change or deletion of the tenant"


def ok(name):
    print(f"  ✓ {name}")


for name in list(os.environ):
    if name.startswith("TINYSESAM_"):
        del os.environ[name]


def hold(signals: str) -> None:
    """Say `<signals>/held`, then wait until `<signals>/go` exists."""
    open(os.path.join(signals, "held"), "w").close()
    deadline = time.monotonic() + WAIT
    while not os.path.exists(os.path.join(signals, "go")):
        if time.monotonic() > deadline:
            raise SystemExit("held too long: nobody released the change")
        time.sleep(0.02)


def holding(owner, attr: str, signals: str, before: bool = False, call: int = 1) -> None:
    """Replace `owner.attr` by a wrapper that runs it, then holds (`before`: holds first) at its `call`-th call — a
    change caught in the middle."""
    real = getattr(owner, attr)
    calls = []

    def wrapper(*args, **kwargs):
        calls.append(1)
        here = len(calls) == call
        if here and before:
            hold(signals)
        out = real(*args, **kwargs)
        if here and not before:
            hold(signals)
        return out

    setattr(owner, attr, wrapper)


# ---------- the child process: one change through the library or the command line ----------
if len(sys.argv) > 1 and sys.argv[1] == "--child":
    _mode, _folder, _arg, _hold, _signals = sys.argv[2:7]
    _toml = os.path.join(_folder, "server.toml")
    if _hold != "-":
        # `Owner.attr[#call]` (Owner: HosterStore, Tenants, else the module of the tenant's files); the deletion holds
        # before the tenant's rows go: the lock is held, the tenant still listed
        _where, _, _attr = _hold.rpartition(".")
        _attr, _, _call = _attr.partition("#")
        _owner = {"HosterStore": HosterStore, "Tenants": Tenants}.get(_where, TF)
        holding(_owner, _attr, _signals, before=_attr == "remove_tenant", call=int(_call or 1))
    if _mode == "restore-cli":
        sys.exit(TF.run(["restore", "--config", _toml, "acme", _arg, "--yes"]))
    if _mode in ("rotate-cli", "retire-cli"):
        from tinysesam.__main__ import _keys

        sys.exit(_keys([_mode[:-4], "--purpose", "vault", "--tenant", "acme", "--config", _toml]))
    with Tenants(config(_folder)) as _t:
        try:
            if _mode == "restore-lib":
                _t.restore_tenant("acme", _arg)
            elif _mode == "rotate-lib":
                print("kid:", _t.rotate_tenant_key("acme")["kid"])
            elif _mode == "delete-lib":
                _t.delete_tenant("acme", confirm="acme")
        except Refused as e:
            print(f"refused: {e.code}: {e}")
            sys.exit(3)
        except KeyError as e:
            print(f"gone: {e}")
            sys.exit(4)
    sys.exit(0)


def child(mode: str, folder: str, arg: str = "-", step: str = "-", signals: str = "-") -> subprocess.Popen:
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, [ROOT, os.environ.get("PYTHONPATH", "")]))}
    return subprocess.Popen(
        [sys.executable, os.path.abspath(__file__), "--child", mode, folder, arg, step, signals],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def finished(proc: subprocess.Popen) -> tuple:
    out, _ = proc.communicate(timeout=WAIT)
    return proc.returncode, out


def wait_for(path: str, proc) -> None:
    deadline = time.monotonic() + WAIT
    while not os.path.exists(path):
        if proc.poll() is not None:
            raise AssertionError(f"the held change ended before its step: {finished(proc)}")
        assert time.monotonic() < deadline, f"{path} never appeared"
        time.sleep(0.02)


def refused(mode: str, result: tuple) -> None:
    """The second change was refused because the first one holds the tenant — not for any other reason."""
    code, out = result
    if mode.endswith("-cli"):
        assert code == 1 and REFUSED in out, (mode, code, out[-600:])
    else:
        assert code == 3 and "refused: in_use" in out, (mode, code, out[-600:])


def held_first(folder: str, mode: str, arg: str, step: str) -> tuple:
    """Start `mode` held after `step`; returns (process, signals folder) once it holds."""
    signals = tempfile.mkdtemp()
    proc = child(mode, folder, arg, step, signals)
    wait_for(os.path.join(signals, "held"), proc)
    return proc, signals


def release(proc, signals: str) -> tuple:
    open(os.path.join(signals, "go"), "w").close()
    return finished(proc)


def archive(folder: str) -> None:
    with Tenants(config(folder)) as t:
        t.set_tenant_state("acme", "archived")


def readable(folder: str, p: dict) -> tuple:
    """The tenant reads and every value of its file names one of its keys; returns (accounts, key IDs)."""
    users, kids = holdings(folder, p)
    with Tenants(config(folder)) as t:
        with t.open("acme") as a:
            used = {k for k, n in a.store.ciphertext_counts().items() if n}
    assert used <= set(kids), f"values under {sorted(used - set(kids))}, the tenant has only {kids}"
    return users, kids


# ---------- a restore holds: rotation, retirement and deletion in another process are refused ----------
D = tempfile.mkdtemp()
p = prepared(D)
archive(D)  # a deletion needs an archived tenant; restore and rotation take any state
for mode in ("rotate-lib", "rotate-cli", "retire-cli", "delete-lib"):
    proc, S = held_first(D, "restore-lib", p["files"]["one"], "_set_keys")
    refused(mode, finished(child(mode, D)))
    code, out = release(proc, S)
    assert code == 0, (mode, code, out[-600:])
    assert state(D, p) == "one", mode
ok(
    "a restore holds (after the first of its key changes): the library's rotation and deletion are refused (in_use), "
    "`keys rotate` and `keys retire --tenant` exit 1 — the restore finishes, the tenant is its package with exactly its "
    "keys and reads"
)

# ---------- a rotation holds: a restore in another process is refused ----------
for rotation, step in (("rotate-lib", "reencrypt_file"), ("rotate-cli", "add_key"), ("retire-cli", "retire_keys")):
    for restore in ("restore-lib", "restore-cli"):
        D = tempfile.mkdtemp()
        p = prepared(D)
        if rotation == "retire-cli":
            code, out = finished(child("rotate-cli", D))  # a previous key to retire
            assert code == 0, out[-600:]
        before = holdings(D, p)[1]
        proc, S = held_first(D, rotation, "-", step)
        refused(restore, finished(child(restore, D, p["files"]["one"])))
        code, out = release(proc, S)
        users, kids = readable(D, p)
        assert users == {"alpha", "beta", "gamma"}, (rotation, restore, users)
        if rotation == "retire-cli":  # every value still names the old key: retire refuses, nothing changes
            assert code == 1 and "still need it" in out and kids == before, (code, out[-600:], kids, before)
        else:
            assert code == 0, (rotation, code, out[-600:])
            assert kids != before and kids != p["kids"]["one"], (rotation, kids)
ok(
    "a rotation holds (library after its new key and re-encryption, `keys rotate` after its new key, `keys retire` "
    "while it counts): a restore through the library and the command line is refused — the rotation ends as it would "
    "alone, the tenant reads with its keys"
)

# ---------- a deletion holds: restore and rotation are refused; one that waited finds no tenant ----------
for mode, arg in (("restore-lib", "one"), ("restore-cli", "one"), ("rotate-lib", "-"), ("rotate-cli", "-")):
    D = tempfile.mkdtemp()
    p = prepared(D)
    archive(D)
    proc, S = held_first(D, "delete-lib", "-", "HosterStore.remove_tenant")
    # What a restore that stopped in this process leaves (a start would finish it) goes with the tenant.
    for rest in (TF.RESTORE_COPY, TF.RESTORE_MARK):
        open(os.path.join(D, "tenants", "acme.db" + rest), "w").close()
    refused(mode, finished(child(mode, D, p["files"].get(arg, "-"))))
    code, out = release(proc, S)
    assert code == 0, (mode, code, out[-600:])
    left = sorted(os.listdir(os.path.join(D, "tenants")))
    assert not [f for f in left if f.startswith("acme.")], (mode, left)
ok(
    "a deletion holds: a restore (library, command line) and a rotation (library, command line) are refused (in_use) "
    "— afterwards no file of the tenant is left, also not the copy and marker of a restore that stopped"
)

# Each one held after it read the tenant and before it takes the lock (the command line's rotation after it opened the
# tenant's file); the deletion runs in between.
for mode, arg, step, code_gone in (
    ("restore-lib", "one", "check_backup", 4),
    ("restore-cli", "one", "tenant_target", 1),
    ("rotate-lib", "-", "Tenants._drop", 4),
    ("rotate-cli", "-", "instance_vault#2", 1),  # the first call reads the tenant, the second is the rotation's
):
    D = tempfile.mkdtemp()
    p = prepared(D)
    archive(D)
    proc, S = held_first(D, mode, p["files"].get(arg, "-"), step)
    with Tenants(config(D)) as t:
        t.delete_tenant("acme", confirm="acme")
    code, out = release(proc, S)
    expected = "deleted meanwhile" if mode.endswith("-cli") else "gone: 'acme'"
    assert code == code_gone and expected in out, (mode, code, out[-600:])
    left = sorted(os.listdir(os.path.join(D, "tenants")))
    assert not [f for f in left if f.startswith("acme.") and f != "acme.db.lock"], (mode, left)
    h = HosterStore(os.path.join(D, "hoster.db"))
    try:
        assert h.tenant("acme") is None and not h.wrapped_keys("acme"), mode
    finally:
        h.close()
ok(
    "a restore or rotation (library, command line) that read the tenant before its deletion and takes the lock after "
    "it: no tenant any more (KeyError, exit 1) — no file, copy, marker or key of it is written back"
)

# ---------- a rotation and a restore started together, unheld ----------
outcomes = set()
for _ in range(3):
    D = tempfile.mkdtemp()
    p = prepared(D)
    procs = [child("rotate-lib", D), child("restore-lib", D, p["files"]["one"])]
    results = [finished(proc) for proc in procs]
    codes = tuple(code for code, _ in results)
    assert set(codes) <= {0, 3} and 0 in codes, results
    users, kids = readable(D, p)
    restored = codes[1] == 0
    assert users == ({"alpha"} if restored else {"alpha", "beta", "gamma"}), (codes, users)
    outcomes.add(codes)
ok(
    f"a rotation and a restore started together (3 rounds, outcomes {sorted(outcomes)}): each finishes or is refused, "
    "the tenant reads and every value names one of its keys"
)

print("test_tenant_lock_concurrent: all green")
