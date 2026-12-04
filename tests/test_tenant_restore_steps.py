"""T-240: a restore of one tenant stops nowhere half done — library, command line and hoster API.

`restore_tenant` used to write the export's keys into the hoster database first and copy the file after: a stop
between the two left the tenant with the backup's keys and its old file, whose secrets no longer opened. Now the copy
lies beside the file first, a marker names the key IDs before and after, the tenant holds both keyrings while the copy
takes the file's place in one rename, and the old keys go last; the start finishes what a stop left.

What it proves: a stop after each step (`_crash_point`) — the library, the command line (`tinysesam tenants
restore`), the hoster API — and a new start leave a tenant that opens with the old state (stopped before the rename)
or the new one (after it): its accounts and its TOTP secret read, its keys are exactly the ones of that state, and no
copy or marker stays behind. A restore that runs through leaves the new state at once.
"""

from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import Tenants, TinySesamConfig  # noqa: E402
from tinysesam import _tenant_files as TF  # noqa: E402

PW = "a long tenant password 4711"
STEPS = ("copied", "marked", "both keys", "swapped", "new keys")
AFTER_SWAP = {"swapped", "new keys"}


def ok(name):
    print(f"  ✓ {name}")


for name in list(os.environ):
    if name.startswith("TINYSESAM_"):
        del os.environ[name]


def config(folder, **tenants):
    return TinySesamConfig(
        db_path=os.path.join(folder, "main.db"),
        base_url="https://auth.example.com",
        cookie_secure=False,
        csrf_enabled=False,
        passkey_enabled=False,
        apikey_enabled=True,
        lang="en",
        tenants={"hoster_db": os.path.join(folder, "hoster.db"), **tenants},
    )


class Stop(Exception):
    pass


def stop_at(step):
    def point(name):
        if name == step:
            raise Stop(step)

    return point


def prepared(folder, **tenants):
    """State A exported (alpha with a TOTP secret, key K1), then state B in place (key rotated to K2, beta with a TOTP
    secret): the restore goes from B back to A."""
    t = Tenants(config(folder, **tenants))
    t.create_tenant("acme", ["acme.example.com"])
    with t.open("acme") as a:
        alpha = a.create_user("alpha", password=PW)
        secrets = {"alpha": a.totp_begin(alpha)["secret"]}
    backup = os.path.join(folder, "backup", "acme.db")
    os.makedirs(os.path.dirname(backup))
    t.export_tenant("acme", backup)
    kids_a = t._keyring("acme").kids()
    t.rotate_tenant_key("acme")
    with t.open("acme") as a:
        beta = a.create_user("beta", password=PW)
        secrets["beta"] = a.totp_begin(beta)["secret"]
    kids_b = t._keyring("acme").kids()
    assert set(kids_a).isdisjoint(kids_b), (kids_a, kids_b)
    return t, backup, secrets, kids_a, kids_b


def state(folder, secrets, kids_a, kids_b, **tenants) -> str:
    """A new start (it finishes an interrupted restore), then which state the tenant is in — and that it reads."""
    with Tenants(config(folder, **tenants)) as t:
        kids = t._keyring("acme").kids()
        with t.open("acme") as a:
            users = {u: a.find_user(u) for u in ("alpha", "beta")}
            for name, user in users.items():
                if user is not None:
                    assert a.store.get_totp(user["id"])["secret"] == secrets[name], f"{name}'s TOTP secret"
    directory = os.path.join(folder, "tenants")
    assert not [f for f in os.listdir(directory) if ".restore" in f], os.listdir(directory)
    if users["beta"] is not None and users["alpha"] is not None and kids == kids_b:
        return "old"
    if users["beta"] is None and users["alpha"] is not None and kids == kids_a:
        return "new"
    raise AssertionError(f"neither state: users {sorted(u for u, v in users.items() if v)}, keys {kids}")


real = TF._crash_point

# --- the library: a stop after every step
for step in STEPS:
    D = tempfile.mkdtemp()
    t, backup, secrets, kids_a, kids_b = prepared(D)
    TF._crash_point = stop_at(step)
    try:
        t.restore_tenant("acme", backup)
    except Stop:
        pass  # the planned stop: the restore ends here as a crashed process would
    else:
        raise AssertionError(f"the stop at {step!r} was not reached")
    finally:
        TF._crash_point = real
    t.close()  # the process ends here
    got = state(D, secrets, kids_a, kids_b)
    assert got == ("new" if step in AFTER_SWAP else "old"), (step, got)
D = tempfile.mkdtemp()
t, backup, secrets, kids_a, kids_b = prepared(D)
t.restore_tenant("acme", backup)
t.close()
assert state(D, secrets, kids_a, kids_b) == "new"
ok(
    f"library: a stop after each of the {len(STEPS)} steps and a new start leave the old state (before the rename) or "
    "the new one (after it) — accounts and TOTP secrets read, exactly that state's keys, no copy or marker left; a "
    "whole restore leaves the new state"
)

# --- the command line
for step in ("both keys", "swapped"):
    D = tempfile.mkdtemp()
    t, backup, secrets, kids_a, kids_b = prepared(D)
    t.close()  # the command line wants the service stopped
    toml = os.path.join(D, "server.toml")
    with open(toml, "w", encoding="utf-8") as fh:
        fh.write(
            f'db_path = "{os.path.join(D, "main.db")}"\nbase_url = "https://auth.example.com"\n'
            f'[tenants]\nhoster_db = "{os.path.join(D, "hoster.db")}"\n'
        )
    TF._crash_point = stop_at(step)
    try:
        TF.run(["restore", "--config", toml, "acme", backup, "--yes"])
    except Stop:
        pass  # the planned stop: the restore ends here as a crashed process would
    else:
        raise AssertionError(f"the command line passed the stop at {step!r}")
    finally:
        TF._crash_point = real
    got = state(D, secrets, kids_a, kids_b)
    assert got == ("new" if step in AFTER_SWAP else "old"), (step, got)
    # The command line's own next restore also finishes a stop first, then runs through.
    TF._crash_point = stop_at("marked")
    try:
        TF.run(["restore", "--config", toml, "acme", backup, "--yes"])
    except Stop:
        stopped = True  # the stop after the marker, as planned
    else:
        stopped = False
    finally:
        TF._crash_point = real
    assert stopped, "the command line passed the stop after the marker"
    assert TF.run(["restore", "--config", toml, "acme", backup, "--yes"]) == 0
    assert state(D, secrets, kids_a, kids_b) == "new"
ok("command line: a stop before and after the rename, a new start and the next restore leave a tenant that reads")


# --- the hoster API (T-190): the package of state A, state B in place, a restore stopped between keys and rename
def factory(auth):
    app = FastAPI()
    app.include_router(auth.router())
    return app


D = tempfile.mkdtemp()
API = dict(hoster_host="hoster.example.com", hoster_api_transfer_per_key_hour=1000)
t = Tenants(config(D, **API))
t.create_tenant("acme", ["acme.example.com"])
with t.open("acme") as a:
    secrets = {"alpha": a.totp_begin(a.create_user("alpha", password=PW))["secret"]}
with t.open("hoster") as h:
    head = {"X-API-Key": h.create_api_key(h.create_service("tool"), name="api")["key"]}
hc = TestClient(
    t.app(factory), base_url="http://hoster.example.com", client=("127.0.0.1", 50000), raise_server_exceptions=False
)
r = hc.post("/auth/hoster/api/tenants/acme/export", headers=head)
assert r.status_code == 200, (r.status_code, r.text[:200])
package, kids_a = r.content, t._keyring("acme").kids()
t.rotate_tenant_key("acme")
with t.open("acme") as a:
    secrets["beta"] = a.totp_begin(a.create_user("beta", password=PW))["secret"]
kids_b = t._keyring("acme").kids()
TF._crash_point = stop_at("both keys")
try:
    r = hc.put("/auth/hoster/api/tenants/acme/restore", content=package, headers=head)
finally:
    TF._crash_point = real
assert r.status_code == 500, (r.status_code, r.text[:200])  # the process "died" in the middle of the restore
t.close()
assert state(D, secrets, kids_a, kids_b, **API) == "old"
t = Tenants(config(D, **API))
hc = TestClient(t.app(factory), base_url="http://hoster.example.com", client=("127.0.0.1", 50000))
r = hc.put("/auth/hoster/api/tenants/acme/restore", content=package, headers=head)
assert r.status_code == 200, (r.status_code, r.text[:200])
t.close()
assert state(D, secrets, kids_a, kids_b, **API) == "new"
ok(
    "hoster API: a restore stopped between the keys and the rename leaves the old state after a new start, and the "
    "same package then restores the new one"
)

print("test_tenant_restore_steps: all green")
