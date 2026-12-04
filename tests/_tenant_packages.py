"""One tenant in three exported states, and the check which of them it holds — shared by the suites that run changes of
a tenant's file and keys in two processes at once (T-242 `test_tenant_restore_concurrent`, T-244
`test_tenant_lock_concurrent`).

`prepared(folder)` builds an instance with the tenant `acme` and exports it three times — `one` (account alpha), a key
rotation, `two` (alpha, beta), a rotation, `three` (alpha, beta, gamma) — each package with its own key file; `three`
stays in place. It also writes `server.toml` for the command line. `state(folder, p)` starts the instance again and
says which package the tenant holds: readable (every TOTP secret opens), with exactly that package's keys, and no copy
or marker of a restore left behind.
"""

from __future__ import annotations

import os

from tinysesam import Tenants, TinySesamConfig

PW = "a long tenant password 4711"
HOSTER = dict(hoster_host="hoster.example.com", hoster_api_transfer_per_key_hour=1000)
USERS = {"one": {"alpha"}, "two": {"alpha", "beta"}, "three": {"alpha", "beta", "gamma"}}


def config(folder: str) -> TinySesamConfig:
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


def prepared(folder: str) -> dict:
    """Three states of the tenant, each exported as files with its own key (see the module)."""
    t = Tenants(config(folder))
    t.create_tenant("acme", ["acme.example.com"])
    secrets, kids, files = {}, {}, {}
    for name, user in (("one", "alpha"), ("two", "beta"), ("three", "gamma")):
        if name != "one":
            t.rotate_tenant_key("acme")
        with t.open("acme") as a:
            secrets[user] = a.totp_begin(a.create_user(user, password=PW))["secret"]
        kids[name] = t._keyring("acme").kids()
        files[name] = os.path.join(folder, "backup", f"{name}.db")
        os.makedirs(os.path.dirname(files[name]), exist_ok=True)
        t.export_tenant("acme", files[name])
    t.close()
    with open(os.path.join(folder, "server.toml"), "w", encoding="utf-8") as fh:
        fh.write(
            f'db_path = "{os.path.join(folder, "main.db")}"\nbase_url = "https://auth.example.com"\n'
            f'[tenants]\nhoster_db = "{os.path.join(folder, "hoster.db")}"\n'
        )
    return {"secrets": secrets, "kids": kids, "files": files}


def holdings(folder: str, p: dict) -> tuple:
    """A new start, then the tenant's accounts and its key IDs — every TOTP secret of an account must read."""
    with Tenants(config(folder)) as t:
        kids = t._keyring("acme").kids()
        with t.open("acme") as a:
            users = {u for u in ("alpha", "beta", "gamma") if a.find_user(u) is not None}
            for u in users:
                assert a.store.get_totp(a.find_user(u)["id"])["secret"] == p["secrets"][u], f"{u}'s TOTP secret"
    left = [f for f in os.listdir(os.path.join(folder, "tenants")) if ".restore" in f]
    assert not left, f"left behind: {left}"
    return users, kids


def state(folder: str, p: dict) -> str:
    """Which package the tenant holds — readable, with exactly that package's keys, nothing left."""
    users, kids = holdings(folder, p)
    for name, expected in USERS.items():
        if users == expected:
            assert kids == p["kids"][name], f"the file of {name} with the keys {kids}, not {p['kids'][name]}"
            return name
    raise AssertionError(f"no package: users {sorted(users)}, keys {kids}")
