"""Three guards of tenant mode found in M-3 S2 (B-24, B-25, B-26), each with a test that fails without its fix.

What it proves:
- B-24: `tinysesam keys reencrypt` rewrites the provider secret of `main`'s sign-in choice (the setting
  `tenant_sign_in`, T-174) with the active vault key, and `keys retire` refuses the previous key while that secret still
  needs it — after rotate, reencrypt and retire the secret still decrypts and `main` starts;
- B-25: a tenant's `rate_limit_max` caps the shared per-address sign-in budget only downwards: set above the instance's,
  the address is still refused at the instance's value; set below, the tenant's applies; a tenant's window never moves
  the shared bucket (the instance's window counts);
- B-26: the quota `max_accounts` holds when the check before the INSERT is passed by a creation running at the same
  time — the INSERT counts again in the same statement; and many creations at once stop exactly at the quota.
"""
from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import ConfigError, Tenants, TinySesamConfig  # noqa: E402
from tinysesam import _tenant_sign_in as SI  # noqa: E402
from tinysesam.store import Store  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PW = "a long tenant password 4711"
PROXY = ("127.0.0.1", 50000)
SECRET = "ldap-bind-secret-probe"


def ok(name):
    print(f"  ✓ {name}")


def factory(auth):
    app = FastAPI()
    app.include_router(auth.router())
    return app


def config(folder, **kw):
    base = dict(db_path=os.path.join(folder, "main.db"), base_url="https://auth.example.com", cookie_secure=False,
                csrf_enabled=False, passkey_enabled=False, lang="en", trusted_proxies=["127.0.0.1/32"])
    base.update(kw)
    return TinySesamConfig(**base, tenants={"hoster_db": os.path.join(folder, "hoster.db")})


def cli(*args):
    env = dict(os.environ, PYTHONPATH=ROOT)
    env.pop("TINYSESAM_SECRETS_KEY", None)
    return subprocess.run([sys.executable, "-m", "tinysesam", "keys", *args], capture_output=True, text=True,
                          env=env, timeout=120)


# ---------------------------------------------------------------- B-24
D = tempfile.mkdtemp()
main_db = os.path.join(D, "main.db")
tenants = Tenants(config(D))
ldap = {"url": "ldaps://ldap.example.com:636", "user_dn_template": "uid={username},ou=people,dc=example,dc=com",
        "bind_dn": "cn=reader,dc=example,dc=com", "bind_password": SECRET}
tenants.set_tenant_sign_in("main", ["password", "ldap"], ldap=ldap)
with tenants.open("main") as m:
    assert m.cfg.ldap_bind_password == SECRET
    before = m.store.vault.active_kid
tenants.close()
# The counting places (keys list, keys retire, the restore check of a backup) include the secret inside the setting.
db = sqlite3.connect(main_db)
counted = sum(int(n) for q in Store.ciphertext_count_queries() for _kid, n in db.execute(q))
in_columns = sum(db.execute(f"SELECT COUNT(*) FROM {c.split('.')[0]} WHERE {c.split('.')[1]} LIKE 'v2:%'").fetchone()[0]
                 for c, _q in Store.ENCRYPTED)
kids = {r[0] for q in Store.ciphertext_kid_queries() for r in db.execute(q)}
db.close()
assert counted == in_columns + 1 and kids == {before}, (counted, in_columns, kids)
out = cli("rotate", "--purpose", "vault", "--db", main_db)
assert out.returncode == 0, out.stdout + out.stderr
out = cli("retire", "--purpose", "vault", "--db", main_db)
assert out.returncode == 1 and "still need it" in out.stderr, ("retire before reencrypt", out.stdout, out.stderr)
out = cli("reencrypt", "--db", main_db)
assert out.returncode == 0 and "setting.tenant_sign_in" in out.stdout, out.stdout + out.stderr
out = cli("list", "--db", main_db)
assert out.returncode == 0 and f"{before}  previous" in out.stdout and "values: 0" in out.stdout, out.stdout
out = cli("retire", "--purpose", "vault", "--db", main_db)
assert out.returncode == 0, ("retire after reencrypt", out.stdout, out.stderr)
tenants = Tenants(config(D))
with tenants.open("main") as m:
    assert m.store.vault.active_kid != before
    assert m.cfg.ldap_bind_password == SECRET, "the provider secret of main no longer decrypts"
    assert SI.read(main_db, "main", m.store.vault)["ldap"]["bind_password"] == SECRET
tenants.close()
ok("B-24: keys reencrypt rewrites main's provider secret (tenant_sign_in), retire refuses before and works after — "
   "the secret still decrypts with the new key alone")

# ---------------------------------------------------------------- B-25
E = tempfile.mkdtemp()
tenants = Tenants(config(E))
asgi = tenants.app(factory)
tenants.create_tenant("acme", ["acme.example.com"])
tenants.create_tenant("beta", ["beta.example.com"])
with tenants.open("main") as m:
    m.set_security("rate_limit_max", 4)
with tenants.open("acme") as a:
    a.set_security("rate_limit_max", 1000)               # a tenant administrator's own value, above the instance's
    a.set_security("rate_limit_window_sec", 1)           # and a shorter window: another bucket in Redis
    a.create_user("ann", password=PW)
with tenants.open("beta") as b:
    b.set_security("rate_limit_max", 3)                  # below the instance's: stricter is the tenant's to choose
    b.create_user("bob", password=PW)


def attempts(host, user, address, n):
    c = TestClient(asgi, base_url=f"http://{host}", client=PROXY, headers={"X-Forwarded-For": address})
    return [c.post("/auth/login", data={"username": user, "password": f"wrong {i} password"},
                   follow_redirects=False).status_code for i in range(n)]


codes = attempts("acme.example.com", "ann", "203.0.113.20", 6)
assert 429 not in codes[:4] and codes[4:] == [429, 429], ("acme's 1000 widened the shared budget", codes)
time.sleep(1.2)                                          # past acme's own 1-second window, within the instance's
assert attempts("acme.example.com", "ann", "203.0.113.20", 1) == [429], "acme's window moved the shared bucket"
codes = attempts("beta.example.com", "bob", "203.0.113.21", 4)
assert 429 not in codes[:3] and codes[3] == 429, ("beta's stricter 3 did not apply", codes)
ok("B-25: a tenant's rate_limit_max above the instance's does not widen the shared address budget (refused at the "
   "instance's 4); below it, the tenant's applies; the window is the instance's")
tenants.close()

# ---------------------------------------------------------------- B-26
F = tempfile.mkdtemp()
tenants = Tenants(config(F))
tenants.create_tenant("acme", ["acme.example.com"], quotas={"max_accounts": 2})
with tenants.open("acme") as a:
    a.create_user("one", password=PW)
    a.create_service("bot")                              # service accounts do not count
    real = a.store.count_people
    a.store.count_people = lambda: 0                     # the check before the INSERT, passed by a racing creation
    try:
        a.create_user("two")
        try:
            a.create_user("three")
        except ConfigError as e:
            assert getattr(e, "field", "") == "quota" and "quota" in str(e), e
        else:
            raise AssertionError("the INSERT took an account beyond max_accounts")
    finally:
        a.store.count_people = real
    assert a.store.count_people() == 2 and a.find_user("three") is None
    a.create_service("bot2")                             # still possible: no quota for service accounts
ok("B-26: a creation that passed the check before the INSERT is refused by the INSERT itself (field quota); service "
   "accounts are not counted")

tenants.set_tenant_quotas("acme", {"max_accounts": 7})
with tenants.open("acme") as a:
    barrier = threading.Barrier(12)
    results: list = []

    def make(i):
        barrier.wait()
        try:
            a.create_user(f"racer{i}")
            results.append("ok")
        except ConfigError:
            results.append("quota")

    threads = [threading.Thread(target=make, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert a.store.count_people() == 7 and results.count("ok") == 5, (a.store.count_people(), results)
tenants.close()
ok("B-26: twelve creations at once stop exactly at max_accounts (7)")

print("test_tenant_guards: all green")
