"""A key per tenant for secrets at rest, wrapped by the instance key (T-171, ADR-20 point 8).

What it proves:
- every tenant besides `main` has its own vault key; it exists only wrapped in the hoster database (no `<tenant>.db.key`
  next to the file), bound to the tenant's ID — a wrapped key moved to another tenant does not open;
- a tenant's file copied over another tenant's does not open there (its secrets do not decrypt with the other key);
- `main` keeps the instance key: its secrets stay as they were, switching on needs no re-encryption;
- rotating the instance key rewraps the tenant keys at the next start and leaves every tenant file's secrets as they
  were; after the rewrap the previous instance key is no longer needed for the tenants;
- a wrong instance key stops the start;
- deleting a tenant removes its wrapped key with its file.
"""
from __future__ import annotations

import base64
import logging
import os
import secrets
import shutil
import sqlite3
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tinysesam import ConfigError, Tenants, TinySesam, TinySesamConfig  # noqa: E402
from tinysesam import keys as K  # noqa: E402
from tinysesam import vault as V  # noqa: E402

PW = "a long tenant password 4711"
ENV = K.ENV[K.VAULT]


def ok(name):
    print(f"  ✓ {name}")


def key_text() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def kid(text: str) -> str:
    return K.fingerprint(K.VAULT, base64.b64decode(text))


def config(folder):
    return TinySesamConfig(db_path=os.path.join(folder, "main.db"), base_url="https://auth.example.com",
                           passkey_enabled=False, lang="en",
                           tenants={"hoster_db": os.path.join(folder, "hoster.db")})


def rows(folder):
    db = sqlite3.connect(os.path.join(folder, "hoster.db"))
    try:
        return db.execute("SELECT tenant_id, position, wrapped FROM tenant_key ORDER BY tenant_id").fetchall()
    finally:
        db.close()


def kids_in(path) -> set:
    """The vault key IDs of every encrypted value in a tenant file (gate key, pepper, TOTP secret)."""
    db = sqlite3.connect(path)
    try:
        values = [r[0] for r in db.execute("SELECT material FROM key_material")]
        values += [r[0] for r in db.execute("SELECT secret FROM totp_cred")]
    finally:
        db.close()
    return {V.kid_of(v) for v in values if v}


for name in list(os.environ):
    if name.startswith("TINYSESAM_"):
        del os.environ[name]

# ---------------------------------------------------------------- own keys, wrapped, bound to the tenant
D = tempfile.mkdtemp()
K1 = key_text()
os.environ[ENV] = K1
single = TinySesam(TinySesamConfig(db_path=os.path.join(D, "main.db"), passkey_enabled=False))
alice = single.create_user("alice", password=PW)
secret_main = single.totp_begin(alice)["secret"]
single.close()
main_kids = kids_in(os.path.join(D, "main.db"))
assert main_kids == {kid(K1)}, main_kids

tenants = Tenants(config(D))
tenants.create_tenant("acme", ["acme.example.com"])
tenants.create_tenant("beta", ["beta.example.com"])
with tenants.open("acme") as a:
    bob = a.create_user("bob", password=PW)
    secret_acme = a.totp_begin(bob)["secret"]
    acme_kid = a.store.vault.active_kid
with tenants.open("beta") as b:
    beta_kid = b.store.vault.active_kid
with tenants.open("main") as m:
    assert m.store.get_totp(alice)["secret"] == secret_main and m.store.vault.active_kid == kid(K1)
assert len({acme_kid, beta_kid, kid(K1)}) == 3
assert kids_in(os.path.join(D, "tenants", "acme.db")) == {acme_kid}
assert [r[0] for r in rows(D)] == ["acme", "beta"]
assert all(V.kid_of(r[2]) == kid(K1) for r in rows(D))
assert not any(f.endswith(".key") for f in os.listdir(os.path.join(D, "tenants"))), os.listdir(os.path.join(D, "tenants"))
assert kids_in(os.path.join(D, "main.db")) == {kid(K1)}
ok("every tenant besides main has its own vault key, kept only wrapped by the instance key (no key file beside the "
   "tenant's database); main keeps the instance key and its secrets as they were")

wrapped_acme = rows(D)[0][2]
try:
    tenants._unwrap("beta", 0, wrapped_acme)
except Exception as e:      # InvalidTag: the AAD binds the wrapped key to its tenant
    assert type(e).__name__ == "InvalidTag", type(e)
else:
    raise AssertionError("the wrapped key of acme opened as the key of beta")
ok("a wrapped key is bound to its tenant: moved to another tenant it does not open")

# ---------------------------------------------------------------- a file copied to another tenant
tenants.close()
shutil.copyfile(os.path.join(D, "tenants", "beta.db"), os.path.join(D, "beta.saved"))
shutil.copyfile(os.path.join(D, "tenants", "acme.db"), os.path.join(D, "tenants", "beta.db"))
tenants = Tenants(config(D))
try:
    with tenants.open("beta"):
        pass
except ConfigError as e:
    assert acme_kid in str(e), e
else:
    raise AssertionError("the file of acme opened as beta")
with tenants.open("acme") as a:
    assert a.store.get_totp(bob)["secret"] == secret_acme
tenants.close()
shutil.copyfile(os.path.join(D, "beta.saved"), os.path.join(D, "tenants", "beta.db"))
ok("a tenant's file copied over another tenant's does not open there — its secrets need the key of its own tenant")

# ---------------------------------------------------------------- rotation of the instance key: rewrap only
K2 = key_text()
os.environ[ENV] = K2
os.environ[ENV + "_PREVIOUS"] = K1
acme_file_kids = kids_in(os.path.join(D, "tenants", "acme.db"))
tenants = Tenants(config(D))
assert all(V.kid_of(r[2]) == kid(K2) for r in rows(D)), rows(D)
with tenants.open("acme") as a:
    assert a.store.get_totp(bob)["secret"] == secret_acme and a.store.vault.active_kid == acme_kid
    a.store.reencrypt()                      # nothing to do: the tenant's own key did not change
with tenants.open("main") as m:
    m.store.reencrypt()                      # main follows the single-tenant way: re-encrypt with the new key
tenants.close()
assert kids_in(os.path.join(D, "tenants", "acme.db")) == acme_file_kids == {acme_kid}
os.environ.pop(ENV + "_PREVIOUS")            # the previous instance key goes
tenants = Tenants(config(D))
with tenants.open("acme") as a, tenants.open("main") as m:
    assert a.store.get_totp(bob)["secret"] == secret_acme and m.store.get_totp(alice)["secret"] == secret_main
tenants.close()
ok("rotating the instance key rewraps the tenant keys at the next start, no tenant file changes; after main's "
   "re-encryption the previous instance key can go")

# ---------------------------------------------------------------- a wrong instance key stops the start
os.environ[ENV] = key_text()
try:
    Tenants(config(D))
except ConfigError as e:
    assert "does not open with the instance key" in str(e), e
else:
    raise AssertionError("started with a wrong instance key")
ok("a wrong instance key stops the start and names the way back")

# ---------------------------------------------------------------- a tenant without its key is refused
os.environ[ENV] = K2
saved_rows = rows(D)
db = sqlite3.connect(os.path.join(D, "hoster.db"))
db.execute("DELETE FROM tenant_key WHERE tenant_id='beta'")
db.commit()
db.close()
tenants = Tenants(config(D))
try:
    with tenants.open("beta"):
        pass
except ConfigError as e:
    assert "has no key" in str(e), e
else:
    raise AssertionError("a tenant without its key was opened")
assert not os.path.exists(os.path.join(D, "tenants", "beta.db.key")) and [r[0] for r in rows(D)] == ["acme"]
tenants.close()
db = sqlite3.connect(os.path.join(D, "hoster.db"))
db.executemany("INSERT INTO tenant_key(tenant_id, position, wrapped) VALUES (?,?,?)",
               [r for r in saved_rows if r[0] == "beta"])
db.commit()
db.close()
ok("a tenant whose wrapped key is missing is refused, not given a new key (nor a key file beside its database)")

# ---------------------------------------------------------------- delete destroys the key
tenants = Tenants(config(D))
with tenants.open("beta") as b:
    assert b.store.vault.active_kid == beta_kid
tenants.set_tenant_state("acme", "archived")
tenants.delete_tenant("acme", confirm="acme")
assert [r[0] for r in rows(D)] == ["beta"] and not os.path.exists(os.path.join(D, "tenants", "acme.db"))
with open(os.path.join(D, "hoster.db"), "rb") as fh:
    assert wrapped_acme.encode() not in fh.read()
tenants.close()
ok("deleting a tenant removes its wrapped key with its file (overwritten in the hoster database, secure_delete)")

# ---------------------------------------------------------------- no warning about a key file that does not exist (B-30)
class _Grab(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


def _open_with_gate_tokens(env_key):
    """Start `main` and one tenant with the gate token on and a vault key beside `main`'s file (or from the environment);
    return what the configuration check logged and the tenants' files."""
    folder = tempfile.mkdtemp()
    for var in (ENV, ENV + "_PREVIOUS"):
        os.environ.pop(var, None)
    if env_key:
        os.environ[ENV] = key_text()
    cfg = config(folder)
    cfg.forward_auth_enabled = True
    cfg.gate_token_enabled = True
    grab = _Grab()
    log = logging.getLogger("tinysesam.security")
    log.addHandler(grab)
    try:
        t = Tenants(cfg)
        t.create_tenant("acme", ["acme.example.com"])
        with t.open("acme"):
            pass
        t.close()
    finally:
        log.removeHandler(grab)
    return [m for m in grab.lines if "mint gate tokens" in m], os.listdir(os.path.join(folder, "tenants"))


lines, files = _open_with_gate_tokens(False)
assert not any(f.endswith(".key") for f in files), files
assert len(lines) == 1 and "main.db.key" in lines[0], lines     # main: the key file exists, the warning stays
assert not any("acme.db.key" in m for m in lines), lines
ok("the vault key warning names main's key file once and says nothing of a tenant's key file — there is none (B-30)")
lines, _files = _open_with_gate_tokens(True)
assert lines == [], lines
ok("with the instance key from the environment there is no such warning at all")

print("test_tenant_keys: all green")
