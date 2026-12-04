"""Rotating the key of a tenant (T-185, ADR-20 point 8): library and command line.

What it proves:
- `Tenants.rotate_tenant_key` gives a tenant a new vault key, encrypts every secret of its file again with it — the
  TOTP secret, the keys of its database (pepper, approval) and the provider secret of its sign-in choice (the setting
  `tenant_sign_in`, the place B-24 found missing) — and retires the old key: the hoster database holds one wrapped key,
  every value of the file names the new one, and every secret still reads (also after a new start). The keys the vault
  protects keep their material, so nobody is signed out;
- the other tenants and `main` stay as they were: their files and wrapped keys are byte for byte the same;
- `main` keeps the instance key and its way (refused as `reserved`, on the command line pointed to `--db`); a tenant in
  use is refused (`in_use`);
- the command line takes the instance key's steps for a tenant: `keys rotate --purpose vault --tenant` adds the new key
  (the old one stays previous), `keys retire` refuses while a value still needs the old key, `keys reencrypt --tenant`
  rewrites the file, then `keys retire` removes it; a running service that has the tenant open re-reads its keys from
  the hoster database when it meets a value of the new key (before its restart);
- every rotation is an event of the hoster database (`tenant.key_rotated`) and a line in the tenant's audit log;
- several processes on one hoster database (T-204): another process that has the tenant open writes after a rotation
  there with the new key, never with the retired one — it reads the key generation (one number) before it encrypts and
  the keys only when it moved, not on a read; after the command line's rotate and reencrypt its write does not make
  `retire` refuse; a hoster database of schema 1 takes the steps to the current schema at the next start;
- the window between that check and the commit (B-31): a rotation with retire in A after B read the number and before
  B commits leaves no value under the retired key — B checks again after its commit and writes the value anew.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tinysesam import Tenants, TinySesamConfig  # noqa: E402
from tinysesam import _tenant_files as TF  # noqa: E402
from tinysesam import _tenant_sign_in as SI  # noqa: E402
from tinysesam import vault as V  # noqa: E402
from tinysesam._hoster_store import HOSTER_SCHEMA_VERSION  # noqa: E402
from tinysesam._hoster_store import Refused  # noqa: E402
from tinysesam.store import Store  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PW = "a long tenant password 4711"
SECRET = "ldap-bind-secret-of-acme"
LDAP = {
    "url": "ldaps://ldap.example.com:636",
    "user_dn_template": "uid={username},ou=people,dc=example,dc=com",
    "bind_dn": "cn=reader,dc=example,dc=com",
    "bind_password": SECRET,
}


def ok(name):
    print(f"  ✓ {name}")


for name in list(os.environ):
    if name.startswith("TINYSESAM_"):
        del os.environ[name]


def config(folder):
    return TinySesamConfig(
        db_path=os.path.join(folder, "main.db"),
        base_url="https://auth.example.com",
        passkey_enabled=False,
        lang="en",
        tenants={"hoster_db": os.path.join(folder, "hoster.db")},
    )


def kids_in(path) -> dict:
    """{key ID: number of values} over every place a secret of the file is stored (the counting of `keys list`)."""
    db = sqlite3.connect(path)
    try:
        out: dict = {}
        for query in Store.ciphertext_count_queries():
            for kid, n in db.execute(query):
                out[kid] = out.get(kid, 0) + int(n)
        return out
    finally:
        db.close()


def wrapped(folder, tenant_id) -> list:
    db = sqlite3.connect(os.path.join(folder, "hoster.db"))
    try:
        return [
            r[0] for r in db.execute("SELECT wrapped FROM tenant_key WHERE tenant_id=? ORDER BY position", (tenant_id,))
        ]
    finally:
        db.close()


def digest(path) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def setting_kid(path) -> str:
    db = sqlite3.connect(path)
    try:
        raw = db.execute("SELECT value FROM setting WHERE key='tenant_sign_in'").fetchone()[0]
    finally:
        db.close()
    import json

    return V.kid_of(json.loads(raw)["ldap"]["bind_password"])


def prepare(folder):
    """acme with a TOTP secret and an LDAP sign-in whose bind password lies in the setting; beta with a TOTP secret."""
    tenants = Tenants(config(folder))
    tenants.create_tenant("acme", ["acme.example.com"])
    tenants.create_tenant("beta", ["beta.example.com"])
    tenants.set_tenant_sign_in_methods("acme", ["password", "ldap"])
    tenants.set_tenant_sign_in("acme", ["password", "ldap"], ldap=LDAP)
    secrets_of = {}
    for t in ("acme", "beta", "main"):
        with tenants.open(t) as auth:
            uid = auth.create_user("bob", password=PW)
            secrets_of[t] = (uid, auth.totp_begin(uid)["secret"])
    return tenants, secrets_of


# ---------------------------------------------------------------- library: one step
D = tempfile.mkdtemp()
tenants, secrets_of = prepare(D)
acme_db, beta_db, main_db = (
    os.path.join(D, "tenants", "acme.db"),
    os.path.join(D, "tenants", "beta.db"),
    os.path.join(D, "main.db"),
)
with tenants.open("acme") as a:
    old = a.store.vault.active_kid
    pepper = a._pepper_keyring.active.material
assert set(kids_in(acme_db)) == {old} and kids_in(acme_db)[old] >= 3, kids_in(acme_db)  # TOTP, pepper, LDAP
assert setting_kid(acme_db) == old
others = {p: digest(p) for p in (beta_db, main_db)}
others_wrapped = wrapped(D, "beta")
try:
    with tenants.open("acme"):
        tenants.rotate_tenant_key("acme")
except Refused as e:
    assert e.code == "in_use", e.code
else:
    raise AssertionError("rotated while a request used the tenant")
assert wrapped(D, "acme") and len(wrapped(D, "acme")) == 1 and set(kids_in(acme_db)) == {old}
try:
    tenants.rotate_tenant_key("main")
except Refused as e:
    assert e.code == "reserved" and "--db" in str(e), e
else:
    raise AssertionError("main's key was rotated as a tenant key")
out = tenants.rotate_tenant_key("acme", actor="probe")
new = out["kid"]
assert new != old and out["retired"] == [old] and out["kept"] == [] and out["reencrypted"] >= 3, out
assert len(wrapped(D, "acme")) == 1 and set(kids_in(acme_db)) == {new}, (wrapped(D, "acme"), kids_in(acme_db))
assert setting_kid(acme_db) == new, "the provider secret of the sign-in choice still names the old key (B-24)"
with tenants.open("acme") as a:
    assert a.store.vault.active_kid == new and [k.kid for k in a.store.vault.keyring.keys] == [new]
    assert a.store.get_totp(secrets_of["acme"][0])["secret"] == secrets_of["acme"][1]
    assert (
        a.cfg.ldap_bind_password == SECRET
        and SI.read(acme_db, "acme", a.store.vault)["ldap"]["bind_password"] == SECRET
    )
    assert a._pepper_keyring.active.material == pepper, "the pepper changed: every session would end"
    assert any(
        "purpose=vault" in (r["detail"] or "") and f"kid={new}" in (r["detail"] or "")
        for r in a.store._all("SELECT detail FROM audit WHERE event='key_rotated'")
    )
assert {p: digest(p) for p in (beta_db, main_db)} == others and wrapped(D, "beta") == others_wrapped
events = [e for e in tenants.tenant_events() if e["event"] == "tenant.key_rotated"]
assert (
    len(events) == 1
    and events[0]["tenant_id"] == "acme"
    and events[0]["actor"] == "probe"
    and events[0]["data"]["kid"] == new
), events
tenants.close()
tenants = Tenants(config(D))
with tenants.open("acme") as a, tenants.open("beta") as b, tenants.open("main") as m:
    assert (
        a.store.get_totp(secrets_of["acme"][0])["secret"] == secrets_of["acme"][1]
        and a.cfg.ldap_bind_password == SECRET
    )
    assert b.store.get_totp(secrets_of["beta"][0])["secret"] == secrets_of["beta"][1]
    assert m.store.get_totp(secrets_of["main"][0])["secret"] == secrets_of["main"][1]
tenants.close()
ok(
    "library: rotate_tenant_key — a new key, every secret of the file (TOTP, the pepper key, the provider secret "
    "of the sign-in choice) encrypted with it, the old key retired; everything reads, also after a new start; the "
    "pepper keeps its material; beta and main byte for byte the same; main and a tenant in use refused; event and "
    "audit line"
)

# ---------------------------------------------------------------- command line: the instance key's steps
E = tempfile.mkdtemp()
tenants, secrets_of = prepare(E)
tenants.close()
toml = os.path.join(E, "server.toml")
with open(toml, "w", encoding="utf-8") as fh:
    fh.write(
        f'db_path = "{os.path.join(E, "main.db")}"\nbase_url = "https://auth.example.com"\n'
        f'[tenants]\nhoster_db = "{os.path.join(E, "hoster.db")}"\n'
    )
env = {k: v for k, v in os.environ.items() if not k.startswith("TINYSESAM_")}
env["PYTHONPATH"] = ROOT


def cli(*args, code=0):
    r = subprocess.run(
        [sys.executable, "-m", "tinysesam", "keys", *args, "--config", toml],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=E,
        env=env,
        stdin=subprocess.DEVNULL,
    )
    assert r.returncode == code, (args, r.returncode, r.stdout[-500:], r.stderr[-500:])
    return r.stdout + r.stderr


acme_db, beta_db, main_db = (
    os.path.join(E, "tenants", "acme.db"),
    os.path.join(E, "tenants", "beta.db"),
    os.path.join(E, "main.db"),
)
running = Tenants(config(E))  # a service that has acme open while the command line rotates
with running.open("acme") as a:
    old = a.store.vault.active_kid
others = ({p: kids_in(p) for p in (beta_db, main_db)}, wrapped(E, "beta"))  # a running service writes
said = cli("rotate", "--purpose", "vault", "--tenant", "main", code=1)
assert "keeps the instance key" in said, said
said = cli("rotate", "--purpose", "vault", "--tenant", "acme")
assert "New active vault key of the tenant acme" in said and old in said, said
assert len(wrapped(E, "acme")) == 2 and set(kids_in(acme_db)) == {old}
said = cli("retire", "--purpose", "vault", "--tenant", "acme", code=1)
assert "still need it" in said, said
assert len(wrapped(E, "acme")) == 2
said = cli("reencrypt", "--tenant", "acme")
assert "setting.tenant_sign_in" in said, said
new = next(k for k in kids_in(acme_db))
assert set(kids_in(acme_db)) == {new} and new != old and setting_kid(acme_db) == new, kids_in(acme_db)
with running.open("acme") as a:  # before its restart: the value of the new key is read after a re-read
    assert a.store.get_totp(secrets_of["acme"][0])["secret"] == secrets_of["acme"][1]
running.close()
listed = cli("list", "--tenant", "acme")
assert f"{old}  previous" in listed and "values: 0" in listed, listed
said = cli("retire", "--purpose", "vault", "--tenant", "acme")
assert "Retired the vault key(s) of the tenant acme" in said, said
said = cli("retire", "--purpose", "vault", "--tenant", "acme")
assert len(wrapped(E, "acme")) == 1 and "No previous vault key" in said, said
assert ({p: kids_in(p) for p in (beta_db, main_db)}, wrapped(E, "beta")) == others
tenants = Tenants(config(E))
with tenants.open("acme") as a:
    assert [k.kid for k in a.store.vault.keyring.keys] == [new]
    assert (
        a.store.get_totp(secrets_of["acme"][0])["secret"] == secrets_of["acme"][1]
        and a.cfg.ldap_bind_password == SECRET
    )
    rows = a.store._all("SELECT event FROM audit WHERE event IN ('key_rotated', 'key_retired')")
    assert [r["event"] for r in rows] == ["key_rotated", "key_retired"], [r["event"] for r in rows]
assert [e["actor"] for e in tenants.tenant_events() if e["event"] == "tenant.key_rotated"] == ["cli"]
tenants.close()
ok(
    "command line: keys rotate --purpose vault --tenant adds the new key, retire refuses while a value needs the old "
    "one, reencrypt --tenant rewrites the file (sign-in secret included), retire removes the old key; a running service "
    "with the tenant open reads the new values after re-reading its keys; main refused; the keys of beta and main "
    "untouched"
)

# ---------------------------------------------------------------- several processes on one hoster database (T-204)
F = tempfile.mkdtemp()
first, secrets_of = prepare(F)  # process A
second = Tenants(config(F))  # process B: the same hoster database and tenant files
acme_db = os.path.join(F, "tenants", "acme.db")
uid = secrets_of["acme"][0]
TOTP_B = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
calls = {"key_generation": 0, "wrapped_keys": 0}


def counted(name):
    real = getattr(second._hoster, name)

    def call(*args):
        calls[name] += 1
        return real(*args)

    return call


second._hoster.key_generation = counted("key_generation")
second._hoster.wrapped_keys = counted("wrapped_keys")
with second.open("acme") as b:  # B has acme open with the key of its start
    old = b.store.vault.active_kid
gen_before = first._hoster.key_generation("acme")
out = first.rotate_tenant_key("acme")  # A: new key, the file rewritten, the old key retired
new = out["kid"]
assert out["retired"] == [old] and first._hoster.key_generation("acme") > gen_before, out
calls.update(key_generation=0, wrapped_keys=0)
with second.open("acme") as b:
    b.store.set_totp(uid, TOTP_B, confirmed=False)  # a write that reads nothing before: the number moved,
    # the keys are read once; one number before sealing, one after the commit (B-31)
    assert calls == {"key_generation": 2, "wrapped_keys": 1}, calls
    b.store.set_totp(uid, TOTP_B, confirmed=False)  # the next write: two numbers, no keys
    assert calls == {"key_generation": 4, "wrapped_keys": 1}, ("re-read without a change", calls)
    again = b.totp_begin(uid)["secret"]
    seen = dict(calls)
    assert b.store.get_totp(uid)["secret"] == again
    assert calls == seen, ("a read consulted the key generation", calls)
assert set(kids_in(acme_db)) == {new}, ("B wrote with the retired key", kids_in(acme_db), old, new)
with first.open("acme") as a:
    assert a.store.get_totp(uid)["secret"] == again
# The command line's steps in a third process while B serves: rotate, reencrypt — then B writes — then retire.
ring = TF.add_key(first._hoster, first._instance, "acme")
TF.reencrypt_file(acme_db, "acme", ring)
with second.open("acme") as b:
    later = b.totp_begin(uid)["secret"]
assert set(kids_in(acme_db)) == {ring.active.kid}, (kids_in(acme_db), ring.active.kid)
retired, refusals = TF.retire_keys(first._hoster, first._instance, acme_db, "acme")
assert retired == [new] and refusals == [], (retired, refusals)
with second.open("acme") as b, first.open("acme") as a:
    assert b.store.get_totp(uid)["secret"] == later and a.store.get_totp(uid)["secret"] == later
second.close()
first.close()
ok(
    "several processes (T-204): after a rotation in A, B writes with the new key (one number read per write, the keys "
    "only when it moved, nothing on a read); after the command line's rotate and reencrypt B's write does not make "
    "retire refuse; both read every value"
)

# The window between the check and the commit (B-31), made deterministic: B reads the key generation before it seals,
# then A rotates and retires completely — its count of the old key's values cannot see B's value yet — and only then B
# seals with the key it has and commits. Without the check after the commit that value names a retired key.
H = tempfile.mkdtemp()
first, secrets_of = prepare(H)
second = Tenants(config(H))
acme_db = os.path.join(H, "tenants", "acme.db")
uid = secrets_of["acme"][0]
with second.open("acme") as b:
    before = b.store.vault.active_kid
real_generation = second._hoster.key_generation
armed = [True]
rotated = {}


def generation_then_rotation(tenant_id):
    seen = real_generation(tenant_id)
    if armed[0]:
        armed[0] = False
        rotated.update(first.rotate_tenant_key("acme"))  # A: new key, file rewritten, old key counted and retired
    return seen


second._hoster.key_generation = generation_then_rotation
with second.open("acme") as b:
    b.store.set_totp(uid, TOTP_B, confirmed=False)  # B seals with the key it has, after A's retire
second._hoster.key_generation = real_generation
assert rotated and rotated["retired"] == [before] and rotated["kept"] == [], rotated
assert set(kids_in(acme_db)) == {rotated["kid"]}, ("a value names the retired key", kids_in(acme_db), before)
with first.open("acme") as a, second.open("acme") as b:
    assert a.store.get_totp(uid)["secret"] == TOTP_B and b.store.get_totp(uid)["secret"] == TOTP_B
    assert b.store.vault.active_kid == rotated["kid"]
second.close()
first.close()
ok(
    "the window between check and commit (B-31): A rotates and retires after B read the key generation and before B "
    "commits — B sees the moved generation after its commit and writes the value again with the new key while the old "
    "one is in memory; nothing names the retired key, both read it"
)

# A hoster database of schema 1 (made by this version and stamped back): the next start takes the steps to the current
# schema (3 since T-239: `own_providers` comes too).
G = tempfile.mkdtemp()
tenants, secrets_of = prepare(G)
tenants.close()
raw = sqlite3.connect(os.path.join(G, "hoster.db"))
raw.execute("ALTER TABLE tenant DROP COLUMN key_generation")
raw.execute("ALTER TABLE tenant DROP COLUMN own_providers")
raw.execute("PRAGMA user_version=1")
raw.commit()
raw.close()
tenants = Tenants(config(G))
raw = sqlite3.connect(os.path.join(G, "hoster.db"))
try:
    assert raw.execute("PRAGMA user_version").fetchone()[0] == HOSTER_SCHEMA_VERSION == 3
    assert raw.execute("SELECT id, key_generation FROM tenant ORDER BY id").fetchall() == [
        ("acme", 0),
        ("beta", 0),
        ("main", 0),
    ]
finally:
    raw.close()
with tenants.open("acme") as a:
    assert a.store.get_totp(secrets_of["acme"][0])["secret"] == secrets_of["acme"][1]
tenants.rotate_tenant_key("acme")
assert tenants._hoster.key_generation("acme") == 2, tenants._hoster.key_generation("acme")  # add, then retire
tenants.close()
ok(
    "a hoster database of schema 1 takes the steps to 3 at the next start: every tenant's key generation 0, keys and "
    "secrets read, a rotation raises it"
)

print("test_tenant_key_rotation: all green")
