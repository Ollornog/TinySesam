"""Tenant lifecycle stages, export and restore of one tenant (T-177, ADR-20 point 5).

What it proves:
- locked: every request on the tenant's hosts is refused (403) — no sign-in, no session, no page — and its data stay;
  unlocked, the same session holds again; archived: its hosts answer 404 like an unknown one; neither opens its file;
  the other tenants serve on; housekeeping skips an archived tenant;
- export: a consistent copy plus the tenant's own key (`<file>.key`, mode 0600, noted with the tenant) — a
  single-tenant backup that opens with `secrets_key_file`; `main` exports without a key file; nothing is overwritten;
  nothing of another tenant is in it;
- restore: the tenant's file and key come back (also after the tenant was deleted and created anew with a new key);
  every other tenant's file, key and rows stay byte for byte; refused for another tenant's export, a key that does not
  open the backup, a damaged file, a tenant in use;
- the command line: `tenants list|export|restore` and `keys list --tenant` find the tenant's wrapped key (before T-177
  they looked for `<tenant>.db.key`), the tenant's vault key is not rotated there.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import Depends, FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import Tenants, TinySesam, TinySesamConfig  # noqa: E402
from tinysesam._hoster_store import Refused  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PW = "a long lifecycle password 4711"
PROXY = ("127.0.0.1", 50000)


def ok(name):
    print(f"  ✓ {name}")


def base(folder):
    return dict(
        db_path=os.path.join(folder, "main.db"),
        base_url="https://auth.example.com",
        cookie_secure=False,
        csrf_enabled=False,
        passkey_enabled=False,
        lang="en",
    )


def config(folder):
    return TinySesamConfig(**base(folder), tenants={"hoster_db": os.path.join(folder, "hoster.db")})


def factory(auth):
    app = FastAPI()
    app.include_router(auth.router())

    @app.get("/who")
    def who(u=Depends(auth.require_user)):
        return {"user": u["username"]}

    return app


def client(asgi, host):
    return TestClient(asgi, base_url=f"http://{host}", client=PROXY)


def digest(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def refused(code, fn, *a, **kw):
    try:
        fn(*a, **kw)
    except Refused as e:
        assert e.code == code, (code, e.code, str(e))
        return
    raise AssertionError(f"not refused ({code})")


D = tempfile.mkdtemp()
tenants = Tenants(config(D))
tenants.create_tenant("acme", ["acme.example.com"])
tenants.create_tenant("beta", ["beta.example.com"])
with tenants.open("acme") as a:
    bob = a.create_user("bob", password=PW)
    bob_secret = a.totp_begin(bob)["secret"]  # a secret at rest under acme's own key
with tenants.open("beta") as b:
    b.create_user("berta-only-in-beta", password=PW)
with tenants.open("main") as m:
    m.create_user("alice", password=PW)
asgi = tenants.app(factory)
acme_c = client(asgi, "acme.example.com")
r = acme_c.post("/auth/login", data={"username": "bob", "password": PW}, follow_redirects=False)
assert r.status_code == 303, r.status_code
session = dict(r.cookies)
assert acme_c.get("/who", cookies=session).json() == {"user": "bob"}

# ---------------------------------------------------------------- the stages at the door
built = []
real_build = tenants._build


def counting(tenant_id, create=False):
    built.append(tenant_id)
    return real_build(tenant_id, create)


tenants._build = counting
tenants.set_tenant_state("acme", "locked")
for path, kw in (("/who", {"cookies": session}), ("/auth/login", {}), ("/auth/forward", {}), ("/", {})):
    r = acme_c.get(path, **kw)
    assert r.status_code == 403 and r.json() == {"detail": "Tenant locked"}, (path, r.status_code, r.text[:100])
r = acme_c.post("/auth/login", data={"username": "bob", "password": PW}, follow_redirects=False)
assert r.status_code == 403 and not r.cookies, r.status_code
assert client(asgi, "beta.example.com").get("/auth/login").status_code == 200
with tenants.open("acme") as a:  # the data stay
    assert a.find_user("bob") and a.store.get_totp(bob)["secret"] == bob_secret
tenants.set_tenant_state("acme", "active")
assert acme_c.get("/who", cookies=session).json() == {"user": "bob"}
ok(
    "locked: every request on the tenant's hosts 403 (sign-in, session, forward-auth, pages); its data stay; unlocked, "
    "the same session holds again; the other tenants serve on"
)

tenants.close()  # nothing open: the door alone decides
tenants = Tenants(config(D))
real_build = tenants._build
built.clear()
tenants._build = counting
asgi = tenants.app(factory)
acme_c = client(asgi, "acme.example.com")
for state, status in (("archived", 404), ("locked", 403)):
    tenants.set_tenant_state("acme", state)
    assert acme_c.get("/auth/login").status_code == status and "acme" not in built, (state, built)
assert client(asgi, "acme.example.com").get("/who", cookies=session).status_code == 403
tenants.set_tenant_state("acme", "archived")
r = acme_c.get("/who", cookies=session)
assert r.status_code == 404 and r.json() == {"detail": "Not Found"} and "acme" not in built
tenants._gc_all()
assert "acme" not in built and "beta" in built, built  # main is open since the start
tenants.set_tenant_state("acme", "active")
assert acme_c.get("/who", cookies=session).json() == {"user": "bob"} and "acme" in built
tenants._build = real_build
ok(
    "archived: its hosts answer 404 like an unknown host; neither archived nor locked opens the tenant's file; "
    "housekeeping skips an archived tenant"
)

# ---------------------------------------------------------------- export
E = tempfile.mkdtemp()
out = tenants.export_tenant("acme", os.path.join(E, "acme.db"), actor="probe")
assert out == {
    "file": os.path.join(E, "acme.db"),
    "key_file": os.path.join(E, "acme.db.key"),
    "bytes": os.path.getsize(os.path.join(E, "acme.db")),
}, out
for path in (out["file"], out["key_file"]):
    assert oct(os.stat(path).st_mode & 0o777) == "0o600", path
with open(out["key_file"], encoding="ascii") as fh:
    key_text = fh.read()
assert "note=tenant:acme" in key_text
with open(out["file"], "rb") as fh:
    exported = fh.read()
assert b"berta-only-in-beta" not in exported and b"alice" not in exported and b"bob" in exported
alone = TinySesam(
    TinySesamConfig(db_path=out["file"], secrets_key_file=out["key_file"], cookie_secure=False, passkey_enabled=False)
)
assert alone.find_user("bob") and alone.store.get_totp(bob)["secret"] == bob_secret
alone.close()
refused("taken", tenants.export_tenant, "acme", out["file"])
main_out = tenants.export_tenant("main", os.path.join(E, "main.db"))
assert main_out["key_file"] is None and not os.path.exists(os.path.join(E, "main.db.key"))
try:
    tenants.export_tenant("nope", os.path.join(E, "nope.db"))
except KeyError:
    pass
else:
    raise AssertionError("exported an unknown tenant")
ok(
    "export: a consistent copy plus the tenant's own key (0600, noted tenant:acme) opens as a single-tenant TinySesam; "
    "nothing of another tenant in it; main exports without a key; nothing overwritten"
)

# ---------------------------------------------------------------- restore
with tenants.open("acme") as a:
    a.create_user("carl", password=PW)
    a.delete_user(bob)
others = {
    p: digest(p)
    for p in (
        os.path.join(D, "tenants", "beta.db"),
        os.path.join(D, "main.db"),
        os.path.join(D, "tenants", "hoster.db"),
    )
    if os.path.exists(p)
}
beta_keys = [r for r in tenants._hoster.all_wrapped_keys() if r[0] != "acme"]
with tenants.open("acme"):
    refused("in_use", tenants.restore_tenant, "acme", out["file"])
refused("other_tenant", tenants.restore_tenant, "beta", out["file"], key_file=out["key_file"])
with open(os.path.join(E, "damaged.db"), "wb") as fh:
    fh.write(exported[:4096] + b"\0" * 8192)
refused("invalid", tenants.restore_tenant, "acme", os.path.join(E, "damaged.db"), key_file=out["key_file"])


def opens_but_damaged(source, target):
    """A copy that SQLite opens and counts accounts in, but whose `integrity_check` fails — the case only the check
    itself catches (a header-level break fails earlier)."""
    import sqlite3

    page = 4096
    for victim in range(len(exported) // page - 1, 1, -1):
        with open(target, "wb") as fh:
            fh.write(exported[: victim * page + 200] + b"\xff" * 64 + exported[victim * page + 264 :])
        try:
            db = sqlite3.connect(f"file:{target}?mode=ro", uri=True)
            try:
                if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    db.execute("SELECT COUNT(*) FROM users").fetchone()
                    return True
            finally:
                db.close()
        except (sqlite3.Error, UnicodeDecodeError):
            continue
    return False


def undecodable(target):
    """A copy whose damaged schema page makes SQLite's error message bytes that are no UTF-8 — Python raises
    UnicodeDecodeError there, not sqlite3.Error (found when schema 30 moved the pages, T-209)."""
    import sqlite3

    page = 4096
    for victim in range(len(exported) // page - 1, 1, -1):
        with open(target, "wb") as fh:
            fh.write(exported[: victim * page + 200] + b"\xff" * 64 + exported[victim * page + 264 :])
        db = sqlite3.connect(f"file:{target}?mode=ro", uri=True)
        try:
            db.execute("PRAGMA integrity_check").fetchone()
        except UnicodeDecodeError:
            return True
        except sqlite3.Error:
            continue  # SQLite refused this copy with a readable message: not the case looked for, try the next
        finally:
            db.close()
    return False


# Whether a damaged page still yields such a message depends on the SQLite build: 3.54.1 does, 3.55.0 (the
# CPython standalone of uv 0.13.16) answers every damaged copy with a readable sqlite3.Error. The guard in
# `check_backup` stays for the builds that do, so it is proven on every build by a connection that raises exactly what
# such a page raises, and in addition by the real file where this SQLite still produces one.
from tinysesam import _tenant_files  # noqa: E402


class _Undecodable:
    def execute(self, *args):
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")

    def close(self):
        pass


_read_only = _tenant_files.read_only
_tenant_files.read_only = lambda source: _Undecodable()
try:
    refused("invalid", tenants.restore_tenant, "acme", out["file"], key_file=out["key_file"])
finally:
    _tenant_files.read_only = _read_only
if undecodable(os.path.join(E, "undecodable.db")):
    refused("invalid", tenants.restore_tenant, "acme", os.path.join(E, "undecodable.db"), key_file=out["key_file"])
assert opens_but_damaged(out["file"], os.path.join(E, "broken.db"))
refused("invalid", tenants.restore_tenant, "acme", os.path.join(E, "broken.db"), key_file=out["key_file"])
with open(os.path.join(E, "wrong.key"), "w", encoding="ascii") as fh:
    fh.write("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")
refused("key_mismatch", tenants.restore_tenant, "acme", out["file"], key_file=os.path.join(E, "wrong.key"))
found = tenants.restore_tenant("acme", out["file"], actor="probe")
assert found["accounts"] >= 1 and found["schema"] >= 26, found
with tenants.open("acme") as a:
    assert a.find_user("bob") and a.find_user("carl") is None and a.store.get_totp(bob)["secret"] == bob_secret
assert {p: digest(p) for p in others} == others
assert [r for r in tenants._hoster.all_wrapped_keys() if r[0] != "acme"] == beta_keys
assert client(asgi, "beta.example.com").get("/auth/login").status_code == 200
ok(
    "restore: the tenant's file comes back; the other tenants' files (sha256) and wrapped keys stay unchanged; refused "
    "for another tenant's export, a key that does not open it, a damaged file, a tenant in use"
)

tenants.set_tenant_state("acme", "archived")
tenants.delete_tenant("acme", confirm="acme")
tenants.create_tenant("acme", ["acme.example.com"])  # a new key: the export's key must come back with it
tenants.restore_tenant("acme", out["file"])
with tenants.open("acme") as a:
    assert a.store.get_totp(bob)["secret"] == bob_secret
kinds = [e["event"] for e in tenants.tenant_events() if e["tenant_id"] == "acme"]
assert kinds.count("tenant.restored") == 2 and "tenant.exported" in kinds, kinds
tenants.close()
ok(
    "restore after delete: the tenant created anew takes the export's key back — its secrets open again; exports and "
    "restores are events"
)

# ---------------------------------------------------------------- the command line
toml = os.path.join(D, "server.toml")
with open(toml, "w", encoding="utf-8") as fh:
    fh.write(
        f'db_path = "{os.path.join(D, "main.db")}"\nbase_url = "https://auth.example.com"\n'
        f'[tenants]\nhoster_db = "{os.path.join(D, "hoster.db")}"\n'
    )
env = {k: v for k, v in os.environ.items() if not k.startswith("TINYSESAM_")}
env["PYTHONPATH"] = ROOT


def cli(*args, ok_code=0):
    r = subprocess.run(
        [sys.executable, "-m", "tinysesam", *args],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=D,
        env=env,
        stdin=subprocess.DEVNULL,
    )
    assert r.returncode == ok_code, (args, r.returncode, r.stdout[-400:], r.stderr[-400:])
    return r.stdout + r.stderr


listing = cli("tenants", "list", "--config", toml)
rows = {line.split()[0]: line.split()[1:] for line in listing.splitlines() if line.strip()}
assert rows["acme"] == ["active", "acme.example.com"] and rows["beta"][0] == "active", listing
before = cli("keys", "list", "--db", os.path.join(D, "tenants", "acme.db"), ok_code=1)
assert "No vault key" in before, before  # the finding of M-3 S1: no `<tenant>.db.key`
keys = cli("keys", "list", "--tenant", "acme", "--config", toml)
assert "[tenant]" in keys and "values: 3" in keys, keys  # TOTP secret, gate key, pepper
refused = cli("keys", "rotate", "--purpose", "vault", "--tenant", "main", "--config", toml, ok_code=1)
assert "keeps the instance key" in refused, refused  # a tenant's own key rotates: test_tenant_key_rotation.py
assert "No tenant 'nope'" in cli("keys", "list", "--tenant", "nope", "--config", toml, ok_code=1)
C = tempfile.mkdtemp()
cli("tenants", "export", "--config", toml, "acme", os.path.join(C, "acme.db"))
assert os.path.exists(os.path.join(C, "acme.db.key"))
assert "main keeps the instance key" in cli("tenants", "export", "--config", toml, "main", os.path.join(C, "main.db"))
assert not os.path.exists(os.path.join(C, "main.db.key"))
other_beta = digest(os.path.join(D, "tenants", "beta.db"))
assert "belongs to the tenant 'acme'" in cli(
    "tenants",
    "restore",
    "--config",
    toml,
    "beta",
    os.path.join(C, "acme.db"),
    "--key-file",
    os.path.join(C, "acme.db.key"),
    "--yes",
    ok_code=1,
)
with Tenants(config(D)) as t:  # deleted and created anew: a new key
    t.set_tenant_state("acme", "archived")
    t.delete_tenant("acme", confirm="acme")
    t.create_tenant("acme", ["acme.example.com"])
    with t.open("acme") as a:
        a.create_user("dora", password=PW)
assert "Restored the tenant acme" in cli(
    "tenants", "restore", "--config", toml, "acme", os.path.join(C, "acme.db"), "--yes"
)
assert digest(os.path.join(D, "tenants", "beta.db")) == other_beta
with Tenants(config(D)) as t:
    with t.open("acme") as a:
        assert a.find_user("dora") is None and a.store.get_totp(bob)["secret"] == bob_secret
    assert t.tenant_events()[-1]["event"] == "tenant.restored" and t.tenant_events()[-1]["actor"] == "cli"
ok(
    "command line: tenants list/export/restore and keys list --tenant find the tenant's wrapped key; main's vault key "
    "is not rotated as a tenant's; restore refuses another tenant's export and leaves the others unchanged"
)

print("test_tenant_lifecycle: all green")
