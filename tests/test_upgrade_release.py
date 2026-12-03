"""Upgrade from a real release (T-195): a database made by the code of `v{Store.LAST_MIGRATING_RELEASE}` opens with HEAD.

`tests/test_schema_baseline.py` compares the SHAPE of a fresh database with the tag's. This suite takes the other half:
the DATA of an installation that ran the last migrating release. The code of the tag (`git archive`, as
`schema_from_tag`) makes a database in a child process — an account with a password, a TOTP secret (encrypted in the
vault with `<db>.key` next to the file) and an API key — and HEAD opens it:

- without `[tenants]`: the schema stamp becomes `Store.SCHEMA_VERSION`, the account is there and signs in with its
  password, the TOTP secret decrypts with the same `<db>.key`; the API key of 0.30.x (a plain sha256, T-72) is refused
  and named `pre_pepper` (T-126: re-issued, never guessed);
- with `[tenants]`: the same file becomes the tenant `main` with the same account and secret;
- counter-probe: a file stamped 25 (below `Store.BASELINE_SCHEMA`) is refused with `ConfigError` and stays byte for
  byte as it was, without a `-wal` or `-shm` next to it.

The copies for the three cases are taken with SQLite's backup API plus the key file — as `tinysesam backup` does
(docs/OPERATIONS.md, "Updating"). Without the tag in the clone the suite fails (as the baseline test): a check that saw
nothing is no green — `git fetch origin tag v0.30.0`.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tinysesam import ConfigError, Tenants, TinySesam, TinySesamConfig, security  # noqa: E402
from tinysesam.passwords import verify_password  # noqa: E402
from tinysesam.store import Store  # noqa: E402

TAG = f"v{Store.LAST_MIGRATING_RELEASE}"
PW = "a long upgrade password 4711"
SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


def ok(name):
    print(f"  ✓ {name}")


def stamp(path) -> int:
    with closing(sqlite3.connect(path)) as db:
        return int(db.execute("PRAGMA user_version").fetchone()[0])


def copy(src: str, folder: str) -> str:
    """A consistent copy with the key next to it — SQLite's backup API, as `tinysesam backup` (never a plain `cp` of a
    file that may have a write-ahead log)."""
    os.makedirs(folder, mode=0o700, exist_ok=True)
    dst = os.path.join(folder, "auth.db")
    with closing(sqlite3.connect(src)) as a, closing(sqlite3.connect(dst)) as b:
        a.backup(b)
    os.chmod(dst, 0o600)
    shutil.copyfile(src + ".key", dst + ".key")
    os.chmod(dst + ".key", 0o600)
    return dst


def digest(path) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


# ---------------------------------------------------------------- the database of the release
work = tempfile.mkdtemp(prefix="ts-upgrade-")
known = (
    subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "-q", "--verify", f"{TAG}^{{commit}}"], capture_output=True
    ).returncode
    == 0
)
assert known, f"the tag {TAG} is missing in this clone (a shallow clone without tags?): git fetch origin tag {TAG}"
tree = os.path.join(work, "release")
os.makedirs(tree)
archive = subprocess.run(["git", "-C", str(ROOT), "archive", TAG, "tinysesam"], check=True, capture_output=True)
subprocess.run(["tar", "-x", "-C", tree], input=archive.stdout, check=True)
origin = os.path.join(work, "origin")
os.makedirs(origin)
MAKE = """
import json, sys
from tinysesam import TinySesam, TinySesamConfig
auth = TinySesam(TinySesamConfig(db_path=sys.argv[1], passkey_enabled=False, apikey_enabled=True))
uid = auth.create_user("alice", password=sys.argv[2], email="alice@example.com")
auth.store.set_totp(uid, sys.argv[3], confirmed=True)
key = auth.create_api_key(uid, name="probe")["key"]
import tinysesam
print(json.dumps({"uid": uid, "key": key, "version": tinysesam.__version__}))
auth.close()
"""
db0 = os.path.join(origin, "auth.db")
made = subprocess.run(
    [sys.executable, "-c", MAKE, db0, PW, SECRET],
    cwd=origin,
    capture_output=True,
    text=True,
    timeout=180,
    env={**os.environ, "PYTHONPATH": tree},
)
assert made.returncode == 0, made.stderr[-2000:]
release = json.loads(made.stdout.strip().splitlines()[-1])
assert release["version"] == Store.LAST_MIGRATING_RELEASE, release
assert os.path.exists(db0 + ".key"), "the release made no key file next to its database"
assert Store.BASELINE_SCHEMA <= stamp(db0) < Store.SCHEMA_VERSION, stamp(db0)
ok(f"{TAG} made a database (schema {stamp(db0)}) with an account, a TOTP secret in the vault and an API key")

# ---------------------------------------------------------------- without [tenants]
single_db = copy(db0, os.path.join(work, "single"))
lines = []
handler = logging.Handler()
handler.emit = lambda rec: lines.append(rec.getMessage())  # type: ignore[method-assign]
security.seclog.addHandler(handler)
try:
    auth = TinySesam(TinySesamConfig(db_path=single_db, passkey_enabled=False, apikey_enabled=True))
    assert stamp(single_db) == Store.SCHEMA_VERSION, (stamp(single_db), Store.SCHEMA_VERSION)
    alice = auth.find_user("alice")
    assert alice and alice["id"] == release["uid"] and alice["email"] == "alice@example.com", alice
    stored = auth.store.get_password_hash(alice["id"])
    assert verify_password(PW, stored) and not verify_password(PW + "x", stored), "the password does not verify"
    totp = auth.store.get_totp(alice["id"])
    assert totp and totp["secret"] == SECRET and totp["confirmed"], "the vault secret does not decrypt with <db>.key"
    assert auth.verify_api_key(release["key"]) == (None, None), "a plain-sha256 key of 0.30.x signed in"
    assert any("pre_pepper" in z for z in lines), lines[-5:]
    auth.close()
finally:
    security.seclog.removeHandler(handler)
ok(
    f"without [tenants]: schema {Store.SCHEMA_VERSION}, the account's password verifies, the TOTP secret decrypts "
    "with the same <db>.key; the 0.30.x API key is refused and named pre_pepper (T-126)"
)

# ---------------------------------------------------------------- with [tenants]
tenant_db = copy(db0, os.path.join(work, "tenants"))
tenants = Tenants(
    TinySesamConfig(
        db_path=tenant_db,
        passkey_enabled=False,
        base_url="https://auth.example.com",
        tenants={"hoster_db": os.path.join(work, "tenants", "hoster.db")},
    )
)
with tenants.open("main") as main:
    assert main.cfg.db_path == tenant_db and stamp(tenant_db) == Store.SCHEMA_VERSION
    alice = main.find_user("alice")
    assert alice and verify_password(PW, main.store.get_password_hash(alice["id"]))
    assert main.store.get_totp(alice["id"])["secret"] == SECRET
assert [t["id"] for t in tenants.list_tenants()] == ["main"], tenants.list_tenants()
tenants.close()
ok("with [tenants]: the release's database becomes the tenant main — same account, same password, same TOTP secret")

# ---------------------------------------------------------------- below the baseline: refused, untouched
old_db = copy(db0, os.path.join(work, "old"))
with closing(sqlite3.connect(old_db)) as db:
    db.execute("PRAGMA user_version = 25")
    db.commit()
assert not os.path.exists(old_db + "-wal"), "the probe itself left a write-ahead log"
before = digest(old_db)
try:
    TinySesam(TinySesamConfig(db_path=old_db, passkey_enabled=False))
except ConfigError as e:
    assert str(Store.BASELINE_SCHEMA) in str(e) and Store.LAST_MIGRATING_RELEASE in str(e), e
else:
    raise AssertionError("a database stamped 25 was opened")
assert digest(old_db) == before and stamp(old_db) == 25, "the refused file was changed"
assert not os.path.exists(old_db + "-wal") and not os.path.exists(old_db + "-shm"), "the refused file got a WAL"
ok(
    f"counter-probe: a file stamped 25 is refused with ConfigError (names schema {Store.BASELINE_SCHEMA} and "
    f"{Store.LAST_MIGRATING_RELEASE}) and stays byte for byte as it was, without -wal or -shm"
)

shutil.rmtree(work, ignore_errors=True)
print("test_upgrade_release: all green")
