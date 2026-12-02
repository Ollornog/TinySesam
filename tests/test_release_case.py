"""The release test case (T-228): what the PREVIOUS release wrote opens with HEAD — single and with tenants.

Up to 0.34.0 the maintainer ran this by hand before every tag. Now it is a suite: CI runs it on every pull request
(the release pull request included) and release.yml runs it in `verify` on the tag, before anything is published.
`tests/test_upgrade_release.py` (T-195) holds the other end, the last migrating release; this one holds the step an
installation actually takes: from the release before this one.

The previous release is derived from git, never written down: the highest tag `vX.Y.Z` not above the version of HEAD
that does not point at HEAD itself (on a pull request: the release users run; in the release pull request and on the tag:
the one before). Its code (`git archive`) makes, in a child process:

- a single installation: an account with a password, a TOTP secret (in the vault, `<db>.key` next to the file) and an
  API key;
- an installation with tenants: the tenant `acme` with its own account, its own vault value and API key, and an account
  in `main`.

HEAD opens copies (SQLite's backup API plus the key files, as `tinysesam backup`): the schema stamps become the current
ones, every password verifies, every vault value decrypts, every API key signs in, and neither tenant sees the other's
account. Counter-probe: without the instance key (`auth.db.key`) both installations are refused with `ConfigError`.

Self-probes: each check runs once more against a deliberately broken copy (a foreign key file, a tenant file replaced
by main's, an account carried across tenants, a deleted API key, the instance key left in place) and must turn red,
for the named reason. A check that cannot fail proves nothing.

Without the tags in the clone the suite fails (as the baseline test): `git fetch --tags origin`.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import tinysesam  # noqa: E402
from tinysesam import ConfigError, Tenants, TinySesam, TinySesamConfig  # noqa: E402
from tinysesam._hoster_store import HOSTER_SCHEMA_VERSION  # noqa: E402
from tinysesam.passwords import verify_password  # noqa: E402
from tinysesam.store import Store  # noqa: E402

RELEASE_TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
PW = "a long upgrade password 4711"
SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
SECRET_TENANT = "KRUGS4ZANFZSAYJAORSXG5BAONSWG4TF"


def ok(name):
    print(f"  ✓ {name}")


def semver(text: str) -> tuple[int, int, int]:
    m = RELEASE_TAG.match("v" + text.removeprefix("v"))
    if not m:
        raise ValueError(f"not a release version: {text!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def previous_release(version: str, tags: list[str], at_head: list[str]) -> str:
    """The highest release tag not above `version` that does not point at HEAD. Pre-releases and other tags never
    count. Raises LookupError when there is none (a clone without tags)."""
    head = set(at_head)
    found = [t for t in tags if RELEASE_TAG.match(t) and t not in head and semver(t) <= semver(version)]
    if not found:
        raise LookupError(f"no release tag up to {version} besides HEAD's — a clone without tags? git fetch --tags origin")
    return max(found, key=semver)


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True, text=True).stdout


def stamp(path) -> int:
    with closing(sqlite3.connect(path)) as db:
        return int(db.execute("PRAGMA user_version").fetchone()[0])


def backup(src: str, dst: str) -> None:
    """A consistent copy of one database with its key file, if it has one — as `tinysesam backup`."""
    os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
    with closing(sqlite3.connect(src)) as a, closing(sqlite3.connect(dst)) as b:
        a.backup(b)
    os.chmod(dst, 0o600)
    if os.path.exists(src + ".key"):
        shutil.copyfile(src + ".key", dst + ".key")
        os.chmod(dst + ".key", 0o600)


def copy_install(src: str, dst: str) -> str:
    """Every database below `src` (main, hoster, tenants) copied to `dst` by the backup API, keys next to them."""
    for folder, _, files in os.walk(src):
        for name in files:
            if name.endswith(".db"):
                backup(os.path.join(folder, name), os.path.join(dst, os.path.relpath(folder, src), name))
    return dst


MAKE = """
import json, os, sys
sys.path.insert(0, sys.argv[1])
import tinysesam
from tinysesam import Tenants, TinySesam, TinySesamConfig
single, tenants_dir, pw, secret, secret_t = sys.argv[2:7]
auth = TinySesam(TinySesamConfig(db_path=single, passkey_enabled=False, apikey_enabled=True))
uid = auth.create_user("alice", password=pw, email="alice@example.com")
auth.store.set_totp(uid, secret, confirmed=True)
key = auth.create_api_key(uid, name="probe")["key"]
auth.close()
cfg = TinySesamConfig(db_path=os.path.join(tenants_dir, "auth.db"), passkey_enabled=False, apikey_enabled=True,
                      base_url="https://auth.example.com", tenants={"hoster_db": os.path.join(tenants_dir, "hoster.db")})
ten = Tenants(cfg)
ten.create_tenant("acme", ["acme.example.com"], name="Acme")
with ten.open("acme") as t:
    tid = t.create_user("bob", password=pw, email="bob@example.com")
    t.store.set_totp(tid, secret_t, confirmed=True)
    tkey = t.create_api_key(tid, name="probe")["key"]
with ten.open("main") as m:
    mid = m.create_user("carol", password=pw, email="carol@example.com")
ten.close()
print(json.dumps({"uid": uid, "key": key, "tid": tid, "tkey": tkey, "mid": mid,
                  "version": tinysesam.__version__, "file": tinysesam.__file__}))
"""


def made_by(tag: str, work: str) -> dict:
    """The installations the code of `tag` makes, in a child process — {"single": folder, "tenants": folder, …ids}."""
    tree = os.path.join(work, "release")
    os.makedirs(tree)
    archive = subprocess.run(["git", "-C", str(ROOT), "archive", tag, "tinysesam"], check=True, capture_output=True)
    subprocess.run(["tar", "-x", "-C", tree], input=archive.stdout, check=True)
    single = os.path.join(work, "origin", "single")
    tenants = os.path.join(work, "origin", "tenants")
    os.makedirs(single, mode=0o700)
    os.makedirs(tenants, mode=0o700)
    made = subprocess.run([sys.executable, "-c", MAKE, tree, os.path.join(single, "auth.db"), tenants, PW, SECRET,
                           SECRET_TENANT], cwd=work, capture_output=True, text=True, timeout=300,
                          env={**os.environ, "PYTHONPATH": tree})
    assert made.returncode == 0, f"the code of {tag} could not make its databases:\n{made.stderr[-3000:]}"
    out = json.loads(made.stdout.strip().splitlines()[-1])
    assert out["version"] == tag.removeprefix("v") and out["file"].startswith(tree), \
        f"the child process did not run the code of {tag}: {out['version']} from {out['file']}"
    return {**out, "single": single, "tenants": tenants}


def tenants_cfg(folder: str) -> TinySesamConfig:
    return TinySesamConfig(db_path=os.path.join(folder, "auth.db"), passkey_enabled=False, apikey_enabled=True,
                           base_url="https://auth.example.com",
                           tenants={"hoster_db": os.path.join(folder, "hoster.db")})


def check_single(made: dict, src: str, work: str) -> None:
    db = os.path.join(copy_install(src, os.path.join(work, "single")), "auth.db")
    auth = TinySesam(TinySesamConfig(db_path=db, passkey_enabled=False, apikey_enabled=True))
    try:
        assert stamp(db) == Store.SCHEMA_VERSION, f"single: schema {stamp(db)}, expected {Store.SCHEMA_VERSION}"
        alice = auth.find_user("alice")
        assert alice and alice["id"] == made["uid"], f"single: the account is gone: {alice}"
        assert verify_password(PW, auth.store.get_password_hash(alice["id"])), "single: the password does not verify"
        totp = auth.store.get_totp(alice["id"])
        assert totp and totp["secret"] == SECRET, "single: the TOTP secret does not decrypt with <db>.key"
        who, _ = auth.verify_api_key(made["key"])
        assert who and who["id"] == alice["id"], "single: the API key of the release no longer signs in"
    finally:
        auth.close()


def check_tenants(made: dict, src: str, work: str) -> None:
    folder = copy_install(src, os.path.join(work, "tenants"))
    ten = Tenants(tenants_cfg(folder))
    try:
        ids = sorted(t["id"] for t in ten.list_tenants())
        assert ids == ["acme", "main"], f"tenants: {ids}"
        with ten.open("acme") as t:
            bob = t.find_user("bob")
            assert bob and bob["id"] == made["tid"], f"tenants: bob is gone from acme: {bob}"
            assert verify_password(PW, t.store.get_password_hash(bob["id"])), "tenants: bob's password does not verify"
            totp = t.store.get_totp(bob["id"])
            assert totp and totp["secret"] == SECRET_TENANT, "tenants: acme's vault value does not decrypt"
            who, _ = t.verify_api_key(made["tkey"])
            assert who and who["id"] == bob["id"], "tenants: acme's API key of the release no longer signs in"
            assert t.find_user("carol") is None, "tenants: isolation — main's account carol is visible in acme"
            assert stamp(t.cfg.db_path) == Store.SCHEMA_VERSION, f"tenants: acme at schema {stamp(t.cfg.db_path)}"
        with ten.open("main") as m:
            carol = m.find_user("carol")
            assert carol and carol["id"] == made["mid"], f"tenants: carol is gone from main: {carol}"
            assert verify_password(PW, m.store.get_password_hash(carol["id"])), "tenants: carol's password does not verify"
            assert m.find_user("bob") is None, "tenants: isolation — acme's account bob is visible in main"
    finally:
        ten.close()
    assert stamp(os.path.join(folder, "auth.db")) == Store.SCHEMA_VERSION, "tenants: main not at the current schema"
    assert stamp(os.path.join(folder, "hoster.db")) == HOSTER_SCHEMA_VERSION, \
        f"tenants: hoster at schema {stamp(os.path.join(folder, 'hoster.db'))}, expected {HOSTER_SCHEMA_VERSION}"


def check_refusal(made: dict, src: dict, work: str, drop_single: tuple[str, ...] = ("auth.db.key",),
                  drop_tenants: tuple[str, ...] = ("auth.db.key",)) -> None:
    """Without the instance key neither installation opens — `ConfigError`, not a fresh key over unreadable data.
    `drop_*` name the files taken away (the self-probe leaves one in place)."""
    single = copy_install(src["single"], os.path.join(work, "refusal-single"))
    folder = copy_install(src["tenants"], os.path.join(work, "refusal-tenants"))
    for name in drop_single:
        os.remove(os.path.join(single, name))
    for name in drop_tenants:
        os.remove(os.path.join(folder, name))
    try:
        auth = TinySesam(TinySesamConfig(db_path=os.path.join(single, "auth.db"), passkey_enabled=False,
                                         apikey_enabled=True))
    except ConfigError:
        pass
    else:
        auth.close()
        raise AssertionError("refusal: the single installation opened without its instance key")
    try:
        ten = Tenants(tenants_cfg(folder))
        with ten.open("acme"):
            pass
    except ConfigError:
        pass
    else:
        ten.close()
        raise AssertionError("refusal: the tenants opened without the instance key")


def red(check, *args, contains: str, **kw) -> None:
    """Self-probe: `check` must fail on the broken copy, for the named reason."""
    try:
        check(*args, **kw)
    except (AssertionError, ConfigError) as e:
        assert contains in str(e), f"{check.__name__} turned red, but for another reason: {e}"
        return
    raise AssertionError(f"self-probe: {check.__name__} stayed green on a broken copy ({contains})")


# ---------------------------------------------------------------- which release
assert previous_release("0.34.0", ["v0.33.0", "v0.34.0", "v0.3.0"], []) == "v0.34.0"       # a pull request
assert previous_release("0.35.0", ["v0.33.0", "v0.34.0", "v0.10.0"], []) == "v0.34.0"      # the release pull request
assert previous_release("0.35.0", ["v0.34.0", "v0.35.0"], ["v0.35.0"]) == "v0.34.0"        # the tag run
assert previous_release("0.35.0", ["v0.34.0", "v0.35.0-rc.1", "v0.36.0", "clients/go/v0.35.0", "x"], []) == "v0.34.0"
try:
    previous_release("0.35.0", ["v0.35.0"], ["v0.35.0"])
except LookupError:
    pass
else:
    raise AssertionError("a clone without an earlier tag found one")
ok("the previous release: highest vX.Y.Z up to HEAD's version, not HEAD's own tag, no pre-release")

tags = git("tag", "--list", "v*").split()
at_head = git("tag", "--points-at", "HEAD").split()
TAG = previous_release(tinysesam.__version__, tags, at_head)

# ---------------------------------------------------------------- the release test case
work = tempfile.mkdtemp(prefix="ts-release-case-")
made = made_by(TAG, work)
ok(f"{TAG} made a single installation (schema {stamp(os.path.join(made['single'], 'auth.db'))}) and one with "
   f"tenants main + acme (hoster schema {stamp(os.path.join(made['tenants'], 'hoster.db'))})")
check_single(made, made["single"], os.path.join(work, "ok"))
ok(f"single: schema {Store.SCHEMA_VERSION}, password, TOTP secret and the API key of {TAG} work")
check_tenants(made, made["tenants"], os.path.join(work, "ok"))
ok(f"tenants: main and acme at schema {Store.SCHEMA_VERSION}, hoster {HOSTER_SCHEMA_VERSION}; acme's password, vault "
   "value and API key work; neither tenant sees the other's account")
check_refusal(made, made, os.path.join(work, "ok"))
ok("counter-probe: without the instance key both installations are refused with ConfigError")

# ---------------------------------------------------------------- self-probes: broken copies must turn red
broken = os.path.join(work, "broken")

# 1. A foreign key file next to the single database: the vault value no longer decrypts.
bad = copy_install(made["single"], os.path.join(broken, "foreign-key"))
other = os.path.join(broken, "other", "auth.db")
os.makedirs(os.path.dirname(other))
TinySesam(TinySesamConfig(db_path=other, passkey_enabled=False)).close()
shutil.copyfile(other + ".key", os.path.join(bad, "auth.db.key"))
red(check_single, made, bad, os.path.join(broken, "1"), contains="key does not match")

# 2. The release's API key deleted: the check must notice it no longer signs in.
bad = copy_install(made["single"], os.path.join(broken, "no-key"))
with closing(sqlite3.connect(os.path.join(bad, "auth.db"))) as db:
    db.execute("DELETE FROM api_key")
    db.commit()
red(check_single, made, bad, os.path.join(broken, "2"), contains="API key")

# 3. acme's file replaced by main's: it does not open with acme's key.
bad = copy_install(made["tenants"], os.path.join(broken, "swapped"))
backup(os.path.join(bad, "auth.db"), os.path.join(bad, "tenants", "acme.db"))
red(check_tenants, made, bad, os.path.join(broken, "3"), contains="key does not match")

# 3b. acme's vault value deleted: the check must notice it is gone.
bad = copy_install(made["tenants"], os.path.join(broken, "no-totp"))
with closing(sqlite3.connect(os.path.join(bad, "tenants", "acme.db"))) as db:
    db.execute("DELETE FROM totp_cred")
    db.commit()
red(check_tenants, made, bad, os.path.join(broken, "3b"), contains="acme's vault value")

# 4. main's account carried into acme: the isolation check must see it.
bad = copy_install(made["tenants"], os.path.join(broken, "leak"))
leak = Tenants(tenants_cfg(bad))
with leak.open("acme") as t:
    t.create_user("carol", password=PW, email="carol@example.com")
leak.close()
red(check_tenants, made, bad, os.path.join(broken, "4"), contains="isolation")

# 5. The instance key left in place, once per installation: the counter-probe must say which one opened.
red(check_refusal, made, made, os.path.join(broken, "5"), drop_single=(), contains="single installation opened")
red(check_refusal, made, made, os.path.join(broken, "5b"), drop_tenants=(), contains="tenants opened")
ok("self-probes: a foreign key file, a deleted API key, a swapped tenant file, a deleted tenant vault value, an "
   "account across tenants and a refusal with the key in place each turn the check red")

shutil.rmtree(work, ignore_errors=True)
print(f"test_release_case: all green (previous release {TAG})")
