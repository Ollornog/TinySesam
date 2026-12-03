"""T-190: export and restore of one tenant through the hoster API — a package sealed with the instance key.

What it proves:
- callers as on every hoster route (no key 401, a person's key 403); the reserved tenants keep the command line (409
  `reserved`), an unknown tenant 404;
- the package: magic and version, then blocks; neither the tenant's key nor a username, address or password hash of
  its database is in it;
- a round trip: the tenant changed after the export comes back as it was, its TOTP secret still opens, the events
  name the caller;
- refused with 400 and the tenant's state kept (file and wrapped keys byte for byte): a changed byte in a block and in
  the header, a block cut off, two blocks swapped, the last block dropped, a package of another tenant (as it is and
  with the tenant renamed in its header), a package of another instance key, an unknown version, not a package;
- too large → 413, also without `Content-Length` (counted on the stream); the budget per key and hour, export and
  restore together → 429 with `Retry-After: 3600`;
- no folder of a transfer stays behind, and no log line carries key material, the wrapped data key or a hash.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import logging
import os
import sqlite3
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import Tenants, TinySesamConfig  # noqa: E402
from tinysesam import _hoster_transfer as T  # noqa: E402

PW = "a long hoster password 4711"
PROXY = ("127.0.0.1", 50000)
PATH = "/auth/hoster/api/tenants"


def ok(name):
    print(f"  ✓ {name}")


def config(folder, **tenants):
    return TinySesamConfig(
        db_path=os.path.join(folder, "main.db"),
        base_url="https://auth.example.com",
        cookie_secure=False,
        csrf_enabled=False,
        passkey_enabled=False,
        lang="en",
        apikey_enabled=True,
        tenants={"hoster_db": os.path.join(folder, "hoster.db"), "hoster_host": "hoster.example.com", **tenants},
    )


def factory(auth):
    app = FastAPI()
    app.include_router(auth.router())
    return app


def hoster_key(tenants) -> str:
    with tenants.open("hoster") as h:
        return h.create_api_key(h.create_service("tool"), name="api")["key"]


# Everything the log says, to look for secrets at the end.
LOG = io.StringIO()
_handler = logging.StreamHandler(LOG)
_handler.setLevel(logging.DEBUG)
logging.getLogger().addHandler(_handler)
logging.getLogger().setLevel(logging.DEBUG)

D = tempfile.mkdtemp()
tenants = Tenants(config(D, hoster_api_transfer_per_key_hour=1000))
key = hoster_key(tenants)
hc = TestClient(tenants.app(factory), base_url="http://hoster.example.com", client=PROXY)
auth = {"X-API-Key": key}
for tid in ("acme", "beta"):
    tenants.create_tenant(tid, [f"{tid}.example.com"])
with tenants.open("acme") as a:
    uid = a.create_user("ann-secret", password=PW, email="ann-secret@acme.example")
    secret = a.totp_begin(uid)["secret"]
    # Padding of random text: the database spans several blocks (a package of one block proves no order).
    a.store.set_setting("probe_padding", os.urandom(1_400_000).hex())
    with tenants.open("hoster") as h:
        person_key = h.create_api_key(h.create_user("nils", password=PW), name="mine")["key"]


def acme_state() -> tuple:
    with open(tenants._path("acme"), "rb") as fh:
        body = hashlib.sha256(fh.read()).hexdigest()
    return body, tuple(tenants._hoster.wrapped_keys("acme"))


def export(tid="acme", client=None, headers=None):
    r = (client or hc).post(f"{PATH}/{tid}/export", headers=auth if headers is None else headers)
    return r


def restore(body, tid="acme", headers=None):
    return hc.put(f"{PATH}/{tid}/restore", content=body, headers=auth if headers is None else headers)


# --- callers and tenants
assert export(headers={}).status_code == 401
assert export(headers={"X-API-Key": person_key}).status_code == 403
for tid, status, code in (("main", 409, "reserved"), ("hoster", 409, "reserved"), ("nope", 404, "not_found")):
    for r in (export(tid), restore(b"TSTX", tid)):
        assert r.status_code == status and r.json()["error"] == code, (tid, r.status_code, r.text)
ok("callers as on every hoster route; main and hoster keep the command line (reserved), an unknown tenant 404")

# --- the package
r = export()
assert r.status_code == 200 and r.headers["content-type"] == "application/octet-stream", (r.status_code, r.text[:200])
assert r.headers.get("cache-control") == "no-store"
package = r.content
assert package[:4] == b"TSTX" and package[4] == T.VERSION, package[:8]
head_len = int.from_bytes(package[5:7], "big")
body = package[7 + head_len :]
blocks = [body[i : i + T.BLOCK + T.TAG] for i in range(0, len(body), T.BLOCK + T.TAG)]
assert len(blocks) >= 3, len(blocks)
ring = tenants._keyring("acme")
with sqlite3.connect(tenants._path("acme")) as db:
    pw_hash = db.execute("SELECT hash FROM password_cred WHERE user_id=?", (uid,)).fetchone()[0]
for plain in [b"ann-secret", pw_hash.encode(), *(k.material for k in ring.keys), *(k.kid.encode() for k in ring.keys)]:
    assert plain not in package, "something of the tenant in clear in the package"
assert not [f for f in os.listdir(tenants._directory) if f.startswith(".transfer-")], "a transfer folder stayed"
ok(f"the package: magic, version, {len(blocks)} sealed blocks; no key, name or password hash in clear; no folder left")

# --- refusals: the state stays
before = acme_state()
with tenants.open("hoster"):
    pass
beta = export("beta").content


def flip(data: bytes, at: int) -> bytes:
    return data[:at] + bytes([data[at] ^ 1]) + data[at + 1 :]


head = package[: 7 + head_len]
beta_head_len = int.from_bytes(beta[5:7], "big")
beta_as_acme = beta[7 : 7 + beta_head_len].replace(b'"tenant": "beta"', b'"tenant": "acme"')
E = tempfile.mkdtemp()
other = Tenants(config(E, hoster_api_transfer_per_key_hour=1000))
other.create_tenant("acme", ["acme.example.com"])
other_client = TestClient(other.app(factory), base_url="http://hoster.example.com", client=PROXY)
foreign = export(client=other_client, headers={"X-API-Key": hoster_key(other)}).content
other.close()
bad = {
    "a changed byte in the first block": flip(package, len(head) + 10),
    "a changed byte in the last block": flip(package, len(package) - 3),
    "a changed byte in the header": flip(package, 20),
    "the last block dropped": head + b"".join(blocks[:-1]),
    "a block cut off": package[:-5],
    "two blocks swapped": head + blocks[1] + blocks[0] + b"".join(blocks[2:]),
    "a block repeated": head + blocks[0] + blocks[0] + b"".join(blocks[1:]),
    "the header only": head,
    "a package of the tenant beta": beta,
    "beta's package named acme": beta[:5]
    + len(beta_as_acme).to_bytes(2, "big")
    + beta_as_acme
    + beta[7 + beta_head_len :],
    "a package of another instance key": foreign,
    "an unknown version": package[:4] + bytes([T.VERSION + 1]) + package[5:],
    "not a package": b"PK\x03\x04" + package[4:],
    "nothing": b"",
}
for what, data in bad.items():
    r = restore(data)
    assert r.status_code == 400 and r.json()["error"] == "invalid", (what, r.status_code, r.text[:300])
    # The package's own refusal, before restore_tenant sees a file (a truncated database would fail there too).
    assert "the package does not open" in r.json()["error_description"], (what, r.text[:300])
    assert tenants._directory not in r.text and "/tmp" not in r.text, ("a server path in the answer", r.text)
    assert acme_state() == before, f"{what}: the tenant changed"
assert not [f for f in os.listdir(tenants._directory) if f.startswith(".transfer-")], "a transfer folder stayed"
ok(f"{len(bad)} damaged or foreign packages refused with 400 — the tenant's file and keys unchanged, no folder left")

# --- the binding of every block (associated data): tenant, key ID, index, end marker and version each change it
from cryptography.exceptions import InvalidTag  # noqa: E402

_h = json.loads(package[7 : 7 + head_len])
data_key = base64.urlsafe_b64decode(tenants._instance.decrypt(_h["key"], T._context("acme")))
prefix = base64.urlsafe_b64decode(_h["prefix"])
aead = T._aead(data_key)
assert aead.decrypt(T._nonce(prefix, 0, False), blocks[0], T._aad("acme", _h["kid"], 0, False))
for what, aad in (
    ("another tenant", T._aad("beta", _h["kid"], 0, False)),
    ("another key ID", T._aad("acme", "0" * len(_h["kid"]), 0, False)),
    ("another index", T._aad("acme", _h["kid"], 1, False)),
    ("the end marker", T._aad("acme", _h["kid"], 0, True)),
):
    try:
        aead.decrypt(T._nonce(prefix, 0, False), blocks[0], aad)
    except InvalidTag:
        continue
    raise AssertionError(f"the block opens with {what} in its associated data")
version = T.VERSION
try:
    T.VERSION = version + 1
    changed = T._aad("acme", _h["kid"], 0, False)
finally:
    T.VERSION = version
assert changed != T._aad("acme", _h["kid"], 0, False), "the format version is not in the associated data"
ok("every block is bound to tenant, key ID, index, end marker and format version (associated data)")

# A package that opens but holds no database: restore_tenant's check refuses it — its reason without a server path.
first = aead.decrypt(T._nonce(prefix, 0, False), blocks[0], T._aad("acme", _h["kid"], 0, False))
key_part = first[: 8 + int.from_bytes(first[:8], "big")]
plain = key_part + b"not a database" * 100
forged = head + aead.encrypt(T._nonce(prefix, 0, True), plain, T._aad("acme", _h["kid"], 0, True))
before = acme_state()
r = restore(forged)
assert r.status_code == 400 and "not a readable TinySesam database" in r.text, (r.status_code, r.text[:300])
assert tenants._directory not in r.text and ".transfer-" not in r.text, ("a server path in the answer", r.text)
assert acme_state() == before
ok("a package that opens but holds no database: refused by restore_tenant's check, no server path in the reason")

# --- the round trip
with tenants.open("acme") as a:
    a.delete_user(uid)
    assert a.find_user("ann-secret") is None
r = restore(package)
assert r.status_code == 200 and r.json()["accounts"] == 1, (r.status_code, r.text)
with tenants.open("acme") as a:
    back = a.find_user("ann-secret")
    assert back is not None and a.store.get_totp(back["id"])["secret"] == secret
events = [e for e in tenants.tenant_events(after=0, limit=1000) if e["tenant_id"] == "acme"]
assert {"tenant.exported", "tenant.restored"} <= {e["event"] for e in events}, events
assert {e["actor"] for e in events if e["event"] in ("tenant.exported", "tenant.restored")} == {"api:tool"}, events
ok("round trip: the account deleted after the export is back, its TOTP secret opens; events name the caller")

# --- size and budget
tenants.cfg.tenants["hoster_api_restore_max_mib"] = 1  # read per request
before = acme_state()
r = restore(package)
assert r.status_code == 413 and r.json()["error"] == "too_large", (r.status_code, r.text)
r = restore(iter([package[i : i + 65536] for i in range(0, len(package), 65536)]))  # chunked, no Content-Length
assert r.status_code == 413 and r.json()["error"] == "too_large", (r.status_code, r.text)
assert acme_state() == before
tenants.cfg.tenants.pop("hoster_api_restore_max_mib")
r = restore(iter([package[i : i + 65536] for i in range(0, len(package), 65536)]))
assert r.status_code == 200, (r.status_code, r.text)
ok("larger than hoster_api_restore_max_mib → 413, also without Content-Length; within it a chunked body restores")

L = tempfile.mkdtemp()
limited = Tenants(config(L, hoster_api_transfer_per_key_hour=3))
limited.create_tenant("acme", ["acme.example.com"])
lc = TestClient(limited.app(factory), base_url="http://hoster.example.com", client=PROXY)
lkey = {"X-API-Key": hoster_key(limited)}
first = lc.post(f"{PATH}/acme/export", headers=lkey)
codes = [first.status_code, lc.put(f"{PATH}/acme/restore", content=first.content, headers=lkey).status_code]
codes.append(lc.post(f"{PATH}/acme/export", headers=lkey).status_code)
r = lc.put(f"{PATH}/acme/restore", content=first.content, headers=lkey)
assert codes == [200, 200, 200] and r.status_code == 429, (codes, r.status_code)
assert r.json()["error"] == "too_many" and r.headers.get("retry-after") == "3600", (r.text, dict(r.headers))
assert lc.get(PATH, headers=lkey).status_code == 200, "the transfer budget stopped the other routes"
limited.close()
ok(
    "hoster_api_transfer_per_key_hour: export and restore share it, beyond → 429 with Retry-After 3600; other routes go on"
)

# --- the log
text = LOG.getvalue()
leaks = [k.material.hex() for k in ring.keys] + [pw_hash, package[7 : 7 + head_len].decode()]
wrapped = json.loads(package[7 : 7 + head_len])["key"]
leaks += [wrapped, wrapped[-24:], base64.urlsafe_b64encode(ring.active.material).decode()]
assert not [x for x in leaks if x and x in text], "key material, the wrapped data key or a hash in the log"
assert "tenant.exported" in text or "Tenants:" in text, "the log probe saw nothing (no handler?)"
ok("the log carries no key material, no wrapped data key and no password hash")

tenants.close()
logging.getLogger().removeHandler(_handler)
print("test_hoster_transfer: all green")
