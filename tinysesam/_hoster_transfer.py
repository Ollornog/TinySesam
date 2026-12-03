"""Export and restore of one tenant over the hoster API (T-190): the library's `export_tenant` / `restore_tenant`, as
one sealed package instead of two files on the host.

`export_tenant` writes the tenant's database and its own vault key as a key file (mode 0600) beside it — protected by
the host's file permissions. Over HTTP there are none, so the package is sealed: the database copy and the key file,
encrypted with AES-256-GCM under a fresh data key, and the data key wrapped with the **instance key** (as the tenant
keys in the hoster database, bound to the tenant's ID). Only an instance with the same instance key opens it, into the
same tenant only; no key ever leaves in clear.

    POST /auth/hoster/api/tenants/{id}/export     → application/octet-stream, the package
    PUT  /auth/hoster/api/tenants/{id}/restore    ← the package → {"accounts", "schema"}

The package:

    magic "TSTX" | version (1 byte) | header length (2 bytes, big endian) | header (JSON) | blocks …

The header names the tenant, the key ID of the instance key, the wrapped data key and a random nonce prefix of 7 bytes.
The plain text (8 bytes: the key file's length, the key file, the database) is cut into blocks of `BLOCK` bytes, each
sealed on its own (the STREAM construction): nonce = prefix | block index (4 bytes) | end marker (1 byte), associated
data = format version, tenant ID, key ID, block index and end marker. A changed byte, a block cut off, moved or taken
from another package, a package of another tenant or of another instance key does not open; an unknown version is
refused before anything is unpacked. Neither direction holds more than two blocks in memory.

A restore reads the request body as it arrives, at most `tenants.hoster_api_restore_max_mib` (default 256 MiB, 413
beyond it — counted on the stream, not taken from `Content-Length`), opens it into a private folder beside the tenant
databases, and hands the two files to `restore_tenant`: its checks (readable, whole, a schema this version knows, every
stored secret opens with the key, the key file is this tenant's), then the replacement in one step. On any failure the
tenant keeps its state. Export and restore share a budget of their own: `tenants.hoster_api_transfer_per_key_hour`
(default 10) per key and hour, after the hoster API's budgets per address and key. The reserved tenants keep the
command line (`reserved`). Events `tenant.exported` / `tenant.restored` name the caller; nothing of the package, no key
and no hash reaches a log.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import struct
import tempfile
from typing import BinaryIO, Iterator, Optional

from ._hoster_store import RESERVED, Refused

MAGIC = b"TSTX"
VERSION = 1
#: Plain text per block (the last one may be shorter, and is never empty unless the whole plain text is).
BLOCK = 1 << 20
TAG = 16
PREFIX = 7
#: Exports and restores per key and hour (T-190), shared; `tenants.hoster_api_transfer_per_key_hour`.
PER_KEY_HOUR = 10
#: Largest package a restore takes, in MiB; `tenants.hoster_api_restore_max_mib`.
RESTORE_MAX_MIB = 256
_HEAD = struct.Struct(">4sBH")
_HEADER_MAX = 4096


def _context(tenant_id: str) -> str:
    return f"tinysesam/tenant-transfer/v{VERSION}\x00{tenant_id}"


def _aad(tenant_id: str, kid: str, index: int, final: bool) -> bytes:
    return b"\x00".join(
        (
            b"tinysesam/tenant-transfer",
            bytes([VERSION]),
            tenant_id.encode("ascii"),
            kid.encode("ascii"),
            index.to_bytes(8, "big"),
            b"\x01" if final else b"\x00",
        )
    )


def _nonce(prefix: bytes, index: int, final: bool) -> bytes:
    return prefix + index.to_bytes(4, "big") + (b"\x01" if final else b"\x00")


def _aead(key: bytes):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return AESGCM(key)


def _plain(db: str, key_file: str) -> Iterator[bytes]:
    """The plain text in pieces: the key file's length, the key file, the database."""
    with open(key_file, "rb") as fh:
        key_bytes = fh.read()
    yield struct.pack(">Q", len(key_bytes))
    yield key_bytes
    with open(db, "rb") as fh:
        while True:
            piece = fh.read(BLOCK)
            if not piece:
                return
            yield piece


def _blocks(pieces: Iterator[bytes]) -> Iterator[tuple]:
    """(block, is_last) of `BLOCK` bytes each from the pieces."""
    buf = b""
    pending: Optional[bytes] = None
    for piece in pieces:
        buf += piece
        while len(buf) >= BLOCK:
            if pending is not None:
                yield pending, False
            pending, buf = buf[:BLOCK], buf[BLOCK:]
    if buf:
        if pending is not None:
            yield pending, False
        yield buf, True
    elif pending is not None:
        yield pending, True
    else:
        yield b"", True


def seal(instance, tenant_id: str, db: str, key_file: str) -> Iterator[bytes]:
    """The package of an export (`db` and its `key_file`), in pieces — at most two blocks in memory."""
    data_key = secrets.token_bytes(32)
    prefix = secrets.token_bytes(PREFIX)
    kid = instance.active_kid
    wrapped = instance.encrypt(base64.urlsafe_b64encode(data_key).decode("ascii"), _context(tenant_id))
    header = json.dumps(
        {"tenant": tenant_id, "kid": kid, "key": wrapped, "prefix": base64.urlsafe_b64encode(prefix).decode("ascii")},
        sort_keys=True,
    ).encode("utf-8")
    yield _HEAD.pack(MAGIC, VERSION, len(header)) + header
    aead = _aead(data_key)
    for index, (block, last) in enumerate(_blocks(_plain(db, key_file))):
        yield aead.encrypt(_nonce(prefix, index, last), block, _aad(tenant_id, kid, index, last))


class Opener:
    """Opens a package as its bytes arrive (`feed`, then `finish`) into `db` and `key_file`. Every refusal is
    `Refused("invalid", …)` without anything of the package in its text."""

    def __init__(self, instance, tenant_id: str, db: str, key_file: str, most: int):
        self._instance, self._tenant, self._most = instance, tenant_id, most
        self._db_path, self._key_path = db, key_file
        self._seen = 0
        self._buf = b""
        self._head: Optional[dict] = None
        self._aead = None
        self._index = 0
        self._plain = b""  # until the key file's length and the key file are complete
        self._key_len: Optional[int] = None
        self._db: Optional[BinaryIO] = None
        self._done = False

    def _refuse(self, why: str):
        return Refused("invalid", f"the package does not open ({why})")

    def _header(self) -> bool:
        if len(self._buf) < _HEAD.size:
            return False
        magic, version, size = _HEAD.unpack(self._buf[: _HEAD.size])
        if magic != MAGIC:
            raise self._refuse("not a tenant package")
        if version != VERSION:
            raise self._refuse(f"format version {version}, this version reads {VERSION}")
        if size > _HEADER_MAX:
            raise self._refuse("header too large")
        if len(self._buf) < _HEAD.size + size:
            return False
        try:
            head = json.loads(self._buf[_HEAD.size : _HEAD.size + size].decode("utf-8"))
            prefix = base64.urlsafe_b64decode(head["prefix"].encode("ascii"))
            kid, wrapped, tenant = head["kid"], head["key"], head["tenant"]
            if not (isinstance(kid, str) and isinstance(wrapped, str) and len(prefix) == PREFIX):
                raise ValueError("fields")
        except (ValueError, KeyError, TypeError, AttributeError):
            raise self._refuse("damaged header") from None
        if tenant != self._tenant:
            raise self._refuse("a package of another tenant")
        try:
            data_key = base64.urlsafe_b64decode(self._instance.decrypt(wrapped, _context(self._tenant)))
        except Exception:  # noqa: BLE001 — another instance key, another tenant, a changed value: all one refusal
            raise self._refuse("not sealed for this tenant with this instance key") from None
        if len(data_key) != 32:
            raise self._refuse("damaged header")
        self._head = {"kid": kid, "prefix": prefix}
        self._aead = _aead(data_key)
        self._buf = self._buf[_HEAD.size + size :]
        return True

    def _open(self, sealed: bytes, last: bool) -> None:
        from cryptography.exceptions import InvalidTag

        assert self._head is not None and self._aead is not None
        try:
            block = self._aead.decrypt(
                _nonce(self._head["prefix"], self._index, last),
                sealed,
                _aad(self._tenant, self._head["kid"], self._index, last),
            )
        except InvalidTag:
            raise self._refuse("a block is damaged, missing or out of place") from None
        self._index += 1
        self._write(block)

    def _write(self, block: bytes) -> None:
        if self._db is not None:
            self._db.write(block)
            return
        self._plain += block
        if self._key_len is None and len(self._plain) >= 8:
            self._key_len = struct.unpack(">Q", self._plain[:8])[0]
            if self._key_len > 1 << 20:
                raise self._refuse("damaged key part")
        if self._key_len is not None and len(self._plain) >= 8 + self._key_len:
            fd = os.open(self._key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(self._plain[8 : 8 + self._key_len])
            fd = os.open(self._db_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            self._db = os.fdopen(fd, "wb")
            self._db.write(self._plain[8 + self._key_len :])
            self._plain = b""

    def feed(self, chunk: bytes) -> None:
        """Take the next bytes of the request body; 413 is the caller's when `TooLarge` is raised."""
        self._seen += len(chunk)
        if self._seen > self._most:
            raise TooLarge(self._most)
        self._buf += chunk
        if self._head is None and not self._header():
            return
        # Keep one sealed block back: only the end of the stream says which block is the last.
        while len(self._buf) > BLOCK + TAG:
            sealed, self._buf = self._buf[: BLOCK + TAG], self._buf[BLOCK + TAG :]
            self._open(sealed, last=False)

    def finish(self) -> None:
        """The stream ended: the held-back block is the last one."""
        if self._head is None:
            raise self._refuse("cut off before its header")
        if len(self._buf) < TAG:
            raise self._refuse("cut off")
        self._open(self._buf, last=True)
        self._buf = b""
        if self._db is None:
            raise self._refuse("damaged key part")
        self._db.close()
        self._db = None
        self._done = True

    def close(self) -> None:
        if self._db is not None:
            self._db.close()
            self._db = None


class TooLarge(Exception):
    def __init__(self, most: int):
        super().__init__(most)
        self.most = most


def workspace(tenants) -> str:
    """A private folder for one transfer beside the tenant databases (the same file system; mode 0700)."""
    os.makedirs(tenants._directory, mode=0o700, exist_ok=True)
    return tempfile.mkdtemp(prefix=".transfer-", dir=tenants._directory)


def check_tenant(tenants, tenant_id: str) -> None:
    """A known customer tenant; the reserved ones keep the command line."""
    tenants._known(tenant_id)
    if tenant_id in RESERVED:
        raise Refused("reserved", f"{tenant_id!r} is a reserved tenant: export and restore it on the command line")


def export_pieces(tenants, tenant_id: str, actor: str) -> Iterator[bytes]:
    """Export into a private folder, then the package in pieces; the folder is removed when the last piece is out or
    the client went away."""
    folder = workspace(tenants)
    try:
        db = os.path.join(folder, "tenant.db")
        tenants.export_tenant(tenant_id, db, actor=actor)
        pieces = seal(tenants._instance, tenant_id, db, db + ".key")
        first = next(pieces)  # the export happened before the answer starts: a failure is still a JSON error
    except BaseException:
        shutil.rmtree(folder, ignore_errors=True)
        raise

    def rest() -> Iterator[bytes]:
        try:
            yield first
            yield from pieces
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    return rest()
