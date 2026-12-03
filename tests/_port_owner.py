"""Who listens on a TCP port — the readiness check of the suites that start a proxy themselves.

A successful TCP connect to the port only proves that SOMEONE listens there. Caddy sets SO_REUSEPORT, so a second
Caddy (or any process that sets it too) can listen on the same port, and the kernel then spreads the connections over
both: measured 2026-11-29 with Caddy 2.11.9, 19 of 40 requests to the token-mode Caddy's port landed at the header-mode
one. The check here reads the listening sockets from /proc/net/tcp{,6} — every listener of this network namespace,
whichever process or user it belongs to — and compares them with the socket inodes the started process holds.
No tool is needed (`ss` from iproute2 is used for the evidence only, when it is there).
"""

import os
import shutil
import subprocess

TABLES = ("/proc/net/tcp", "/proc/net/tcp6")
#: State column of /proc/net/tcp: 0A is TCP_LISTEN.
LISTEN = "0A"


def available():
    """True where the listener tables can be read (Linux)."""
    return os.path.exists(TABLES[0])


def listeners(port):
    """The inodes of the sockets listening on `port`, IPv4 and IPv6, any address."""
    found = set()
    for table in TABLES:
        try:
            with open(table, encoding="ascii") as f:
                rows = f.read().splitlines()[1:]
        except FileNotFoundError:
            continue
        for row in rows:
            col = row.split()
            if col[3] == LISTEN and int(col[1].rsplit(":", 1)[1], 16) == port:
                found.add(col[9])
    return found


def sockets_of(pid):
    """The socket inodes process `pid` holds open (empty when it is gone or not ours to read)."""
    own = set()
    folder = f"/proc/{pid}/fd"
    try:
        fds = os.listdir(folder)
    except OSError:
        return own
    for fd in fds:
        try:
            target = os.readlink(os.path.join(folder, fd))
        except OSError:
            continue
        if target.startswith("socket:["):
            own.add(target[8:-1])
    return own


def state(pid, port):
    """`"waiting"` while nothing listens on `port`, `"ready"` when every listener there belongs to `pid`,
    `"foreign"` when a listener of another process is there (alone or beside the own one)."""
    found = listeners(port)
    if not found:
        return "waiting"
    return "ready" if found <= sockets_of(pid) else "foreign"


def evidence(port):
    """`ss -ltnp` for the port (who listens, with PIDs where they are readable) — or the raw inodes without `ss`."""
    if shutil.which("ss"):
        out = subprocess.run(["ss", "-ltnpH", f"sport = :{port}"], capture_output=True, text=True, timeout=10)
        return f"ss -ltnp sport = :{port}:\n{out.stdout or '(no listener)'}{out.stderr}"
    return f"listener inodes on :{port} (no ss): {sorted(listeners(port)) or '(none)'}"
