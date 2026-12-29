"""T-141: `deploy/forward-auth/acceptance.sh` — the operator's check of a gate from outside — catches a proxy that
passes a client's own `Remote-Permissions`, `Remote-Tenant` (T-176) or `Remote-Kind` to the application.

The script runs against a small stand-in for "proxy + echo application" on loopback (no Docker): it answers what a
gate in front of an echo application answers — the sign-in redirect without a session, a share path that is open,
`/.tinysesam/*` past the gate, the sign-out of this application — and echoes the request headers the application
would receive, like traefik/whoami in deploy/quickstart. Two variants:

  good    the proxy strips every `Remote-*` header the client sent and sets TinySesam's (as the templates do)
  leaky   the proxy keeps the client's `Remote-Permissions` (a template without its strip line, T-101) — the script
          must go red, with and without a session
  leaky-kind  the same for `Remote-Kind` (the check before T-141), the counter-probe that the old checks still bite
  leaky-identity  the same for `X-TinySesam-Identity` (ADR-21)

Needs `bash` and `curl`; skips without them. tests/test_quickstart.py runs the script against the real quickstart
stack (CI job gate-caddy); tests/test_gate_caddy.py checks the templates' header lines themselves.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

from voraussetzung import braucht  # noqa: E402

braucht(shutil.which("bash") and shutil.which("curl"), "bash or curl missing")

SCRIPT = os.path.join(ROOT, "deploy", "forward-auth", "acceptance.sh")
SESSION = "tinysesam_session=probe-session-value"
SHARE = "/s/abc123"


def ok(name):
    print(f"  ✓ {name}", flush=True)


class Gate(BaseHTTPRequestHandler):
    """The stand-in: `server.leak` names the client header the proxy wrongly passes on (or None)."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def _send(self, status, body=b"", headers=()):
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _echo(self, signed_in: bool):
        """What the application receives: the client's headers minus every Remote-* and X-TinySesam-Identity (the
        templates' duty), plus TinySesam's own — and, in a leaky variant, the client's header the template forgot to
        strip."""
        lines = [
            f"{k}: {v}"
            for k, v in self.headers.items()
            if not k.lower().startswith("remote-") and k.lower() != "x-tinysesam-identity"
        ]
        if signed_in:
            lines += ["Remote-User: probe", "Remote-Kind: user", "Remote-Auth: session"]
        leak = self.server.leak
        if leak and self.headers.get(leak) is not None:
            lines.append(f"{leak}: {self.headers[leak]}")
        self._send(200, ("\n".join(lines) + "\n").encode())

    def do_GET(self):  # noqa: N802 — the name http.server calls
        path = self.path
        signed_in = SESSION in (self.headers.get("Cookie") or "") and not self.server.signed_out
        if path == "/.tinysesam/after-logout":
            if self.server.after_logout == "link":  # the code exchange (T-26): TinySesam's own way back
                return self._send(303, headers=[("Location", "/.tinysesam/start?rd=%2F&signed_out=1")])
            if self.server.after_logout == "gate":  # a template that put /.tinysesam/* behind the gate
                return self._send(302, headers=[("Location", "https://auth.example.com/auth/login")])
            return self._send(200, b"signed out")
        if path.startswith("/.tinysesam/logout"):
            self.server.signed_out = True
            return self._send(
                303,
                headers=[
                    ("Location", "/.tinysesam/after-logout"),
                    ("Set-Cookie", "__Host-tinysesam_gate=; Max-Age=0; Path=/; Secure"),
                ],
            )
        if path == SHARE:
            return self._echo(signed_in=False)
        if signed_in:
            return self._echo(signed_in=True)
        return self._send(302, headers=[("Location", "https://auth.example.com/auth/login")])


def run(leak, after_logout=""):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Gate)
    server.leak, server.signed_out, server.after_logout = leak, False, after_logout
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        env = {
            **os.environ,
            "APP": f"http://127.0.0.1:{server.server_address[1]}",
            "SHARE": SHARE,
            "SESSION": SESSION,
            "ECHO": "1",
            "CURL_EXTRA": "",
        }
        return subprocess.run(["bash", SCRIPT], capture_output=True, text=True, timeout=120, env=env)
    finally:
        server.shutdown()
        server.server_close()


good = run(None)
assert good.returncode == 0 and "passed" in good.stdout and "FAIL" not in good.stdout, good.stdout + good.stderr
perm_checks = [z for z in good.stdout.splitlines() if "Remote-Permissions" in z]
assert len(perm_checks) == 3 and all(z.startswith("  ok") for z in perm_checks), good.stdout
ok(
    f"a proxy that strips the client's Remote-* passes all {good.stdout.count('  ok')} checks, three of them on a "
    "forged Remote-Permissions (without sign-in, on the share path, with a session)"
)

leaky = run("Remote-Permissions")
failed = [z for z in leaky.stdout.splitlines() if z.startswith("  FAIL")]
assert leaky.returncode == 1 and "FAILED" in leaky.stdout, leaky.stdout
assert len(failed) == 2 and all("Remote-Permissions" in z for z in failed), leaky.stdout
assert any("share path" in z for z in failed) and any("with session" in z for z in failed), failed
ok(
    "a proxy that passes the client's Remote-Permissions on (a template without its strip line) turns the script red — "
    "on the share path and with a session"
)

kind = run("Remote-Kind")
assert kind.returncode == 1 and any("Remote-Kind" in z for z in kind.stdout.splitlines() if z.startswith("  FAIL")), (
    kind.stdout
)
ok("counter-probe: a proxy that passes the client's Remote-Kind on still turns it red")

tenant_checks = [z for z in good.stdout.splitlines() if "Remote-Tenant" in z]
assert len(tenant_checks) == 3 and all(z.startswith("  ok") for z in tenant_checks), good.stdout
leaky_tenant = run("Remote-Tenant")
failed = [z for z in leaky_tenant.stdout.splitlines() if z.startswith("  FAIL")]
assert leaky_tenant.returncode == 1 and len(failed) == 2 and all("Remote-Tenant" in z for z in failed), (
    leaky_tenant.stdout
)
assert any("share path" in z for z in failed) and any("with session" in z for z in failed), failed
ok(
    "T-176: three checks on a forged Remote-Tenant; a proxy that passes the client's Remote-Tenant on turns the script "
    "red — on the share path and with a session"
)

# ADR-21: the same for a forged X-TinySesam-Identity (only TinySesam's answer sets it).
identity_checks = [z for z in good.stdout.splitlines() if "X-TinySesam-Identity" in z]
assert len(identity_checks) == 2 and all(z.startswith("  ok") for z in identity_checks), good.stdout
leaky_identity = run("X-TinySesam-Identity")
failed = [z for z in leaky_identity.stdout.splitlines() if z.startswith("  FAIL")]
assert leaky_identity.returncode == 1 and len(failed) == 2 and all("X-TinySesam-Identity" in z for z in failed), (
    leaky_identity.stdout
)
ok(
    "ADR-21: two checks on a forged X-TinySesam-Identity; a proxy that passes the client's on turns the script red — "
    "on the share path and with a session"
)

# T-194: with the code exchange (gate_link_enabled) /.tinysesam/after-logout answers TinySesam's own 303 to
# /.tinysesam/start on the host — that passes; the gate's 302 to the sign-in elsewhere does not.
link = run(None, after_logout="link")
assert link.returncode == 0 and "FAIL" not in link.stdout, link.stdout
gated = run(None, after_logout="gate")
failed = [z for z in gated.stdout.splitlines() if z.startswith("  FAIL")]
assert gated.returncode == 1 and len(failed) == 1 and "/.tinysesam/*" in failed[0], gated.stdout
ok(
    "T-194: /.tinysesam/* past the gate — TinySesam's 303 to its own /.tinysesam/start (code exchange) passes, the "
    "gate's 302 to the sign-in turns the script red"
)

print("OK test_acceptance_script")
