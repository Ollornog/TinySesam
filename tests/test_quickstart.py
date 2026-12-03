"""Acceptance of the quickstart stack (deploy/quickstart) — the real compose file with the real images, over TLS.

tests/test_gate_caddy.py measures the quickstart's Caddyfile against TinySesam in Python, over plain HTTP. What only
the stack itself can show is measured here: the compose file wires gateway, Caddy and application together, Caddy gets
a certificate in the chosen TLS mode, HSTS appears exactly where a domain is, and the gateway image speaks OAuth.

Two of the four TLS modes run — the two that need no outside world:
  * `ip`        a bare IP address (192.0.2.10, RFC 5737) with Caddy's own CA, the application on :8443, no HSTS;
  * `internal`  domain names (example.com) with Caddy's own CA — the ACME-free stand-in for `acme`: the same Caddyfile
                path except the one `tls internal` line of the snippet. `acme` and `dns` need a reachable public name
                or a DNS provider account; `caddy validate` covers their syntax in the CI job.

Per mode: the gateway runs from deploy/quickstart/tinysesam.toml with the variables over it (T-133), TLS chains to the
exported root (without SNI for the IP), without sign-in a redirect to the sign-in at
TS_AUTH_HOST, a self-sent Remote-User opens nothing, with a session the application sees TinySesam's Remote-* and not
the client's forgery nor TinySesam's cookies, the OAuth resource metadata of the application come from the gateway and a
Bearer request gets the 401 with its challenge instead of a redirect — then deploy/forward-auth/acceptance.sh against
the stack.

Images: TINYSESAM_QUICKSTART_IMAGES="<gateway image> <caddy image>" — the CI job `gate-caddy` builds both from this
commit and sets it; set, it is required. Without it the suite reports "skipped". Docker must be usable by the caller
(locally: `sg docker -c '…'`). Every container carries the label `tinysesam.test=quickstart`, every port is bound to
127.0.0.1 only, and the stack (containers, network, volumes) is removed afterwards, also on failure. The compose
projects are named `<prefix>-<mode>-<pid>`: the prefix is `tsqs` unless TINYSESAM_QUICKSTART_PROJECT_PREFIX names one
(lower-case letters, digits, '-', '_') — next to other stacks on the same Docker host the names are the caller's.
"""

import http.client
import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _quickstart_names  # noqa: E402
from voraussetzung import braucht  # noqa: E402

IMAGES = os.environ.get("TINYSESAM_QUICKSTART_IMAGES", "").split()
braucht(
    IMAGES,
    "TINYSESAM_QUICKSTART_IMAGES not set — gateway and caddy-gate images missing (the CI job gate-caddy builds them)",
)
assert len(IMAGES) == 2, f"TINYSESAM_QUICKSTART_IMAGES needs two images, got {IMAGES}"
assert shutil.which("docker") and shutil.which("bash") and shutil.which("curl"), "needs docker, bash and curl"

ROOT = pathlib.Path(__file__).resolve().parent.parent
COMPOSE = ROOT / "deploy/quickstart/docker-compose.yml"
ACCEPTANCE = ROOT / "deploy/forward-auth/acceptance.sh"
LABEL = "tinysesam.test=quickstart"
_tmp = tempfile.mkdtemp()


def ok(name):
    print(f"  ✓ {name}")


def run(*args, check=True, timeout=300, env=None):
    p = subprocess.run(list(args), capture_output=True, text=True, timeout=timeout, env=env)
    if check and p.returncode:
        raise AssertionError(f"{' '.join(args)} → {p.returncode}\n{p.stdout[-3000:]}\n{p.stderr[-3000:]}")
    return p


# What the gateway in the stack runs with (T-133): the file, the values only it holds, one value .env overlays.
CONFIG_SCRIPT = """
import json, os
from tinysesam.gateway import config_from_env
c = config_from_env()
print(json.dumps({"config": os.environ.get("TINYSESAM_CONFIG"), "proxies": c.trusted_proxies, "db": c.db_path,
                  "issuer": c.oidc_issuer, "admin": c.admin_enabled}))
"""


# The TLS group the gateway image's Python negotiates with Caddy (T-124): by default, and offering only X25519.
# `SSLSocket.group()` exists since Python 3.15; the image pins it.
TLS_GROUP_SCRIPT = """
import json, socket, ssl, sys
out = {}
for offer in (None, "X25519"):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    if offer:
        ctx.set_groups(offer)
    with socket.create_connection(("caddy", 443), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=sys.argv[1] or None) as s:
            out[offer or "default"] = s.group()
print(json.dumps(out))
"""


# Creates an account and a session in the gateway's database, as a sign-in at the provider would. The gateway knows
# only OIDC, and there is no provider in this test; the account is the test's own.
SESSION_SCRIPT = """
from tinysesam import TinySesam
from tinysesam.gateway import config_from_env
a = TinySesam(config_from_env())
uid = a.store.create_user("anna", display_name="Anna Example", roles=["editors"])
print(a.session_cookie_name + "=" + a._create_session(uid, 3600, True, "oidc"))
"""


class Stack:
    """One quickstart stack in one TLS mode, its ports on 127.0.0.1 only."""

    def __init__(self, mode, env, variant=None, extra=""):
        """`variant`: a shipped compose file over docker-compose.yml (docker-compose.tenants.yml); `extra`: services
        only the test brings (acme's provider)."""
        self.mode = mode
        self.project = _quickstart_names.project_name(os.environ, mode, os.getpid())
        override = os.path.join(_tmp, f"override-{mode}.yml")
        labels = '    labels: ["%s"]\n' % LABEL
        with open(override, "w", encoding="utf-8") as f:
            f.write(
                "services:\n"
                f"  tinysesam:\n    image: {IMAGES[0]}\n{labels}"
                f"  caddy:\n    image: {IMAGES[1]}\n{labels}"
                # `!override`: the stack's own 0.0.0.0 bindings go, random ports on loopback come instead.
                "    ports: !override\n"
                '      - "127.0.0.1::80"\n      - "127.0.0.1::443"\n      - "127.0.0.1::8443"\n'
                f"  app:\n{labels}{extra}"
            )
        empty_env = os.path.join(_tmp, "empty.env")  # a developer's deploy/quickstart/.env must not leak in
        open(empty_env, "w").close()
        self.base = [
            "docker",
            "compose",
            "-p",
            self.project,
            "--env-file",
            empty_env,
            "-f",
            str(COMPOSE),
            *(["-f", str(variant)] if variant else []),
            "-f",
            override,
        ]
        self.env = {**os.environ, **env}

    def compose(self, *args, check=True, timeout=300):
        return run(*self.base, *args, check=check, timeout=timeout, env=self.env)

    def up(self):
        self.compose("up", "-d", "--wait", "--wait-timeout", "180", timeout=240)
        self.ports = {}
        for inner in (80, 443, 8443):
            out = self.compose("port", "caddy", str(inner)).stdout.strip()
            self.ports[inner] = int(out.rsplit(":", 1)[1])
        for c in self.compose("ps", "-q").stdout.split():
            assert (
                run("docker", "inspect", "-f", '{{index .Config.Labels "tinysesam.test"}}', c).stdout.strip()
                == "quickstart"
            ), f"container {c} without the test label"

    def logs(self):
        return self.compose("logs", "--no-color", "--tail", "60", check=False).stdout

    def down(self):
        self.compose("down", "-v", "--remove-orphans", "--timeout", "5", check=False, timeout=120)


class Client:
    """HTTPS to Caddy on 127.0.0.1, while TLS (SNI, certificate check) and Host speak of the real name."""

    def __init__(self, cafile, name, port, host_header):
        # Client context with an explicit floor (CodeQL py/insecure-protocol): Caddy speaks TLS 1.3, nothing older is
        # measured here. PROTOCOL_TLS_CLIENT checks the certificate and the host name by default.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(cafile=cafile)
        self.ctx = ctx
        self.name, self.port, self.host = name, port, host_header

    def get(self, path, head=None):
        return self.request("GET", path, head)

    def request(self, method, path, head=None, body=None):
        """`body`: a dict goes as JSON, a str as it is (the caller names its Content-Type)."""
        conn = http.client.HTTPSConnection(self.name, self.port, context=self.ctx, timeout=15)
        # connect to loopback, but verify and (for a domain) send SNI for the real name
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=15)
        conn.sock = self.ctx.wrap_socket(sock, server_hostname=self.name)
        head = dict(head or {})
        data = None
        if body is not None:
            data = (json.dumps(body) if isinstance(body, dict) else body).encode()
            head.setdefault("Content-Type", "application/json")
            head["Content-Length"] = str(len(data))
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", self.host)
        for k, v in head.items():
            conn.putheader(k, v)
        conn.endheaders(data)
        r = conn.getresponse()
        body = r.read().decode("utf-8", "replace")
        conn.close()
        return r.status, r.headers, body


def whoami_headers(body):
    """traefik/whoami prints the request it received; the header lines follow the request line."""
    out = {}
    for line in body.splitlines():
        m = re.match(r"^([A-Za-z0-9-]+): (.*)$", line)
        if m:
            out.setdefault(m.group(1), []).append(m.group(2))
    return out


def accept(mode, auth_host, app_host, app_port):
    app_addr = app_host if app_port == 443 else f"{app_host}:{app_port}"
    resource = f"https://{app_addr}/mcp"
    domain = mode != "ip"
    stack = Stack(
        mode,
        {
            "TS_TLS": mode,
            "TS_AUTH_HOST": auth_host,
            "TS_APP_HOST": app_host,
            "TS_APP_PORT": str(app_port),
            "TS_COOKIE_DOMAIN": ".example.com" if domain else "",
            "TS_OIDC_ISSUER": "https://id.example.com",
            "TS_OIDC_CLIENT_ID": "quickstart",
            "TS_OIDC_CLIENT_SECRET": "placeholder-only",
            "TS_OAUTH_RESOURCES": resource,
        },
    )
    try:
        stack.up()
        # Caddy issues the certificates in the background; the root exists once the first one is there.
        cert = f"/data/caddy/certificates/local/{auth_host}/{auth_host}.crt"
        for _ in range(60):
            if stack.compose("exec", "-T", "caddy", "test", "-s", cert, check=False).returncode == 0:
                break
            time.sleep(1)
        root = os.path.join(_tmp, f"root-{mode}.crt")
        with open(root, "w", encoding="utf-8") as f:
            f.write(stack.compose("exec", "-T", "caddy", "cat", "/data/caddy/pki/authorities/local/root.crt").stdout)
        auth = Client(root, auth_host, stack.ports[443], auth_host)
        app = Client(root, app_host, stack.ports[app_port], app_addr)

        st, h, _ = auth.get("/healthz")
        assert st == 200, (mode, st)
        ok(
            f"{mode}: TLS on {auth_host} chains to the exported root of Caddy's CA"
            + (" — without SNI, as for every IP address" if not domain else "")
        )

        hsts = "max-age=31536000; includeSubDomains"
        st, h, _ = app.get("/start")
        loc = h.get("Location") or ""
        assert st == 302 and loc.startswith(f"https://{auth_host}/"), (mode, st, loc)
        assert h.get("Strict-Transport-Security") == (hsts if domain else None), (
            mode,
            h.get("Strict-Transport-Security"),
        )
        st, h, _ = app.get("/start", {"Remote-User": "admin", "Remote-Groups": "admin"})
        assert st == 302, (mode, st)
        ok(
            f"{mode}: without sign-in {app_addr} redirects to the sign-in at {auth_host}, a self-sent Remote-User opens "
            "nothing; HSTS " + ("set (domain)" if domain else "absent (browsers ignore it from an IP address)")
        )

        # T-133: the gateway in the stack reads deploy/quickstart/tinysesam.toml — the network and the database path stand
        # only there (the compose file no longer passes them), the provider from .env overlays it.
        seen = stack.compose("exec", "-T", "tinysesam", "python", "-c", CONFIG_SCRIPT).stdout.strip().splitlines()[-1]
        assert json.loads(seen) == {
            "config": "/etc/tinysesam.toml",
            "proxies": ["172.29.0.0/16"],
            "db": "/data/gateway.db",
            "issuer": "https://id.example.com",
            "admin": False,
        }, seen
        ok(f"{mode}: the gateway runs from tinysesam.toml (TINYSESAM_CONFIG) with .env's variables over it (T-133)")
        # T-124: post-quantum key exchange on both legs, measured from inside the stack. The gateway image's Python
        # (OpenSSL ≥ 3.5) connects to Caddy as it would to a provider: its default offer must win X25519MLKEM768 —
        # Caddy ≥ 2.10 offers it and no template line switches it off (`curves`); a client that offers only X25519
        # still gets in (the fallback for older browsers and libraries).
        groups = (
            stack.compose("exec", "-T", "tinysesam", "python", "-c", TLS_GROUP_SCRIPT, auth_host if domain else "")
            .stdout.strip()
            .splitlines()[-1]
        )
        assert json.loads(groups) == {"default": "X25519MLKEM768", "X25519": "x25519"}, (mode, groups)
        ok(
            f"{mode}: TLS 1.3 from the gateway image to Caddy negotiates X25519MLKEM768; an X25519-only client still "
            "connects (docs/crypto.md, Transport)"
        )
        # T-221: diagnose reads the same from the image's own ClientHello, without the network.
        offer = stack.compose(
            "exec", "-T", "tinysesam", "python", "-c", "from tinysesam._diagnose import _tls_offer; print(_tls_offer())"
        ).stdout.strip()
        assert offer.splitlines()[-1].endswith("X25519MLKEM768: offered with a key share"), (mode, offer)
        ok(f"{mode}: diagnose in the gateway image reports the hybrid group as offered (T-221)")
        session = (
            stack.compose("exec", "-T", "tinysesam", "python", "-c", SESSION_SCRIPT).stdout.strip().splitlines()[-1]
        )
        assert re.match(r"^(__Host-|__Secure-)?tinysesam_session=\S+$", session), session
        # With a client credential along (A-3, attack round 2026-11-21): the session signs in, and neither
        # `Authorization` nor `X-Api-Key` reaches the application.
        st, h, body = app.get(
            "/x",
            {
                "Cookie": f"other=1; {session}",
                "Remote-User": "admin",
                "Remote-Groups": "admin",
                "Remote-Email": "chef@example.com",
                "Remote-Name": "Chef",
                "Authorization": "Basic not-for-the-app",
                "X-Api-Key": "tsk_not-for-the-app",
            },
        )
        seen = whoami_headers(body)
        assert st == 200, (mode, st, body[:500])
        assert seen.get("Remote-User") == ["anna"] and seen.get("Remote-Groups") == ["editors"], (mode, seen)
        assert seen.get("Remote-Name") == ["Anna Example"], (mode, seen.get("Remote-Name"))
        # Anna has no address: TinySesam's answer carries none, the browser's goes, and no placeholder text comes (T-58).
        assert "Remote-Email" not in seen, (mode, seen.get("Remote-Email"))
        assert seen.get("Cookie") == ["other=1"], (mode, seen.get("Cookie"))
        assert not {"Authorization", "X-Api-Key"} & set(seen), (mode, seen)
        assert h.get("Strict-Transport-Security") == (hsts if domain else None), mode
        ok(
            f"{mode}: with a session the application sees TinySesam's Remote-* — not the client's forgery, no "
            "placeholder for the missing address, no TinySesam cookie, no Authorization/X-Api-Key"
        )

        st, h, body = app.get("/.well-known/oauth-protected-resource/mcp")
        assert st == 200 and json.loads(body)["resource"] == resource, (mode, st, body[:300])
        st, h, _ = app.get("/mcp", {"Authorization": "Bearer not-a-token"})
        challenge = h.get("WWW-Authenticate") or ""
        assert st == 401 and challenge.startswith("Bearer") and "resource_metadata=" in challenge, (mode, st, dict(h))
        ok(
            f"{mode}: OAuth (T-36) — the resource metadata of {resource} come from the gateway, a Bearer request gets "
            "the 401 with its challenge instead of a redirect"
        )

        # The operator's own check, against the stack: deploy/forward-auth/acceptance.sh, from outside — with ECHO=1
        # (T-166): the quickstart's whoami reflects what it receives, so the script also proves that a forged
        # Remote-Kind, Remote-Permissions or Remote-Tenant never reaches the application through the real template.
        env = {
            **os.environ,
            "APP": f"https://{app_addr}",
            "SESSION": session,
            "ECHO": "1",
            "CURL_EXTRA": f"--cacert {root} --connect-to {app_host}:{app_port}:127.0.0.1:{stack.ports[app_port]}",
        }
        a = run("bash", str(ACCEPTANCE), check=False, timeout=120, env=env)
        assert a.returncode == 0 and "passed" in a.stdout and "FAIL" not in a.stdout, a.stdout + a.stderr
        lines = [z for z in a.stdout.splitlines() if z.startswith("  ok")]
        assert any("HSTS" in z for z in lines) == domain, (mode, a.stdout)
        assert any("Remote-Kind" in z for z in lines), ("ECHO=1: the forgery checks did not run", a.stdout)
        ok(
            f"{mode}: acceptance.sh against the stack with ECHO=1 — {len(lines)} checks passed, the forged "
            "Remote-* headers included"
        )
    except BaseException:
        print(stack.logs(), file=sys.stderr)
        raise
    finally:
        stack.down()
    left = run("docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={stack.project}").stdout.split()
    assert not left, f"containers of {stack.project} left behind: {left}"


# ---------------------------------------------------------------- with tenants (T-194)
TENANTS = ROOT / "deploy/quickstart/docker-compose.tenants.yml"
TENANT_HOSTS = {
    "acme": ("acme.example.com", "app.acme.example.com"),
    "beta": ("beta.example.com", "app.beta.example.com"),
}
HOSTER = "hoster.example.com"
ACME_SECRET = "acme-client-secret-placeholder"
BETA_PASSWORD = "a long password of beta 4711"
# acme's own provider: the suites' test provider (tests/_test_idp.py) in a container of the gateway image, on the compose
# network as http://idp:9000 — the gateway fetches discovery, token and key set from there, the test plays the browser.
IDP_SCRIPT = (
    "import os, sys; sys.path.insert(0, '/idp'); import uvicorn; from _test_idp import TestIdP; "
    "idp = TestIdP({'kim': {'email': 'kim@acme.example', 'email_verified': True, 'groups': ['acme-staff']}}, "
    "client_id='acme-client', client_secret=os.environ['ACME_CLIENT_SECRET'], issuer='http://idp:9000'); "
    "uvicorn.run(idp.app(), host='0.0.0.0', port=9000, log_level='warning')"
)

# An automation key of a service account of the tenant hoster — what an operator makes once (README "Tenants").
HOSTER_KEY_SCRIPT = """
from tinysesam import Tenants
from tinysesam.gateway import config_from_env
t = Tenants(config_from_env())
with t.open("hoster") as h:
    print(h.create_api_key(h.create_service("quickstart-hoster"), name="quickstart")["key"])
t.close()
"""
# beta's account (its administrator would create it; here the test does), and afterwards: which tenant holds whom.
BETA_ACCOUNT_SCRIPT = (
    """
from tinysesam import Tenants
from tinysesam.gateway import config_from_env
t = Tenants(config_from_env())
with t.open("beta") as b:
    b.create_user("bob", password=%r, display_name="Bob Beta")
t.close()
"""
    % BETA_PASSWORD
)
WHO_SCRIPT = """
import json
from tinysesam import Tenants
from tinysesam.gateway import config_from_env
t = Tenants(config_from_env())
seen = {}
for tid in ("main", "acme", "beta"):
    with t.open(tid) as a:
        seen[tid] = sorted(n for n in ("kim", "bob") if a.find_user(n) is not None)
t.close()
print(json.dumps(seen))
"""


class Browser:
    """A cookie jar per host over `Client`: what a browser keeps, without JavaScript. Every request names its host."""

    def __init__(self, root, ports):
        self.root, self.ports, self.jar = root, ports, {}

    def call(self, method, url, body=None, head=None, cookies=True):
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        head = dict(head or {})
        if cookies and self.jar.get(host):
            head["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.jar[host].items())
        st, h, text = Client(self.root, host, self.ports[443], host).request(method, path, head, body)
        for raw in h.get_all("Set-Cookie") or []:
            name, _, rest = raw.partition("=")
            value = rest.split(";", 1)[0]
            if value:
                self.jar.setdefault(host, {})[name.strip()] = value
            else:
                self.jar.get(host, {}).pop(name.strip(), None)
        return st, h, text

    def follow(self, url, head=None, limit=10):
        """GET with the redirects a browser follows (https only, at most `limit`): (status, headers, body, hops)."""
        hops = []
        for _ in range(limit):
            st, h, text = self.call("GET", url, head=head)
            location = h.get("Location") or ""
            if st not in (301, 302, 303, 307, 308) or not location:
                return st, h, text, hops
            url = urllib.parse.urljoin(url, location)
            assert url.startswith("https://"), url
            hops.append(url)
            head = None  # only the first request carries the caller's headers
        raise AssertionError(f"more than {limit} redirects: {hops}")

    def cookie(self, host, prefix):
        return next((f"{k}={v}" for k, v in self.jar.get(host, {}).items() if k.endswith(prefix)), "")


def accept_tenants():
    """Two tenant hosts behind Caddy over TLS (`internal`), two identity providers: acme signs in only through its own
    OIDC provider, beta only with a password. The tenant of the host, Remote-Tenant at the application, another
    tenant's session and gate token refused at the proxy, acceptance.sh per tenant host."""
    idp_service = (
        "  idp:\n"
        f'    image: {IMAGES[0]}\n    labels: ["{LABEL}"]\n'
        '    entrypoint: ["python", "-c", %s]\n'
        % json.dumps(IDP_SCRIPT)
        # The client secret comes from the compose call's environment, never written into the file.
        + "    environment:\n      ACME_CLIENT_SECRET: ${TS_TEST_ACME_CLIENT_SECRET:?}\n"
        "    healthcheck:\n      disable: true\n"
        '    read_only: true\n    cap_drop: [ALL]\n    security_opt: ["no-new-privileges:true"]\n'
        f"    volumes:\n      - {ROOT / 'tests/_test_idp.py'}:/idp/_test_idp.py:ro\n"
        f"      - {ROOT / 'tests/_browser_stack.py'}:/idp/_browser_stack.py:ro\n"
        '    ports: ["127.0.0.1::9000"]\n    networks: [quickstart]\n'
    )
    stack = Stack(
        "tenants",
        {
            "TS_TLS": "internal",
            "TS_AUTH_HOST": "auth.example.com",
            "TS_APP_HOST": "app.example.com",
            "TS_OIDC_ISSUER": "https://id.example.com",
            "TS_OIDC_CLIENT_ID": "quickstart",
            "TS_OIDC_CLIENT_SECRET": "placeholder-only",
            "TS_TEST_ACME_CLIENT_SECRET": ACME_SECRET,
        },
        variant=TENANTS,
        extra=idp_service,
    )
    try:
        stack.up()
        idp_port = int(stack.compose("port", "idp", "9000").stdout.strip().rsplit(":", 1)[1])
        last = TENANT_HOSTS["beta"][1]
        cert = f"/data/caddy/certificates/local/{last}/{last}.crt"
        for _ in range(60):
            if stack.compose("exec", "-T", "caddy", "test", "-s", cert, check=False).returncode == 0:
                break
            time.sleep(1)
        root = os.path.join(_tmp, "root-tenants.crt")
        with open(root, "w", encoding="utf-8") as f:
            f.write(stack.compose("exec", "-T", "caddy", "cat", "/data/caddy/pki/authorities/local/root.crt").stdout)

        def script(text):
            out = stack.compose("exec", "-T", "tinysesam", "python", "-c", text).stdout.strip().splitlines()
            return out[-1] if out else ""

        # The hoster creates both tenants through the hoster API on its host, over TLS.
        key = script(HOSTER_KEY_SCRIPT)
        assert key.startswith("tsk_"), key
        hoster = Browser(root, stack.ports)
        api = f"https://{HOSTER}/auth/hoster/api/tenants"
        calls = [
            ("POST", api, {"id": "acme", "hosts": list(TENANT_HOSTS["acme"])}),
            ("POST", api, {"id": "beta", "hosts": list(TENANT_HOSTS["beta"])}),
            ("PUT", api + "/acme/sign_in_methods", {"sign_in_methods": ["oidc"]}),
            (
                "PUT",
                api + "/acme/sign_in",
                {
                    "methods": ["oidc"],
                    "oidc": {
                        "name": "ACME login",
                        "issuer": "http://idp:9000",
                        "client_id": "acme-client",
                        "client_secret": ACME_SECRET,
                        "group_claim": "groups",
                        "scopes": "openid profile email groups",
                        "group_role_map": {"acme-staff": "staff"},
                    },
                },
            ),
            # beta: allow the password beside the configured OIDC, choose it, then allow only it — an allowance
            # that left no method on would be refused (the sign-in page would have no field).
            ("PUT", api + "/beta/sign_in_methods", {"sign_in_methods": ["password", "oidc"]}),
            ("PUT", api + "/beta/sign_in", {"methods": ["password"]}),
            ("PUT", api + "/beta/sign_in_methods", {"sign_in_methods": ["password"]}),
        ]
        for method, url, body in calls:
            st, _, text = hoster.call(method, url, body, {"X-API-Key": key})
            assert st == 200, (method, url, st, text[:300])
        script(BETA_ACCOUNT_SCRIPT)
        ok(
            "tenants: the hoster API on its own host creates acme (its own OIDC provider) and beta (passwords) with an "
            "application host each"
        )

        # The tenant of the host: each sign-in page shows its tenant's method, and the sign-in lands in its tenant.
        b = Browser(root, stack.ports)
        acme, beta = TENANT_HOSTS["acme"][0], TENANT_HOSTS["beta"][0]
        _, _, page_a = b.call("GET", f"https://{acme}/auth/login")
        _, _, page_b = b.call("GET", f"https://{beta}/auth/login")
        assert "ACME login" in page_a and "/auth/oidc/start" in page_a and "name=password" not in page_a, page_a[:400]
        assert "name=password" in page_b and "/auth/oidc/start" not in page_b, page_b[:400]
        st, h, _ = b.call("GET", f"https://{acme}/auth/oidc/start")
        to_idp = h.get("Location") or ""
        assert st in (302, 303) and to_idp.startswith("http://idp:9000/authorize?"), (st, to_idp)
        idp_path = to_idp[len("http://idp:9000") :]
        conn = http.client.HTTPConnection("127.0.0.1", idp_port, timeout=15)
        conn.request("GET", idp_path, headers={"Host": "idp:9000"})
        pick = conn.getresponse().read().decode()
        tx = re.search(r"name=tx value='([^']+)'", pick).group(1)
        conn.request(
            "POST",
            "/authorize",
            body=urllib.parse.urlencode({"tx": tx, "user": "kim"}),
            headers={"Host": "idp:9000", "Content-Type": "application/x-www-form-urlencoded"},
        )
        back = conn.getresponse()
        back.read()
        conn.close()
        callback = back.getheader("Location") or ""
        assert back.status == 303 and callback.startswith(f"https://{acme}/auth/oidc/callback?"), callback
        st, h, text = b.call("GET", callback)
        assert st in (302, 303), (st, text[:400])
        acme_session = b.cookie(acme, "tinysesam_session")
        assert acme_session, b.jar
        csrf = re.search(r"name=_csrf value='([^']+)'", page_b).group(1)
        st, h, text = b.call(
            "POST",
            f"https://{beta}/auth/login",
            urllib.parse.urlencode({"username": "bob", "password": BETA_PASSWORD, "_csrf": csrf}),
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert st in (302, 303), (st, text[:400])
        beta_session = b.cookie(beta, "tinysesam_session")
        assert beta_session and beta_session != acme_session, b.jar
        assert json.loads(script(WHO_SCRIPT)) == {"main": [], "acme": ["kim"], "beta": ["bob"]}
        ok(
            "tenants: acme's page offers only its provider, beta's only the password; kim signs in through acme's own "
            "provider (a container on the compose network), bob with beta's password — each account in its tenant only"
        )

        # The application of each tenant, as a browser reaches it: without a connection to the tenant's session the
        # host sends to its /.tinysesam/start, the one-time code comes from the tenant's sign-in host (where the
        # session is) and the connection cookie lands on the application host (T-26). Then the application sees its
        # tenant in Remote-Tenant, and a gate token of that tenant follows.
        links, gates = {}, {}
        for tid, user in (("acme", "kim"), ("beta", "bob")):
            sign_in, app = TENANT_HOSTS[tid]
            st, h, _ = Browser(root, stack.ports).call("GET", f"https://{app}/start")
            assert st == 302 and (h.get("Location") or "").startswith(f"https://{app}/.tinysesam/start"), (
                tid,
                st,
                h.get("Location"),
            )
            st, h, body, hops = b.follow(f"https://{app}/x", head={"Remote-Tenant": "forged"})
            seen = whoami_headers(body)
            assert st == 200 and seen.get("Remote-User") == [user] and seen.get("Remote-Tenant") == [tid], (
                tid,
                st,
                hops,
                seen,
            )
            assert any(u.startswith(f"https://{sign_in}/") for u in hops), (tid, hops)
            links[tid], gates[tid] = b.cookie(app, "tinysesam_link"), b.cookie(app, "tinysesam_gate")
            assert links[tid] and gates[tid].startswith("__Host-tinysesam_gate="), (tid, b.jar.get(app))
            st, h, body = b.call("GET", f"https://{app}/y", head={"Cookie": gates[tid]}, cookies=False)
            assert st == 200 and whoami_headers(body).get("Remote-Tenant") == [tid], (tid, st, body[:300])
        ok(
            "tenants: each application host leads through its /.tinysesam/start to its tenant's sign-in host and back "
            "with a connection (T-26); the application sees Remote-User and Remote-Tenant of its tenant (a forged one "
            "goes), and the gate token issued there opens it alone, its tenant signed in the claim"
        )

        # Another tenant's credentials at the proxy: refused, the application never sees them.
        for tid, other in (("acme", "beta"), ("beta", "acme")):
            app = TENANT_HOSTS[tid][1]
            for what, cookie in (
                ("session", acme_session if other == "acme" else beta_session),
                ("connection", links[other]),
                ("gate token", gates[other]),
            ):
                st, h, body = b.call("GET", f"https://{app}/z", head={"Cookie": cookie}, cookies=False)
                assert st == 302 and (h.get("Location") or "").startswith(f"https://{app}/.tinysesam/start"), (
                    f"{other}'s {what} at {app}",
                    st,
                    h.get("Location"),
                    body[:300],
                )
        ok(
            "tenants: at each application host the other tenant's session, connection and gate token are refused at "
            "the proxy — back to the host's own sign-in way, the application not reached"
        )

        # The operator's own check per tenant host (ECHO=1: forged Remote-Tenant/-Kind/-Permissions never arrive).
        for tid in ("acme", "beta"):
            app = TENANT_HOSTS[tid][1]
            # SESSION: what the browser holds on the application host — its connection cookie.
            env = {
                **os.environ,
                "APP": f"https://{app}",
                "SESSION": links[tid],
                "ECHO": "1",
                "CURL_EXTRA": f"--cacert {root} --connect-to {app}:443:127.0.0.1:{stack.ports[443]}",
            }
            a = run("bash", str(ACCEPTANCE), check=False, timeout=120, env=env)
            assert a.returncode == 0 and "passed" in a.stdout and "FAIL" not in a.stdout, a.stdout + a.stderr
            lines = [z for z in a.stdout.splitlines() if z.startswith("  ok")]
            assert any("Remote-Tenant" in z for z in lines) and any("gate token" in z for z in lines), a.stdout
            ok(
                f"tenants: acceptance.sh against {app} — {len(lines)} checks passed, gate token and forged Remote-Tenant "
                "included"
            )
    except BaseException:
        print(stack.logs(), file=sys.stderr)
        raise
    finally:
        stack.down()
    left = run("docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={stack.project}").stdout.split()
    assert not left, f"containers of {stack.project} left behind: {left}"


accept("ip", "192.0.2.10", "192.0.2.10", 8443)
accept("internal", "auth.example.com", "app.example.com", 443)
accept_tenants()
print("Quickstart stack OK")
