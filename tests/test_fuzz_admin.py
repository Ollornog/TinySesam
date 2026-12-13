"""T-215, T-223: fuzzing of the two administration JSON APIs — the hoster API and the admin panel's API — and of the
account page's JSON routes.

The follow-up of T-121 (harness and run modes: `tests/_fuzz.py`): every target reads its bodies through
`security.json_body`, and a property holds it to "never a 5xx, an accepted change stays inside its rules, a refusal
writes nothing". Each target sends generated requests through Starlette's TestClient, checks the answer and then the
whole stored state.

14. `hoster_api` — `/auth/hoster/api/*` with the hoster key: create a tenant, rename it, its state, host names,
    quotas, sign-in methods and sign-in, delete it, the events — any JSON, any tenant ID in the path. Every answer is
    JSON (a tenant object, or `{"error"}` with a known code); after it every tenant's host is a host name of its own
    (each host belongs to one tenant), `main` and `hoster` keep the host from the configuration as their primary one
    and stay active, every name, quota and sign-in method is one the rules allow.
15. `panel_api` — `<admin>/api/*` with a session and the CSRF token, as the owner, as an administrator who is no owner
    and as a delegated admin (role `area-docs`, scope `docs-reader`/`docs-editor`, area `docs`): create accounts, set
    roles and the admin flag, lock, rename, a password, API keys, the role catalog (T-215) — and the hardening values,
    invitations, sign-in links, the permission matrix, resource secrets, the setup window, the owner role, deleting an
    account and pairing a service (T-223). Every answer is JSON; after any request every role is a valid role name,
    every display name text without control characters, no service account is an administrator, an active
    administrator and an owner remain, an owner is never deleted, locked or demoted and changed only by an owner, every
    stored hardening value lies inside its bounds and only an owner changes them, every resource secret has a kind and a
    name, every new one-time token carries valid roles (a pairing code only roles and resources its account holds);
    after a request by the delegate nothing outside its scope changed, every account it touched holds only roles of
    the scope, nobody new is an administrator, its invitations and links stay inside the scope and its permission
    changes inside its area; a refused request changed nothing.
16. `account_api` — the account page's JSON routes as the signed-in `anna`: password (change and first), user name,
    address, ending one or all sessions, API keys, app passwords, PIN, pairing a service and the pairing consent.
    Nothing of another account changes; anna's admin flag, lock and roles stay; her name is text without control
    characters; her keys and pairing codes carry only her roles, her app passwords only hosts that take them, all with
    an expiry; a refused request changed nothing of her account.

Each target carries a self-probe with an error planted in the product (put back after every input): a host check
that takes any text, a delegate check that lets the whole body through, a hardening check without bounds, and a user
name check that lets control characters through.
"""

import json
import logging
import os
import sqlite3
import sys
import tempfile
import time
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from voraussetzung import braucht_modul  # noqa: E402

braucht_modul("hypothesis", extra="test")

import _fuzz  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from tinysesam import Tenants, TinySesam, TinySesamConfig, security  # noqa: E402
from tinysesam import _hoster_api, _hoster_store, _manager_account  # noqa: E402
from tinysesam import admin as _admin  # noqa: E402
from tinysesam.store import role_invalid  # noqa: E402

PW = "a long probe password 4711"
CSRF = "csrfProbeToken0123456789abcdefgh"
# Every refused example writes a security-log line; thousands of them say nothing here.
logging.getLogger("tinysesam").setLevel(logging.CRITICAL)


def common(r, what):
    assert r.status_code < 500, f"{what}: {r.status_code} {r.text[:300]}"
    if "application/json" in r.headers.get("content-type", ""):
        return json.loads(r.text)
    return None


def encoded(body) -> bytes:
    """As in test_fuzz_http: a generated text as raw bytes, anything else as JSON with `\\u` escapes."""
    if isinstance(body, str):
        return body.encode("utf-8", "surrogatepass")
    return json.dumps(body, ensure_ascii=True).encode("ascii")


def segment(value: str) -> str:
    return quote(value.encode("utf-8", "surrogatepass"), safe="")


def no_controls(text: str) -> bool:
    return not any(c < " " or c == "\x7f" for c in text)


# ---------- 14. the hoster API ----------

D = tempfile.mkdtemp()
tenants = Tenants(
    TinySesamConfig(
        db_path=os.path.join(D, "main.db"),
        base_url="https://auth.example.com",
        cookie_secure=False,
        lang="en",
        passkey_enabled=False,
        apikey_enabled=True,
        tenants={"hoster_db": os.path.join(D, "hoster.db"), "hoster_host": "hoster.example.com"},
    )
)


def factory(a):
    app = FastAPI()
    app.include_router(a.router())
    return app


HOSTER_ASGI = tenants.app(factory)
with tenants.open("hoster") as _h:
    HOSTER_KEY = _h.create_api_key(_h.create_service("hoster-api"), name="api")["key"]
ACME = {"hosts": ["acme.example.com", "app.acme.example.com"], "name": "Acme"}
tenants.create_tenant("acme", ACME["hosts"], name=ACME["name"])
FIXED = {"main": "auth.example.com", "hoster": "hoster.example.com"}
CODES = {
    "unauthenticated",
    "not_hoster",
    "not_found",
    "invalid",
    "taken",
    "reserved",
    "not_archived",
    "confirm",
    "in_use",
    "not_allowed",
    "too_many",
}
TENANT_FIELDS = {"id", "name", "state", "hosts", "quotas", "sign_in_methods", "created_at", "changed_at"}
# The limiter has a suite of its own (test_hoster.py): here every example starts from a clean budget.
_hoster_api.PER_ADDRESS_MINUTE = _hoster_api.PER_KEY_MINUTE = 1_000_000

HOST_POOL = [
    "acme.example.com",
    "app.acme.example.com",
    "auth.example.com",
    "hoster.example.com",
    "new.example.com",
    "b.example.org",
    "NEW.example.com.",
    "localhost",
    "127.0.0.1",
    "a..b.example.com",
    "x.example.com:8443",
    "https://x.example.com",
    "*.example.com",
    "a_b.example.com",
    "-a.example.com",
    "xn--bcher-kva.example",
    "x.example.com/path",
    "x.example.com@evil.example",
    "x.example.com\\evil.example",
]
HOSTS = st.lists(st.sampled_from(HOST_POOL) | _fuzz.text(16), min_size=1, max_size=4)
# Mostly the tenant that exists (an answer about a missing one proves little), then the reserved ones and near misses.
TENANT_IDS = st.sampled_from(["acme"] * 6 + ["main", "hoster", "nope", "Acme", "acme ", "a" * 33, ""]) | _fuzz.text(8)
METHODS = st.lists(st.sampled_from(list(_hoster_store.SIGN_IN_METHODS) + ["sms", "Password", ""]), max_size=4)
CREATE_BASE = {"id": "fresh", "hosts": ["fresh.example.com"], "name": "Fresh", "quotas": {"max_accounts": 5}}
SETTERS = {
    "name": st.builds(
        lambda v: {"name": v},
        _fuzz.text(30) | st.just("Acme GmbH") | st.text(min_size=99, max_size=102) | _fuzz.marked(),
    ),
    "state": st.builds(
        lambda v: {"state": v}, st.sampled_from(["active", "locked", "archived", "gone", ""]) | _fuzz.json_values()
    ),
    "hosts": st.builds(lambda v: {"hosts": v}, HOSTS | _fuzz.json_values()),
    "quotas": st.builds(
        lambda v: {"quotas": v}, _fuzz.tweak_object({"max_accounts": 5}, keys=("max_users",)) | _fuzz.json_values()
    ),
    "sign_in_methods": st.builds(lambda v: {"sign_in_methods": v}, METHODS | _fuzz.json_values()),
    "sign_in": _fuzz.tweak_object({"methods": ["password", "totp"]}, keys=("oidc", "ldap")),
}
HOSTER_INPUTS = st.one_of(
    st.tuples(st.just("create"), st.just(""), _fuzz.tweak_object(CREATE_BASE, max_changes=2)),
    st.tuples(st.just("create"), st.just(""), st.builds(lambda h: {**CREATE_BASE, "hosts": h}, HOSTS)),
    st.tuples(st.sampled_from(sorted(SETTERS)), TENANT_IDS, st.just(None)).flatmap(
        lambda t: st.tuples(st.just(t[0]), st.just(t[1]), SETTERS[t[0]] | _fuzz.tweak_object({}, keys=(t[0],)))
    ),
    # The existing tenant with the setter's own strategy: most changes that can be accepted come from here.
    st.sampled_from(sorted(SETTERS)).flatmap(lambda op: st.tuples(st.just(op), st.just("acme"), SETTERS[op])),
    st.tuples(st.just("delete"), TENANT_IDS, _fuzz.text(8) | TENANT_IDS),
    st.tuples(st.just("events"), st.just(""), _fuzz.text(12)),
    st.tuples(st.sampled_from(["create"] + sorted(SETTERS)), TENANT_IDS, _fuzz.json_values() | _fuzz.text(30)),
)
_tseq = [0]


def hoster_reset():
    """Every example from the same tenants: acme as made above, every other customer tenant gone (a finding names its
    own input, not the state an earlier example left)."""
    for t in tenants.list_tenants():
        if t["id"] not in ("main", "hoster", "acme"):
            if t["state"] != "archived":
                tenants.set_tenant_state(t["id"], "archived")
            tenants.delete_tenant(t["id"], confirm=t["id"])
    if tenants.get_tenant("acme") is None:
        tenants.create_tenant("acme", ACME["hosts"], name=ACME["name"])
    tenants.set_tenant_state("acme", "active")
    tenants.set_tenant_hosts("acme", ACME["hosts"])
    tenants.rename_tenant("acme", ACME["name"])
    tenants.set_tenant_quotas("acme", {})
    tenants.set_tenant_sign_in("acme", None)
    tenants.set_tenant_sign_in_methods("acme", [])


def check_hoster(drawn):
    hoster_reset()
    op, tenant, body = drawn
    if op == "create" and isinstance(body, dict) and body.get("id") == "fresh":
        _tseq[0] += 1
        body = {
            **body,
            "id": f"t{_tseq[0]}",
            "hosts": [
                f"t{_tseq[0]}.example.com" if h == "fresh.example.com" else h
                for h in (body["hosts"] if isinstance(body.get("hosts"), list) else [])
            ]
            or body.get("hosts"),
        }
    hc = TestClient(HOSTER_ASGI, base_url="http://hoster.example.com", client=("127.0.0.1", 50000))
    headers = {"X-API-Key": HOSTER_KEY, "Content-Type": "application/json"}
    prefix = "/auth/hoster/api"
    if op == "create":
        r = hc.post(prefix + "/tenants", content=encoded(body), headers=headers)
    elif op == "delete":
        r = hc.delete(f"{prefix}/tenants/{segment(tenant)}?confirm={segment(str(body))}", headers=headers)
    elif op == "events":
        r = hc.get(f"{prefix}/events?after={segment(body)}&limit={segment(body[::-1])}", headers=headers)
    else:
        r = hc.put(f"{prefix}/tenants/{segment(tenant)}/{op}", content=encoded(body), headers=headers)
    out = common(r, f"hoster {op}")
    assert isinstance(out, dict), (op, r.status_code, r.text[:200])
    if r.status_code == 200:
        if op in ("create", "name", "state", "hosts", "quotas", "sign_in_methods"):
            assert set(out) == TENANT_FIELDS, (op, sorted(out))
    else:
        # The API's own refusals carry a known code; a path no route matches (an empty tenant ID) is the framework's.
        assert 400 <= r.status_code < 500 and (
            out.get("error") in CODES or r.status_code in (404, 405) and "detail" in out
        ), (op, r.status_code, out)
    # The stored state, whatever the answer said.
    seen = {}
    for t in tenants.list_tenants():
        assert t["hosts"], t
        for h in t["hosts"]:
            assert _hoster_store.host_form(h) == h, f"tenant {t['id']} holds {h!r}, no host name — {drawn!r}"
            assert h not in seen, f"{h!r} belongs to {seen[h]} and {t['id']}"
            seen[h] = t["id"]
        if t["id"] in FIXED:
            assert t["hosts"][0] == FIXED[t["id"]] and t["state"] == "active", t
        assert _hoster_store.checked_name(t["name"]) == t["name"].strip() and len(t["name"]) <= _hoster_store.NAME_MAX
        assert _hoster_store.checked_quotas(t["quotas"]) == t["quotas"], t
        assert set(t["sign_in_methods"]) <= set(_hoster_store.SIGN_IN_METHODS), t
        assert t["state"] in ("active", "locked", "archived"), t


def lenient_hosts(hosts):
    """The planted error: a host check that takes any run of host-name characters (lower-cased) as a host name — a
    trailing dot, an empty label or a leading hyphen get through. Only host-name characters on purpose: a scheme or a
    path let through would crash the tenant's build (`base_url`) instead of breaking the stored-form rule, and a
    self-probe must fail on a broken rule, not on a crash (`_fuzz.must_fail`); Hypothesis 6.17x finds both in the same
    short run."""
    if not isinstance(hosts, list) or not hosts or not all(isinstance(h, str) and h.strip() for h in hosts):
        raise _hoster_store.Refused("invalid", "host names")
    if not all(set(h.strip()) <= _HOST_CHARACTERS for h in hosts):
        raise _hoster_store.Refused("invalid", "host names")
    return [h.strip().lower() for h in hosts]


_HOST_CHARACTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")


# ---------- 15. the admin panel's API ----------

APPS = {
    "docs": {"name": "Documents", "permissions": [{"name": "docs.read"}, {"name": "docs.delete", "danger": True}]},
    "wiki": {"name": "Wiki", "permissions": [{"name": "wiki.edit"}]},
}
RESOURCE = "https://app.example.com/mcp"
panel = TinySesam(
    TinySesamConfig(
        db_path=os.path.join(tempfile.mkdtemp(), "panel.db"),
        base_url="https://auth.example.com",
        lang="en",
        cookie_secure=False,
        passkey_enabled=False,
        apikey_enabled=True,
        admin_require_mfa=False,
        magiclink_enabled=True,
        resource_locks_enabled=True,
        forward_auth_enabled=True,
        oauth_enabled=True,
        oauth_resources=[RESOURCE],
        oauth_service_clients=True,
        apps=APPS,
        available_roles=["docs-reader", "docs-editor", "wiki-editor", "staff", "area-docs"],
        admin_delegates={"area-docs": {"roles": ["docs-reader", "docs-editor"], "apps": ["docs"]}},
    )
)
panel.set_security("password_min_length_single_factor", 8)
panel_app = FastAPI()
panel_app.include_router(panel.router())
SCOPE = {"docs-reader", "docs-editor"}
ADA = int(panel.create_user("ada", password=PW, is_admin=True))
OLE = int(panel.create_user("ole", password=PW, is_admin=True))
DAN = int(panel.create_user("dan", password=PW, roles=["area-docs"]))
RITA = int(panel.create_user("rita", password=PW, roles=["docs-reader"]))
SAM = int(panel.create_user("sam", password=PW, roles=["staff"]))
BOT = int(panel.create_service("bot", roles=["docs-reader"]))
panel.set_owner(ADA, True)
ACTORS = {"owner": ADA, "admin": OLE, "delegate": DAN}
# Every example starts from this database: a copy in memory, written back before each input (an example that deleted
# an account or changed a setting must not leave it to the next one).
PRISTINE = sqlite3.connect(":memory:")
panel.store.db.backup(PRISTINE)
TARGETS = st.sampled_from([ADA, OLE, DAN, RITA, SAM, BOT, 999999, 0, -1])
ROLE_LISTS = st.lists(
    st.sampled_from(
        ["docs-reader", "docs-editor", "wiki-editor", "staff", "area-docs", "admin", "docs-reader ", "a,b", ""]
    )
    | _fuzz.text(12),
    max_size=4,
)
USER_BASE = {
    "username": "newbie",
    "display_name": "New Person",
    "email": "newbie@example.com",
    "roles": ["docs-reader"],
}
HARDENING = sorted(security.SECURITY_DEFAULTS)
# A threshold just inside and just outside its bounds, or no number at all.
SECURITY_OPS = st.tuples(
    st.just("security"),
    st.just(0),
    st.sampled_from(HARDENING).flatmap(
        lambda k: st.builds(
            lambda v: {k: v},
            st.sampled_from(
                [
                    security.SECURITY_LIMITS[k][0] - 1,
                    security.SECURITY_LIMITS[k][0],
                    security.SECURITY_LIMITS[k][1],
                    security.SECURITY_LIMITS[k][1] + 1,
                ]
            )
            | st.integers(-10, 10**7)
            | st.booleans()
            | st.floats(allow_nan=True)
            | st.sampled_from(["5", "", None, [], {}]),
        )
    ),
)
PANEL_OPS = st.one_of(
    st.tuples(
        st.just("create"),
        st.just(0),
        _fuzz.tweak_object(USER_BASE, keys=("is_admin", "is_service", "password"), max_changes=2),
    ),
    st.tuples(st.just("create"), st.just(0), st.builds(lambda r: {**USER_BASE, "roles": r}, ROLE_LISTS)),
    st.tuples(st.just("roles"), TARGETS, _fuzz.tweak_object({"roles": ["docs-reader"]}, keys=("is_admin",))),
    st.tuples(
        st.just("roles"),
        TARGETS,
        st.builds(
            lambda r, a: {"roles": r, **a}, ROLE_LISTS, st.sampled_from([{}, {"is_admin": True}, {"is_admin": False}])
        ),
    ),
    st.tuples(st.just("disable"), TARGETS, _fuzz.tweak_object({"disabled": True})),
    st.tuples(st.just("username"), TARGETS, st.builds(lambda v: {"username": v}, _fuzz.text(20) | st.just("rita2"))),
    st.tuples(st.just("keys"), TARGETS, _fuzz.tweak_object({"name": "ci"}, keys=("expires_days", "roles"))),
    st.tuples(st.just("password"), TARGETS, _fuzz.tweak_object({"password": "another long probe password 0815"})),
    st.tuples(
        st.sampled_from(["role", "role_delete"]),
        st.just(0),
        st.builds(lambda v: {"name": v}, st.sampled_from(["extra-role", "staff", "Admin", "a b"]) | _fuzz.text(12)),
    ),
    # T-223: the routes T-215 did not reach.
    st.tuples(
        st.just("security"),
        st.just(0),
        st.sampled_from(HARDENING).flatmap(
            lambda k: _fuzz.tweak_object({k: security.SECURITY_DEFAULTS[k]}, keys=tuple(HARDENING[:4]))
        ),
    ),
    SECURITY_OPS,
    st.tuples(
        st.just("invite"),
        st.just(0),
        _fuzz.tweak_object({"email": "", "roles": ["docs-reader"], "ttl_min": 60}, keys=("is_admin", "app")),
    ),
    st.tuples(
        st.just("invite"),
        st.just(0),
        st.builds(
            lambda r, a: {"roles": r, **a}, ROLE_LISTS, st.sampled_from([{}, {"is_admin": True}, {"ttl_min": 0}])
        ),
    ),
    st.tuples(st.just("signin_link"), TARGETS, _fuzz.tweak_object({"ttl_min": 30}, keys=("next",))),
    st.tuples(
        st.just("perm_assign"),
        st.just(0),
        st.builds(
            lambda a, p, r, g: {"app": a, "permission": p, "role": r, "granted": g},
            st.sampled_from(["docs", "wiki", "nope"]),
            st.sampled_from(["docs.read", "docs.delete", "wiki.edit", "x"]),
            st.sampled_from(["docs-reader", "docs-editor", "staff", "wiki-editor", "admin", "area-docs"]),
            st.booleans(),
        ),
    ),
    st.tuples(
        st.just("perm_assign"),
        st.just(0),
        _fuzz.tweak_object({"app": "docs", "permission": "docs.read", "role": "docs-reader", "granted": True}),
    ),
    st.tuples(st.just("perm_delete"), st.just(0), _fuzz.tweak_object({"app": "docs", "permission": "docs.read"})),
    st.tuples(
        st.just("resource"),
        st.just(0),
        _fuzz.tweak_object({"name": "vault", "secret": "4711", "kind": "pin", "label": "Vault"}),
    ),
    st.tuples(st.just("resource_delete"), st.sampled_from(["vault", "nope"]) | _fuzz.text(12), st.just({})),
    st.tuples(st.just("mfa"), TARGETS, _fuzz.tweak_object({"minutes": 60})),
    st.tuples(st.just("mfa_delete"), TARGETS, st.just({})),
    st.tuples(st.just("owner"), TARGETS, _fuzz.tweak_object({"owner": True})),
    st.tuples(st.just("delete"), TARGETS, st.just({})),
    st.tuples(
        st.just("pairing"),
        TARGETS,
        _fuzz.tweak_object({"name": "backup", "resources": [RESOURCE], "roles": ["docs-reader"]}),
    ),
    st.tuples(
        st.sampled_from(
            [
                "create",
                "roles",
                "disable",
                "keys",
                "role",
                "security",
                "invite",
                "signin_link",
                "perm_assign",
                "resource",
                "mfa",
                "owner",
                "pairing",
            ]
        ),
        TARGETS,
        _fuzz.json_values() | _fuzz.text(30),
    ),
)
# The owner twice: half the new routes (owner, hardening) are an owner's alone.
PANEL_INPUTS = st.tuples(st.sampled_from(["owner", "owner", "admin", "delegate"]), PANEL_OPS)
PATHS = {
    "create": "/api/users",
    "roles": "/api/users/{uid}/roles",
    "disable": "/api/users/{uid}/disable",
    "username": "/api/users/{uid}/username",
    "keys": "/api/users/{uid}/keys",
    "password": "/api/users/{uid}/password",
    "role": "/api/roles",
    "role_delete": "/api/roles/delete",
    "security": "/api/security",
    "invite": "/api/invite",
    "signin_link": "/api/users/{uid}/signin-link",
    "perm_assign": "/api/permissions/assign",
    "perm_delete": "/api/permissions/delete",
    "resource": "/api/resources",
    "resource_delete": "/api/resources/{uid}/delete",
    "mfa": "/api/users/{uid}/mfa-enrollment",
    "mfa_delete": "/api/users/{uid}/mfa-enrollment/delete",
    "owner": "/api/users/{uid}/owner",
    "delete": "/api/users/{uid}/delete",
    "pairing": "/api/users/{uid}/service-pairing",
}
_pseq = [0]
SHORT = 300


def panel_reset():
    """Every example from the same state: the database as made above, a fresh rate limiter."""
    with panel.store._lock:
        PRISTINE.backup(panel.store.db)
    panel.rl = security.RateLimiter()


def snapshot() -> dict:
    """Each account's state, by id."""
    rows = {int(r["user_id"]): r["hash"] for r in panel.store._all("SELECT user_id, hash FROM password_cred")}
    return {
        int(u["id"]): (
            u["username"],
            int(u["is_admin"] or 0),
            int(u["disabled"] or 0),
            sorted(panel.user_roles(u)),
            int(u["is_service"] or 0),
            u["display_name"],
            int(u["is_owner"] or 0),
            u["email"],
            u["mfa_enroll_until"],
            rows.get(int(u["id"])),
        )
        for u in panel.store.list_users()
    }


def state() -> dict:
    """Everything else the panel's routes write: hardening settings, resource secrets, permission assignments, open
    one-time tokens (invitations, sign-in links, pairing codes)."""

    def rows(sql):
        return sorted(tuple(r) for r in panel.store._all(sql))

    return {
        # `clock_state` is bookkeeping of the store (rewritten by every write once a minute), not a setting an actor sets.
        "settings": {k: v for k, v in rows("SELECT key, value FROM setting") if k != panel.store.CLOCK_STATE},
        "resources": rows("SELECT name, kind, label, hash FROM resource_secret"),
        "grants": rows("SELECT role, app, name, active FROM role_permission"),
        "catalog": rows("SELECT app, name, orphaned_at FROM app_permission"),
        "tokens": rows("SELECT token_hash, purpose, user_id, payload FROM magic_token WHERE used_at IS NULL"),
    }


def in_scope(account) -> bool:
    """An account the delegate manages: neither an administrator nor a service, every role from its scope."""
    return account is not None and not account[1] and not account[4] and set(account[3]) <= SCOPE


def check_panel(drawn):
    panel_reset()
    actor, (op, uid, body) = drawn
    if op == "create" and isinstance(body, dict) and body.get("username") == "newbie":
        _pseq[0] += 1
        body = {**body, "username": f"newbie{_pseq[0]}"}
    who = ACTORS[actor]
    c = TestClient(panel_app, base_url="https://auth.example.com", follow_redirects=False)
    c.cookies.set(
        panel.session_cookie_name, panel.store.create_session(who, 86400, True, "password", factors=["password"])
    )
    c.cookies.set(panel.csrf_cookie_name, CSRF)
    # The saved clock state is written by any write at most once a minute. A 120 s fuzz run crosses that edge between
    # the session above and the request below now and then (nightly 2026-12-13: "admin changed the hardening" from a
    # refreshed `clock_state`); here every example does: the stored value is a minute old and the write due.
    with panel.store._lock:
        panel.store.db.execute(
            "UPDATE setting SET value = CAST(value AS INTEGER) - 60 WHERE key = ?", (panel.store.CLOCK_STATE,)
        )
        panel.store.db.commit()
    panel.store._clock_secured = None
    before, held = snapshot(), state()
    path = PATHS[op].format(uid=segment(uid) if isinstance(uid, str) else uid)
    r = c.post(
        "/auth/admin" + path, content=encoded(body), headers={"X-CSRF-Token": CSRF, "Content-Type": "application/json"}
    )
    out = common(r, f"panel {op} as {actor}")
    after, now = snapshot(), state()
    for account, (name, admin, _disabled, roles, service, display, *_rest) in after.items():
        assert all(not role_invalid(x) for x in roles), (account, roles, drawn)
        assert not (admin and service), f"a service account is an administrator — {drawn!r}"
        assert no_controls(name), (account, name)
        assert display is None or (isinstance(display, str) and no_controls(display)), (account, display, drawn)
    assert any(a[1] and not a[2] and not a[4] for a in after.values()), f"no active administrator — {drawn!r}"
    # The owner model: there is always an owner; an owner stays an active administrator and is never deleted.
    assert any(a[6] for a in after.values()), f"no owner left — {drawn!r}"
    for account, old in before.items():
        if old[6]:
            new = after.get(account)
            assert new is not None and new[1] and not new[2], f"an owner was deleted, locked or demoted — {drawn!r}"
            # Only an owner changes an owner account.
            assert actor == "owner" or new == old, f"{actor} changed the owner account — {drawn!r}"
    # Every stored hardening value is one the rules allow; only an owner changes them.
    for key, value in now["settings"].items():
        if key in security.SECURITY_DEFAULTS:
            # The bounds themselves, not `check_hardening`: the self-probe plants a lenient one there.
            low, high = security.SECURITY_LIMITS[key]
            assert low <= int(value) <= high, (key, value, drawn)
    if actor != "owner":
        assert now["settings"] == held["settings"], f"{actor} changed the hardening — {drawn!r}"
    for name, kind, label, digest in now["resources"]:
        assert isinstance(name, str) and name.strip() and no_controls(name) and kind in ("pin", "password"), (
            name,
            kind,
            drawn,
        )
        assert label is None or (isinstance(label, str) and no_controls(label)), (name, label, drawn)
        assert digest and isinstance(digest, str), (name, drawn)
    assert all(not role_invalid(role) for role, *_x in now["grants"]), (now["grants"], drawn)
    fresh = [t for t in now["tokens"] if t not in held["tokens"]]
    for _digest, purpose, owner, payload in fresh:
        data = json.loads(payload) if payload else {}
        roles = data.get("roles") or []
        assert isinstance(roles, list) and all(isinstance(x, str) and not role_invalid(x) for x in roles), (
            purpose,
            data,
            drawn,
        )
        target = before.get(owner) if owner is not None else None
        if purpose == "oauth_pairing":
            # An administrator's own service is allowed — its tokens never carry the flag (ADR-13).
            assert target is not None and not target[2], f"a pairing code for {target} — {drawn!r}"
            assert set(roles) <= set(target[3]), (roles, target, drawn)
            assert set(data.get("resources") or []) <= {RESOURCE}, (data, drawn)
        if actor == "delegate":
            assert purpose in ("invite", "login"), (purpose, drawn)
            assert not data.get("is_admin") and set(roles) <= SCOPE, f"the delegate invited past its scope — {drawn!r}"
            assert owner is None or in_scope(target), f"the delegate issued a link outside its scope — {drawn!r}"
    if actor == "delegate":
        for account in set(before) | set(after):
            old, new = before.get(account), after.get(account)
            if old == new:
                continue
            # Changed, new or deleted: only an account inside the scope, holding only roles of the scope, never an
            # administrator.
            assert old is None or set(old[3]) <= SCOPE, f"the delegate changed an account outside its scope — {drawn!r}"
            assert new is None or (set(new[3]) <= SCOPE and not new[1] and not new[4]), (new, drawn)
        for row in set(now["grants"]) ^ set(held["grants"]):
            assert row[0] in SCOPE and row[1] == "docs", f"the delegate assigned past its area — {row} {drawn!r}"
        assert (now["resources"], now["catalog"]) == (held["resources"], held["catalog"]), drawn
    if r.status_code >= 300:
        # A refusal writes nothing.
        assert after == before and now == held, f"refused with {r.status_code} but changed the state — {drawn!r}"
        assert out is None or isinstance(out, dict), r.text[:200]
        return
    assert out is not None, (op, r.status_code, r.text[:200])
    if op == "mfa":
        assert isinstance(out.get("until"), int) and out["until"] <= time.time() + _admin.MFA_WINDOW_MAX_MIN * 60 + 5


def scope_ignored(self, destination, me, roles):
    """The planted error: every account counts as inside the delegate's scope."""
    return destination is not None


def lenient_hardening(key, value):
    """The planted error: any integer is a valid hardening value."""
    if key not in security.SECURITY_DEFAULTS or isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(key)
    return value


# ---------- 16. the account page's JSON ----------

APP_HOST = "dav.example.com"
own = TinySesam(
    TinySesamConfig(
        db_path=os.path.join(tempfile.mkdtemp(), "own.db"),
        base_url="https://auth.example.com",
        lang="en",
        cookie_secure=False,
        passkey_enabled=False,
        apikey_enabled=True,
        pin_enabled=True,
        account_enabled=True,
        self_service_username_change=True,
        self_service_email_change=True,
        mfa_remember_days=30,
        forward_auth_enabled=True,
        forward_apps={APP_HOST: {"app_passwords": True}},
        oauth_enabled=True,
        oauth_resources=[RESOURCE],
        oauth_service_clients=True,
        oauth_pairing_consent_enabled=True,
        available_roles=["docs-reader", "staff", "wiki-editor"],
    )
)
# A mailer that keeps nothing: the address change sends its link (no mail leaves the suite).
own.set_mailer(lambda *args, **kwargs: None)
own.set_security("password_min_length_single_factor", 8)
own_app = FastAPI()
own_app.include_router(own.router())
ANNA = int(own.create_user("anna", password=PW, roles=["docs-reader", "staff"]))
BOB = int(own.create_user("bob", password=PW, roles=["wiki-editor"]))
for _uid in (ANNA, BOB):
    own.store.create_session(_uid, 86400, True, "password", ua="curl/8.0", factors=["password"])
    own.create_api_key(_uid, name="ci", expires_days=30)
    own.create_app_password(_uid, "Phone", expires_days=30)
OWN_PRISTINE = sqlite3.connect(":memory:")
own.store.db.backup(OWN_PRISTINE)
ANNA_ROLES = {"docs-reader", "staff"}


ID_QUERIES = {
    "api_key": "SELECT id FROM api_key WHERE user_id=?",
    "app_password": "SELECT id FROM app_password WHERE user_id=?",
}


def ids(table: str, uid: int) -> list:
    return [int(r["id"]) for r in own.store._all(ID_QUERIES[table], (uid,))]


def handles(uid: int) -> list:
    return [s["handle"] for s in own._own_session_rows(uid, None)]


OBJECT_IDS = st.sampled_from(
    ids("api_key", ANNA) + ids("api_key", BOB) + ids("app_password", ANNA) + ids("app_password", BOB) + [0, 999999]
)
SESSION_HANDLES = st.sampled_from(handles(ANNA) + handles(BOB) + ["", "x"]) | _fuzz.text(12)
KEY_BASE = {"name": "laptop", "expires_days": 30, "roles": ["docs-reader"], "kind": "automation"}
OWN_OPS = st.one_of(
    st.tuples(st.just("password"), st.just(0), _fuzz.tweak_object({"current": PW, "new": "another long password 42"})),
    st.tuples(st.just("password_set"), st.just(0), _fuzz.tweak_object({"new": "another long password 42"})),
    st.tuples(
        st.just("username"),
        st.just(0),
        st.builds(
            lambda v: {"username": v}, _fuzz.text(20) | st.sampled_from(["anna2", "bob", "Anna", "a@example.com"])
        ),
    ),
    st.tuples(st.just("email"), st.just(0), _fuzz.tweak_object({"email": "anna@example.com"})),
    st.tuples(st.just("session_end"), st.just(0), st.builds(lambda h: {"handle": h}, SESSION_HANDLES)),
    st.tuples(st.just("sessions_revoke"), st.just(0), _fuzz.tweak_object({"scope": "others"})),
    st.tuples(st.just("revoke_after_login"), st.just(0), st.just({})),
    st.tuples(st.just("apikey"), st.just(0), _fuzz.tweak_object(KEY_BASE)),
    st.tuples(st.just("apikey"), st.just(0), st.builds(lambda r: {**KEY_BASE, "roles": r}, ROLE_LISTS)),
    st.tuples(st.just("apikey_revoke"), OBJECT_IDS, st.just({})),
    st.tuples(
        st.just("app_password"),
        st.just(0),
        _fuzz.tweak_object({"name": "Tablet", "hosts": [APP_HOST], "expires_days": 30}),
    ),
    st.tuples(st.just("app_password_revoke"), OBJECT_IDS, st.just({})),
    st.tuples(st.just("pin"), st.just(0), _fuzz.tweak_object({"pin": "480715"})),
    st.tuples(
        st.just("pairing"),
        st.just(0),
        _fuzz.tweak_object({"name": "backup", "resources": [RESOURCE], "roles": ["docs-reader"]}),
    ),
    st.tuples(st.just("consent_pairing"), st.just(0), _fuzz.tweak_object({"resource": RESOURCE})),
    st.tuples(
        st.sampled_from(
            [
                "password",
                "username",
                "email",
                "session_end",
                "sessions_revoke",
                "apikey",
                "app_password",
                "pin",
                "pairing",
                "consent_pairing",
            ]
        ),
        st.just(0),
        _fuzz.json_values() | _fuzz.text(30),
    ),
)
OWN_PATHS = {
    "password": "/auth/password",
    "password_set": "/auth/password/set",
    "username": "/auth/account/username",
    "email": "/auth/account/email",
    "session_end": "/auth/sessions/end",
    "sessions_revoke": "/auth/sessions/revoke",
    "revoke_after_login": "/auth/sessions/revoke-after-login",
    "apikey": "/auth/apikeys",
    "apikey_revoke": "/auth/apikeys/{oid}/revoke",
    "app_password": "/auth/app-passwords",
    "app_password_revoke": "/auth/app-passwords/{oid}/revoke",
    "pin": "/auth/pin/set",
    "pairing": "/auth/oauth/services/pairing",
    "consent_pairing": "/auth/oauth/pairing",
}


def own_state(uid: int) -> dict:
    """One account as the account page's routes can change it."""

    def rows(sql):
        return sorted(tuple(r) for r in own.store._all(sql, (uid,)))

    u = own.store.get_user(uid)
    return {
        "user": None
        if u is None
        else (u["username"], u["email"], int(u["is_admin"] or 0), int(u["disabled"] or 0), sorted(own.user_roles(u))),
        "password": rows("SELECT hash FROM password_cred WHERE user_id=?"),
        "pin": rows("SELECT hash FROM pin_cred WHERE user_id=?"),
        "sessions": rows("SELECT token_hash, end_others FROM session WHERE user_id=?"),
        "keys": rows("SELECT id, roles, kind, expires_at, revoked FROM api_key WHERE user_id=?"),
        "app_passwords": rows("SELECT id, hosts, expires_at, revoked_at FROM app_password WHERE user_id=?"),
        "tokens": rows("SELECT token_hash, purpose, payload FROM magic_token WHERE user_id=? AND used_at IS NULL"),
    }


def check_own(drawn):
    with own.store._lock:
        OWN_PRISTINE.backup(own.store.db)
    own.rl = security.RateLimiter()
    op, oid, body = drawn
    c = TestClient(own_app, base_url="https://auth.example.com", follow_redirects=False)
    c.cookies.set(
        own.session_cookie_name, own.store.create_session(ANNA, 86400, True, "password", factors=["password"])
    )
    c.cookies.set(own.csrf_cookie_name, CSRF)
    mine, theirs = own_state(ANNA), own_state(BOB)
    r = c.post(
        OWN_PATHS[op].format(oid=oid),
        content=encoded(body),
        headers={"X-CSRF-Token": CSRF, "Content-Type": "application/json"},
    )
    out = common(r, f"account page {op}")
    after = own_state(ANNA)
    # Nothing of another account changes, whatever anna sends.
    assert own_state(BOB) == theirs, f"anna's request changed bob's account — {drawn!r}"
    name, _email, admin, disabled, roles = after["user"]
    assert not admin and not disabled and set(roles) == ANNA_ROLES, f"anna's rights changed — {drawn!r}"
    assert isinstance(name, str) and name.strip() == name and name and no_controls(name), (name, drawn)
    for _kid, scope, kind, expires, _revoked in after["keys"]:
        scope = json.loads(scope or "[]")
        assert set(scope) <= ANNA_ROLES and kind in ("automation", "human") and expires is not None, (
            scope,
            kind,
            drawn,
        )
    for _pid, hosts, expires, _revoked in after["app_passwords"]:
        assert set(json.loads(hosts)) <= {APP_HOST} and expires is not None, (hosts, drawn)
    for _digest, purpose, payload in after["tokens"]:
        data = json.loads(payload) if payload else {}
        if purpose == "oauth_pairing":
            assert set(data.get("roles") or []) <= ANNA_ROLES, (data, drawn)
            assert set(data.get("resources") or []) <= {RESOURCE}, (data, drawn)
    if r.status_code >= 300:
        # A refusal writes nothing of the account (a failed check may count against it — counters are not state).
        assert after == mine, f"refused with {r.status_code} but changed anna's account — {drawn!r}"
        assert out is None or isinstance(out, dict), r.text[:200]
        return
    assert out is not None, (op, r.status_code, r.text[:200])


def name_unchecked(name) -> bool:
    """The planted error: a user name with control or format characters passes."""
    return False


if __name__ == "__main__":
    started = time.monotonic()
    # More inputs than the default in the short run: two dozen routes and two or three actors share each target.
    _fuzz.run("hoster_api", HOSTER_INPUTS, check_hoster, examples=SHORT)
    _fuzz.run("panel_api", PANEL_INPUTS, check_panel, examples=SHORT)
    _fuzz.run("account_api", OWN_OPS, check_own, examples=SHORT)
    if not _fuzz.budget():
        # Each target with an error planted in the product (put back after every input): it must go red.
        _fuzz.must_fail(
            "hoster_api",
            HOSTER_INPUTS,
            _fuzz.planted(_hoster_store, "host_forms", lenient_hosts, check_hoster),
            examples=200,
        )
        _fuzz.must_fail(
            "panel_api",
            PANEL_INPUTS,
            _fuzz.planted(_admin.PanelActions, "fits", scope_ignored, check_panel),
            examples=200,
        )
        # The hardening route alone, as its owner: one route of two dozen is too rare a guest for a short probe.
        _fuzz.must_fail(
            "panel_api (hardening)",
            st.tuples(st.just("owner"), SECURITY_OPS),
            _fuzz.planted(security, "check_hardening", lenient_hardening, check_panel),
            examples=100,
        )
        _fuzz.must_fail(
            "account_api",
            OWN_OPS,
            _fuzz.planted(_manager_account, "name_invalid", name_unchecked, check_own),
            examples=300,
        )
    print(f"fuzz admin: all targets green ({time.monotonic() - started:.1f} s)")
