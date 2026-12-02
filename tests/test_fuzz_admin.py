"""T-215: fuzzing of the two administration JSON APIs — the hoster API and the admin panel's API.

The follow-up of T-121 (harness and run modes: `tests/_fuzz.py`): both read their bodies through `security.json_body`,
and a property now holds them to "never a 5xx, an accepted change stays inside its rules". Each target sends generated
requests through Starlette's TestClient, checks the answer and then the whole stored state.

12. `hoster_api` — `/auth/hoster/api/*` with the hoster key: create a tenant, rename it, its state, host names,
    quotas, sign-in methods and sign-in, delete it, the events — any JSON, any tenant ID in the path. Every answer is
    JSON (a tenant object, or `{"error"}` with a known code); after it every tenant's host is a host name of its own
    (each host belongs to one tenant), `main` and `hoster` keep the host from the configuration as their primary one
    and stay active, every name, quota and sign-in method is one the rules allow.
13. `panel_api` — `<admin>/api/*` with a session and the CSRF token, as an administrator and as a delegated admin
    (role `area-docs`, scope `docs-reader`/`docs-editor`): create accounts, set roles and the admin flag, lock, rename,
    a password, API keys, the role catalog. Every answer is JSON; after an accepted change by the delegate nothing
    outside its scope changed, every account it touched holds only roles of the scope, nobody new is an administrator;
    after any change every role is a valid role name, every display name text without control characters, no service
    account is an administrator and an active administrator remains.

Each target carries a self-probe with an error planted in the product (put back after every input): a host check
that takes any text, and a delegate check that lets the whole body through.
"""
import json
import logging
import os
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
from tinysesam import _hoster_api, _hoster_store  # noqa: E402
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


# ---------- 12. the hoster API ----------

D = tempfile.mkdtemp()
tenants = Tenants(TinySesamConfig(
    db_path=os.path.join(D, "main.db"), base_url="https://auth.example.com", cookie_secure=False, lang="en",
    passkey_enabled=False, apikey_enabled=True,
    tenants={"hoster_db": os.path.join(D, "hoster.db"), "hoster_host": "hoster.example.com"}))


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
CODES = {"unauthenticated", "not_hoster", "not_found", "invalid", "taken", "reserved", "not_archived", "confirm",
         "in_use", "not_allowed", "too_many"}
TENANT_FIELDS = {"id", "name", "state", "hosts", "quotas", "sign_in_methods", "created_at", "changed_at"}
# The limiter has a suite of its own (test_hoster.py): here every example starts from a clean budget.
_hoster_api.PER_ADDRESS_MINUTE = _hoster_api.PER_KEY_MINUTE = 1_000_000

HOST_POOL = ["acme.example.com", "app.acme.example.com", "auth.example.com", "hoster.example.com", "new.example.com",
             "b.example.org", "NEW.example.com.", "localhost", "127.0.0.1", "a..b.example.com", "x.example.com:8443",
             "https://x.example.com", "*.example.com", "a_b.example.com", "-a.example.com", "xn--bcher-kva.example",
             "x.example.com/path", "x.example.com@evil.example", "x.example.com\\evil.example"]
HOSTS = st.lists(st.sampled_from(HOST_POOL) | _fuzz.text(16), min_size=1, max_size=4)
# Mostly the tenant that exists (an answer about a missing one proves little), then the reserved ones and near misses.
TENANT_IDS = (st.sampled_from(["acme"] * 6 + ["main", "hoster", "nope", "Acme", "acme ", "a" * 33, ""])
              | _fuzz.text(8))
METHODS = st.lists(st.sampled_from(list(_hoster_store.SIGN_IN_METHODS) + ["sms", "Password", ""]), max_size=4)
CREATE_BASE = {"id": "fresh", "hosts": ["fresh.example.com"], "name": "Fresh", "quotas": {"max_accounts": 5}}
SETTERS = {
    "name": st.builds(lambda v: {"name": v}, _fuzz.text(30) | st.just("Acme GmbH") | st.text(min_size=99, max_size=102)
                      | _fuzz.marked()),
    "state": st.builds(lambda v: {"state": v}, st.sampled_from(["active", "locked", "archived", "gone", ""])
                       | _fuzz.json_values()),
    "hosts": st.builds(lambda v: {"hosts": v}, HOSTS | _fuzz.json_values()),
    "quotas": st.builds(lambda v: {"quotas": v}, _fuzz.tweak_object({"max_accounts": 5}, keys=("max_users",))
                        | _fuzz.json_values()),
    "sign_in_methods": st.builds(lambda v: {"sign_in_methods": v}, METHODS | _fuzz.json_values()),
    "sign_in": _fuzz.tweak_object({"methods": ["password", "totp"]}, keys=("oidc", "ldap")),
}
HOSTER_INPUTS = st.one_of(
    st.tuples(st.just("create"), st.just(""), _fuzz.tweak_object(CREATE_BASE, max_changes=2)),
    st.tuples(st.just("create"), st.just(""), st.builds(lambda h: {**CREATE_BASE, "hosts": h}, HOSTS)),
    st.tuples(st.sampled_from(sorted(SETTERS)), TENANT_IDS, st.just(None)).flatmap(
        lambda t: st.tuples(st.just(t[0]), st.just(t[1]), SETTERS[t[0]] | _fuzz.tweak_object({}, keys=(t[0],)))),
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
        body = {**body, "id": f"t{_tseq[0]}",
                "hosts": [f"t{_tseq[0]}.example.com" if h == "fresh.example.com" else h
                          for h in (body["hosts"] if isinstance(body.get("hosts"), list) else [])]
                or body.get("hosts")}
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
        assert 400 <= r.status_code < 500 and (out.get("error") in CODES
                                               or r.status_code in (404, 405) and "detail" in out), (op, r.status_code, out)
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
    """The planted error: a host check that takes any text (lower-cased) as a host name."""
    if not isinstance(hosts, list) or not hosts or not all(isinstance(h, str) and h for h in hosts):
        raise _hoster_store.Refused("invalid", "host names")
    return [h.strip().lower() for h in hosts]


# ---------- 13. the admin panel's API ----------

panel = TinySesam(TinySesamConfig(
    db_path=os.path.join(tempfile.mkdtemp(), "panel.db"), lang="en", cookie_secure=False, passkey_enabled=False,
    apikey_enabled=True, admin_require_mfa=False,
    available_roles=["docs-reader", "docs-editor", "wiki-editor", "staff", "area-docs"],
    admin_delegates={"area-docs": {"roles": ["docs-reader", "docs-editor"]}}))
panel.set_security("password_min_length_single_factor", 8)
panel_app = FastAPI()
panel_app.include_router(panel.router())
SCOPE = {"docs-reader", "docs-editor"}
ADA = int(panel.create_user("ada", password=PW, is_admin=True))
DAN = int(panel.create_user("dan", password=PW, roles=["area-docs"]))
RITA = int(panel.create_user("rita", password=PW, roles=["docs-reader"]))
SAM = int(panel.create_user("sam", password=PW, roles=["staff"]))
BASE_ACCOUNTS = {ADA: ("ada", True, []), DAN: ("dan", False, ["area-docs"]), RITA: ("rita", False, ["docs-reader"]),
                 SAM: ("sam", False, ["staff"])}
TARGETS = st.sampled_from([ADA, DAN, RITA, SAM, 999999, 0, -1])
ROLE_LISTS = st.lists(st.sampled_from(["docs-reader", "docs-editor", "wiki-editor", "staff", "area-docs", "admin",
                                       "docs-reader ", "a,b", ""]) | _fuzz.text(12), max_size=4)
USER_BASE = {"username": "newbie", "display_name": "New Person", "email": "newbie@example.com",
             "roles": ["docs-reader"]}
PANEL_OPS = st.one_of(
    st.tuples(st.just("create"), st.just(0), _fuzz.tweak_object(USER_BASE, keys=("is_admin", "is_service", "password"),
                                                                max_changes=2)),
    st.tuples(st.just("create"), st.just(0), st.builds(lambda r: {**USER_BASE, "roles": r}, ROLE_LISTS)),
    st.tuples(st.just("roles"), TARGETS, _fuzz.tweak_object({"roles": ["docs-reader"]}, keys=("is_admin",))),
    st.tuples(st.just("roles"), TARGETS, st.builds(lambda r, a: {"roles": r, **a}, ROLE_LISTS,
                                                   st.sampled_from([{}, {"is_admin": True}, {"is_admin": False}]))),
    st.tuples(st.just("disable"), TARGETS, _fuzz.tweak_object({"disabled": True})),
    st.tuples(st.just("username"), TARGETS, st.builds(lambda v: {"username": v}, _fuzz.text(20) | st.just("rita2"))),
    st.tuples(st.just("keys"), TARGETS, _fuzz.tweak_object({"name": "ci"}, keys=("expires_days", "roles"))),
    st.tuples(st.just("password"), TARGETS, _fuzz.tweak_object({"password": "another long probe password 0815"})),
    st.tuples(st.sampled_from(["role", "role_delete"]), st.just(0),
              st.builds(lambda v: {"name": v}, st.sampled_from(["extra-role", "staff", "Admin", "a b"]) | _fuzz.text(12))),
    st.tuples(st.sampled_from(["create", "roles", "disable", "keys", "role"]), TARGETS,
              _fuzz.json_values() | _fuzz.text(30)),
)
PANEL_INPUTS = st.tuples(st.sampled_from(["admin", "delegate"]), PANEL_OPS)
PATHS = {"create": "/api/users", "roles": "/api/users/{uid}/roles", "disable": "/api/users/{uid}/disable",
         "username": "/api/users/{uid}/username", "keys": "/api/users/{uid}/keys",
         "password": "/api/users/{uid}/password", "role": "/api/roles",
         "role_delete": "/api/roles/delete"}
_pseq = [0]
SHORT = 200


def panel_reset():
    """Every example from the same accounts: the four as made above, every other account gone, the catalog empty."""
    for u in panel.store.list_users():
        if int(u["id"]) not in BASE_ACCOUNTS:
            panel.store.delete_user(int(u["id"]))
    for uid, (name, admin, roles) in BASE_ACCOUNTS.items():
        panel.store._exec("UPDATE users SET username=?, disabled=0, is_admin=? WHERE id=?", (name, int(admin), uid))
        panel.store.set_roles(uid, roles)
    panel.store._exec("DELETE FROM api_key")
    panel.store._exec("DELETE FROM role_catalog")
    panel.rl = security.RateLimiter()


def snapshot() -> dict:
    return {int(u["id"]): (u["username"], int(u["is_admin"] or 0), int(u["disabled"] or 0),
                           sorted(panel.user_roles(u)), int(u["is_service"] or 0), u["display_name"])
            for u in panel.store.list_users()}


def check_panel(drawn):
    panel_reset()
    actor, (op, uid, body) = drawn
    if op == "create" and isinstance(body, dict) and body.get("username") == "newbie":
        _pseq[0] += 1
        body = {**body, "username": f"newbie{_pseq[0]}"}
    who = ADA if actor == "admin" else DAN
    c = TestClient(panel_app, base_url="http://auth.example.com", follow_redirects=False)
    c.cookies.set(panel.session_cookie_name, panel.store.create_session(who, 86400, True, "password",
                                                                        factors=["password"]))
    c.cookies.set(panel.csrf_cookie_name, CSRF)
    before = snapshot()
    r = c.post("/auth/admin" + PATHS[op].format(uid=uid), content=encoded(body),
               headers={"X-CSRF-Token": CSRF, "Content-Type": "application/json"})
    out = common(r, f"panel {op} as {actor}")
    after = snapshot()
    for account, (name, admin, _disabled, roles, service, display) in after.items():
        assert all(not role_invalid(x) for x in roles), (account, roles, drawn)
        assert not (admin and service), f"a service account is an administrator — {drawn!r}"
        assert no_controls(name), (account, name)
        assert display is None or (isinstance(display, str) and no_controls(display)), (account, display, drawn)
    assert any(a and not d and not s for _n, a, d, _r, s, _dn in after.values()), f"no active administrator — {drawn!r}"
    if actor == "delegate":
        for account, state in after.items():
            old = before.get(account)
            if old == state:
                continue
            # Changed or new: only an account inside the scope, holding only roles of the scope, never an administrator.
            assert old is None or set(old[3]) <= SCOPE, f"the delegate changed an account outside its scope — {drawn!r}"
            assert set(state[3]) <= SCOPE and not state[1] and not state[4], (state, drawn)
    if r.status_code >= 300:
        assert out is None or isinstance(out, dict), r.text[:200]
        return
    assert out is not None, (op, r.status_code, r.text[:200])


def scope_ignored(self, destination, me, roles):
    """The planted error: every account counts as inside the delegate's scope."""
    return destination is not None


if __name__ == "__main__":
    started = time.monotonic()
    # More inputs than the default in the short run: two dozen routes and two actors share each target.
    _fuzz.run("hoster_api", HOSTER_INPUTS, check_hoster, examples=SHORT)
    _fuzz.run("panel_api", PANEL_INPUTS, check_panel, examples=SHORT)
    if not _fuzz.budget():
        # Each target with an error planted in the product (put back after every input): it must go red.
        _fuzz.must_fail("hoster_api", HOSTER_INPUTS, _fuzz.planted(_hoster_store, "host_forms", lenient_hosts,
                                                                   check_hoster), examples=200)
        _fuzz.must_fail("panel_api", PANEL_INPUTS, _fuzz.planted(_admin.PanelActions, "fits", scope_ignored,
                                                                 check_panel), examples=200)
    print(f"fuzz admin: all targets green ({time.monotonic() - started:.1f} s)")
