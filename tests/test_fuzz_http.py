"""T-121: fuzzing of the server's HTTP surface — forward-auth headers, OAuth endpoints, account and approval API JSON.

Each target sends generated requests to one TinySesam instance through Starlette's TestClient and states what must
hold for every answer (harness and run modes: `tests/_fuzz.py`). Common to all: never a 5xx, and an answer that says
it is JSON is JSON.

5. `forward_headers` — `/auth/forward` with any `X-Forwarded-*`, `X-Original-*` and `Remote-*` request headers, with
   and without a session: without a credential never 200; with one, `Remote-User` is the session's account whatever
   the request claimed; a sign-in address (`X-TinySesam-Location`) stays on TinySesam's own or a trusted host.
6. `oauth_register` — dynamic client registration (RFC 7591) with any JSON: 201 only for loopback redirect URIs, a
   public client, the code flow; the stored name without control or bidi characters.
7. `oauth_authorize` — the authorization request with any query: a redirect goes only to TinySesam's consent page or
   to a redirect URI registered for that client (RFC 6749 §4.1.2.1); never to an address the request named alone.
8. `oauth_token` — the token endpoint with any form: an OAuth error object, never a token without a code.
9. `oauth_pairing` — pairing code redemption with any JSON: the same refusal for every wrong code.
10. `accounts_api` — the account API of an application (create, change, sign-in link) with any JSON: an account it
    creates or changes holds only roles of its allowlist, never admin, never a password; a sign-in link's `next` stays
    on a trusted host.
11. `approvals_api` — a confirmation request with any JSON; a request it accepts shows on the person's page with every
    value escaped (no element or attribute out of the request's text).
"""

import html.parser
import json
import logging
import os
import re
import sys
import tempfile
import time
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from voraussetzung import braucht_modul  # noqa: E402

braucht_modul("hypothesis", extra="test")

import _fuzz  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from tinysesam import TinySesam, TinySesamConfig, security  # noqa: E402
from tinysesam import oauth as O  # noqa: E402
from tinysesam import templates as _templates  # noqa: E402

BASE = "https://auth.example.com"
HOSTS = {"auth.example.com", "app.example.com"}
RESOURCE = "https://app.example.com/mcp"
CB = "http://localhost:43123/callback"
PW = "a long probe password 4711"
CSRF = "csrfProbeToken0123456789abcdefgh"
ALLOW = ["example-member", "example-editor"]
DELETE = "example.collection.delete_permanently"
RETURN = "https://app.example.com/approvals/return"
TYPES = {
    DELETE: {
        "fields": {"collection": {"type": "string", "max": 64}, "name": {"type": "string", "max": 120}},
        "title": {"en": "Delete a collection"},
        "summary": {"en": "Permanently delete the collection {name} ({collection})."},
        "irreversible": True,
    }
}

auth = TinySesam(
    TinySesamConfig(
        lang="en",
        db_path=os.path.join(tempfile.mkdtemp(), "t.db"),
        passkey_enabled=False,
        oidc_enabled=False,
        cookie_secure=False,
        base_url=BASE,
        trusted_redirect_hosts=["app.example.com"],
        magiclink_enabled=True,
        forward_auth_enabled=True,
        forward_apps={"app.example.com": {"name": "Doc Hub"}},
        oauth_enabled=True,
        oauth_resources=[RESOURCE],
        oauth_pairing_consent_enabled=True,
        apikey_enabled=True,
        approvals_enabled=True,
        approval_open_per_account=50,
        approval_open_per_token=50,
        approval_requests_per_hour=500,
        available_roles=ALLOW + ["staff"],
        apps={
            "example": {
                "account": "svc-example",
                "name": {"en": "Example"},
                "provisioning": {"roles": list(ALLOW), "scopes": ["users:read", "users:invite", "users:update"]},
                "approvals": {"types": TYPES, "return_urls": [RETURN]},
            }
        },
    )
)
auth.set_security("password_min_length_single_factor", 8)
# Every refused example writes a security-log line; thousands of them say nothing here.
logging.getLogger("tinysesam").setLevel(logging.CRITICAL)
app = FastAPI()
app.include_router(auth.router())

svc = auth.create_service("svc-example")
APP_KEY = auth.create_api_key(svc, name="example")["key"]
anna = auth.create_user("anna", password=PW, roles=["staff"])


def client(cookies=None) -> TestClient:
    c = TestClient(app, base_url=BASE, follow_redirects=False)
    for k, v in (cookies or {}).items():
        c.cookies.set(k, v)
    return c


# The account the update and link examples work on: created by the application itself, as in production.
lena = (
    client()
    .post(
        "/auth/api/users",
        headers={"X-Api-Key": APP_KEY, "TinySesam-On-Behalf-Of": "-"},
        json={"username": "lena", "roles": ["example-member"]},
    )
    .json()["id"]
)
ANNA_SESSION = auth.store.create_session(anna, 86400, True, "password", factors=["password"])


def browser():
    return client({auth.session_cookie_name: ANNA_SESSION, auth.csrf_cookie_name: CSRF})


def fresh_limits():
    """Every example from clean limits: the fuzzer would otherwise only see 429 after the first minute's quota. The
    limits themselves are measured by the suites of their features."""
    auth.rl = security.RateLimiter()
    auth.store._exec("DELETE FROM flow WHERE key LIKE 'apv:%' OR key LIKE 'prov:%'")


def common(r, what):
    assert r.status_code < 500, f"{what}: {r.status_code} {r.text[:300]}"
    if "application/json" in r.headers.get("content-type", ""):
        json.loads(r.text)


def encoded(body) -> bytes:
    """The request body: a generated text as raw bytes (invalid UTF-8 included), anything else as JSON with `\\u`
    escapes — the way a lone surrogate (`"\\ud800"`) reaches the server's `json.loads` and from there the database."""
    if isinstance(body, str):
        return body.encode("utf-8", "surrogatepass")
    return json.dumps(body, ensure_ascii=True).encode("ascii")


def no_controls(text: str) -> bool:
    return not any(c < " " or c == "\x7f" for c in text)


# ---------- 5. /auth/forward ----------

FWD_NAMES = (
    "X-Forwarded-Host",
    "X-Forwarded-Proto",
    "X-Forwarded-Uri",
    "X-Forwarded-Port",
    "X-Forwarded-For",
    "X-Forwarded-Method",
    "X-Original-URL",
    "X-Original-URI",
    "X-Original-Method",
    "Remote-User",
    "Remote-Groups",
    "Remote-Email",
    "Remote-Id",
    "Remote-Kind",
    "X-TinySesam-Roles",
    "Referer",
    "Host",
    "Authorization",
    "Accept",
    "Sec-Fetch-Mode",
)
FWD_VALUES = _fuzz.text(40) | st.sampled_from(
    [
        "app.example.com",
        "evil.example",
        "app.example.com:8443",
        "https",
        "http",
        "/",
        "/a?b=c",
        "//evil.example/",
        "https://app.example.com/x",
        "https://evil.example/",
        "admin",
        "anna",
        "1",
        "user",
        "Bearer tsat_x",
        "text/html",
        "navigate",
    ]
)
_PROXY = {"X-Forwarded-Host": "app.example.com", "X-Forwarded-Proto": "https", "X-Forwarded-Uri": "/doc"}
FWD_INPUTS = st.tuples(
    st.booleans(),
    st.dictionaries(st.sampled_from(FWD_NAMES), FWD_VALUES, max_size=6).map(lambda d: {**_PROXY, **d})
    | st.dictionaries(st.sampled_from(FWD_NAMES), FWD_VALUES, max_size=6)
    # A request that brings its own identity: what a proxy without the strip of deploy/ passes through.
    | st.builds(
        lambda user, groups: {**_PROXY, "Remote-User": user, "Remote-Groups": groups},
        st.sampled_from(["anna", "admin", "", "anna\x01"]) | FWD_VALUES,
        st.sampled_from(["admin", "staff", ""]),
    ),
    st.sampled_from(["", "?roles=staff", "?roles=admin", "?roles=a;b,c", "?roles=%00"])
    | _fuzz.text(12).map(lambda s: "?roles=" + s),
)


def latin1(headers: dict) -> dict:
    """Header values a client can send: latin-1 octets (h11 refuses CR, LF and NUL itself — they never arrive)."""
    return {
        k: "".join(z for z in v if ord(z) < 256 and z not in "\r\n\x00").encode("latin-1") for k, v in headers.items()
    }


def location_ok(location: str) -> bool:
    p = urlsplit(location)
    return (p.hostname or "") in HOSTS or (not p.netloc and location.startswith("/") and not location.startswith("//"))


def check_forward(drawn):
    fresh_limits()
    with_session, headers, query = drawn
    query = "".join(z for z in query if " " < z < "\x7f" and z != "#")
    c = browser() if with_session else client()
    r = c.get("/auth/forward" + query, headers=latin1(headers))
    common(r, "forward")
    assert r.status_code in (200, 400, 401, 403), r.status_code
    if r.status_code == 400:
        # Only a target nobody can read (T-121: `X-Forwarded-Host: [` was a 500).
        assert r.headers.get("x-tinysesam-reason") == "forwarded-malformed", r.headers
    if not with_session:
        assert r.status_code != 200, f"no credential, yet 200: {headers!r}"
    if r.status_code == 200:
        assert r.headers.get("remote-user") == "anna", (r.headers.get("remote-user"), headers)
    loc = r.headers.get("x-tinysesam-location")
    if loc:
        assert location_ok(loc), f"sign-in address off the trusted hosts: {loc!r} for {headers!r}"


# ---------- 6.–9. OAuth ----------

DCR_BASE = {
    "redirect_uris": [CB],
    "client_name": "Fuzz client",
    "token_endpoint_auth_method": "none",
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "scope": "mcp",
}
DCR_URIS = st.lists(
    st.sampled_from(
        [
            CB,
            "http://127.0.0.1/cb",
            "http://[::1]:8/x",
            "https://evil.example/cb",
            "http://localhost.evil.example/",
            "http://localhost@evil.example/",
            "http://localhost:99999/",
            "http://localhost/a\\b",
            "javascript:alert(1)",
        ]
    )
    | _fuzz.text(30),
    max_size=6,
)
DCR_INPUTS = st.one_of(
    _fuzz.tweak_object(DCR_BASE, max_changes=3),
    st.builds(lambda b, uris: {**b, "redirect_uris": uris}, _fuzz.tweak_object(DCR_BASE, max_changes=1), DCR_URIS),
    _fuzz.json_values(),
    _fuzz.text(60),
)


#: The oracle's own reading of a loopback redirect URI (RFC 8252 §7.3) — not the code under test, which the self-probe
#: replaces.
LOOPBACK = re.compile(r"http://(localhost|127\.0\.0\.1|\[::1\])(:[0-9]{1,5})?(/[!-~]*)?")


def check_register(body):
    fresh_limits()
    raw = encoded(body)
    r = client().post("/auth/oauth/register", content=raw, headers={"Content-Type": "application/json"})
    common(r, "register")
    assert r.status_code in (201, 400, 413, 429), r.status_code
    if r.status_code != 201:
        assert "error" in r.json(), r.text
        return
    out = r.json()
    assert isinstance(body, dict) and out["redirect_uris"] == body["redirect_uris"], out
    assert all(LOOPBACK.fullmatch(u) for u in out["redirect_uris"]), out
    assert out["token_endpoint_auth_method"] == "none" and out["response_types"] == ["code"], out
    name = out["client_name"]
    assert no_controls(name) and not any(0x202A <= ord(z) <= 0x202E or 0x2066 <= ord(z) <= 0x2069 for z in name), name


fresh_limits()
CLIENT_ID = client().post("/auth/oauth/register", json=DCR_BASE).json()["client_id"]
CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
AUTHZ_BASE = {
    "client_id": CLIENT_ID,
    "redirect_uri": CB,
    "response_type": "code",
    "code_challenge": CHALLENGE,
    "code_challenge_method": "S256",
    "scope": "mcp",
    "state": "s1",
    "resource": RESOURCE,
}
AUTHZ_VALUES = _fuzz.text(30) | st.sampled_from(
    [
        CLIENT_ID,
        CB,
        "http://localhost:1/callback",
        CB + "?x=1",
        "https://evil.example/cb",
        "http://localhost:43123/callback/../x",
        RESOURCE,
        RESOURCE + "/",
        "code",
        "token",
        "S256",
        "plain",
    ]
)
AUTHZ_INPUTS = st.one_of(
    # Members of a valid request set to other values — the near misses of each check.
    st.builds(
        lambda changes: list({**AUTHZ_BASE, **changes}.items()),
        st.dictionaries(st.sampled_from(sorted(AUTHZ_BASE)), AUTHZ_VALUES, max_size=3),
    ),
    # Members dropped or set to any JSON value (as text), and a parameter twice.
    st.builds(
        lambda base, extra: [(k, v if isinstance(v, str) else json.dumps(v)) for k, v in base.items()] + extra,
        _fuzz.tweak_object(AUTHZ_BASE, max_changes=3),
        st.lists(st.tuples(st.sampled_from(sorted(AUTHZ_BASE)), AUTHZ_VALUES), max_size=1),
    ),
)


def registered(target: str) -> bool:
    """The oracle's RFC 8252 §7.3: the registered URI exactly, or the same loopback URI with another port."""
    if target == CB:
        return True
    if not LOOPBACK.fullmatch(target):
        return False
    p = urlsplit(target)
    return p.hostname == "localhost" and p.path == "/callback" and not p.query


def check_authorize(pairs):
    fresh_limits()

    def clean(text):  # what a URL can carry at all: no NUL, no lone surrogate (httpx refuses to encode it)
        return "".join(z for z in text if z != "\x00" and not 0xD800 <= ord(z) <= 0xDFFF)

    params = [(clean(k), clean(v)) for k, v in pairs]
    r = client().get("/auth/oauth/authorize", params=params)
    common(r, "authorize")
    assert r.status_code in (303, 400, 429), r.status_code
    if r.status_code != 303:
        return
    loc = r.headers["location"]
    if loc.startswith("/auth/oauth/consent?txn="):
        # The request is stored for the consent page: the redirect URI it will answer to must be a registered one.
        txn = loc.split("txn=", 1)[1]
        req = auth._oauth.pending(txn, r.cookies.get(auth.flow_cookie_name("tinysesam_oauth")) or "")
        assert req is not None, loc
        target = req["params"]["redirect_uri"]
        assert registered(target) and req["client_id"] == CLIENT_ID, (target, params)
        return
    sent = dict(params)
    target = sent.get("redirect_uri", "")
    # Only to a URI registered for this client (exactly, or a loopback URI differing only in the port), with the error.
    assert registered(target) and sent.get("client_id") == CLIENT_ID, (loc, params)
    assert loc.startswith(target + ("&" if "?" in target else "?")), (loc, target)
    assert "error=" in loc and "code=" not in loc, loc


TOKEN_BASE = {
    "grant_type": "authorization_code",
    "code": "tsac_" + "A" * 43,
    "code_verifier": "v" * 43,
    "redirect_uri": CB,
    "client_id": CLIENT_ID,
    "resource": RESOURCE,
    "refresh_token": "tsrt_" + "B" * 43,
}
TOKEN_INPUTS = st.tuples(
    _fuzz.tweak_object(
        TOKEN_BASE, keys=("client_secret", "client_assertion", "client_assertion_type", "scope"), max_changes=4
    ),
    st.sampled_from(["", "Basic eDp5", "Bearer x"]),
)


def check_token(drawn):
    fresh_limits()
    form, authorization = drawn

    def clean(text):  # httpx cannot encode a lone surrogate into a form; nothing else is filtered
        return "".join(z for z in text if not 0xD800 <= ord(z) <= 0xDFFF)

    data = {clean(k): clean(v if isinstance(v, str) else json.dumps(v)) for k, v in form.items()}
    headers = {"Authorization": authorization} if authorization else {}
    r = client().post("/auth/oauth/token", data=data, headers=headers)
    common(r, "token")
    assert r.status_code in (400, 401, 429), f"no code was ever issued, yet {r.status_code}: {r.text[:200]}"
    assert isinstance(r.json().get("error"), str), r.text


PAIRING_INPUTS = st.one_of(
    _fuzz.tweak_object({"code": "ABCD-EFGH-JKLM"}, max_changes=2),
    st.builds(lambda code: {"code": code}, _fuzz.mutated(["ABCD-EFGH-JKLM", "abcd efgh jklm", "A" * 64])),
    _fuzz.json_values(),
    _fuzz.text(40),
)


def check_pairing(body):
    fresh_limits()
    raw = encoded(body)
    r = client().post("/auth/oauth/pairing/redeem", content=raw, headers={"Content-Type": "application/json"})
    common(r, "pairing")
    assert r.status_code in (400, 413, 429), r.status_code
    assert r.json()["error"] in ("invalid_grant", "invalid_request", "temporarily_unavailable"), r.text


# ---------- 10. the account API of an application ----------

ACCOUNT_BASE = {
    "username": "newuser",
    "email": "new@example.com",
    "display_name": "New User",
    "roles": ["example-member"],
}
ROLE_VALUES = st.lists(
    st.sampled_from(ALLOW + ["staff", "admin", "Admin", "example-member ", "", "a,b"]) | _fuzz.text(12), max_size=4
)
UPDATE_BASE = {"display_name": "Lena M.", "roles": ["example-member", "example-editor"]}
NEXT_VALUES = _fuzz.text(40) | st.sampled_from(
    [
        "/",
        "/doc?a=1",
        "https://app.example.com/x",
        "https://evil.example/",
        "//evil.example/",
        "/\\evil.example",
        "/\t/evil.example",
        "https://evil.example\\@app.example.com/",
    ]
)
ACCOUNT_INPUTS = st.one_of(
    st.tuples(
        st.just("create"),
        _fuzz.tweak_object(ACCOUNT_BASE, keys=("is_admin", "password", "managed_by", "next"), max_changes=2),
    ),
    st.tuples(st.just("create"), st.builds(lambda roles: {**ACCOUNT_BASE, "roles": roles}, ROLE_VALUES)),
    st.tuples(
        st.just("update"),
        _fuzz.tweak_object(UPDATE_BASE, keys=("is_admin", "username", "email", "password"), max_changes=2),
    ),
    st.tuples(st.just("update"), st.builds(lambda roles: {"roles": roles}, ROLE_VALUES)),
    st.tuples(st.just("link"), st.builds(lambda n: {"next": n}, NEXT_VALUES)),
    st.tuples(st.sampled_from(("create", "update", "link")), _fuzz.json_values() | _fuzz.text(30)),
)
_seq = [0]


def check_accounts(drawn):
    fresh_limits()
    # The account of the update and link examples from the same state each time: a finding names its own input, not
    # the next example's (Hypothesis calls a failure that moves between inputs flaky).
    auth.store.set_roles(lena, ["example-member"])
    auth.store._exec("UPDATE users SET display_name='Lena M.' WHERE id=?", (lena,))
    kind, body = drawn
    if kind == "create" and isinstance(body, dict) and body.get("username") == "newuser":
        _seq[0] += 1
        body = {**body, "username": f"newuser{_seq[0]}"}
    raw = encoded(body)
    headers = {"X-Api-Key": APP_KEY, "TinySesam-On-Behalf-Of": "-", "Content-Type": "application/json"}
    path = {
        "create": "/auth/api/users",
        "update": f"/auth/api/users/{lena}",
        "link": f"/auth/api/users/{lena}/signin-link",
    }[kind]
    method = "PATCH" if kind == "update" else "POST"
    r = client().request(method, path, content=raw, headers=headers)
    common(r, "accounts")
    if r.status_code >= 300:
        return
    out = r.json()
    uid = out.get("id", lena) if kind == "create" else lena
    row = auth.store.get_user(int(uid))
    assert row is not None and row["managed_by"] == "example", (kind, body, out)
    assert not row["is_admin"] and not row["is_service"] and not auth.store.get_password_hash(row["id"]), row
    assert set(auth.user_roles(row)) <= set(ALLOW), (sorted(auth.user_roles(row)), body)
    for field in ("username", "email", "display_name"):
        assert no_controls(str(row[field] or "")), (field, row[field])
    if out.get("signin_url"):
        # The link is built from base_url, never from the request; its `next` stays in the database (the text suite
        # fuzzes that check, `link_next`).
        assert out["signin_url"].startswith(BASE + "/auth/magic/"), out["signin_url"]


# ---------- 11. confirmation requests and the page that shows them ----------


class Elements(html.parser.HTMLParser):
    """Every element and attribute name of a page — an injected one (the markers of `_fuzz.NASTY`) shows here."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.names = set()

    def handle_starttag(self, tag, attrs):
        self.names.add(tag)
        self.names.update(a for a, _ in attrs)

    handle_startendtag = handle_starttag


def injected(page: str) -> set:
    p = Elements()
    p.feed(page)
    p.close()
    return {n for n in p.names if n.startswith("zq")}


APPROVAL_BASE = {
    "type": DELETE,
    "subject": str(anna),
    "fields": {"collection": "c_81f2", "name": "Project Alpha"},
    "return_url": RETURN,
    "state": "s1",
}
APPROVAL_INPUTS = st.one_of(
    _fuzz.tweak_object(APPROVAL_BASE, max_changes=2),
    st.builds(
        lambda b, f: {**b, "fields": f},
        _fuzz.tweak_object(APPROVAL_BASE, max_changes=1),
        _fuzz.tweak_object(APPROVAL_BASE["fields"], max_changes=2),
    ),
    st.builds(
        lambda name, coll: {**APPROVAL_BASE, "fields": {"collection": coll, "name": name}},
        _fuzz.text(60),
        _fuzz.text(20),
    ),
    st.builds(
        lambda name, coll: {**APPROVAL_BASE, "fields": {"collection": coll, "name": name}},
        _fuzz.marked(),
        _fuzz.marked(4) | st.just("c_81f2"),
    ),
    _fuzz.json_values(),
    _fuzz.text(40),
)


def check_approvals(body, show=True):
    fresh_limits()
    # The open and hourly limits count rows: every example starts without one (the limits have suites of their own).
    auth.store._exec("DELETE FROM approval")
    raw = encoded(body)
    r = client().post(
        "/auth/api/approvals", content=raw, headers={"X-Api-Key": APP_KEY, "Content-Type": "application/json"}
    )
    common(r, "approvals")
    if r.status_code != 201:
        assert 400 <= r.status_code < 500 and "error" in r.json(), (r.status_code, r.text[:200])
        return
    out = r.json()
    assert urlsplit(out["approve_url"]).hostname == "auth.example.com", out
    if not show:
        return
    page = browser().get(f"/auth/approvals/{out['id']}")
    common(page, "approval page")
    # The browser is anna's session; a `subject` the fuzzer turned into another active person (an account another
    # target created, e.g. "3") makes the approval someone else's: the page is not anna's to see.
    if int(auth.store.get_approval(out["id"])["subject_id"]) != int(anna):
        assert page.status_code == 404, (page.status_code, body)
        return
    assert page.status_code == 200, page.status_code
    bad = injected(page.text)
    assert not bad, f"the approval page carries elements or attributes from the request: {sorted(bad)} — {body!r}"


if __name__ == "__main__":
    started = time.monotonic()
    _fuzz.run("forward_headers", FWD_INPUTS, check_forward, _fuzz.corpus("forward_headers"))
    _fuzz.run("oauth_register", DCR_INPUTS, check_register, _fuzz.corpus("oauth_register"))
    _fuzz.run("oauth_authorize", AUTHZ_INPUTS, check_authorize)
    _fuzz.run("oauth_token", TOKEN_INPUTS, check_token)
    _fuzz.run("oauth_pairing", PAIRING_INPUTS, check_pairing)
    _fuzz.run("accounts_api", ACCOUNT_INPUTS, check_accounts)
    _fuzz.run(
        "approvals_api",
        APPROVAL_INPUTS,
        check_approvals,
        [
            {**s, "subject": str(anna)} if isinstance(s, dict) and s.get("subject") == "<anna>" else s
            for s in _fuzz.corpus("approvals_api")
        ],
    )
    if not _fuzz.budget():
        # Each target with an error planted in the product (put back after every input): it must go red.
        # A forward check that believes a `Remote-User` the request brought along (what a proxy without the strip does).
        _fuzz.must_fail(
            "forward_headers",
            FWD_INPUTS,
            _fuzz.planted(
                auth,
                "current_user",
                lambda request: auth.get_user(anna) if "remote-user" in request.headers else None,
                check_forward,
            ),
        )
        _fuzz.must_fail(
            "oauth_register",
            DCR_INPUTS,
            _fuzz.planted(
                O, "loopback_uri", lambda u: ("h", None, "/") if isinstance(u, str) and u else None, check_register
            ),
        )
        _fuzz.must_fail(
            "oauth_authorize",
            AUTHZ_INPUTS,
            _fuzz.planted(O, "redirect_registered", lambda registered, given: bool(given), check_authorize),
        )
        oauth_server = auth._oauth_server()
        _fuzz.must_fail(
            "oauth_token",
            TOKEN_INPUTS,
            _fuzz.planted(
                oauth_server,
                "token",
                # The signature of `OAuthServer.token` (with T-68's `dpop`, the request's DPoP headers).
                lambda form, ip, dpop=(): {"access_token": "tsat_planted", "token_type": "Bearer"},
                check_token,
            ),
        )
        _fuzz.must_fail(
            "oauth_pairing",
            PAIRING_INPUTS,
            _fuzz.planted(oauth_server, "redeem_consent_pairing", lambda body, ip: {"armed": True}, check_pairing),
        )
        _fuzz.must_fail(
            "accounts_api",
            ACCOUNT_INPUTS,
            _fuzz.planted(
                auth._provisioning(),
                "_roles",
                lambda app, value, at_least_one: (
                    [r for r in value if isinstance(r, str)] if isinstance(value, list) else []
                ),
                check_accounts,
            ),
            examples=200,
        )
        _fuzz.must_fail(
            "approvals_api",
            APPROVAL_INPUTS,
            _fuzz.planted(_templates, "_e", lambda s: str(s or ""), check_approvals),
            examples=200,
        )
    print(f"fuzz http: all targets green ({time.monotonic() - started:.1f} s)")
