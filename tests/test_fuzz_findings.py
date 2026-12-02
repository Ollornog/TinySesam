"""T-121: the findings of the server fuzzing, one regression block each — plain asserts, no fuzzing engine needed.

Each block names the input the fuzzer found and the mutation that turns it red again (run for the pull request):

1. `gate.check` with a signed token whose `exp` is `1e400` (JSON infinity): `OverflowError` instead of None.
                                                                    (`OverflowError` removed from the except)
2. `/auth/forward` with a target that is no URL (`X-Forwarded-Host: [`, a port that is no number): a 500 with a
   traceback for any request, before any credential. Now 400 `forwarded-malformed`.    (`_parsable` check removed)
3. `security.url_for_log` with such a URL: `ValueError` — the audit line itself crashed.  (try/except removed)
4. `POST /auth/api/approvals` by an application with `"type": []`: unhashable in the set lookup, a 500.
                                                                    (`isinstance(…, str)` removed)
5. The approval API's error answer quoted an unknown member name whole (a lone surrogate in it made the answer a 500
   until the JSON bodies refused surrogates, finding 6): now at most 40 characters, as the third place already did.
                                                                    (the `[:40]` removed)
6. A lone surrogate from a JSON escape in a stored value — the open client registration's `client_name`, a field of
   a confirmation request, an account's display name: SQLite refused to encode it, a 500 after every check. Now every
   JSON request body goes through `security.json_body`, which refuses it as invalid JSON.
                                                                    (the surrogate check in `json_body` removed)
7. `approval_return_url_ok` (the registered return addresses of confirmations) allowed a backslash:
   `https://evil.example\\app.example.com/` is `evil.example` to a browser.     (the backslash rule removed)

T-215, the fuzzing of the panel's API (`tests/test_fuzz_admin.py`, target `panel_api`):

8. `POST <admin>/api/users/<id>/keys` for an account that does not exist: the key's row failed its foreign key, a 500.
   Now 404.                                                         (the `is None` check removed)
9. `POST <admin>/api/users/<id>/password` for an account that does not exist (found by a sweep of every route with an
   account in its path, after finding 8): the write failed, a 500. Now 404.      (the `is None` check removed)
10. `POST <admin>/api/users` with a display name that is no text (`[null]`): the database refused it, a 500; with a
    control character it was stored. Now the rule of the account API: text of 1 to 150 characters without control
    characters, or none — else 400.                                  (the display-name check removed)
11. The same route with a user name, address or password that is no text (`true`): `.strip()`/`len()` crashed, a
    500. Now 400.                                                    (the type loop removed)
12. `create_api_key` with a name that is no text (`[]`, from the panel or `POST /auth/apikeys`): a 500 at the
    database. Now `ValueError`, 400 on both routes.                  (the name check removed)
13. `create_api_key` with `expires_days` beyond any date (`106751991146512`): an integer overflow at the database, a
    500. Now at most `KEY_MAX_DAYS` (36500) either way, else `ValueError`, 400.   (the bound removed)
14. `POST <admin>/api/users/<id>/password` with a password that is no text (`true`): `len()` crashed, a 500. Now
    400.                                                             (the type check removed)

T-223, the fuzzing of the remaining panel routes and the account page's JSON (`tests/test_fuzz_admin.py`, targets
`panel_api` and `account_api`):

15. `POST <admin>/api/invite` with an address that is no text (`1`): `.strip()` crashed, a 500. Now 400.
                                                                    (the type check removed)
16. `POST /auth/sessions/revoke` with a `scope` that is no text (`null`): the other sessions were already ended when
    the audit line crashed, a 500; any other text ended them as `others`. Now only `all` or `others`, else 400 before
    anything ends.                                                   (the scope check removed)
17. `POST <admin>/api/resources` (and `set_resource_secret`) stored a name or a label with a control character
    (`\x1b`) as given.                                              (the `name_invalid` checks removed)
18. The same with a label that is no text (`[]`): the database refused it, a 500; with a name that is no text (`5`)
    `.strip()` crashed. Now 400 (`ConfigError` from the library).    (the type checks removed)
19. `POST /auth/password` with a new password that is no text (`1`): `len()` crashed in the password rule, a 500 —
    every setter goes through `password_policy_error`, which now names it invalid.   (the type check removed)
"""
import base64
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from tinysesam import TinySesam, TinySesamConfig, gate, security  # noqa: E402

BASE = "https://auth.example.com"
CB = "http://localhost:43123/callback"


def ok(name):
    print(f"  ✓ {name}")


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


# ══ 1. gate.check: a number too big for a float ═════════════════════════════════════════════════════════════════
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
public = gate.public_raw(key)
head = b64u(json.dumps({"alg": "EdDSA", "typ": gate.TOKEN_TYPE, "kid": gate.key_name_id(public)}).encode())
for exp in ("1e400", "-1e400"):
    body = b64u(('{"iss":"https://auth.example.com","aud":"app.example.com","sub":"1","iat":1767225600,'
                 f'"nbf":1767225600,"exp":{exp}}}').encode())
    token = f"{head}.{body}." + b64u(key.sign(f"{head}.{body}".encode("ascii")))
    assert gate.check(public, token, aud="app.example.com", iss=BASE, now=1767225700) is None, exp
ok("1: gate.check answers None for exp 1e400 / -1e400 (no OverflowError)")

# ══ 2.–6. through the routes ════════════════════════════════════════════════════════════════════════════════════
TYPES = {"example.collection.delete_permanently": {
    "fields": {"collection": {"type": "string", "max": 64}, "name": {"type": "string", "max": 120}},
    "title": {"en": "Delete a collection"}, "summary": {"en": "Delete {name} ({collection})."}}}
auth = TinySesam(TinySesamConfig(
    lang="en", db_path=os.path.join(tempfile.mkdtemp(), "t.db"), passkey_enabled=False, oidc_enabled=False,
    cookie_secure=False, base_url=BASE, trusted_redirect_hosts=["app.example.com"], magiclink_enabled=True,
    forward_auth_enabled=True, oauth_enabled=True, oauth_resources=["https://app.example.com/mcp"],
    approvals_enabled=True, apikey_enabled=True, available_roles=["example-member"],
    apps={"example": {"account": "svc-example", "name": {"en": "Example"},
                      "provisioning": {"roles": ["example-member"], "scopes": ["users:read", "users:invite",
                                                                              "users:update"]},
                      "approvals": {"types": TYPES}}}))
app = FastAPI()
app.include_router(auth.router())
c = TestClient(app, base_url=BASE, follow_redirects=False)
svc = auth.create_service("svc-example")
app_key = auth.create_api_key(svc, name="example")["key"]
anna = auth.create_user("anna", password="a long probe password 4711")

# 2. /auth/forward
for headers in ({"X-Forwarded-Host": "[", "X-Forwarded-Proto": "https", "X-Forwarded-Uri": "/"},
                {"X-Forwarded-Host": "app.example.com:x", "X-Forwarded-Uri": "/"},
                {"X-Original-URL": "https://[/x"}):
    r = c.get("/auth/forward", headers=headers)
    assert r.status_code == 400 and r.headers["x-tinysesam-reason"] == "forwarded-malformed", (headers, r.status_code)
# Both proxy headers, one of them unreadable: still the conflict of attack round B (401), only without a sign-in address.
for headers in ({"X-Original-URL": "https://app.example.com/", "X-Forwarded-Host": "["},
                {"X-Original-URL": "https://app.example.com/", "X-Forwarded-Host": "app.example.com:x"}):
    r = c.get("/auth/forward", headers=headers)
    assert r.status_code == 401 and r.headers["x-tinysesam-reason"] == "forwarded-conflict", (headers, r.status_code)
    assert "x-tinysesam-location" not in r.headers, r.headers
r = c.get("/auth/forward", headers={"X-Forwarded-Host": "app.example.com", "X-Forwarded-Uri": "/doc"})
assert r.status_code == 401 and "x-tinysesam-location" in r.headers, r.status_code
ok("2: /auth/forward with a target that is no URL → 400 forwarded-malformed (401 forwarded-conflict without a "
   "sign-in address when the two proxy headers disagree); a readable one still → 401 + sign-in")

# 3. url_for_log
assert security.url_for_log("https://[/a?secret=1") == "https://[/a?…"
assert security.url_for_log("https://app.example.com:x/p?q#f") == "https://app.example.com:x/p?…"
ok("3: url_for_log cuts query and fragment of a URL urlsplit cannot read, instead of raising")

# 4. + 5. the approval API
def apv(raw: bytes):
    return c.post("/auth/api/approvals", content=raw, headers={"X-Api-Key": app_key, "Content-Type": "application/json"})


for body in ({"type": []}, {"type": {}}, {"type": [1], "subject": str(anna)}):
    r = apv(json.dumps(body).encode())
    assert 400 <= r.status_code < 500 and "error" in r.json(), (body, r.status_code)
ok("4: an approval request with a type that is no string → 4xx JSON, never a 500")

for body in ({"type": "tinysesam.account.disable", "fields": {}, "m" * 500: 1},
             {"type": "example.collection.delete_permanently", "subject": str(anna), "m" * 500: 1}):
    r = apv(json.dumps(body).encode())
    assert r.status_code == 400 and len(r.json()["error_description"]) <= len("unknown member ") + 40, r.text
anna_key = auth.create_api_key(anna, name="own")["key"]
r = c.post("/auth/api/approvals", json={"type": "tinysesam.account.disable", "fields": {}, "m" * 500: 1},
           headers={"X-Api-Key": anna_key})
assert r.status_code == 400 and len(r.json()["error_description"]) <= len("unknown member ") + 40, r.text
r = apv(b'{"\\ud800": 1}')
assert r.status_code == 400 and r.json()["error"] == "invalid_request", (r.status_code, r.text)
ok("5: an unknown member is quoted at most 40 characters; one named by a lone surrogate → 400 JSON")

# 6. a lone surrogate in a stored value
raw_dcr = ('{"redirect_uris":["%s"],"client_name":"x\\ud800y"}' % CB).encode()
r = c.post("/auth/oauth/register", content=raw_dcr, headers={"Content-Type": "application/json"})
assert r.status_code == 400 and r.json()["error"] == "invalid_client_metadata", (r.status_code, r.text)
r = apv(('{"type":"example.collection.delete_permanently","subject":"%s",'
         '"fields":{"collection":"c1","name":"x\\udfffy"}}' % anna).encode())
assert r.status_code == 400, (r.status_code, r.text)
r = c.post("/auth/api/users", content=b'{"username":"newone","display_name":"x\\ud800","roles":["example-member"]}',
           headers={"X-Api-Key": app_key, "TinySesam-On-Behalf-Of": "-", "Content-Type": "application/json"})
assert r.status_code == 400, (r.status_code, r.text)
# A real character in the same escape form (a pair) still passes: only the lone half is refused.
r = c.post("/auth/oauth/register", content=('{"redirect_uris":["%s"],"client_name":"\\ud83d\\ude00"}' % CB).encode(),
           headers={"Content-Type": "application/json"})
assert r.status_code == 201 and r.json()["client_name"] == "\U0001f600", (r.status_code, r.text)
for raw in (b'{"a":"\\ud800"}', b'{"\\udfff":1}', b'["x", ["\\ud800"]]', b'\xff{}'):
    try:
        security.json_body(raw)
    except ValueError:
        continue
    raise AssertionError(f"json_body accepted {raw!r}")
assert security.json_body(b'{"a":"\\ud83d\\ude00"}') == {"a": "\U0001f600"}
ok("6: a lone surrogate in a JSON body (client name, confirmation field, display name) → 400, a pair passes")

# ══ 7. a return address a browser reads differently ═════════════════════════════════════════════════════════════
from tinysesam.config_check import approval_return_url_ok  # noqa: E402

for url in ("https://evil.example\\app.example.com/", "https://app.example.com\\@evil.example/",
            "https://app.example.com/a\\b"):
    assert not approval_return_url_ok(url), url
assert approval_return_url_ok("https://app.example.com/approvals/return")
ok("7: a registered return address with a backslash is refused; a plain one passes")

# ══ 8.–9. the panel's routes for an account that does not exist (T-215) ═════════════════════════════════════════
panel = TinySesam(TinySesamConfig(db_path=os.path.join(tempfile.mkdtemp(), "panel.db"), lang="en",
                                  cookie_secure=False, passkey_enabled=False, apikey_enabled=True,
                                  admin_require_mfa=False))
panel_app = FastAPI()
panel_app.include_router(panel.router())
ada = panel.create_user("ada", password="a long probe password 4711", is_admin=True)
bob = panel.create_user("bob", password="a long probe password 4711")
pc = TestClient(panel_app, base_url=BASE, follow_redirects=False)
pc.cookies.set(panel.session_cookie_name, panel.store.create_session(ada, 86400, True, "password",
                                                                     factors=["password"]))
pc.cookies.set(panel.csrf_cookie_name, "csrfProbeToken0123456789abcdefgh")
hdr = {"X-CSRF-Token": "csrfProbeToken0123456789abcdefgh"}
for path, body in (("keys", {"name": "ci"}), ("password", {"password": "another long probe password 0815"})):
    r = pc.post(f"/auth/admin/api/users/999999/{path}", json=body, headers=hdr)
    assert r.status_code == 404, (path, r.status_code, r.text[:200])
    r = pc.post(f"/auth/admin/api/users/{bob}/{path}", json=body, headers=hdr)
    assert r.status_code == 200, (path, r.status_code, r.text[:200])
ok("8–9: the panel creates no key and sets no password for an account that does not exist (404, no 500); for one "
   "that does both still work")

# ══ 10.–14. bodies of the wrong type for the panel and the key routes (T-215) ═══════════════════════════════════
users = "/auth/admin/api/users"
for body, field in (({"username": "nina", "display_name": [None]}, "display_name"),
                    ({"username": "nina", "display_name": "x\x07y"}, "display_name"),
                    ({"username": "nina", "display_name": "x" * 151}, "display_name"),
                    ({"username": True}, "username"), ({"username": "nina", "email": 5}, "email"),
                    ({"username": "nina", "password": True}, "password")):
    r = pc.post(users, json=body, headers=hdr)
    assert r.status_code == 400, (field, r.status_code, r.text[:200])
assert panel.store.get_user_by_name("nina") is None, "a refused account was created"
r = pc.post(users, json={"username": "nina", "display_name": "  Nina N.  "}, headers=hdr)
assert r.status_code == 200 and panel.get_user(r.json()["id"])["display_name"] == "Nina N.", r.text[:200]
r = pc.post(users, json={"username": "nils", "display_name": ""}, headers=hdr)
assert r.status_code == 200 and panel.get_user(r.json()["id"])["display_name"] in (None, "nils"), r.text[:200]
ok("10–11: the panel creates no account from a display name, user name, address or password that is no text, nor "
   "from a display name with a control character or above 150 characters (400, no 500); a plain one is trimmed")

for body in ({"name": []}, {"name": "ci", "expires_days": 106751991146512}, {"name": "ci", "expires_days": -36501}):
    r = pc.post(f"/auth/admin/api/users/{ada}/keys", json=body, headers=hdr)
    assert r.status_code == 400, (body, r.status_code, r.text[:200])
    r = pc.post("/auth/apikeys", json=body, headers=hdr)
    assert r.status_code == 400, (body, r.status_code, r.text[:200])
for days in (36500, -36500):
    assert panel.create_api_key(ada, name="edge", expires_days=days)["key"].startswith("tsk_"), days
try:
    panel.create_api_key(ada, name="edge", expires_days=36501)
    raise AssertionError("a key beyond KEY_MAX_DAYS was made")
except ValueError:
    pass
ok("12–13: no key with a name that is no text or a lifetime beyond 36500 days, from the panel or the account page's "
   "route (400, no 500); 36500 days either way still works")

r = pc.post(f"/auth/admin/api/users/{bob}/password", json={"password": True}, headers=hdr)
assert r.status_code == 400, (r.status_code, r.text[:200])
ok("14: the panel's password reset with a password that is no text: 400, no 500")

# ══ 15.–16. the remaining panel routes and the account page (T-223) ═══════════════════════════════════════════
inviting = TinySesam(TinySesamConfig(db_path=os.path.join(tempfile.mkdtemp(), "invite.db"), lang="en", base_url=BASE,
                                     cookie_secure=False, passkey_enabled=False, magiclink_enabled=True,
                                     resource_locks_enabled=True, admin_require_mfa=False))
inviting_app = FastAPI()
inviting_app.include_router(inviting.router())
ida = inviting.create_user("ada", password="a long probe password 4711", is_admin=True)
ic = TestClient(inviting_app, base_url=BASE, follow_redirects=False)
ic.cookies.set(inviting.session_cookie_name, inviting.store.create_session(ida, 86400, True, "password",
                                                                           factors=["password"]))
ic.cookies.set(inviting.csrf_cookie_name, "csrfProbeToken0123456789abcdefgh")
for email in (1, [], {"a": "b"}, True):
    r = ic.post("/auth/admin/api/invite", json={"email": email, "roles": []}, headers=hdr)
    assert r.status_code == 400, (email, r.status_code, r.text[:200])
assert not inviting.store._all("SELECT 1 FROM magic_token WHERE purpose='invite'"), "a refused invitation was stored"
r = ic.post("/auth/admin/api/invite", json={"email": "", "roles": []}, headers=hdr)
assert r.status_code == 200 and r.json()["url"].startswith(f"{BASE}/"), (r.status_code, r.text[:200])
ok("15: an invitation with an address that is no text: 400 and nothing stored, no 500; without an address it works")

other = panel.store.create_session(ada, 86400, True, "password", ua="curl/8.0", factors=["password"])
for scope in (None, 5, [], "some", "ALL"):
    r = pc.post("/auth/sessions/revoke", json={"scope": scope}, headers=hdr)
    assert r.status_code == 400, (scope, r.status_code, r.text[:200])
    assert panel.store.get_session(other) is not None, f"scope {scope!r} was refused but ended the other session"
r = pc.post("/auth/sessions/revoke", json={}, headers=hdr)
assert r.status_code == 200 and panel.store.get_session(other) is None, (r.status_code, r.text[:200])
ok("16: ending the own sessions with a scope other than all/others: 400 and nothing ended, no 500; without a scope "
   "it ends the others as before")

for body in ({"name": "vault\x1b", "secret": "4711"}, {"name": "vault", "secret": "4711", "label": "a\x1fb"},
             {"name": "vault", "secret": "4711", "label": []}, {"name": 5, "secret": "4711"},
             {"name": "vault", "secret": {"a": 1}}, {"name": "va\u202eult", "secret": "4711"}):
    r = ic.post("/auth/admin/api/resources", json=body, headers=hdr)
    assert r.status_code == 400, (body, r.status_code, r.text[:200])
assert not inviting.list_resource_secrets(), "a refused resource secret was stored"
for name, label in (("vault\x1b", None), ("vault", "a\nb")):
    try:
        inviting.set_resource_secret(name, "4711", label=label)
        raise AssertionError(f"set_resource_secret took {name!r}/{label!r}")
    except ValueError:
        pass
r = ic.post("/auth/admin/api/resources", json={"name": " vault ", "secret": "4711", "label": "Vault"}, headers=hdr)
assert r.status_code == 200 and [x["name"] for x in inviting.list_resource_secrets()] == ["vault"], r.text[:200]
ok("17–18: no resource secret with a name or label holding a control or format character, nor one whose name, label "
   "or secret is no text (400, no 500; also through set_resource_secret); a plain one is stored, its name trimmed")

iwen = inviting.create_user("wen", password="a long probe password 4711")
wc = TestClient(inviting_app, base_url=BASE, follow_redirects=False)
wc.cookies.set(inviting.session_cookie_name, inviting.store.create_session(iwen, 86400, True, "password",
                                                                          factors=["password"]))
wc.cookies.set(inviting.csrf_cookie_name, "csrfProbeToken0123456789abcdefgh")
for new in (1, True, ["x" * 20], {"a": "b"}):
    r = wc.post("/auth/password", json={"current": "a long probe password 4711", "new": new}, headers=hdr)
    assert r.status_code == 400, (new, r.status_code, r.text[:200])
    assert inviting.password_policy_error(new) is not None, new
r = wc.post("/auth/password", json={"current": "a long probe password 4711", "new": "another long password 42"},
            headers=hdr)
assert r.status_code == 200, (r.status_code, r.text[:200])
ok("19: a new password that is no text: 400 from the account page's route and a finding of password_policy_error, "
   "no 500; a plain one is set")

print("fuzz findings: all regressions green")
