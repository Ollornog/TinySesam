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

print("fuzz findings: all regressions green")
