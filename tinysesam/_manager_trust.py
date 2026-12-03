"""Building block `trust` of `TinySesam`: trusted browsers (T-209) — "trust this browser", the TOTP step skipped.

After a correct authenticator code at sign-in the TOTP page offers "trust this browser for N days"
(`mfa_remember_days`). Ticked, TinySesam sets an HttpOnly cookie with 32 random bytes (`__Host-tinysesam_trust` over
HTTPS, SameSite=Lax, path `/`) and keeps only its peppered digest (`Store.token_digest(…, "trusted")`) with the account,
the expiry and a short label for the account page. At the next sign-in the first factor goes through the building
blocks as always (`login_password`, `login_pin`: throttle, lock, log lines unchanged); only when what is open after it
is exactly the TOTP step, the account may use the trust (`_trust_offered`: the switch, TOTP on, administrators only
with `mfa_remember_admins`) and the cookie names a live row of THIS account, the step is marked done by the factor
`trusted_browser` (`_complete_step`) — the audit line `trusted_browser_used` and the security-log line
`second factor skipped` say so. The global sign-in counts `trusted_browser` for its TOTP step (`_global_done`); a route
chain that names TOTP, a step-up and `_require_fresh` do not.

Methods of `TinySesam`, loaded on first use (T-112). The rows live in the store part `trust`; every end of trust
other than a revocation is `Store.end_trust` in the core (password, PIN, TOTP, sessions, lock) or the cascade of the
account.
"""

from __future__ import annotations

import json
import time
from typing import Optional

from fastapi import Request

from . import security

#: The cookie's base name (`_cookie_name` puts `__Host-` in front where the browser allows it).
COOKIE = "tinysesam_trust"
#: The factor word the skipped TOTP step carries in the session's factor list.
FACTOR = "trusted_browser"
#: T-208: the proof cookie the page's script sets (`<challenge>.<signature>`), the one-time challenge in the flow table,
#: how long it lives, and the bytes the browser's key signs in front of the challenge.
PROOF_COOKIE = "tinysesam_trust_proof"
CHALLENGE_FLOW = "trustch:"
CHALLENGE_TTL = 120
SIGNED_PREFIX = b"tinysesam-trusted-browser:"
#: The browser's key in IndexedDB: one database, one store, one entry (the trust cookie is one per browser too).
_TRUST_JS_DB = """
function tsTrustDb(op,val){return new Promise((ok,no)=>{const r=indexedDB.open('tinysesam-trust',1);
r.onupgradeneeded=()=>r.result.createObjectStore('keys');r.onerror=()=>no(r.error);
r.onsuccess=()=>{const db=r.result,tx=db.transaction('keys',op==='put'?'readwrite':'readonly'),s=tx.objectStore('keys'),
q=op==='put'?s.put(val,'key'):s.get('key');q.onsuccess=()=>ok(q.result);q.onerror=()=>no(q.error);tx.oncomplete=()=>db.close()}})}
const tsB64u=a=>btoa(String.fromCharCode(...new Uint8Array(a))).replace(/[+]/g,'-').replace(/[/]/g,'_').replace(/=+$/,'');
"""
#: The TOTP page: the box ticked, a non-extractable key pair is made, its private key kept, its public key sent along.
_TRUST_JS_GRANT = """
(()=>{const box=document.querySelector('input[name=trust]');if(!box)return;const form=box.form;let sent=false;
form.addEventListener('submit',async ev=>{if(sent||!box.checked)return;ev.preventDefault();sent=true;
try{if(!(window.crypto&&crypto.subtle&&window.indexedDB))throw new Error('no WebCrypto');
const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
await tsTrustDb('put',pair.privateKey);
const k=document.createElement('input');k.type='hidden';k.name='trust_key';
k.value=tsB64u(await crypto.subtle.exportKey('spki',pair.publicKey));form.append(k)}catch(e){}
form.requestSubmit(ev.submitter||undefined)})})();
"""
#: The sign-in and PIN pages: with a key in IndexedDB, a fresh challenge signed into the proof cookie, then the form.
_TRUST_JS_PROVE = """
(()=>{if(!(window.crypto&&crypto.subtle&&window.indexedDB))return;
const csrf=()=>{const m=document.cookie.split('; ').find(c=>c.startsWith(__CSRF__+'='));return m?m.slice(__CSRF__.length+1):''};
document.querySelectorAll('form').forEach(form=>{const a=form.getAttribute('action')||'';
if(form.dataset.tsTrust!=='prove'&&!__FORMS__.some(p=>a.endsWith(p)))return;let sent=false;
form.addEventListener('submit',async ev=>{if(sent)return;ev.preventDefault();sent=true;
try{const key=await tsTrustDb('get');if(key){
const r=await fetch(__CHALLENGE__,{method:'POST',headers:{'X-CSRF-Token':csrf()}});const j=r.ok?await r.json():{};
if(j.challenge){const sig=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,
new TextEncoder().encode(__PREFIX__+j.challenge));
document.cookie=__PROOF__+'='+j.challenge+'.'+tsB64u(sig)+'; path=/; max-age=60; samesite=strict'+__SECURE__}}}catch(e){}
form.requestSubmit(ev.submitter||undefined)})})})();
"""
#: Browser and system names for the label on the account page — a hint for the person, never used to decide.
_BROWSERS = (("Edg/", "Edge"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Safari/", "Safari"))
_SYSTEMS = (
    ("Android", "Android"),
    ("iPhone", "iOS"),
    ("iPad", "iOS"),
    ("Windows", "Windows"),
    ("Mac OS", "macOS"),
    ("Linux", "Linux"),
)


def _trust_cookie(self) -> str:
    """The trust cookie's name: host-only, never with `cookie_domain` (a neighbour must not plant or read it)."""
    return self._cookie_name(COOKIE, host_only=True)


def _administers(self, user) -> bool:
    """Does this account administer — the owner, the admin flag, or an area administrator role (ADR-17)?"""
    row = self._as_dict(user) if user is not None else None
    if not row:
        return False
    if row.get("is_admin") or row.get("is_owner"):
        return True
    return bool(self._delegate_scopes({**row, "_via": "session"}))


def _trust_offered(self, user) -> bool:
    """May this account skip its TOTP step in a trusted browser? The switch, TOTP on, and for an account that
    administers only with `mfa_remember_admins`."""
    cfg = self.cfg
    if user is None or int(cfg.mfa_remember_days or 0) <= 0 or not cfg.totp_enabled:
        return False
    return bool(cfg.mfa_remember_admins) or not self._administers(user)


def _trusted_row(self, request: Request, user_id) -> Optional[dict]:
    """The live trust row the request's cookie names for THIS account — or None (no cookie, unknown, expired, another
    account's)."""
    raw = request.cookies.get(self._trust_cookie()) or ""
    if not raw or len(raw) > 128:
        return None
    row = self.store.trust_by_digest(self.store.token_digest(raw, "trusted"))
    if row is None or int(row["user_id"]) != int(user_id):
        return None
    return dict(row)


def _trust_skip(self, request: Request, token: str, user_id) -> Optional[str]:
    """After the first factor of a sign-in (`login_password`, `login_pin`): skip the TOTP step in a trusted browser.
    Returns the new session token (the session is now full — or at the next step of a longer chain), else None."""
    s = self.store.get_session(token)
    if not s or s["mfa_ok"] or int(s["user_id"]) != int(user_id):
        return None
    done = json.loads(s["factors_done"] or "[]")
    if (
        FACTOR in done
        or self._next_login_step(user_id, done, setup=self._setup_session(s)) != "totp"
        or not self.store.has_confirmed_totp(user_id)
    ):
        return None
    account = self.store.get_user(user_id)
    if account is None or not self._trust_offered(account):
        return None
    row = self._trusted_row(request, user_id)
    if row is None:
        return None
    if not self._trust_proven(request, row):
        # T-208: the cookie alone (a copy of it) does not count — the TOTP step stays.
        self.audit("trusted_browser_unproven", account["username"], self.client_ip(request), f"id={int(row['id'])}")
        return None
    self.store.trust_touch(row["id"])
    ip = self.client_ip(request)
    self.audit("trusted_browser_used", account["username"], ip, f"id={int(row['id'])}")
    security.seclog.info(
        "%s user=%s ip=%s method=%s",
        security.LOG_TRUST_SKIP,
        security.for_log(str(account["username"])),
        security.for_log(ip),
        FACTOR,
    )
    new = self._complete_step(token, FACTOR) or token
    # Never a fresh confirmation (`_require_fresh`, `require_mfa`, the panel): the session is signed in, but the
    # skipped step confirmed nothing now — new access asks the reauth page as after any older sign-in.
    self.store.backdate_confirmation(new, 0)
    return new


def _trust_issue(self, request: Request, user_id, public_key: str = "") -> Optional[str]:
    """Trust this browser for `mfa_remember_days` (`login_totp(…, trust=…)` after a correct code at sign-in): a new row
    and the token for the cookie (`LoginResult.set_cookie` puts it there, `_trust_set_cookie`). `public_key`: the
    browser's key (T-208, base64url SPKI, P-256) — without a usable one only with `mfa_remember_without_webcrypto`.
    None when the account may not (or the browser brought no key)."""
    account = self.store.get_user(user_id)
    if account is None or not self._trust_offered(account):
        return None
    key = self._trust_key(public_key)
    if not key and not self.cfg.mfa_remember_without_webcrypto:
        self.audit("trusted_browser_refused", account["username"], self.client_ip(request), "reason=no_key")
        return None
    import secrets

    days = int(self.cfg.mfa_remember_days)
    raw = secrets.token_urlsafe(32)
    tid = self.store.trust_add(
        int(user_id),
        self.store.token_digest(raw, "trusted"),
        int(time.time()) + days * 86400,
        self._trust_label(request.headers.get("user-agent")),
        key,
    )
    self.audit(
        "trusted_browser_added",
        account["username"],
        self.client_ip(request),
        f"id={tid} days={days} key={'yes' if key else 'no'}",
    )
    return raw


def _trust_set_cookie(self, response, raw: str) -> None:
    """The trust cookie in `response`: HttpOnly, host-only (`__Host-` over HTTPS), SameSite=Lax, path `/`, for the days."""
    response.set_cookie(
        self._trust_cookie(),
        raw,
        max_age=int(self.cfg.mfa_remember_days) * 86400,
        httponly=True,
        secure=self.cfg.cookie_secure,
        samesite="lax",
        path="/",
    )


def _trust_key(self, value) -> str:
    """The browser's public key as stored (base64url SPKI) when `value` is one of ECDSA P-256 — else ""."""
    if not isinstance(value, str) or not 0 < len(value) <= 256:
        return ""
    from cryptography.hazmat.primitives.asymmetric import ec

    try:
        key = self._trust_spki(value)
    except (ValueError, TypeError):
        return ""
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        return ""
    return value.rstrip("=")


def _trust_proof_cookie(self) -> str:
    """The short-lived cookie the page's script sets with `<challenge>.<signature>` (T-208) — host-only."""
    return self._cookie_name(PROOF_COOKIE, host_only=True)


def _trust_challenge(self, request: Request) -> Optional[str]:
    """A fresh one-time challenge for the key-bound trust the request's cookie names (T-208) — None without one. The
    challenge lives `CHALLENGE_TTL` seconds and names the row; `_trust_proven` consumes it."""
    import secrets

    raw = request.cookies.get(self._trust_cookie()) or ""
    if not raw or len(raw) > 128:
        return None
    row = self.store.trust_by_digest(self.store.token_digest(raw, "trusted"))
    if row is None or not row["public_key"]:
        return None
    nonce = secrets.token_urlsafe(32)
    self.store.put_flow(CHALLENGE_FLOW + nonce, {"trust": int(row["id"])}, ttl=CHALLENGE_TTL)
    return nonce


def _trust_proven(self, request: Request, row) -> bool:
    """Does the request prove the browser's key for this trust row (T-208)? A row with a public key wants the proof
    cookie: a challenge of THIS row, consumed once, and an ECDSA P-256 / SHA-256 signature over
    `SIGNED_PREFIX ‖ challenge` by that key. A row without a key counts only with `mfa_remember_without_webcrypto`."""
    if not row["public_key"]:
        return bool(self.cfg.mfa_remember_without_webcrypto)
    proof = request.cookies.get(self._trust_proof_cookie()) or ""
    challenge, _, signature = proof.partition(".")
    if not challenge or not signature or len(proof) > 400:
        return False
    flow = self.store.pop_flow(CHALLENGE_FLOW + challenge)
    if not flow or flow.get("trust") != int(row["id"]):
        return False
    import base64
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    try:
        raw = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
        key = self._trust_spki(row["public_key"])
        if len(raw) != 64 or not isinstance(key, ec.EllipticCurvePublicKey):
            return False
        # WebCrypto signs as r ‖ s (32 bytes each); `cryptography` verifies the ASN.1 form.
        asn1 = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        key.verify(asn1, SIGNED_PREFIX + challenge.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, TypeError, UnicodeEncodeError):
        return False
    return True


def _trust_script_file(self, request: Request) -> str:
    """`GET /auth/trusted-browsers.js` (T-213): both page scripts as one file for an application's OWN sign-in and TOTP
    pages — `<script nonce="…" src="/auth/trusted-browsers.js"></script>`. It makes the key where a form has the box
    `name=trust`, and signs the challenge on submit of a form `data-ts-trust="prove"` (or one posting to the built-in
    sign-in or PIN route); the challenge address carries the mount prefix of this request."""
    body = _TRUST_JS_DB + _TRUST_JS_GRANT + _TRUST_JS_PROVE
    return self._trust_fill(body).replace("__TS_P__", self.browser_path(request, ""))


def _trust_fill(self, js: str) -> str:
    """The page script with this configuration's names: the challenge route, the proof and CSRF cookies, the forms."""
    import json as _json

    secure = "; secure" if self.cfg.cookie_secure else ""
    return (
        js.replace("__CHALLENGE__", _json.dumps("__TS_P__/auth/trusted-browsers/challenge"))
        .replace("__PROOF__", _json.dumps(self._trust_proof_cookie()))
        .replace("__CSRF__", _json.dumps(self.csrf_cookie_name))
        .replace("__SECURE__", _json.dumps(secure))
        .replace("__PREFIX__", _json.dumps(SIGNED_PREFIX.decode("ascii")))
        .replace("__FORMS__", _json.dumps([self.cfg.login_path, "/auth/pin"]))
    )


def _trust_script(self, kind: str) -> str:
    """The page script of the browser's key (T-208): `grant` on the TOTP page (a non-extractable ECDSA P-256 key pair
    into IndexedDB, its public key into the form), `prove` on the sign-in and PIN pages (a challenge signed by that key
    into the proof cookie before the form goes). No WebCrypto or no key: the form goes as it is. The response's nonce
    is added by the page."""
    js = _TRUST_JS_DB + (_TRUST_JS_GRANT if kind == "grant" else _TRUST_JS_PROVE)
    return f"<script>{self._trust_fill(js)}</script>"


def _trusted_view(self, request: Optional[Request], user_id) -> list:
    """The account page's list: `[{id, label, created_at, expires_at, last_used, current}]` — `current` for the
    browser of this request; None where the request cannot tell (no request, or one on an application's host, which
    never gets the host-only trust cookie, `_trust_cookie_here`). One source for the page and `account_overview`
    (T-212), which leaves out the `id`."""
    known = request is not None and self._trust_cookie_here(request)
    here = self._trusted_row(request, user_id) if known else None
    return [
        {
            "id": int(r["id"]),
            "label": r["label"] or "—",
            "created_at": int(r["created_at"]),
            "expires_at": int(r["expires_at"]),
            "last_used": r["last_used"],
            "current": (bool(here and int(here["id"]) == int(r["id"])) if known else None),
        }
        for r in self.store.trust_list(user_id)
    ]


def _trust_cookie_here(self, request: Request) -> bool:
    """Does the browser send the trust cookie to this request? It is host-only on TinySesam's own host (the host of
    `base_url`): a request to another host — an application's `/.tinysesam/account.json` — never carries it, so
    "not this browser" cannot be told from "unknown" there (T-212). Without a `base_url` (a library on its own origin)
    every request is on the own host."""
    own = security.host_name(self.cfg.base_url)
    if not own:
        return True
    h = request.headers
    return security.host_name((h.get("x-forwarded-host") or h.get("host") or "").split(",")[0]) == own


def _trust_revoke(self, request: Request, user_id, trust_id=None, *, by: str = "self") -> int:
    """Revoke one trusted browser (`trust_id`) or all of the account (None); audit `trusted_browser_revoked`."""
    n = self.store.trust_revoke(int(user_id), trust_id)
    account = self.store.get_user(user_id)
    self.audit(
        "trusted_browser_revoked",
        account["username"] if account else None,
        self.client_ip(request),
        f"uid={int(user_id)} {'id=' + str(int(trust_id)) if trust_id is not None else 'all'} n={n} by={by}",
    )
    return n


def _trust_section(self, ctx: dict) -> str:
    """The account page's section "Trusted browsers": one line per browser with its own revoke form, and "revoke
    all" — forms with the CSRF field that work without script; the page's script sends them and reloads (T-212: the
    action page `trusted_browsers` stays itself and marks its way back as done), like a program's revocation."""
    from . import templates as _t

    items = ctx.get("trusted")
    if items is None:
        return ""
    t, e = self.t, _t._e

    def when(ts) -> str:
        return time.strftime("%Y-%m-%d", time.gmtime(int(ts))) if ts else "—"

    action = "__TS_P__/auth/trusted-browsers/revoke"
    lines = (
        "".join(
            f"<li id=tb_{int(b['id'])}><b>{e(b['label'])}</b>"
            + (f" <span class=badge>{e(t('acc.trusted_here'))}</span>" if b["current"] else "")
            + f"<br><small class=msg>{e(t('acc.trusted_since'))} {e(when(b['created_at']))} · "
            f"{e(t('acc.trusted_until'))} {e(when(b['expires_at']))} · {e(t('acc.device_last'))} {e(when(b['last_used']))}"
            f"</small><form method=post class=tbrevoke action='{action}'>{_t._cf(ctx)}"
            f"<input type=hidden name=id value='{int(b['id'])}'>"
            f"<button type=submit class=warn>{e(t('acc.trusted_revoke'))}</button></form></li>"
            for b in items
        )
        or f"<li>{e(t('acc.trusted_none'))}</li>"
    )
    every = (
        f"<form method=post class=tbrevoke action='{action}'>{_t._cf(ctx)}<input type=hidden name=all value=1>"
        f"<button type=submit class=warn id=tb_all>{e(t('acc.trusted_revoke_all'))}</button></form>"
        if items
        else ""
    )
    return (
        f"<div class=sec><h2 id=trusted>{e(t('acc.trusted'))}</h2>"
        f"<p class='msg evhint'>{e(t('acc.trusted_hint', days=int(self.cfg.mfa_remember_days)))}</p>"
        f"<ul id=tblist>{lines}</ul>{every}</div>"
    )


def _trust_spki(self, value: str):
    """A public key from base64url SubjectPublicKeyInfo (as WebCrypto exports `spki`), read as PEM."""
    import base64
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    return load_pem_public_key(
        b"-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(raw) + b"-----END PUBLIC KEY-----\n"
    )


def _trust_label(self, user_agent) -> str:
    """A short label for the account page from the user agent ("Firefox · Linux") — never used to decide."""
    ua = str(user_agent or "")
    browser = next((name for mark, name in _BROWSERS if mark in ua), "")
    system = next((name for mark, name in _SYSTEMS if mark in ua), "")
    return " · ".join(x for x in (browser, system) if x) or "—"
