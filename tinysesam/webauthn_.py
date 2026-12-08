"""Passkey / WebAuthn — registration (signed-in user) + passwordless login (discoverable).

Uses py_webauthn (extra `[passkey]`). Challenges live briefly in the store (flow) and are bound to
the browser by an httponly cookie. Passkeys are phishing-resistant → count as a
full login (no additional TOTP needed).

Origin/RP must match the real domain (config.rp_id = domain without scheme/port, config.origin =
exact browser origin). Testable via http://localhost, in production only over HTTPS.
"""

from __future__ import annotations
import base64
import hashlib
import json as _json
import secrets
from typing import Optional

from fastapi import Request, HTTPException
from fastapi.responses import Response, JSONResponse

from . import errors, security

_WAFLOW = "tinysesam_waflow"


def _missing_extra(e: ModuleNotFoundError) -> "errors.MissingExtra":
    """Turn a bare import error into a message that says what to do.

    The extras are deliberately imported LAZILY here (only on use). The price for that was,
    up to 0.18.0, a `ModuleNotFoundError: webauthn` in the middle of the sign-in — for the operator
    a defect, when only one word was missing in the install command."""
    return errors.MissingExtra(
        f"The extra [passkey] is not installed (pip install 'tinysesam[passkey]') — missing: {e.name or 'webauthn'}.",
        extra="passkey",
    )


def expected_origins(cfg) -> list:
    """The origins a passkey ceremony may come from: `origin` (one or a list) and the related origins of another
    domain (T-191, `passkey_related_origins`) — read per ceremony."""
    own = cfg.origin if isinstance(cfg.origin, (list, tuple)) else [cfg.origin]
    return [str(o) for o in own] + [str(o) for o in (getattr(cfg, "passkey_related_origins", None) or [])]


def related_origins_document(auth) -> Response:
    """`GET /.well-known/webauthn` (T-191, WebAuthn Level 3 "related origin requests"): the browser on an origin of
    another domain asks `https://<rp_id>/.well-known/webauthn` whether it may use the RP ID. `{"origins": […]}` as
    `application/json`, or 404 without related origins. Public by design — it names host names the sign-in pages
    show anyway, nothing of an account."""
    related = [str(o) for o in (getattr(auth.cfg, "passkey_related_origins", None) or [])]
    if not related:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    return JSONResponse({"origins": related}, headers={"Cache-Control": "public, max-age=300"})


def register_passkey_routes(router, auth):
    cfg = auth.cfg

    @router.get("/.well-known/webauthn", include_in_schema=False)
    def related_origins():
        return related_origins_document(auth)

    from webauthn import (
        generate_registration_options,
        verify_registration_response,
        generate_authentication_options,
        verify_authentication_response,
        options_to_json,
    )
    from webauthn.helpers.structs import (
        PublicKeyCredentialDescriptor,
        AuthenticatorSelectionCriteria,
        ResidentKeyRequirement,
        UserVerificationRequirement,
    )
    from webauthn.helpers import base64url_to_bytes, bytes_to_base64url

    def _uv_request(cfg):
        """The user verification as a WebAuthn value — `required` (default) or `preferred` (B2-10).

        A passkey signs in **alone** in TinySesam. Without user verification it proves only
        possession of the key: the unlocked computer, the inserted stick, the phone briefly put
        down. That is why `required` is the default — and the response is also checked at
        login, not just requested."""
        kind = str(getattr(cfg, "passkey_user_verification", "required") or "required")
        return UserVerificationRequirement.REQUIRED if kind == "required" else UserVerificationRequirement.PREFERRED

    if str(getattr(cfg, "passkey_user_verification", "required")) != "required":
        security.seclog.warning(
            "passkey_user_verification=%r: A passkey without user verification signs in on its own and "
            "then only proves possession of the key — an unlocked computer or a "
            "plugged-in stick suffices. This is a deliberate decision for old "
            "authenticators; for new deployments the value belongs on 'required'.",
            cfg.passkey_user_verification,
        )

    def _set_flow_cookie(resp, fk):
        # `__Host-` in front, where possible (A-1): a flow cookie planted by a neighboring subdomain
        # attached the victim to the attacker's challenge.
        auth._set_flow_cookie(resp, _WAFLOW, fk, max_age=300)

    # ---------- Registration (signed-in user) ----------
    @router.post("/auth/passkey/register/begin")
    def reg_begin(request: Request):
        auth.require_csrf(request, request.headers.get("x-csrf-token"))
        # CREATING a passkey requires an interactive session. `current_user()` was not enough
        # here: it accepts an API key, and for a real key the
        # CSRF check does not apply anyway (`_csrf_dispensable`). A leaked CI key thereby registered
        # a passkey OF ITS OWN — and a passkey is a full login: through it
        # the key got a fresh interactive session and suddenly stood in front of exactly the
        # `require_mfa()` routes that have locked it out since R3-3. The creation was the
        # lever by which the bolt against the silently degrading key was bypassed.
        # T-34: the setup pass after a sign-in link may register the passkey it offers — a half
        # session, never a key (`_setup_user` reads only the session cookie).
        full = auth.session_user(request)
        u = full or auth._setup_user(request, "passkey") or auth.require_session(request)
        # B-12: from a FULL session a new passkey wants a fresh confirmation — a passkey signs in
        # alone and outlives sign-out, password change and session expiry, so a stolen cookie must
        # not be able to turn itself into one. The setup pass (half session, fresh from the link) is
        # not asked again.
        if full is not None:
            auth._require_fresh(request, full)
        existing = auth.store.list_webauthn(u["id"])
        opts = generate_registration_options(
            rp_id=cfg.rp_id,
            rp_name=cfg.rp_name,
            # T-56: 64 bytes that reveal nothing (WebAuthn L3 §14.6.1), no longer the sequential account ID.
            user_id=auth._webauthn_user_handle(u["id"]),
            user_name=u["username"],
            user_display_name=u["display_name"] or u["username"],
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED, user_verification=_uv_request(cfg)
            ),
            exclude_credentials=[
                PublicKeyCredentialDescriptor(id=base64url_to_bytes(c["credential_id"])) for c in existing
            ],
        )
        fk = secrets.token_urlsafe(24)
        auth.store.put_flow(
            "wareg:" + fk, {"challenge": bytes_to_base64url(opts.challenge), "user_id": u["id"]}, ttl=300
        )
        resp = Response(content=options_to_json(opts), media_type="application/json")
        _set_flow_cookie(resp, fk)
        return resp

    @router.post("/auth/passkey/register/finish")
    async def reg_finish(request: Request, name: str = "", next: str = ""):
        auth.require_csrf(request, request.headers.get("x-csrf-token"))
        full = auth.session_user(request)
        setup = None if full else auth._setup_user(request, "passkey")
        u = setup or auth.require_session(request)  # same bolt as at begin
        if full is not None:
            auth._require_fresh(request, full)  # B-12, as at begin
        fk = request.cookies.get(auth.flow_cookie_name(_WAFLOW))
        flow = auth.store.pop_flow("wareg:" + fk) if fk else None
        if not flow:
            raise HTTPException(400, auth.t("api.passkey_reg_expired"))
        # The new factor belongs to the account that is signed in here — not to the one from the
        # flow cookie. Whoever can set a cookie via a subdomain would otherwise slip in a
        # foreign flow and the passkey would land on another account.
        if flow["user_id"] != u["id"]:
            raise HTTPException(400, auth.t("api.passkey_reg_expired"))
        body = await request.body()
        # T-56 (WebAuthn L3 §7.1, step "verify that the UV bit … is set" when user verification is required): the
        # registration demands the same verification as the sign-in. Up to 0.25.x it only requested it — an
        # authenticator that answered without verifying registered a passkey that `required` then refused at every
        # sign-in; and the request alone binds nobody, the response is what counts.
        try:
            v = verify_registration_response(
                credential=body.decode(),
                expected_challenge=base64url_to_bytes(flow["challenge"]),
                expected_rp_id=cfg.rp_id,
                expected_origin=expected_origins(cfg),
                require_user_verification=(str(cfg.passkey_user_verification) == "required"),
            )
        except Exception as e:
            # A refused answer is the browser's or the authenticator's, not a server fault: 400 instead of a 500
            # with a stack trace. The exception type goes to the audit line, never its text (it can carry the request).
            auth.audit("passkey_create_failed", u["username"], auth.client_ip(request), f"reason={type(e).__name__}")
            raise HTTPException(400, auth.t("api.passkey_reg_failed")) from e
        try:
            transports = _json.loads(body).get("response", {}).get("transports")
        except Exception:
            transports = None
        auth.store.add_webauthn(
            flow["user_id"],
            bytes_to_base64url(v.credential_id),
            bytes_to_base64url(v.credential_public_key),
            v.sign_count,
            transports,
            name or "Passkey",
        )
        # A new passkey is a new full login path on this account. Up to 0.18.x
        # it came about without a trace — whoever set it up secretly left nothing behind (B5-01).
        auth.audit("passkey_create", u["username"], auth.client_ip(request), f"name={name or 'Passkey'}")
        auth._security_event("passkey_added", u["id"], name=name or "Passkey")
        if setup is not None:
            # T-34: a step of the setup pass — where next, and the full session once it is complete.
            token = auth._setup_record(request, "passkey")
            current = token or request.cookies.get(auth.session_cookie_name)
            resp = JSONResponse(
                {
                    "ok": True,
                    "other_sessions": 0,
                    "next": auth._login_redirect_after(request, current, u["id"], auth.safe_next(next, request)),
                }
            )
            if token:
                auth.set_cookie(resp, token)
            auth._delete_flow_cookie(resp, _WAFLOW)
            return resp
        resp = JSONResponse({"ok": True, "other_sessions": auth.count_other_sessions(request, u)})  # B1-7
        # The flow is consumed (pop_flow) — the cookie for it binds nothing any more and would only
        # keep going along to every app (B-20). OIDC and SAML delete theirs on the way back as well.
        auth._delete_flow_cookie(resp, _WAFLOW)
        return resp

    # ---------- Passwordless login (discoverable credential) ----------
    @router.post("/auth/passkey/login/begin")
    def login_begin(request: Request):
        auth.require_csrf(request, request.headers.get("x-csrf-token"))
        # Throttling like at every other login entry point (B2-10). Without it this was the only
        # sign-in path without a brake: every call also created a `flow` row that expires only
        # after five minutes — a convenient way to make the database grow.
        if not auth._rate_ok(auth.client_ip(request)):
            raise HTTPException(429, auth.t("err.rate"))
        opts = generate_authentication_options(rp_id=cfg.rp_id, user_verification=_uv_request(cfg))
        fk = secrets.token_urlsafe(24)
        auth.store.put_flow("walogin:" + fk, {"challenge": bytes_to_base64url(opts.challenge)}, ttl=300)
        resp = Response(content=options_to_json(opts), media_type="application/json")
        _set_flow_cookie(resp, fk)
        return resp

    @router.post("/auth/passkey/login/finish")
    async def login_finish(request: Request, next: str = ""):
        auth.require_csrf(request, request.headers.get("x-csrf-token"))
        fk = request.cookies.get(auth.flow_cookie_name(_WAFLOW))
        flow = auth.store.pop_flow("walogin:" + fk) if fk else None
        if not flow:
            raise HTTPException(400, auth.t("api.passkey_login_expired"))
        ip_raw = auth.client_ip(request)
        if not auth._rate_ok(ip_raw):
            raise HTTPException(429, auth.t("err.rate"))
        body = await request.body()
        data = _json.loads(body)
        row = auth.store.get_webauthn_by_credid(data.get("id") or data.get("rawId"))
        if not row:
            # An unknown key is a failed attempt like any other — with the
            # event word the fail2ban jail matches on. Up to 0.18.x the
            # passkey path left no trace at all: neither creation nor deletion nor failed sign-in
            # (B2-10, B5-01). Whoever probed here did so unobserved.
            security.seclog.warning(
                "%s user=%s ip=%s method=passkey reason=unknown_key",
                security.log_event("passkey"),
                "?",
                security.for_log(ip_raw),
            )
            auth.audit("passkey_unknown", None, ip_raw)
            raise HTTPException(400, auth.t("api.passkey_unknown"))
        try:
            v = verify_authentication_response(
                credential=body.decode(),
                expected_challenge=base64url_to_bytes(flow["challenge"]),
                expected_rp_id=cfg.rp_id,
                expected_origin=expected_origins(cfg),
                credential_public_key=base64url_to_bytes(row["public_key"]),
                credential_current_sign_count=row["sign_count"],
                # The authenticator's response is now also CHECKED. Before, the request said
                # "preferred" and here `False`: an authenticator could thus say no,
                # and the login counted anyway — the request was non-binding in both directions.
                require_user_verification=(str(cfg.passkey_user_verification) == "required"),
            )
        except Exception as e:
            # Signature wrong, challenge old, user verification refused — all the same for the
            # attacker, not for the log. The exception type suffices: its text can carry the
            # content of the request and thus does not belong in a line that fail2ban reads.
            owner = auth.store.get_user(row["user_id"])
            security.seclog.warning(
                "%s user=%s ip=%s method=passkey reason=%s",
                security.log_event("passkey"),
                security.for_log(str(owner["username"]) if owner else "?"),
                security.for_log(ip_raw),
                type(e).__name__,
            )
            auth.audit(
                "passkey_failed", str(owner["username"]) if owner else None, ip_raw, f"reason={type(e).__name__}"
            )
            raise HTTPException(400, auth.t("api.passkey_unknown")) from e
        auth.store.update_webauthn_signcount(row["id"], v.new_sign_count)
        # client_ip, not request.client.host: behind a reverse proxy the peer is the
        # proxy. The raw peer IP would otherwise end up in the session list and in the log — and
        # the IP lockout would have lumped all users behind the same proxy together.
        ip, ua = auth.client_ip(request), request.headers.get("user-agent")
        token, ok, is_new = auth.apply_factor(request, row["user_id"], "passkey", ip, ua)
        target = auth._login_redirect_after(request, token, row["user_id"], auth.safe_next(next, request))
        resp = JSONResponse({"ok": True, "redirect": target})
        if is_new:
            auth.set_cookie(resp, token)
        auth._delete_flow_cookie(resp, _WAFLOW)  # flow consumed, see reg_finish
        return resp

    # ---------- Management ----------
    @router.get("/auth/passkey/list")
    def pk_list(request: Request):
        u = auth.current_user(request)
        if not u:
            raise HTTPException(401)
        return [
            {"id": c["id"], "name": c["name"], "created_at": c["created_at"], "last_used": c["last_used"]}
            for c in auth.store.list_webauthn(u["id"])
        ]

    @router.post("/auth/passkey/delete")
    async def pk_delete(request: Request):
        # R3-3: deleting a passkey takes a full factor away from the account. That requires
        # an interactive session with fresh confirmation — `current_user()` would also have let through a
        # stale session and any API key.
        u = auth.require_mfa(request)
        b = await auth.json_body(request)
        # An integer or a digit string, otherwise 400. `int()` alone took `true` as
        # passkey 1 and `1.9` as 1, and `1e400`/`Infinity` (json.loads: float('inf')) raised
        # OverflowError — HTTP 500 instead of the promised 400.
        raw = b.get("id")
        if isinstance(raw, str) and raw.isascii() and raw.isdigit():
            raw = int(raw)
        if isinstance(raw, bool) or not isinstance(raw, int):
            raise HTTPException(400, auth.t("api.invalid", reason="id"))
        passkey_id = raw
        # Deletion, audit line (B5-01) and `passkey_removed` in one — the same path as the
        # revocation in the admin panel (integration finding 3). A passkey the account does not have
        # is 404 and leaves neither line nor event.
        if not auth.remove_passkey(u["id"], passkey_id, auth.client_ip(request)):
            raise HTTPException(404, auth.t("api.not_found"))
        return {"ok": True, "other_sessions": auth.count_other_sessions(request, u)}  # B1-7

    # ---------- Step-up of the session on the reauth page (B-33) ----------
    @router.post("/auth/reauth/passkey")
    def reauth_begin(request: Request):
        """WebAuthn request options for the reauth page's passkey button, bound to this session and this one request
        (`reauth_options`). The answer goes to `POST /auth/reauth` (field `webauthn`)."""
        auth.require_csrf(request, request.headers.get("x-csrf-token"))
        # Throttled like the reauth page itself: every call writes a flow row for `REAUTH_TTL`.
        if not auth._rate_ok(auth.client_ip(request), login=False):
            raise HTTPException(429, auth.t("err.rate"))
        if auth.session_user(request) is None:
            if auth.cfg.apikey_enabled and auth._extract_api_key(request):
                raise HTTPException(403, auth.t("api.stepup_session"))
            raise HTTPException(401, auth.t("api.not_signed_in"))
        options = reauth_options(auth, request)
        if options is None:
            raise HTTPException(403, auth.t("err.reauth"))
        return Response(content=options, media_type="application/json", headers={"Cache-Control": "no-store"})


# ---------- Approvals: a passkey gesture bound to one approval (stage A) ----------


def approval_options(auth, user, challenge: bytes) -> str:
    """WebAuthn request options for the approval step-up: the given challenge (bound to the approval's id and payload
    hash, `tinysesam.approvals.challenge`), only this account's passkeys, user verification as at sign-in."""
    try:
        from webauthn import generate_authentication_options, options_to_json
        from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement
        from webauthn.helpers import base64url_to_bytes
    except ModuleNotFoundError as e:
        raise _missing_extra(e) from e
    uv = (
        UserVerificationRequirement.REQUIRED
        if str(auth.cfg.passkey_user_verification) == "required"
        else UserVerificationRequirement.PREFERRED
    )
    opts = generate_authentication_options(
        rp_id=auth.cfg.rp_id,
        challenge=challenge,
        user_verification=uv,
        allow_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(c["credential_id"]))
            for c in auth.store.list_webauthn(user["id"])
        ],
    )
    return options_to_json(opts)


def approval_verify(auth, user, answer: str, challenge: bytes, context: str = "approval") -> bool:
    """Check a WebAuthn assertion for the step-up of one action (an approval, an administration action page — `context`
    in the audit): a passkey of THIS account, the bound challenge, the
    configured origin and RP, user verification when required. A refusal leaves an audit line and a security-log line
    (`passkey`, like a failed sign-in) and returns False."""
    try:
        from webauthn import verify_authentication_response
        from webauthn.helpers import base64url_to_bytes
    except ModuleNotFoundError as e:
        raise _missing_extra(e) from e
    try:
        data = _json.loads(answer)
        row = auth.store.get_webauthn_by_credid(data.get("id") or data.get("rawId"))
    except Exception:
        row = None
    ip = auth._request_ip()
    if row is None or int(row["user_id"]) != int(user["id"]):
        auth.audit("passkey_failed", user["username"], ip, f"reason=unknown_key context={context}")
        return False
    try:
        v = verify_authentication_response(
            credential=answer,
            expected_challenge=challenge,
            expected_rp_id=auth.cfg.rp_id,
            expected_origin=expected_origins(auth.cfg),
            credential_public_key=base64url_to_bytes(row["public_key"]),
            credential_current_sign_count=row["sign_count"],
            require_user_verification=(str(auth.cfg.passkey_user_verification) == "required"),
        )
    except Exception as e:
        # A step-up, not a sign-in (the session exists): `failed verification` with the step-up's method word, like
        # a wrong password on the reauth page — the shipped sign-in jail leaves it alone.
        security.seclog.warning(
            "%s user=%s ip=%s method=%s reason=%s",
            security.log_event("reauth"),
            security.for_log(str(user["username"])),
            security.for_log(ip),
            "reauth",
            type(e).__name__,
        )
        auth.audit("passkey_failed", user["username"], ip, f"reason={type(e).__name__} context={context}")
        return False
    auth.store.update_webauthn_signcount(row["id"], v.new_sign_count)
    return True


# ---------- The reauth page: a passkey gesture bound to the session and one request (B-33) ----------

#: The challenge of one reauth request: SHA-256(prefix ‖ nonce ‖ session ‖ "|" ‖ account). The prefix keeps the purposes
#: apart: a sign-in challenge is random, an approval's and an administration action's carry prefixes of their own
#: (`tinysesam.approvals`, `_admin_actions`) — an answer made for one of them never fits here, and one made here fits
#: none of them.
REAUTH_CHALLENGE_PREFIX = b"tinysesam-reauth:"
#: The waiting nonce, under a key derived from the session — never the session's own handle in the flow table.
REAUTH_FLOW = "reauthpk:"
#: How long a reauth challenge stays usable.
REAUTH_TTL = 300


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def reauth_flow_key(session: dict) -> str:
    """Where the waiting nonce of this session's reauth request lies. One per session: a new request replaces it."""
    return REAUTH_FLOW + hashlib.sha256(b"tinysesam-reauth-flow:" + str(session["token_hash"]).encode()).hexdigest()


def reauth_challenge(nonce: bytes, session: dict, user_id: int) -> bytes:
    """SHA-256(prefix ‖ nonce ‖ session ‖ "|" ‖ account) — the challenge of one reauth request."""
    return hashlib.sha256(
        REAUTH_CHALLENGE_PREFIX + nonce + str(session["token_hash"]).encode() + b"|" + str(int(user_id)).encode()
    ).digest()


def reauth_options(auth, request: Request) -> Optional[str]:
    """WebAuthn request options for the reauth page, bound to this request of this full session — None without one, or
    when `stepup_options` offers its account no passkey (`stepup_methods`, `stepup_strict`)."""
    user = auth.session_user(request)
    session = auth._session_from_request(request) if user is not None else None
    if user is None or session is None or "passkey" not in auth.stepup_options(user):
        return None
    nonce = secrets.token_bytes(32)
    auth.store.put_flow(reauth_flow_key(session), {"nonce": _b64u(nonce), "user_id": int(user["id"])}, ttl=REAUTH_TTL)
    return approval_options(auth, user, reauth_challenge(nonce, session, user["id"]))


def reauth_verify(auth, request: Request, user: dict, answer: str) -> bool:
    """Does `answer` confirm THIS session's waiting reauth request? The nonce is consumed whatever the outcome, so an
    answer counts once; the challenge is rebuilt from the session of this request, so another session's answer does
    not fit."""
    session = auth._session_from_request(request)
    if session is None:
        return False
    waiting = auth.store.pop_flow(reauth_flow_key(session))
    if not waiting or waiting.get("user_id") != int(user["id"]):
        return False
    expected = reauth_challenge(_unb64u(str(waiting["nonce"])), session, user["id"])
    return approval_verify(auth, user, answer, expected, context="reauth")
