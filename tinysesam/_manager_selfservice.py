"""TinySesam building block: self-service for an application's own forms (T-108, the fully headless library) —
registration, password reset, sign-in link and cross-device sign-in, the TOTP start and its confirmation (T-182), and
the setup status.

Library only (one trust boundary): the application's own page takes the password or the code in the same process; a
server application never types a secret itself and sends the person to the action pages instead. Each public building
block runs exactly the checks of the built-in route it shares its code with — CSRF, throttle, the answers that reveal no
account, the fresh confirmation — and answers a JSON-ready dict. The built-in routes `/auth/register`, `/auth/forgot`,
`/auth/reset` and `/auth/magic/request` call the same inner `_…_outcome` functions, so the two cannot drift apart.

Loaded on the first call of one of its methods (T-112).
"""

from __future__ import annotations

import secrets
from typing import Optional

from fastapi import Request

from .errors import ConfigError


def _self_outcome(self, nxt: str, reason: str, status: int, message: str = "", **extra) -> dict:
    """The inner answer the route and the building block share."""
    out = {
        "reason": reason,
        "status": status,
        "message": message,
        "verify_sent": False,
        "job": None,
        "on_overflow": None,
        "token": None,
        "is_new": False,
        "user_id": None,
        "next": nxt,
    }
    out.update(extra)
    return out


def _send_after(self, response, job, on_overflow=None) -> None:
    """Send after the answer: on `response` as a background task when the caller passes the response it returns,
    otherwise in the own mail worker at once — never inside the request (timing, R4-05/B6-6)."""
    if job is None:
        return
    if response is not None:
        self.after_response(response, job, on_overflow)
        return
    if not self._outbox.enqueue(job) and on_overflow is not None:
        on_overflow()


def _self_public(self, o: dict) -> dict:
    """What a building block hands the application: never the session token, the mail job or an account id of an
    unconfirmed registration."""
    out = {"ok": o["reason"] == "ok", "reason": o["reason"], "status": o["status"], "message": o["message"]}
    if "signed_in" in o:  # the registration: did it sign in, or does the address get confirmed first?
        out["verify_sent"] = bool(o["verify_sent"])
        out["signed_in"] = bool(o["signed_in"])
    out["next"] = o["next"]
    return out


# ---------------------------------------------------------------- registration


def _register_outcome(
    self, request: Request, *, username: str, email: str, password: str, invite: str, nxt: str
) -> dict:
    """The registration of `/auth/register` and `register` (after the CSRF check): the reasons, the deferred mail and
    the new session. Every rule and every comment of the former route body lives here now."""
    from .store import name_invalid, norm_email, replacement_name, valid_email
    from .router import _mail_base

    cfg = self.cfg

    def err(reason: str, key: str, status: int = 400, **extra) -> dict:
        return self._self_outcome(nxt, reason, status, self.t(key), **extra)

    ip = self.client_ip(request)
    if not self._rate_ok(ip):
        return err("ratelimit", "err.rate", 429)
    inv = self.peek_magic(invite, purpose="invite") if invite else None
    if invite and not inv:
        self._token_rejected("invite", request)
    if cfg.signup_invite_only and not inv:
        return err("invite_required", "err.invite_required", 403)
    username = (username or "").strip()
    if not password:
        return err("missing", "err.required")
    defect = self.password_policy_error(password, username=username, email=email)
    if defect:
        return self._self_outcome(nxt, "policy", 400, defect)
    roles, is_admin = list(cfg.signup_default_roles), False
    email_final = norm_email(email)
    if inv:
        roles = (inv.get("payload") or {}).get("roles") or []
        is_admin = bool((inv.get("payload") or {}).get("is_admin"))
        email_final = norm_email(inv.get("email")) or email_final
    # E-mail is the login identifier → mandatory, plausible and unique
    if (cfg.signup_require_email or cfg.login_identifier == "email") and not email_final:
        return err("email_required", "err.email_required")
    if email_final and not valid_email(email_final):
        return err("email_invalid", "err.email_invalid")
    # Confirmation required but no mailer? Then do NOT silently wave it through.
    # Stands before the taken check: it does not depend on the address and reveals nothing.
    verify = cfg.signup_verify_email and not inv
    if verify and not self.mail_configured():
        return err("verify_no_mailer", "err.verify_no_mailer", 500)
    # Check before creating, not after: otherwise a deactivated account would arise
    # that, for lack of a confirmation mail, can never be unblocked.
    verify_base = _mail_base(self, request) if verify else ""
    # In e-mail mode there is no username field — the address IS the identifier.
    if cfg.login_identifier == "email":
        username = email_final or ""
    if not username:
        return err("username_required", "err.username_required")
    if name_invalid(username):
        return err("username_invalid", "err.username_invalid")
    # Username = one's own address? Then the address check below covers both.
    name_is_address = bool(email_final) and norm_email(username) == email_final
    # With confirmation a username must not be a FOREIGN address (attack A1): the
    # name check also searches the addresses crosswise and would have revealed with 409
    # that the address exists — R4-03 would be bypassed via the name field.
    if verify and "@" in username and not name_is_address:
        return err("username_is_address", "err.username_is_address")
    # Check crosswise: username and e-mail are ONE identifier space (finding R4-12).
    # An address that already serves as another account's username is taken —
    # otherwise the registration occupies that account's login identifier and locks them out.
    # The name comes BEFORE the address (attack A1): the other way round a known,
    # taken name (`admin`) plus target address was an oracle — taken address 200,
    # free address 409 username_taken. A taken name is visible anyway (the
    # user has to choose another); now the answer to it no longer depends on the address.
    if not name_is_address and self.identifier_taken(username):
        return err("username_taken", "err.username_taken", 409)
    if email_final and self.identifier_taken(email_final):
        if verify:
            # R4-03: with confirmation a taken address answers like a free one —
            # 409 and "e-mail taken" revealed to anyone which addresses have an
            # account. The holder gets a notice instead. Without confirmation
            # that is not possible: there the success case signs in immediately, so the answer
            # necessarily differs.
            #
            # The username is claimed just as in real creation (A1,
            # second variant): a blocked placeholder without an address, with a never
            # sent confirmation token. Otherwise the second registration of the
            # same name revealed via 409 whether the first had created an account — that is, whether
            # the address was free. `gc()` removes the placeholder when the
            # token expires, just like a never-confirmed real account (R4-09). Creating
            # including the password hash also equalizes the running time.
            # If the name is the address (always with login_identifier='email'), the name
            # itself is taken — the placeholder then gets a random name. Until
            # 2026-09-24 this branch wrote only the audit line, the free one however account,
            # block and token: measurable in the response time, an oracle "address taken?"
            # (T-13, B1-12 / ASVS 6.3.8). Now the same work in both branches; `gc()`
            # clears the placeholder when its token expires (R4-09).
            try:
                placeholder = self.create_user(
                    f"reserved-{secrets.token_hex(6)}" if name_is_address else username,
                    password=password,
                    roles=[],
                    self_chosen_name=True,
                )
            except ConfigError:
                # Race: the name has been taken since the check above (G12c) — the same
                # answer the check would now give.
                return err("username_taken", "err.username_taken", 409)
            self.store.set_disabled(placeholder, True)
            self.create_magic_token("verify_email", user_id=placeholder)
            address = email_final

            def _notice():
                try:
                    self._send_signup_notice(address, verify_base)
                except Exception:
                    self.audit("signup_notice_error", detail=address)

            self.audit("signup_taken", username, ip, detail=address)
            return self._self_outcome(nxt, "ok", 200, verify_sent=True, job=_notice)
        return err("email_taken", "err.email_taken", 409)
    # The address is vouched for here only if it comes from the invitation — the
    # admin sent that to exactly this mailbox. Typed in, it is a claim: with a
    # confirmation requirement the redeemed link provides the proof (`/auth/verify`), without
    # one never. Until schema 10 the default "vouched" stood here, and the deletion by
    # an admin therefore also removed the foreign-typed address from rows from before
    # creation — the admin's invitation, the failed attempts of the real holder
    # (`Store.remove_account`). Rights do not depend on it: an allowlist address
    # requires confirmation anyway with open registration (constructor guard).
    try:
        # The person typed the name themselves, even with an invitation: it says nothing
        # about who is called that in the directory — LDAP/SAML never bind this account via
        # it (G2-N).
        uid = self.create_user(
            username,
            password=password,
            is_admin=is_admin,
            roles=roles,
            email=email_final or None,
            email_verified=bool(inv and norm_email(inv.get("email"))),
            self_chosen_name=True,
        )
    except ConfigError as e:
        # Race (G12c): between the checks above and creation a
        # concurrent request has claimed the identifier, and the database rejects. The same
        # answers as above — until then a 500. A taken name stays visible; a
        # taken address with confirmation requirement gets the neutral page (R4-03), without
        # it 409.
        if getattr(e, "field", None) == "username" and not name_is_address:
            return err("username_taken", "err.username_taken", 409)
        if verify:
            self.audit("signup_taken", username, ip, detail=f"{email_final} race=1")
            return self._self_outcome(nxt, "ok", 200, verify_sent=True)
        return err("email_taken", "err.email_taken", 409)
    if inv:
        self.redeem_magic(invite, purpose="invite")  # consume the invitation now
    self.audit("signup", username, ip)
    # E-mail confirmation required? (not with invitation — it counts as confirmed)
    if verify and email_final:
        self.store.set_disabled(uid, True)

        def _revert(reason):
            # B6-5: without a delivered confirmation the account is a corpse — blocked,
            # never unblockable, and it keeps name and address occupied. Until 0.19 an HTTP 500
            # followed. It is therefore removed again; the registration
            # can simply be repeated afterwards.
            # Via the one deletion path (H-13, integration findings 12/18): otherwise
            # `signup` and this line including the IP would stay under the name, and whoever registers it later
            # would see them on their account page as their own events (H-7).
            self.store.remove_account(uid)
            self.audit("verify_send_error", replacement_name(uid), ip, detail=f"{reason}, account removed")

        # The token is created HERE, in the request; only the sending waits for the
        # outbox. A block by the operator discards open tokens (H-18) —
        # had it only come into being in the mail worker, a block in the waiting window found nothing, and
        # the belated link lifted it afterwards. Timing-neutral only with respect to the
        # placeholder branch of a taken address (R4-03, name ≠ address), which creates its
        # token in the request as well. If the name is the address (always with
        # login_identifier='email'), the taken branch writes only the audit line —
        # this timing oracle existed before and is in the backlog (T-13).
        try:
            send = self._verify_mail(
                uid, email_final, verify_base, app=(self._frame(request) or {}).get("host", "")
            )  # T-152
        except Exception:
            send = None
        if send is None:
            _revert("dispatch")
            return self._self_outcome(nxt, "ok", 200, verify_sent=True)

        def _dispatch():
            try:
                send()
            except Exception:
                _revert("dispatch")

        return self._self_outcome(
            nxt, "ok", 200, verify_sent=True, job=_dispatch, on_overflow=lambda: _revert("queue_full")
        )
    token, _ok, is_new = self.apply_factor(request, uid, "password", ip, request.headers.get("user-agent"), True)
    return self._self_outcome(
        nxt,
        "ok",
        303,
        token=token,
        is_new=is_new,
        user_id=uid,
        next=self._login_redirect_after(request, token, uid, nxt),
    )


def register(
    self,
    request: Request,
    response,
    *,
    username: str = "",
    password: str = "",
    email: str = "",
    invite: str = "",
    next: str = "",
    csrf: Optional[str] = None,
) -> dict:
    """Self-registration for an own form (T-108, library only) — the same checks as `POST /auth/register`.

    CSRF token (`csrf`, otherwise header `X-CSRF-Token`), throttle per IP, the invitation, the password rule, the
    address rules, the crosswise identifier check and the neutral answer for a taken address when a confirmation is
    required. Answers `{"ok", "reason", "status", "message", "verify_sent", "signed_in", "next"}`: `reason` is `ok`,
    `method_disabled` (no `allow_signup`), `ratelimit`, `invite_required`, `missing`, `policy`, `email_required`,
    `email_invalid`, `verify_no_mailer`, `username_required`, `username_invalid`, `username_is_address`,
    `username_taken` or `email_taken`. With `verify_sent` the person confirms the address first (a taken address
    answers the same); otherwise `signed_in` is true and the session cookie is set on `response` — the response you
    return (a confirmation mail is sent after it). `next` is the checked target (`safe_next`), or the next sign-in
    step."""
    self.require_csrf(request, self._csrf_sent_along(request, csrf))
    nxt = self.safe_next(next, request)
    if not self.cfg.allow_signup:
        return self._self_public(
            self._self_outcome(nxt, "method_disabled", 404, self.t("api.not_found"), signed_in=False)
        )
    o = self._register_outcome(request, username=username, email=email, password=password, invite=invite, nxt=nxt)
    self._send_after(response, o["job"], o["on_overflow"])
    if o["token"] is not None and o["is_new"]:
        self.set_cookie(response, o["token"])
    o["signed_in"] = o["token"] is not None
    return self._self_public(o)


# ---------------------------------------------------------------- password reset


def _forgot_outcome(self, request: Request, *, email: str) -> dict:
    """`/auth/forgot` and `request_password_reset` (after the CSRF check): throttle, the checked base, and the
    deferred mail — the answer is the same whether the address has an account or not (no enumeration)."""
    from .router import _mail_base

    ip = self.client_ip(request)
    if not self._rate_ok(ip):
        return self._self_outcome("", "ratelimit", 429, self.t("err.rate"))
    base = _mail_base(self, request)  # fail closed, see /auth/magic/request
    address = (email or "").strip()
    frame = (self._frame(request) or {}).get("host", "")  # T-104: the frame travels in the token

    def _dispatch():
        try:
            self.send_password_reset(address, base, app=frame)
        except Exception:
            self.audit("reset_send_error", detail=address)

    # generic (no enumeration), sending after the response (R4-05/B6-6)
    return self._self_outcome("", "ok", 200, job=_dispatch)


def _reset_outcome(self, request: Request, *, token: str, password: str) -> dict:
    """`/auth/reset` and `reset_password` (after the CSRF check): the dead link first, the password rule without
    consuming the token, then the reset and everything it ends."""
    from .router import _q

    # The rule needs the account (context words) — so look it up first, WITHOUT consuming the token:
    # a rejected password should not invalidate the link.
    beforehand = self.peek_magic(token, purpose="reset_password") or {}
    if not beforehand.get("user_id"):
        # A dead link first (A-8): otherwise with an expired link and weak
        # password it said "too easy", and only the second attempt revealed that the link no
        # longer applies. Nothing new is revealed by it — the GET says the same.
        # And the same trace as the GET (B5-18, integration finding 4): here EVERY dead
        # token returns — guessed, expired, already redeemed. The call behind
        # `redeem_magic` below reaches only the race between peek and redeem;
        # alone, it would have let reset tokens be probed by POST without an audit and
        # fail2ban line. Without a token no presented link (A3).
        if token:
            self._token_rejected("reset_password", request)
        return self._self_outcome("", "invalid", 400, self.t("magic.invalid"))
    account = self.store.get_user(beforehand["user_id"])
    defect = self.password_policy_error(
        password, username=account["username"] if account else None, email=account["email"] if account else None
    )
    if defect:
        return self._self_outcome("", "policy", 400, defect)
    data = self.redeem_magic(token, purpose="reset_password")  # consume now
    if not data or not data.get("user_id"):
        self._token_rejected("reset_password", request)
        return self._self_outcome("", "invalid", 400, self.t("magic.invalid"))
    uid = data["user_id"]
    self.set_password(uid, password)
    self.store.delete_user_sessions(uid)  # end all old sessions
    # The reset lifts the password block (R4-13). Before, it set the password
    # and left the failed attempts standing: whoever had locked themselves out and took the
    # intended path stood afterwards with the NEW password before the same 429.
    # Thus the reset is the way out of the block that does not depend on it (H-10).
    away = self.lift_lockout(uid, methods=("password",))
    # And the API keys (R4-14). Whoever resets their password via "forgot" has lost their
    # account or fears it is taken over — the same case as the
    # admin reset, which has revoked the keys since 0.18.0. A key is a second,
    # equivalent sign-in; had it stayed valid, the reset would only have closed
    # the front door. (The change on the account page leaves them on purpose — there
    # the holder signs in with the old password, that is a routine change.)
    keys = self._keys_revoked(uid, "password_reset")
    # And all open links (self-service attack round, finding 1): an address change
    # that an intruder requested from their session otherwise survived the reset —
    # the link lies in THEIR mailbox, one click later, and the next reset would go to them.
    links = self.store.revoke_user_magic_tokens(uid)
    self.audit(
        "password_reset",
        self._account_name(uid),
        self.client_ip(request),
        f"uid={uid} failed_attempts_discarded={away}"
        + (f" api_keys_revoked={keys}" if keys else "")
        + (f" links_revoked={links}" if links else ""),
    )
    login = self.browser_path(request, self.cfg.login_path)
    return self._self_outcome(f"{login}?next={_q(self.browser_path(request, '/'))}", "ok", 303, user_id=uid)


def request_password_reset(self, request: Request, response, *, email: str = "", csrf: Optional[str] = None) -> dict:
    """ "Forgot password" for an own form (T-108, library only) — the same checks as `POST /auth/forgot`: CSRF,
    throttle per IP, the checked public address, and one answer whether the address has an account or not.
    `{"ok", "reason", "status", "message", "next"}` with `reason` `ok`, `method_disabled` (no
    `password_reset_enabled`) or `ratelimit`. The mail goes out after `response` (the response you return); its link
    leads to `reset_path` with `?token=…` (default `/auth/reset`, T-183) — your own page with `reset_password`."""
    self.require_csrf(request, self._csrf_sent_along(request, csrf))
    if not self.cfg.password_reset_enabled:
        return self._self_public(self._self_outcome("", "method_disabled", 404, self.t("api.not_found")))
    o = self._forgot_outcome(request, email=email)
    self._send_after(response, o["job"])
    return self._self_public(o)


def reset_password(self, request: Request, *, token: str = "", password: str = "", csrf: Optional[str] = None) -> dict:
    """Set a new password from a reset link, for an own page (T-108, library only) — the same checks as
    `POST /auth/reset`: CSRF, a dead link before the password rule, the rule without consuming the link; then every
    session ends, the password lockout lifts, the API keys and open links are revoked. `{"ok", "reason", "status",
    "message", "next"}` with `reason` `ok` (`next`: the sign-in page), `method_disabled`, `invalid` (the link is
    dead: expired, used or guessed — logged for fail2ban) or `policy`."""
    self.require_csrf(request, self._csrf_sent_along(request, csrf))
    if not self.cfg.password_reset_enabled:
        return self._self_public(self._self_outcome("", "method_disabled", 404, self.t("api.not_found")))
    return self._self_public(self._reset_outcome(request, token=token, password=password))


# ---------------------------------------------------------------- sign-in link and cross-device sign-in


def _magic_request_outcome(self, request: Request, *, email: str, nxt: str) -> dict:
    """`/auth/magic/request` and `magic_link_request` (after the CSRF check)."""
    from .router import _mail_base

    ip = self.client_ip(request)
    if not self._rate_ok(ip):
        return self._self_outcome(nxt, "ratelimit", 429, self.t("err.rate"))
    # Without a trustworthy public address NO mail goes out: the link
    # would come from the requester's Host header, and for a mail to a
    # foreign mailbox the attacker sets that (R4-01).
    #
    # `require_public_base` and not `public_base`: the check stood here already, but
    # the empty case only wrote an audit line and fell below into the success page —
    # HTTP 200, "mail is on its way", no mail. The generic answer is right against
    # user enumeration and here concealed a total failure. A missing
    # `base_url` is not address-related: the abort reveals nothing about the mailbox,
    # and `config_check` prevents this state at construction anyway.
    base = _mail_base(self, request)
    address = (email or "").strip()
    # T-104: the frame the request stands in travels in the token (the form posts with `?app=`, else `next`).
    frame = (self._frame(request, {"next": nxt}) or {}).get("host", "")

    def _dispatch():
        try:
            self.send_login_link(address, base, nxt, app=frame)
        except Exception:
            self.audit("magic_send_error", detail=address)  # do not leak errors to the outside

    # always the same answer (no user enumeration) — and at the same time: sending
    # happens only after the response (R4-05), in the own mail worker (B6-6).
    return self._self_outcome(nxt, "ok", 200, job=_dispatch)


def magic_link_request(
    self, request: Request, response, *, email: str = "", next: str = "", csrf: Optional[str] = None
) -> dict:
    """Ask for a sign-in link by mail from an own form (T-108, library only) — the same checks as
    `POST /auth/magic/request`: CSRF, throttle, the checked public address, one answer whether the address has an
    account or not. `{"ok", "reason", "status", "message", "next"}` with `reason` `ok`, `method_disabled` (no
    `magiclink_enabled` with `magiclink_self_request`) or `ratelimit`. The mail goes out after `response`; the link
    leads to TinySesam's confirmation page `/auth/magic/<token>` (a consent page: a mail scanner's GET signs nobody
    in) and from there to `next`."""
    self.require_csrf(request, self._csrf_sent_along(request, csrf))
    nxt = self.safe_next(next, request)
    if not (self.cfg.magiclink_enabled and self.cfg.magiclink_self_request):
        return self._self_public(self._self_outcome(nxt, "method_disabled", 404, self.t("api.not_found")))
    o = self._magic_request_outcome(request, email=email, nxt=nxt)
    self._send_after(response, o["job"])
    return self._self_public(o)


def qr_start(self, request: Request, *, next: str = "", csrf: Optional[str] = None) -> dict:
    """Open a cross-device sign-in for this device, for an own page (T-108, library only) — the same checks as
    `POST /auth/qr/start`. `{"ok", "reason", "status", "message", "next"}` plus, with `ok`, `code`, `secret`,
    `match` (the two digits the approving device types), `expires_at`, `approve_url` and `qr` (a `data:` image of
    `approve_url`, None without the extra `[qr]` or without `base_url`). The page shows code, number and image, keeps
    `secret` to itself, asks `POST /auth/qr/status` (code and secret in the body) and, once approved, posts both to
    `POST /auth/qr/finish`, which signs in and leads to `next`. The approval itself is TinySesam's consent page
    `/auth/qr/approve`. `reason`: `ok`, `method_disabled` (no `qr_login_enabled`) or `ratelimit`."""
    self.require_csrf(request, self._csrf_sent_along(request, csrf))
    nxt = self.safe_next(next, request)
    if not self.cfg.qr_login_enabled:
        return self._self_public(self._self_outcome(nxt, "method_disabled", 404, self.t("api.not_found")))
    if not self._rate_ok(self.client_ip(request), login=False):
        return self._self_public(self._self_outcome(nxt, "ratelimit", 429, self.t("err.rate")))
    data = self._qr_start(request, nxt)
    out = self._self_public(self._self_outcome(nxt, "ok", 200))
    out.update(
        {
            "code": data["code"],
            "secret": data["secret"],
            "match": data["match"],
            "expires_at": data["expires_at"],
            "approve_url": data.get("approve_url") or "",
            "qr": data.get("qr"),
        }
    )
    return out


# ---------------------------------------------------------------- TOTP and the setup status


def totp_start(self, request: Request, *, csrf: Optional[str] = None) -> dict:
    """Start the authenticator setup for an own page (T-108, library only) — the same checks as
    `POST /auth/totp/setup/start`: CSRF, a session of a person (never an API key), a fresh confirmation for a full
    session, no confirmed TOTP yet. `{"ok", "reason", "status", "message", "next"}` plus, with `ok`, `secret` and
    `uri` (the `otpauth://` address) and `qr` (a `data:` image of it, None without the extra `[qr]`). The code the
    person types next goes to `POST /auth/totp/setup` or your page's own confirmation with the same checks.
    `reason`: `ok`, `method_disabled` (no `totp_enabled`), `no_session` (401; 403 for an API key), `stepup` (403: the
    confirmation is not fresh — confirm first, e.g. with `confirm_password`), `relogin` (403: an account without a
    factor to confirm with signs in again) or `active` (409: a confirmed TOTP exists)."""
    self.require_csrf(request, self._csrf_sent_along(request, csrf))
    if not self.cfg.totp_enabled:
        return self._self_public(self._self_outcome("", "method_disabled", 404, self.t("api.not_found")))
    # A full session of a person, or the half session of a mandatory setup in a chain — never an API key: the answer
    # carries the TOTP secret, and through a self-registered factor a key would get a session of its own.
    full = self.session_user(request)
    u = full or self.totp_enrollment_user(request)
    if u is None:
        if self.cfg.apikey_enabled and self._extract_api_key(request):
            return self._self_public(self._self_outcome("", "no_session", 403, self.t("api.needs_session")))
        return self._self_public(self._self_outcome("", "no_session", 401, self.t("api.not_signed_in")))
    if full is not None:
        # B-12: the secret only for a fresh confirmation; the half session of a chain is fresh from the sign-in.
        why = self._fresh_enough(request, full)
        if why == "stepup":
            return self._self_public(self._self_outcome("", "stepup", 403, self.t("api.stepup")))
        if why == "relogin":
            return self._self_public(self._self_outcome("", "relogin", 403, self.t("api.stepup_relogin")))
    if self.store.has_confirmed_totp(u["id"]):
        return self._self_public(self._self_outcome("", "active", 409, self.t("api.totp_active")))
    data = self.totp_begin(u["id"])
    out = self._self_public(self._self_outcome("", "ok", 200))
    out.update({"secret": data["secret"], "uri": data["uri"], "qr": data.get("qr")})
    return out


def _totp_setup_check(self, user, ip, code) -> str:
    """The confirmation of a new authenticator, shared by `POST /auth/totp/setup` and `totp_confirm_setup` (T-182):
    `"ok"`, `"invalid"` or `"ratelimit"`.

    Throttle, own bucket and log as at every other OTP check (B2-12/R3-6). Own bucket, because setting up is not a
    sign-in: typos here must not fill the login lockout. Check and book in ONE step as everywhere else (R7-2): with
    `_is_totp_setup_locked()` beforehand and `_record_login()` afterwards the code check lay in between, and a parallel
    burst slipped past the limit."""
    attempt = self._begin_attempt(user["username"], ip, "totp_setup") if self._rate_ok(ip, login=False) else None
    if attempt is None:
        return "ratelimit"
    ok = self.totp_confirm(user["id"], code)
    self._record_login(user["username"], ip, ok, "totp_setup", attempt=attempt)
    return "ok" if ok else "invalid"


def totp_confirm_setup(
    self, request: Request, response, *, code: str = "", next: str = "", csrf: Optional[str] = None
) -> dict:
    """Confirm the authenticator `totp_start` began, on an own page (T-182, library only) — the checks of
    `POST /auth/totp/setup`: CSRF, a session of a person (never an API key) or the half session of a mandatory setup in
    a factor chain, a fresh confirmation for a full session, no confirmed TOTP yet, and the sign-in building blocks'
    throttle, lock and log line for the code (`totp_setup` bucket).

    `{"ok", "reason", "status", "message", "next"}` plus, with `ok`, `recovery_codes` (shown once; `[]` with
    `recovery_codes_enabled=False`) and `other_sessions` (the number of other sessions to offer ending). `reason`: `ok`,
    `method_disabled` (404), `no_session` (401; 403 for an API key), `stepup`/`relogin` (403), `active` (409),
    `invalid` (400, a wrong code) or `ratelimit` (429). In a mandatory setup the code IS the TOTP step: the session
    becomes full and its new cookie goes onto `response`; `next` then is where the sign-in continues."""
    self.require_csrf(request, self._csrf_sent_along(request, csrf))
    if not self.cfg.totp_enabled:
        return self._self_public(self._self_outcome("", "method_disabled", 404, self.t("api.not_found")))
    full = self.session_user(request)
    enrollment = None if full else self.totp_enrollment_user(request)
    u = full or enrollment
    if u is None:
        if self.cfg.apikey_enabled and self._extract_api_key(request):
            return self._self_public(self._self_outcome("", "no_session", 403, self.t("api.needs_session")))
        return self._self_public(self._self_outcome("", "no_session", 401, self.t("api.not_signed_in")))
    if full is not None:
        why = self._fresh_enough(request, full)  # B-12: the same bolt as the route
        if why == "stepup":
            return self._self_public(self._self_outcome("", "stepup", 403, self.t("api.stepup")))
        if why == "relogin":
            return self._self_public(self._self_outcome("", "relogin", 403, self.t("api.stepup_relogin")))
    if self.store.has_confirmed_totp(u["id"]):
        return self._self_public(self._self_outcome("", "active", 409, self.t("api.totp_active")))
    ip = self.client_ip(request)
    checked = self._totp_setup_check(u, ip, code)
    if checked == "ratelimit":
        return self._self_public(self._self_outcome("", "ratelimit", 429, self.t("api.too_many")))
    if checked != "ok":
        return self._self_public(self._self_outcome("", "invalid", 400, self.t("err.code")))
    codes = self.generate_recovery_codes(u["id"]) if self.cfg.recovery_codes_enabled else []
    if not enrollment:
        out = self._self_public(self._self_outcome(self.safe_next(next, request), "ok", 200))
        out.update({"recovery_codes": codes, "other_sessions": self.count_other_sessions(request, u)})
        return out
    # The mandatory setup under the chain (A-1): the confirmation code IS the TOTP step — as the route does.
    self._record_login(u["username"], ip, True, "totp")
    session_token = request.cookies.get(self.session_cookie_name)
    renewed = self.complete_totp(session_token)
    if renewed:
        self.set_cookie(response, renewed)
    nxt = self._login_redirect_after(request, renewed or session_token, u["id"], self.safe_next(next, request))
    out = self._self_public(self._self_outcome(nxt, "ok", 200))
    out.update(
        {
            "recovery_codes": codes,
            "other_sessions": self.count_other_sessions(request, u, token=renewed) if renewed else 0,
        }
    )
    return out


def setup_status(self, user) -> Optional[dict]:
    """What the account has set up and what this installation still asks of it, as JSON for an own page (T-108).

    `{"factors": {"password", "totp", "passkey", "pin"}, "recovery_codes", "settable", "missing", "complete"}`:
    `factors` says which the account has (`passkey` the number of passkeys), `recovery_codes` how many are left,
    `settable` the factors a setup exists for here, `missing` every step of the configured factor chain the account
    cannot cover yet — `{"step": n, "choose": [factors]}` — and `complete` that nothing is missing. Reading only; for an
    account that does not exist (or None) the answer is None."""
    if user is None:
        return None
    uid = user["id"] if isinstance(user, dict) else int(user)
    row = self.store.get_user(uid)
    if row is None:
        return None
    have = self._account_factors(uid)
    missing = [{"step": int(i), "choose": list(choices)} for i, choices in self._setup_missing(uid)]
    return {
        "factors": {
            "password": "password" in have,
            "totp": "totp" in have,
            "passkey": len(self.store.list_webauthn(uid)),
            "pin": "pin" in have,
        },
        "recovery_codes": self.recovery_codes_remaining(uid),
        "settable": sorted(self._settable_factors()),
        "missing": missing,
        "complete": not missing,
    }
