"""The SAML 2.0 service provider's routes (T-237: until then the `if auth.saml:` block of `router.py`): sign-in
(`/auth/saml/login`), the assertion consumer (`/auth/saml/acs`) and the metadata. Registered only with a built SAML
client (`auth.saml`); the link flow of a SAML identity (T-99) is registered from here too."""

from __future__ import annotations

from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse

from . import security


def add_routes(r, auth, cfg) -> None:
    from fastapi.responses import Response as _Resp

    def _saml_base(request: Request):
        proto = request.headers.get("x-forwarded-proto", request.url.scheme).split(",")[0].strip()
        host = (
            (request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc)
            .split(",")[0]
            .strip()
        )
        return f"{proto}://{host}"

    def _saml_req(request: Request, form=None):
        """The `req` set for python3-saml — built from the CHECKED base (F-16).

        Before, scheme and host from `X-Forwarded-Proto`/`Host` stood here. python3-saml
        computes from them the address it considers its own and compares it with the
        `Destination` of the assertion — so the requester co-determined this comparison.
        """
        from .saml_ import request_context

        return request_context(_saml_base_url(request), request.url.path, form=form, query=request.query_params)

    # Anchor against smuggled-in assertions: the ID of the AuthnRequest lies until the ACS in
    # a cookie of its own, short-lived.
    #
    # SameSite is here NOT from the config: the ACS is a cross-site POST (the IdP has
    # the browser submit a form), and the browser then does not send a Lax cookie
    # along — the default `cookie_samesite="lax"` would therefore lose the anchor at every
    # real login. Only `SameSite=None` can come along, and that requires `Secure`.
    # Without `cookie_secure` it therefore stays with the config value: locally/in the TestClient the
    # POST is same-site and gets through, for a real IdP this setup is none anyway.
    _SAMLFLOW = "tinysesam_saml_flow"
    _SAMLAPV = "samlapv:"  # flow row: the approval an AuthnRequest was sent for (T-99), keyed by its ID

    # SAML builds its own entity ID and the ACS URL from the base. If it comes from the
    # Host header, a foreign name migrates into the AuthnRequest and the metadata —
    # hence no carrying on here without a checked base (R4-01).
    def _saml_base_url(request: Request) -> str:
        return auth.require_public_base(request, _saml_base(request))

    from ._routes_link import SAML_LINK_FLOW, register_saml_link  # T-99: the person links a SAML identity

    register_saml_link(
        r, auth, _saml_req, _saml_base_url, _SAMLFLOW, "none" if cfg.cookie_secure else cfg.cookie_samesite
    )

    @r.get("/auth/saml/login")
    def saml_login(request: Request, next: str = "", reauth: str = "", approval: str = "", act: str = ""):
        base = _saml_base_url(request)
        # T-70: `reauth=1` (the confirmation page's provider button) sends `ForceAuthn="true"`; the request
        # remembers it and when it was sent, the ACS confirms only with an `AuthnInstant` from after that.
        # Passed only when asked: a client set by hand (`auth.saml = own_client`) without the argument keeps working.
        # T-99: `approval=<id>` (an approval page's provider button) — always `ForceAuthn`, and a fresh `AuthnInstant`
        # becomes the step-up of THAT approval only (the ACS leaves a one-time grant, as `/auth/oidc/start` does).
        from .approvals import valid_id as _approval_id

        bound = approval if (cfg.approvals_enabled and cfg.saml_reauth_check and _approval_id(approval)) else ""
        # T-156: `act=<ticket>` (an administration action page's provider button) — the same for that ticket.
        act_bound = ""
        if act and cfg.saml_reauth_check and cfg.admin_enabled:
            from ._admin_actions import bound as _act_bound

            act_bound = _act_bound(auth, request, act)
        force = {"force_authn": True} if (reauth or bound or act_bound) and cfg.saml_reauth_check else {}
        url, rid = auth.saml.login_url(_saml_req(request), base, return_to=auth.safe_next(next, request), **force)
        if (bound or act_bound) and rid:
            auth.store.put_flow(_SAMLAPV + rid, {"approval": bound, "act": act_bound}, ttl=600)
        resp = RedirectResponse(url, 303)
        # `__Host-` in front where possible (A-1) — otherwise a neighbour subdomain sets the anchor.
        auth._set_flow_cookie(
            resp, _SAMLFLOW, rid or "", max_age=600, samesite="none" if cfg.cookie_secure else cfg.cookie_samesite
        )
        return resp

    @r.post("/auth/saml/acs")  # POST from the IdP → exempt from CSRF (signature protects)
    async def saml_acs(request: Request):
        # Rate-limited like every other sign-in entry (F-22). The ACS accepts a POST without CSRF and
        # without a session and runs it through the XML signature check — the
        # most expensive work an unauthenticated user can trigger here, and until 0.19.x the
        # only sign-in route without a throttle.
        ip = auth.client_ip(request)
        if not auth._rate_ok(ip):
            raise HTTPException(429, auth.t("err.rate"))
        form = await request.form()
        base = _saml_base_url(request)
        rid = request.cookies.get(auth.flow_cookie_name(_SAMLFLOW)) or ""
        data = auth.saml.process(_saml_req(request, form), base, request_id=rid)
        if not data:
            # NOT the magic-link page ("this link is invalid, expired or already
            # used") — this was about no link, and the message sent the first
            # run against a real IdP in the wrong direction. The reason is in the log.
            auth.audit("saml_invalid", None, ip, "assertion rejected (reason in the security log)")
            raise HTTPException(400, auth.t("err.saml"))
        link = auth.store.pop_flow(SAML_LINK_FLOW + rid) if rid else None
        if link:
            # A link flow (T-99): bind this identity to the account that started it — never a sign-in, no account
            # found or created by the assertion (`_check_saml` is not asked).
            refused = auth._finish_saml_link(request, link, data)
            if refused is not None:
                raise HTTPException(refused[0], auth.t(refused[1]))
            resp = RedirectResponse(auth.browser_path(request, "/auth/account"), 303)
            auth._delete_flow_cookie(resp, _SAMLFLOW, samesite="none" if cfg.cookie_secure else cfg.cookie_samesite)
            return resp
        u = auth._check_saml(data.get("nameid"), data.get("attrs") or {}, ip=ip)
        if not u:
            # The reason (group, no account, blocked, identifier taken) is written by
            # `_check_saml` itself into the audit log — here only the answer to the browser.
            raise HTTPException(403, auth.t("api.saml_denied"))
        nxt = auth.safe_next(form.get("RelayState") or "", request)
        # The approval this request was sent for — read once, bound to the request ID `process` just redeemed.
        bound_to = (auth.store.pop_flow(_SAMLAPV + rid) or {}) if rid else {}
        approval, act = str(bound_to.get("approval") or ""), str(bound_to.get("act") or "")
        # T-70 (ASVS 5.0 6.8.4, SAML 2.0 Core §2.7.2 `AuthnInstant`): when did the person really authenticate at
        # the provider? A round through its running session is silent — up to 0.31.x it counted as a fresh
        # confirmation: a step-up on a full session, a new session "signed in now". With `saml_reauth_check` the
        # assertion's `AuthnInstant` decides — the same rule as `auth_time` for OIDC (T-49). Missing (a broken
        # response: the attribute is mandatory) it never confirms a step-up; a new session then counts from this
        # sign-in, as for OIDC without `auth_time`.
        authenticated = data.get("authn_instant") if cfg.saml_reauth_check else None
        asked = int(data.get("asked") or 0)
        provider_fresh = authenticated is not None and asked > 0 and authenticated >= asked - 60
        before = auth._session_from_request(request)
        stepping_up = bool(before and before["user_id"] == u["id"] and before["mfa_ok"])
        if cfg.saml_reauth_check and stepping_up and not provider_fresh:
            age = "missing" if authenticated is None else (asked - authenticated if asked else "unknown")
            if approval:
                # The approval page asked for a sign-in and the provider did not do one: no grant — back to the
                # page, which says so. Fail-closed also without `AuthnInstant`.
                auth.audit("saml_reauth_stale", str(u["username"]), ip, f"approval={approval} authn_instant={age}")
                resp = RedirectResponse(
                    auth.browser_path(request, f"/auth/approvals/{approval}") + "?stepup=stale-saml", 303
                )
                auth._delete_flow_cookie(resp, _SAMLFLOW, samesite="none" if cfg.cookie_secure else cfg.cookie_samesite)
                return resp
            if act:
                # The same for an administration action page (T-156): back to it, with its ticket, saying so.
                auth.audit("saml_reauth_stale", str(u["username"]), ip, f"act=1 authn_instant={age}")
                resp = RedirectResponse(nxt + ("&" if "?" in nxt else "?") + "stepup=stale-saml", 303)
                auth._delete_flow_cookie(resp, _SAMLFLOW, samesite="none" if cfg.cookie_secure else cfg.cookie_samesite)
                return resp
            if data.get("reauth"):
                # The confirmation page asked for a sign-in (`ForceAuthn`) and the provider did not do one: no
                # step-up — the page says so instead of a silent success.
                auth.audit("saml_reauth_stale", str(u["username"]), ip, f"authn_instant={age}")
                resp = auth.render_page(
                    "reauth",
                    status=401,
                    request=request,
                    next=nxt,
                    username=str(u["username"]),
                    methods=auth.stepup_options(u),
                    reauth_oidc=auth._confirms_at_oidc(u),
                    reauth_saml=False,
                    error=auth.t("err.saml_reauth_stale"),
                )
                auth._delete_flow_cookie(resp, _SAMLFLOW, samesite="none" if cfg.cookie_secure else cfg.cookie_samesite)
                return resp
            # Any other round on a full session: it runs on, but it does not refresh the confirmation.
            auth.audit("stepup_not_counted", str(u["username"]), ip, "factor=saml reason=no_fresh_authn_instant")
            resp = RedirectResponse(nxt, 303)
            auth._delete_flow_cookie(resp, _SAMLFLOW, samesite="none" if cfg.cookie_secure else cfg.cookie_samesite)
            return resp
        # SAML has no `email_verified`: no standard attribute says that the IdP has
        # checked the address. Without `saml_email_trusted` (default) and without a vouching attribute
        # (`saml_attr_email_verified`) "no proof" therefore travels along here — an
        # allowlist ADDRESS never becomes first admin via SAML (F-14). With one of the two
        # the proof set on the account by `_check_saml` counts. The factor `saml`
        # additionally stands in `_FEDERATED_FACTORS`, so omitting it would be no hole.
        token, ok, is_new = auth.apply_factor(
            request,
            u["id"],
            "saml",
            auth.client_ip(request),
            request.headers.get("user-agent"),
            email_verified=bool(
                (cfg.saml_email_trusted or security.proof_attribute(cfg, "saml"))
                and u.get("email")
                and u.get("email_verified")
            ),
        )
        if is_new and authenticated is not None and not (before and before["user_id"] == u["id"]):
            # A NEW session: its confirmation dates from the provider's sign-in, not from this round (T-70).
            auth.store.backdate_confirmation(token, authenticated)
        if approval and stepping_up and provider_fresh and authenticated is not None:
            # The step-up of one approval: consumed once by `POST /auth/approvals/{id}` of this account (T-99).
            auth.store.put_flow(
                "apvsaml:" + approval, {"user_id": int(u["id"]), "auth_time": int(authenticated)}, ttl=300
            )
        if act and stepping_up and provider_fresh and authenticated is not None:
            # The confirmation of one administration action (T-156): consumed once by the POST of its ticket.
            from ._admin_actions import grant as _act_grant

            _act_grant(auth, "saml", act, u["id"], authenticated)
        resp = RedirectResponse(auth._login_redirect_after(request, token, u["id"], nxt), 303)
        if is_new:
            auth.set_cookie(resp, token)
        # requested once, redeemed once
        auth._delete_flow_cookie(resp, _SAMLFLOW, samesite="none" if cfg.cookie_secure else cfg.cookie_samesite)
        return resp

    @r.get("/auth/saml/metadata")
    def saml_metadata(request: Request):
        base = _saml_base_url(request)
        return _Resp(content=auth.saml.metadata(base), media_type="application/xml")
