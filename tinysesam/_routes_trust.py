"""The routes of trusted browsers (T-209): revoking one or all from the account page. Registered only with
`mfa_remember_days` (the feature registry); granting happens on the TOTP page (`router`, `_trust_grant`)."""
from __future__ import annotations

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse


def add_routes(r, auth) -> None:
    @r.post("/auth/trusted-browsers/challenge")
    def trusted_browser_challenge(request: Request):
        """T-208: a fresh one-time challenge for the key-bound trust the browser's cookie names — `{"challenge": …}`,
        or `null` without one. Before the sign-in (no session); the page's script signs it with the browser's key."""
        auth.require_csrf(request, request.headers.get("x-csrf-token"))
        if not auth._rate_ok(auth.client_ip(request), login=False):
            raise HTTPException(429, auth.t("err.rate"))
        return JSONResponse({"challenge": auth._trust_challenge(request)}, headers={"Cache-Control": "no-store"})

    @r.post("/auth/trusted-browsers/revoke")
    async def trusted_browsers_revoke(request: Request):
        """`id=<n>` revokes one trusted browser of the signed-in account, `all=1` every one — a person in the
        browser only (taking trust away needs no fresh confirmation, like revoking a key)."""
        form = await request.form()
        auth.require_csrf(request, form.get("_csrf"))
        if request.headers.get("authorization") or request.headers.get("x-api-key"):
            raise HTTPException(403, auth.t("apv.token_refused"))
        u = auth.session_user(request)
        if u is None or u.get("_via") != "session":
            raise HTTPException(401, auth.t("api.not_signed_in"))
        which = str(form.get("id") or "")
        if form.get("all") == "1":
            auth._trust_revoke(request, u["id"])
        elif which.isdigit() and len(which) < 12:
            auth._trust_revoke(request, u["id"], int(which))
        else:
            raise HTTPException(400, auth.t("api.invalid", reason="id"))
        return RedirectResponse(auth.browser_path(request, "/auth/account") + "#trusted", 303)
