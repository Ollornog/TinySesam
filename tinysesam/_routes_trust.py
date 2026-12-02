"""The routes of trusted browsers (T-209): revoking one or all from the account page. Registered only with
`mfa_remember_days` (the feature registry); granting happens in `login_totp(…, trust=…)`; the page script for
own pages is served here too (T-213)."""
from __future__ import annotations

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response


def add_routes(r, auth) -> None:
    @r.get("/auth/trusted-browsers.js")
    def trusted_browser_script(request: Request):
        """T-213: the page script of the browser's key for an application's own sign-in and TOTP pages — include it
        with the page's CSP nonce. Built from this configuration (cookie names, the sign-in route), so not cached."""
        return Response(auth._trust_script_file(request), media_type="text/javascript",
                        headers={"Cache-Control": "no-cache"})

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
        browser only (taking trust away needs no fresh confirmation, like revoking a key). Back to the account page —
        or, asked by the page's script (`Accept: application/json`, T-212), `{"ok": true, "revoked": n}`, so an action
        page stays itself."""
        form = await request.form()
        auth.require_csrf(request, form.get("_csrf"))
        if request.headers.get("authorization") or request.headers.get("x-api-key"):
            raise HTTPException(403, auth.t("apv.token_refused"))
        u = auth.session_user(request)
        if u is None or u.get("_via") != "session":
            raise HTTPException(401, auth.t("api.not_signed_in"))
        which = str(form.get("id") or "")
        if form.get("all") == "1":
            n = auth._trust_revoke(request, u["id"])
        elif which.isdigit() and len(which) < 12:
            n = auth._trust_revoke(request, u["id"], int(which))
        else:
            raise HTTPException(400, auth.t("api.invalid", reason="id"))
        if "application/json" in (request.headers.get("accept") or ""):
            return JSONResponse({"ok": True, "revoked": n}, headers={"Cache-Control": "no-store"})
        return RedirectResponse(auth.browser_path(request, "/auth/account") + "#trusted", 303)
