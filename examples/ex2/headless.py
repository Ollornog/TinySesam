"""Example Ex2, headless variant (T-108): the same documents application, but every form is the application's own —
sign-in, registration, "forgot password" and the reset page, the sign-in link request, the cross-device sign-in and
the authenticator setup. TinySesam runs as a library behind them (one trust boundary): the forms hand what the person
typed to the building blocks (`login_password`, `login_totp`, `register`, `request_password_reset`, `reset_password`,
`magic_link_request`, `qr_start`, `totp_start`, `totp_confirm_setup`, `setup_status`), which run the same checks as
TinySesam's own pages.

TinySesam's router is still mounted, for what is no form of the application: the consent pages — the confirmation page
of a sign-in link (a mail scanner's GET signs nobody in), the approval on the second device of a cross-device sign-in
and the address confirmation — and the JSON endpoints the pages call (`/auth/qr/status`, `/auth/qr/finish`).
`login_path="/login"` sends every sign-in the router asks for to the application's own page, `totp_path` (T-183) every
sign-in with an open second factor — also one by link or from another device — to its own `/sign-in/code`, and
`reset_path` makes the reset link open its own `/password/reset`.

    python examples/ex2/headless.py --demo

`--demo` starts it on http://127.0.0.1:8003 with a throwaway database; mails are printed to the console instead of
sent. Register an account (it gets the role `docs-reader`, which reads the documents) or sign in as `ada`, password
`demo password 4711`. `factory(auth)` builds the same application for a given `TinySesam` — the form `Tenants.app`
takes, so each tenant gets the application with its own accounts.
"""

from __future__ import annotations

import argparse
import html
import os
import secrets
import sys
import tempfile

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from tinysesam import TinySesam, TinySesamConfig  # noqa: E402

APP = "docs"
PERMISSIONS = [
    {
        "name": "docs.read",
        "label": {"en": "Read documents", "de": "Dokumente lesen"},
        "suggested_roles": ["docs-reader"],
    },
]
DEMO_URL = "http://127.0.0.1:8003"
#: The application's own pages for the second sign-in step and the reset link (T-183, `totp_path`, `reset_path`).
TOTP_PAGE = "/sign-in/code"
RESET_PAGE = "/password/reset"


def config(db_path: str, **overrides) -> dict:
    """The library configuration: self-registration, reset, sign-in link, cross-device sign-in and TOTP — and the
    application's own sign-in page as `login_path`, without TinySesam's account page."""
    values = dict(
        db_path=db_path,
        rp_name="Ex2 headless",
        lang="en",
        cookie_secure=False,
        base_url=DEMO_URL,
        available_roles=["docs-reader"],
        signup_default_roles=["docs-reader"],
        apps={APP: {"name": {"en": "Documents", "de": "Dokumente"}, "permissions": PERMISSIONS}},
        allow_signup=True,
        password_reset_enabled=True,
        magiclink_enabled=True,
        magiclink_self_request=True,
        qr_login_enabled=True,
        totp_enabled=True,
        passkey_enabled=False,
        login_path="/login",
        totp_path=TOTP_PAGE,
        reset_path=RESET_PAGE,
        account_enabled=False,
    )
    values.update(overrides)
    return values


def factory(auth: TinySesam) -> FastAPI:
    """The application for this `TinySesam` — one per tenant under `Tenants.app(factory)`."""
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    for perm in PERMISSIONS:
        for role in perm["suggested_roles"]:
            auth.grant_permission(role, perm["name"], app=APP, by="ex2-headless")
    docs = {"d1": "Quarterly report", "d2": "Meeting notes"}

    def page(request: Request, title: str, body: str, status: int = 200, script: str = "") -> HTMLResponse:
        """An own page with a strict CSP; every form carries the CSRF token of this browser."""
        nonce = secrets.token_urlsafe(16)
        style = (
            "main{max-width:640px;margin:0 auto;padding:24px 16px;font-family:var(--ts-font,sans-serif)}"
            "label{display:block;margin:8px 0}.err{font-weight:bold}"
        )
        out = HTMLResponse(
            f"<!doctype html><html lang=en><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width,initial-scale=1'><title>{html.escape(title)}</title>"
            f"<style nonce='{nonce}'>{style}</style></head><body data-page=ex2-headless><main>"
            f"<h1>{html.escape(title)}</h1>{body}</main>"
            + (f"<script nonce='{nonce}'>{script}</script>" if script else "")
            + "</body></html>",
            status_code=status,
        )
        out.headers["Content-Security-Policy"] = (
            f"default-src 'self'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; img-src 'self' data:; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'"
        )
        auth.ensure_csrf(request, out)
        return out

    def csrf_field(request: Request) -> str:
        return f"<input type=hidden name=_csrf value='{html.escape(auth.csrf_token(request))}'>"

    def error(message: str) -> str:
        return f"<p class=err role=alert>{html.escape(message)}</p>" if message else ""

    def form(request: Request, action: str, fields: str, button: str) -> str:
        return f"<form method=post action='{html.escape(action)}'>{csrf_field(request)}{fields}<button>{button}</button></form>"

    # ---------------------------------------------------------------- the application itself
    @app.get("/", response_class=HTMLResponse)
    def index(request: Request, user=Depends(auth.require_permission("docs.read", app=APP))):
        rows = "".join(f"<li>{html.escape(t)}</li>" for _, t in sorted(docs.items()))
        return page(
            request,
            "Documents",
            f"<p>Signed in as <bdi>{html.escape(user['username'])}</bdi> · "
            "<a href='/setup'>Security</a></p>"
            f"<ul>{rows}</ul>" + form(request, "/logout", "", "Sign out"),
        )

    @app.post("/logout")
    def logout(request: Request, csrf: str = Form("", alias="_csrf")):
        auth.require_csrf(request, csrf)
        resp = RedirectResponse("/login", 303)
        auth.logout(request, resp)
        return resp

    # ---------------------------------------------------------------- sign-in (own page, building blocks)
    def login_form(request: Request, nxt: str, message: str = "", status: int = 200) -> HTMLResponse:
        fields = (
            f"<input type=hidden name=next value='{html.escape(nxt)}'>"
            "<label>Name <input name=username autocomplete=username></label>"
            "<label>Password <input name=password type=password autocomplete=current-password></label>"
        )
        links = (
            "<p><a href='/register'>Register</a> · <a href='/forgot'>Forgot password</a> · "
            "<a href='/magic'>Sign-in link</a> · <a href='/qr'>Sign in with another device</a></p>"
        )
        return page(request, "Sign in", error(message) + form(request, "/login", fields, "Sign in") + links, status)

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request, next: str = "/"):
        return login_form(request, auth.safe_next(next, request))

    @app.post("/login", response_class=HTMLResponse)
    def login_submit(
        request: Request,
        username: str = Form(""),
        password: str = Form(""),
        next: str = Form("/"),
        csrf: str = Form("", alias="_csrf"),
    ):
        result = auth.login_password(request, username, password, next=next, csrf=csrf)
        if not result:
            return login_form(request, auth.safe_next(next, request), result.message, result.status)
        # A second factor open? `next_url` is then `/sign-in/code?next=…` (`totp_path`) — the own page below.
        resp = RedirectResponse(result.next_url, 303)
        result.set_cookie(resp)
        return resp

    # The second step of every sign-in (password, sign-in link, cross-device) leads to `totp_path` — this page.
    @app.get(TOTP_PAGE, response_class=HTMLResponse)
    def totp_page(request: Request, next: str = "/", message: str = "", status: int = 200):
        fields = (
            f"<input type=hidden name=next value='{html.escape(auth.safe_next(next, request))}'>"
            "<label>Code <input name=code inputmode=numeric autocomplete=one-time-code></label>"
        )
        return page(
            request, "Authenticator code", error(message) + form(request, TOTP_PAGE, fields, "Continue"), status
        )

    @app.post(TOTP_PAGE, response_class=HTMLResponse)
    def totp_submit(request: Request, code: str = Form(""), next: str = Form("/"), csrf: str = Form("", alias="_csrf")):
        result = auth.login_totp(request, code, next=next, csrf=csrf)
        if not result:
            return totp_page(request, next, result.message, result.status)
        resp = RedirectResponse(result.next_url, 303)
        result.set_cookie(resp)
        return resp

    # ---------------------------------------------------------------- registration
    @app.get("/register", response_class=HTMLResponse)
    def register_page(request: Request, sent: str = "", message: str = "", status: int = 200):
        if sent:
            return page(request, "Check your mail", "<p>Confirm your address with the link we sent.</p>")
        fields = (
            "<label>Name <input name=username autocomplete=username></label>"
            "<label>Email <input name=email type=email autocomplete=email></label>"
            "<label>Password <input name=password type=password autocomplete=new-password></label>"
        )
        return page(request, "Register", error(message) + form(request, "/register", fields, "Register"), status)

    @app.post("/register", response_class=HTMLResponse)
    def register_submit(
        request: Request,
        username: str = Form(""),
        email: str = Form(""),
        password: str = Form(""),
        csrf: str = Form("", alias="_csrf"),
    ):
        resp = RedirectResponse("/", 303)
        result = auth.register(request, resp, username=username, email=email, password=password, next="/", csrf=csrf)
        if not result["ok"]:
            return register_page(request, message=result["message"], status=result["status"])
        resp.headers["location"] = "/register?sent=1" if result["verify_sent"] else result["next"]
        return resp

    # ---------------------------------------------------------------- forgot password and the reset page
    @app.get("/forgot", response_class=HTMLResponse)
    def forgot_page(request: Request, sent: str = "", message: str = "", status: int = 200):
        if sent:
            return page(request, "Check your mail", "<p>If the address has an account, a reset link is on its way.</p>")
        fields = "<label>Email <input name=email type=email autocomplete=email></label>"
        return page(request, "Forgot password", error(message) + form(request, "/forgot", fields, "Send link"), status)

    @app.post("/forgot", response_class=HTMLResponse)
    def forgot_submit(request: Request, email: str = Form(""), csrf: str = Form("", alias="_csrf")):
        resp = RedirectResponse("/forgot?sent=1", 303)
        result = auth.request_password_reset(request, resp, email=email, csrf=csrf)
        if not result["ok"]:
            return forgot_page(request, message=result["message"], status=result["status"])
        return resp

    # The reset link leads to `reset_path`?token=… — this page.
    @app.get(RESET_PAGE, response_class=HTMLResponse)
    def reset_page(request: Request, token: str = "", message: str = "", status: int = 200):
        fields = (
            f"<input type=hidden name=token value='{html.escape(token)}'>"
            "<label>New password <input name=password type=password autocomplete=new-password></label>"
        )
        return page(request, "New password", error(message) + form(request, RESET_PAGE, fields, "Save"), status)

    @app.post(RESET_PAGE, response_class=HTMLResponse)
    def reset_submit(
        request: Request, token: str = Form(""), password: str = Form(""), csrf: str = Form("", alias="_csrf")
    ):
        result = auth.reset_password(request, token=token, password=password, csrf=csrf)
        if not result["ok"]:
            return reset_page(
                request, token if result["reason"] == "policy" else "", result["message"], result["status"]
            )
        return RedirectResponse("/login", 303)

    # ---------------------------------------------------------------- sign-in link
    @app.get("/magic", response_class=HTMLResponse)
    def magic_page(request: Request, sent: str = "", message: str = "", status: int = 200):
        if sent:
            return page(
                request, "Check your mail", "<p>If the address has an account, a sign-in link is on its way.</p>"
            )
        fields = "<label>Email <input name=email type=email autocomplete=email></label>"
        return page(request, "Sign-in link", error(message) + form(request, "/magic", fields, "Send link"), status)

    @app.post("/magic", response_class=HTMLResponse)
    def magic_submit(request: Request, email: str = Form(""), csrf: str = Form("", alias="_csrf")):
        resp = RedirectResponse("/magic?sent=1", 303)
        result = auth.magic_link_request(request, resp, email=email, next="/", csrf=csrf)
        if not result["ok"]:
            return magic_page(request, message=result["message"], status=result["status"])
        return resp

    # ---------------------------------------------------------------- cross-device sign-in
    @app.get("/qr", response_class=HTMLResponse)
    def qr_page(request: Request):
        return page(request, "Sign in with another device", form(request, "/qr", "", "Show a code"))

    @app.post("/qr", response_class=HTMLResponse)
    def qr_submit(request: Request, csrf: str = Form("", alias="_csrf")):
        result = auth.qr_start(request, next="/", csrf=csrf)
        if not result["ok"]:
            return page(request, "Sign in with another device", error(result["message"]), result["status"])
        image = f"<img alt='' src='{html.escape(result['qr'])}'>" if result.get("qr") else ""
        fields = (
            f"<input type=hidden name=code value='{html.escape(result['code'])}'>"
            f"<input type=hidden name=secret value='{html.escape(result['secret'])}'>"
        )
        body = (
            f"<p>Open <code>{html.escape(result['approve_url'])}</code> on a signed-in device, or enter the code "
            f"<b id=code>{html.escape(result['code'])}</b>, and type the number <b id=match>"
            f"{html.escape(result['match'])}</b> there.</p>{image}"
            + form(request, "/auth/qr/finish", fields, "Continue after the approval")
        )
        return page(request, "Sign in with another device", body)

    # ---------------------------------------------------------------- security: setup status and authenticator
    @app.get("/setup.json")
    def setup_json(user=Depends(auth.require_user)):
        return JSONResponse(auth.setup_status(user))

    @app.get("/setup", response_class=HTMLResponse)
    def setup_page(request: Request, user=Depends(auth.require_user)):
        status = auth.setup_status(user)
        totp = "on" if status["factors"]["totp"] else "off"
        body = f"<p>Authenticator: <b id=totp>{totp}</b> · recovery codes left: {status['recovery_codes']}</p>" + (
            "" if status["factors"]["totp"] else form(request, "/setup/totp", "", "Set up an authenticator")
        )
        return page(request, "Security", body)

    @app.post("/setup/totp", response_class=HTMLResponse)
    def setup_totp(request: Request, csrf: str = Form("", alias="_csrf"), user=Depends(auth.require_user)):
        result = auth.totp_start(request, csrf=csrf)
        if not result["ok"]:
            return page(request, "Authenticator", error(result["message"]), result["status"])
        image = f"<img alt='' src='{html.escape(result['qr'])}'>" if result.get("qr") else ""
        body = f"<p>Secret: <code id=secret>{html.escape(result['secret'])}</code></p>{image}" + form(
            request, "/setup/totp/confirm", "<label>Code <input name=code inputmode=numeric></label>", "Confirm"
        )
        return page(request, "Authenticator", body)

    # The code goes to the building block `totp_confirm_setup` (T-182): throttled in its own attempt bucket, locked,
    # logged like every sign-in step — no page and no JSON endpoint of TinySesam.
    @app.post("/setup/totp/confirm", response_class=HTMLResponse)
    def confirm_totp(
        request: Request, code: str = Form(""), csrf: str = Form("", alias="_csrf"), user=Depends(auth.require_user)
    ):
        carrier = HTMLResponse("")  # takes the renewed session cookie of a mandatory setup, if any
        result = auth.totp_confirm_setup(request, carrier, code=code, csrf=csrf)
        if not result["ok"]:
            return page(request, "Authenticator", error(result["message"]), result["status"])
        codes = "".join(f"<li><code>{html.escape(c)}</code></li>" for c in result["recovery_codes"])
        done = page(request, "Authenticator", f"<p id=state role=status>Saved.</p><ol id=codes>{codes}</ol>")
        for value in carrier.headers.getlist("set-cookie"):
            done.headers.append("set-cookie", value)
        return done

    app.include_router(auth.router())  # after the own routes: the consent pages and the JSON endpoints
    app.state.docs = docs
    return app


def build(db_path: str, **overrides) -> "tuple[FastAPI, TinySesam]":
    auth = TinySesam(TinySesamConfig(**config(db_path, **overrides)))
    return factory(auth), auth


def demo() -> None:
    import uvicorn

    app, auth = build(os.path.join(tempfile.mkdtemp(prefix="ex2-headless-"), "ex2.db"))
    auth.set_mailer(lambda to, subject, text, html=None: print(f"--- mail to {to}: {subject}\n{text}\n---"))
    auth.create_user("ada", password="demo password 4711", is_admin=True, roles=["docs-reader"])
    uvicorn.run(app, host="127.0.0.1", port=8003)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--demo", action="store_true", help="start with a throwaway database")
    if parser.parse_args().demo:
        demo()
    else:
        parser.print_help()
