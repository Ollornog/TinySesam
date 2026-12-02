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
#: Browser and system names for the label on the account page — a hint for the person, never used to decide.
_BROWSERS = (("Edg/", "Edge"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Safari/", "Safari"))
_SYSTEMS = (("Android", "Android"), ("iPhone", "iOS"), ("iPad", "iOS"), ("Windows", "Windows"), ("Mac OS", "macOS"),
            ("Linux", "Linux"))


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
    if (FACTOR in done or self._next_login_step(user_id, done, setup=self._setup_session(s)) != "totp"
            or not self.store.has_confirmed_totp(user_id)):
        return None
    account = self.store.get_user(user_id)
    if account is None or not self._trust_offered(account):
        return None
    row = self._trusted_row(request, user_id)
    if row is None:
        return None
    self.store.trust_touch(row["id"])
    ip = self.client_ip(request)
    self.audit("trusted_browser_used", account["username"], ip, f"id={int(row['id'])}")
    security.seclog.info("%s user=%s ip=%s method=%s", security.LOG_TRUST_SKIP,
                         security.for_log(str(account["username"])), security.for_log(ip), FACTOR)
    new = self._complete_step(token, FACTOR) or token
    # Never a fresh confirmation (`_require_fresh`, `require_mfa`, the panel): the session is signed in, but the
    # skipped step confirmed nothing now — new access asks the reauth page as after any older sign-in.
    self.store.backdate_confirmation(new, 0)
    return new


def _trust_grant(self, request: Request, response, user_id) -> Optional[int]:
    """Trust this browser for `mfa_remember_days` (the TOTP page's box, after a correct code at sign-in): a new row
    and the cookie in `response`. None when the account may not."""
    account = self.store.get_user(user_id)
    if account is None or not self._trust_offered(account):
        return None
    import secrets
    days = int(self.cfg.mfa_remember_days)
    raw = secrets.token_urlsafe(32)
    tid = self.store.trust_add(int(user_id), self.store.token_digest(raw, "trusted"), int(time.time()) + days * 86400,
                               self._trust_label(request.headers.get("user-agent")))
    response.set_cookie(self._trust_cookie(), raw, max_age=days * 86400, httponly=True,
                        secure=self.cfg.cookie_secure, samesite="lax", path="/")
    self.audit("trusted_browser_added", account["username"], self.client_ip(request), f"id={tid} days={days}")
    return tid


def _trusted_view(self, request: Request, user_id) -> list:
    """The account page's list: `[{id, label, created_at, expires_at, last_used, current}]` — `current` for the
    browser of this request."""
    here = self._trusted_row(request, user_id)
    return [{"id": int(r["id"]), "label": r["label"] or "—", "created_at": int(r["created_at"]),
             "expires_at": int(r["expires_at"]), "last_used": r["last_used"],
             "current": bool(here and int(here["id"]) == int(r["id"]))} for r in self.store.trust_list(user_id)]


def _trust_revoke(self, request: Request, user_id, trust_id=None, *, by: str = "self") -> int:
    """Revoke one trusted browser (`trust_id`) or all of the account (None); audit `trusted_browser_revoked`."""
    n = self.store.trust_revoke(int(user_id), trust_id)
    account = self.store.get_user(user_id)
    self.audit("trusted_browser_revoked", account["username"] if account else None, self.client_ip(request),
               f"uid={int(user_id)} {'id=' + str(int(trust_id)) if trust_id is not None else 'all'} n={n} by={by}")
    return n


def _trust_section(self, ctx: dict) -> str:
    """The account page's section "Trusted browsers": one line per browser with its own revoke form, and "revoke
    all" — plain forms with the CSRF field, no script."""
    from . import templates as _t
    items = ctx.get("trusted")
    if items is None:
        return ""
    t, e = self.t, _t._e

    def when(ts) -> str:
        return time.strftime("%Y-%m-%d", time.gmtime(int(ts))) if ts else "—"
    action = "__TS_P__/auth/trusted-browsers/revoke"
    lines = "".join(
        f"<li id=tb_{int(b['id'])}><b>{e(b['label'])}</b>"
        + (f" <span class=badge>{e(t('acc.trusted_here'))}</span>" if b["current"] else "")
        + f"<br><small class=msg>{e(t('acc.trusted_since'))} {e(when(b['created_at']))} · "
        f"{e(t('acc.trusted_until'))} {e(when(b['expires_at']))} · {e(t('acc.device_last'))} {e(when(b['last_used']))}"
        f"</small><form method=post action='{action}'>{_t._cf(ctx)}<input type=hidden name=id value='{int(b['id'])}'>"
        f"<button type=submit class=warn>{e(t('acc.trusted_revoke'))}</button></form></li>"
        for b in items) or f"<li>{e(t('acc.trusted_none'))}</li>"
    every = (f"<form method=post action='{action}'>{_t._cf(ctx)}<input type=hidden name=all value=1>"
             f"<button type=submit class=warn id=tb_all>{e(t('acc.trusted_revoke_all'))}</button></form>"
             if items else "")
    return (f"<div class=sec><h2 id=trusted>{e(t('acc.trusted'))}</h2>"
            f"<p class='msg evhint'>{e(t('acc.trusted_hint', days=int(self.cfg.mfa_remember_days)))}</p>"
            f"<ul id=tblist>{lines}</ul>{every}</div>")


def _trust_label(self, user_agent) -> str:
    """A short label for the account page from the user agent ("Firefox · Linux") — never used to decide."""
    ua = str(user_agent or "")
    browser = next((name for mark, name in _BROWSERS if mark in ua), "")
    system = next((name for mark, name in _SYSTEMS if mark in ua), "")
    return " · ".join(x for x in (browser, system) if x) or "—"
