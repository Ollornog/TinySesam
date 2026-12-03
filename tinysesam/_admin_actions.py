"""Administration actions on action pages (T-147, surface "headless"): scope `admin`, class `each`.

An application that draws its own administration links a person who administers accounts to
`/auth/act/<name>?target=<account id>&app=<id>&return=<url>&state=<opaque>` on TinySesam's origin — the register of
`_actions.ACTIONS` (scope `admin`). The page names the account (from the database, bidi-isolated), says what the
action does (TinySesam's text, never text from the request), asks what it needs (the roles, the key, the program,
the session) and a confirmation for THIS action: the password, TOTP code or PIN of the person, checked by the one
step-up checker (`_stepup_secret`: offered methods only, throttled, logged). A fresh confirmation window is not
enough (class `each`): every action asks again, so a link alone never acts.

Order of a POST: no token in the request (403, a person by browser only); CSRF; the ticket the page issued (one use,
bound to the person, the action and the account: a confirmation never carries over to another action or account);
the step-up; then the rights at THIS moment (an administrator, or a delegate whose role may do the action on that
account — `PanelActions.target`, the panel's rule); then the panel's code (`PanelActions`, the same lines in the
audit) and one line `admin_action` with action, account, method and frame. The page then shows the result and the
way back with `done`; a sign-in link is shown there once and never travels to the application.

This module holds the rules and the execution; the routes live in `_routes_actions` (registered with the account page
and the admin panel, `account_enabled` and `admin_enabled`, never under `/.tinysesam/`), the page in `_actions`
(`admin_page`). It imports neither of them, nor the panel (`auth._panel_actions()`): no import cycle. Not here: the admin flag, owner, deletion, the role catalog, new credentials other than a sign-in
link — they stay in the panel.

The confirmation (T-156) is any of `_confirm_options`: the password, TOTP code or PIN; a passkey whose WebAuthn
challenge is SHA-256(prefix ‖ nonce ‖ ticket ‖ person ‖ action ‖ account), the nonce kept on the server for this one
ticket; or a fresh sign-in at the provider started from this page (OIDC `max_age=0`/`prompt=login`, SAML `ForceAuthn`)
whose `auth_time`/`AuthnInstant` is not older than the ticket — the callback leaves a one-time grant under the ticket,
and the POST consumes it. Each is consumed once and counts for this ticket only, never for another action, account or
person, and never as the session's freshness window.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
from typing import Optional

from fastapi import HTTPException, Request

#: How long a page's ticket stays valid: the time to read the page and confirm.
TICKET_TTL = 600
FLOW = "actadm:"
#: action → the delegate action word (`admin_delegates[...]["can"]`) that lets a delegate do it; None = admins only.
DELEGATE_WORD = {
    "admin_lock": "disable",
    "admin_unlock": "disable",
    "admin_roles": "roles",
    "admin_signin_link": "signin_link",
}
#: The actions that act on one object of the account, chosen on the page (`item`).
ITEMS = ("admin_key_revoke", "admin_program_revoke", "admin_session_end")
#: The passkey challenge of one ticket: SHA-256(prefix ‖ nonce ‖ ticket ‖ person ‖ action ‖ account) (T-156).
CHALLENGE_PREFIX = b"tinysesam-admin-action:"
#: The nonce of a ticket's passkey challenge, and the one-time grants of a fresh provider sign-in, under the ticket.
PASSKEY_FLOW = "actpk:"
PROVIDERS = {"oidc": "actoidc:", "saml": "actsaml:"}
#: How long a passkey challenge or a provider grant of a ticket stays usable.
STEPUP_TTL = 300
#: A provider's clock may run this far behind ours (the OIDC client's tolerance).
CLOCK_TOLERANCE = 60
_TICKET_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def actor(auth, request: Request):
    """`(account, scopes)` of the person on the page — scopes None for an administrator — or None: no full browser
    session, or neither an administrator nor a delegate."""
    u = auth.session_user(request)
    if u is None or u.get("_via") != "session":
        return None
    if auth.is_admin(u):
        return u, None
    scopes = auth._delegate_scopes(u)
    return (u, scopes) if scopes else None


def _panel(auth):
    return auth._panel_actions()  # the manager's factory: this module imports neither the panel nor the router


def account_for(auth, me, scopes, name: str, uid, row=None) -> Optional[dict]:
    """The account `name` may act on, with the rights of `me` at this moment — or None (no oracle: an account out of
    reach and one that does not exist look the same). `row`: the account row of `uid` already read."""
    try:
        uid = int(uid)
    except (TypeError, ValueError):
        return None
    # An admin-only action keeps its own name as the word: no delegate role can do it, `target` refuses (403).
    word = DELEGATE_WORD.get(name, name)
    try:
        account = _panel(auth).target(me, scopes, uid, word, row)
    except HTTPException:
        return None
    return dict(account) if account is not None else None


class Batch:
    """What `items` and `offered` read per account, read once for many accounts (T-167): the administration data asked
    the database about fifteen times per account. One query per kind, grouped by account; `items(..., batch=)` and
    `offered(..., batch=)` read from here instead of the database and give the same answers (one source for the rules,
    `tests/test_admin_overview_queries.py` compares them)."""

    def __init__(self, auth):
        cfg, store, now = auth.cfg, auth.store, _now()
        self.totp = store.confirmed_totp_users() if cfg.totp_enabled else set()
        self.keys = _by_user(
            k
            for k in store.list_api_keys(None)
            if not k["revoked"] and not (k["expires_at"] and k["expires_at"] <= now)
        )
        self.grants = _by_user(auth._oauth_server().devices(None)) if cfg.oauth_enabled else {}
        self.services = (
            _by_user(store.oauth_services(user_id=None)) if cfg.oauth_enabled and cfg.oauth_service_clients else {}
        )
        self.app_passwords = (
            _by_user(
                p
                for p in store.app_passwords(None)
                if p["revoked_at"] is None and not (p["expires_at"] and p["expires_at"] <= now)
            )
            if auth.app_password_hosts()
            else {}
        )
        self.sessions = _by_user(store.list_sessions(None))
        self.known_roles = None  # `roles_offered` of an administrator: read on first use


def _by_user(rows) -> dict:
    out: dict = {}
    for r in rows:
        out.setdefault(int(r["user_id"]), []).append(r)
    return out


def items(auth, name: str, uid: int, batch: Optional[Batch] = None) -> list:
    """`[(value, label)]` the page offers for an action on one object of account `uid`: its active API keys, its
    connected programs, services and app passwords, its sessions (by handle — the session's hash never leaves).
    `batch`: the rows read once for many accounts (`Batch`), else this account's are read now."""
    cfg = auth.cfg
    out = []
    if name == "admin_key_revoke":
        keys = batch.keys.get(int(uid), []) if batch else auth.list_api_keys(uid)
        for k in keys:
            if not k["revoked"] and not (k["expires_at"] and k["expires_at"] <= _now()):
                out.append((f"key:{int(k['id'])}", f"{k['name'] or '—'} · {_when(k['created_at'])}"))
    elif name == "admin_program_revoke":
        if cfg.oauth_enabled:
            for g in batch.grants.get(int(uid), []) if batch else auth._oauth_server().devices(uid):
                out.append(
                    (f"grant:{int(g['id'])}", f"{g['client_name'] or g['client_id']} · {_when(g['created_at'])}")
                )
            if cfg.oauth_service_clients:
                for s in batch.services.get(int(uid), []) if batch else auth.list_service_clients(uid):
                    out.append((f"service:{s['client_id']}", f"{s['name'] or s['client_id']}"))
        if batch:
            for p in batch.app_passwords.get(int(uid), []):
                out.append((f"app_password:{int(p['id'])}", f"{p['name'] or '—'} · {_when(p['created_at'])}"))
        elif auth.app_password_hosts():
            for p in auth.list_app_passwords(uid):
                if not p["revoked"] and not p["expired"]:
                    out.append((f"app_password:{int(p['id'])}", f"{p['name'] or '—'} · {_when(p['created_at'])}"))
    elif name == "admin_session_end":
        for s in batch.sessions.get(int(uid), []) if batch else auth.store.list_sessions(uid):
            if s["public_handle"]:
                out.append(
                    (
                        f"session:{s['public_handle']}",
                        f"{s['method'] or '—'} · {_device(s['user_agent'])} · {_when(s['created_at'])}",
                    )
                )
    return out


def roles_offered(auth, me, scopes, account, batch: Optional[Batch] = None) -> list:
    """The roles the page lets `me` set: every known role for an administrator; for a delegate the roles of the
    delegate roles that may set roles and hold this account."""
    if scopes is None:
        if batch is None:
            return list(auth.known_roles())
        if batch.known_roles is None:
            batch.known_roles = list(auth.known_roles())
        return list(batch.known_roles)
    pa = _panel(auth)
    mine = [s for s in scopes if "roles" in s[2] and pa.fits(account, me, s[1])]
    return sorted({r for _, roles, _ in mine for r in roles})


def offered(auth, me, scopes, name: str, account: Optional[dict], batch: Optional[Batch] = None) -> bool:
    """Does this installation offer `name` for `account` now? The same conditions as the panel's buttons. `batch`: see
    `items`."""
    if account is None:
        return False
    cfg = auth.cfg
    uid = int(account["id"])
    if name == "admin_totp_reset":
        return bool(cfg.totp_enabled and (uid in batch.totp if batch else auth.store.has_confirmed_totp(uid)))
    if name == "admin_lock":
        return not account["disabled"] and not account["is_owner"] and uid != int(me["id"])
    if name == "admin_unlock":
        return bool(account["disabled"])
    if name == "admin_roles":
        return bool(roles_offered(auth, me, scopes, account, batch))
    if name == "admin_signin_link":
        return bool(cfg.magiclink_enabled and not account["is_service"] and not account["disabled"])
    if name in ITEMS:
        return bool(items(auth, name, uid, batch))
    return False


def _now() -> int:
    return int(time.time())


def _when(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.gmtime(int(ts))) if ts else "—"


def _device(ua) -> str:
    ua = str(ua or "")
    for name in ("Firefox", "Edg", "Chrome", "Safari"):
        if name in ua:
            return {"Edg": "Edge"}.get(name, name)
    return "—"


def execute(auth, request: Request, me, scopes, name: str, account: dict, form: dict) -> tuple:
    """Run the confirmed action with the panel's code. `(ok, extra)`: extra is the sign-in link of
    `admin_signin_link` (shown once on the page), else None. A refusal of the panel's rules raises HTTPException."""
    pa = _panel(auth)
    uid = int(account["id"])
    if name == "admin_totp_reset":
        pa.reset_totp(request, me, uid, confirmed=True)
    elif name in ("admin_lock", "admin_unlock"):
        pa.disable(me, scopes, uid, name == "admin_lock")
    elif name == "admin_roles":
        allowed = set(roles_offered(auth, me, scopes, account))
        wanted = [r for r in form.get("roles", []) if r in allowed]
        # Roles the page did not offer stay as they are: an administrator's list covers every known role, a
        # delegate's only the roles in scope — the rest of the account's roles is not theirs to drop.
        kept = [r for r in auth.user_roles(account) if r not in allowed]
        pa.set_roles(request, me, scopes, uid, {"roles": kept + wanted} if scopes is None else {"roles": wanted})
    elif name == "admin_signin_link":
        return True, auth.create_signin_link(uid)["url"]
    elif name in ITEMS:
        value = str(form.get("item") or "")
        if value not in {v for v, _ in items(auth, name, uid)}:
            raise HTTPException(409, auth.t("act.admin_gone"))
        kind, _, ref = value.partition(":")
        if kind == "key":
            pa.revoke_key(me, int(ref))
        elif kind == "grant":
            auth._oauth_server().revoke_grant(int(ref), "admin", auth.client_ip(request))
        elif kind == "service":
            auth.revoke_service_client(ref, uid)
        elif kind == "app_password":
            auth.revoke_app_password(int(ref), uid, by_operator=True)
        elif kind == "session":
            pa.owner_protection(me, uid)
            if not auth.store.end_session_by_public_handle(uid, ref):
                raise HTTPException(409, auth.t("act.admin_gone"))
            pa.log(request, "session_revoke", f"user_id={uid} one session")
    return True, None


#: The administration actions in the order of the register — the members of `actions` per account in `overview`.
NAMES = (
    "admin_totp_reset",
    "admin_lock",
    "admin_unlock",
    "admin_roles",
    "admin_key_revoke",
    "admin_program_revoke",
    "admin_session_end",
    "admin_signin_link",
)


def area_actor(auth, viewer, app: str):
    """`(account, scopes)` of a person who administers accounts inside the area of application `app` (T-106) — scopes
    None for an administrator, else only the delegate scopes whose role names `app` in `admin_delegates[role].apps`
    (the area of `_routes_area._administers`) — or None. Only a full browser session (`_via == "session"`), read
    from the account row at this moment."""
    if not isinstance(viewer, dict) or viewer.get("_via") != "session" or not app:
        return None
    row = auth.store.get_user(viewer.get("id"))
    if row is None or row["disabled"] or row["is_service"]:
        return None
    me = {**auth._as_dict(row), "_via": "session"}
    if me["is_admin"]:
        return me, None
    delegates = getattr(auth.cfg, "admin_delegates", None) or {}
    scopes = [s for s in (auth._delegate_scopes(me) or []) if app in ((delegates.get(s[0]) or {}).get("apps") or [])]
    return (me, scopes) if scopes else None


#: The accounts of one page of the administration data (spec §8b): by default, and at most (`limit`).
PAGE = 100
PAGE_MAX = 500
#: The address of the administration data on an application's host — `links.next` names its next page.
DATA_PATH = "/.tinysesam/admin/accounts.json"


def page_limit(value) -> int:
    """`limit` of a request for the administration data: an integer clamped to 1..`PAGE_MAX`, `PAGE` for anything
    else (none, not a number)."""
    try:
        n = int(str(value).strip()) if value is not None else PAGE
    except ValueError:
        return PAGE
    return max(1, min(PAGE_MAX, n))


def overview(auth, viewer, app_host: str, base: str, limit=None, after=None) -> Optional[dict]:
    """The administration data of the application whose `apps[id].hosts` name `app_host`, for `viewer` (T-106, spec
    §8b) — None when the host belongs to no application or `viewer` administers nothing in its area (`area_actor`).

    `accounts`: every account the person may administer — an administrator all but service accounts, a delegate the
    accounts of its scopes (`PanelActions.visible`, the panel's list) — with `id` (text, the claim `ts_id`), `username`,
    `display_name`, `source`, `roles`, `disabled`, `totp` (a confirmed authenticator app; None with TOTP off),
    `permissions` (its permissions for this application) and `actions`: each administration action → the address of its
    page (`/auth/act/<name>?app=<host>&target=<id>`), None where the person may not do it on this account now (the
    page decides again on every request). `links.panel`: the panel, a link only. Reading only; the admin flag, the
    owner, the role catalog, hardening and configuration are not part of it.

    Paging (T-167): the accounts in the panel's order (by username), at most `limit` (`page_limit`) of them, after the
    username `after`; `links.next` is the address of the next page on the application's host, None on the last. The
    number of database queries does not grow with the accounts: every row of a kind is read once (`Batch`)."""
    from urllib.parse import quote

    cfg = auth.cfg
    app = auth._app_of_host(app_host)
    if not app or not cfg.admin_enabled:
        return None
    who = area_actor(auth, viewer, app)
    if who is None:
        return None
    me, scopes = who
    limit = page_limit(limit)
    after = after if isinstance(after, str) and after else None
    pa = _panel(auth)
    frame = auth._frame_of(app_host)
    query = f"app={quote(frame['host'], safe='')}&" if frame else ""
    rows = [
        row
        for row in auth.store.list_users()
        if not row["is_service"]
        and (scopes is None or pa.visible(row, me, scopes))
        and (after is None or row["username"] > after)
    ]
    page = rows[:limit]
    sources = auth.store.account_sources([int(r["id"]) for r in page]) if page else {}
    batch = Batch(auth) if page else None
    totp_ids = batch.totp if batch else set()
    permissions = _permissions(auth, app)
    accounts = []
    for row in page:
        uid = int(row["id"])
        acts = {}
        for name in NAMES:
            account = account_for(auth, me, scopes, name, uid, row) if cfg.account_enabled else None
            acts[name] = (
                f"{base}/auth/act/{name}?{query}target={uid}"
                if account is not None and offered(auth, me, scopes, name, account, batch)
                else None
            )
        accounts.append(
            {
                "id": str(uid),
                "username": row["username"],
                "display_name": row["display_name"] or row["username"],
                "source": sources.get(uid, ["local"]),
                "roles": [str(r) for r in auth.user_roles(row)],
                "disabled": bool(row["disabled"]),
                "totp": uid in totp_ids if cfg.totp_enabled else None,
                "permissions": permissions(row),
                "actions": acts,
            }
        )
    panel = f"{base}{cfg.admin_path}" if cfg.admin_ui_enabled else None
    following = f"{DATA_PATH}?limit={limit}&after={quote(page[-1]['username'], safe='')}" if len(rows) > limit else None
    return {"app": app, "accounts": accounts, "links": {"panel": panel, "next": following}}


def _permissions(auth, app: str):
    """`permissions_of(row, app=app)` for many accounts with the queries read once: the role → permissions map of the
    application, the known roles, and an administrator's set with `admin_implies_permissions`."""
    held = auth.store.role_permissions(app)
    known = auth._known_roles()
    implied: list = []

    def of(row) -> list:
        if auth.cfg.admin_implies_permissions and bool(row["is_admin"]):
            if not implied:
                implied.append(auth.store.current_permissions(app))
            return list(implied[0])
        roles = [r for r in auth.user_roles(row) if r in known]
        return sorted(set().union(*(held.get(r, ()) for r in roles if isinstance(r, str))))

    return of


def issue(auth, me, name: str, uid: int, ctx_args: dict) -> str:
    ticket = secrets.token_urlsafe(18)
    auth.store.put_flow(
        FLOW + ticket, {"actor": int(me["id"]), "name": name, "uid": int(uid), "at": _now(), **ctx_args}, ttl=TICKET_TTL
    )
    return ticket


def ticket_ok(value) -> bool:
    """The shape of a ticket (`secrets.token_urlsafe(18)`): 24 characters of the URL-safe alphabet."""
    return isinstance(value, str) and len(value) == 24 and set(value) <= _TICKET_CHARS


def open_ticket(auth, me, ticket, name: Optional[str] = None, uid=None) -> Optional[dict]:
    """The open ticket `ticket` of person `me` (read, not consumed) — and of `name`/`uid` when given — or None."""
    if me is None or not ticket_ok(ticket):
        return None
    flow = auth.store.peek_flow(FLOW + ticket)
    if not flow or flow.get("actor") != int(me["id"]):
        return None
    if (name is not None and flow.get("name") != name) or (uid is not None and flow.get("uid") != int(uid)):
        return None
    return flow


def bound(auth, request: Request, ticket) -> str:
    """`ticket` when a provider round (`/auth/oidc/start?act=`, `/auth/saml/login?act=`) may confirm it: an open ticket
    of the browser session's person, with the account page and the panel on — else ""."""
    cfg = auth.cfg
    if not (ticket and cfg.admin_enabled and cfg.account_enabled):
        return ""
    me = auth.session_user(request)
    if me is None or me.get("_via") != "session":
        return ""
    return ticket if open_ticket(auth, me, ticket) is not None else ""


def grant(auth, method: str, ticket: str, uid, authenticated) -> None:
    """The provider's callback: a fresh sign-in of `uid` confirmed THIS ticket — once, for `STEPUP_TTL`."""
    auth.store.put_flow(
        PROVIDERS[method] + ticket, {"user_id": int(uid), "auth_time": int(authenticated)}, ttl=STEPUP_TTL
    )


def provider_ready(auth, me, ticket: str, method: str) -> bool:
    """Is a provider confirmation of this ticket waiting for `me` (read only — the POST consumes it)?"""
    g = auth.store.peek_flow(PROVIDERS[method] + ticket) if ticket_ok(ticket) else None
    return g is not None and g.get("user_id") == int(me["id"])


def challenge(nonce: bytes, ticket: str, flow: dict) -> bytes:
    return hashlib.sha256(
        CHALLENGE_PREFIX
        + nonce
        + ticket.encode()
        + str(int(flow["actor"])).encode()
        + b"|"
        + str(flow["name"]).encode()
        + b"|"
        + str(int(flow["uid"])).encode()
    ).digest()


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def passkey_options(auth, me, name: str, ticket: str) -> Optional[str]:
    """WebAuthn request options whose challenge is bound to this open ticket of `me` for `name` — None without one,
    or when the person has no passkey here."""
    flow = open_ticket(auth, me, ticket, name)
    if flow is None or auth.webauthn is None or not auth.store.list_webauthn(me["id"]):
        return None
    nonce = secrets.token_bytes(32)
    auth.store.put_flow(PASSKEY_FLOW + ticket, {"nonce": _b64u(nonce), "user_id": int(me["id"])}, ttl=STEPUP_TTL)
    from .webauthn_ import approval_options

    return approval_options(auth, me, challenge(nonce, ticket, flow))


def confirmation(auth, request: Request, me, ticket: str, flow: dict, fields: dict):
    """The confirmation of THIS ticket (popped by the caller): `(method, None)` when it holds, else `(None, refusal)`
    — the refusal a `LoginResult` of the step-up checker, or None (a passkey or provider answer that does not fit)."""
    offered = auth._confirm_options(me)
    if fields.get("webauthn"):
        nonce = auth.store.pop_flow(PASSKEY_FLOW + ticket)
        if "passkey" not in offered or not nonce or nonce.get("user_id") != int(me["id"]) or auth.webauthn is None:
            return None, None
        from .webauthn_ import approval_verify

        ok = approval_verify(
            auth,
            me,
            str(fields["webauthn"]),
            challenge(_unb64u(str(nonce["nonce"])), ticket, flow),
            context="admin_action",
        )
        return ("passkey", None) if ok else (None, None)
    method = str(fields.get("method") or "")
    if method in PROVIDERS:
        g = auth.store.pop_flow(PROVIDERS[method] + ticket)
        at = (g or {}).get("auth_time")
        if (
            method not in offered
            or not g
            or g.get("user_id") != int(me["id"])
            or not isinstance(at, int)
            or at < int(flow.get("at") or 0) - CLOCK_TOLERANCE
        ):
            return None, None
        return method, None
    procedure = "totp" if fields.get("code") else "pin" if fields.get("pin") else "password"
    secret = fields.get("code") or fields.get("pin") or fields.get("password") or ""
    refused = auth._stepup_secret(request, me, procedure, secret, "/")
    return (procedure, None) if refused is None else (None, refused)
