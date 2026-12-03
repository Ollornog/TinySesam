"""The application's views of TinySesam's data, for the gate client (`tinysesam.gate_client`, spec §8): the top bar
(§8, §8d), the own account (§8a), the administration's accounts (§8b) and the action pages' links and returns (§8c).

T-237: until then part of `gate_client.py`, which re-exports every public name and loads this module on the first use
of one of them — an application that only identifies requests never loads it. Only the standard library; every check
is a small function of its own, as in the client (`tests/_gate_relax.py` relaxes them one at a time).
"""

from __future__ import annotations

import dataclasses
import hmac
import re
from collections.abc import Callable, Mapping
from typing import Any, Optional

from .errors import ConfigError


def _client():
    """`tinysesam.gate_client`, imported where it is used: the client re-exports this module's names, so an import at
    the top would make the two a cycle (CodeQL `py/unsafe-cyclic-import`). A relaxation of the client's checks
    (`tests/_gate_relax.py`) reaches this module through it."""
    from . import gate_client

    return gate_client


@dataclasses.dataclass(frozen=True, slots=True)
class TopbarLink:
    """One link of the top bar; render `title` as text, never as markup."""

    title: str
    href: str


@dataclasses.dataclass(frozen=True, slots=True)
class TopbarApprovals:
    """How many approvals wait for this account and where to decide them (spec §8, with approvals switched on). Show
    the number with a word ("Approvals (2)"), never as a coloured dot alone."""

    pending: int
    href: str


@dataclasses.dataclass(frozen=True, slots=True)
class TopbarFrame:
    """The part `frame` of the top bar (spec §8d): what the shell draws on the application's host — `layout` (`"top"`
    or `"side"`), the application's `name` and `icon` (an image address: http(s), a path or a `data:image/…`) in its
    app frame, `home` (the way back, only for a signed-in person) and the frame's `links` the person may see. Without an
    app frame: the bar on top, nothing else."""

    layout: str = "top"
    name: Optional[str] = None
    icon: Optional[str] = None
    home: Optional[str] = None
    links: tuple[TopbarLink, ...] = ()


@dataclasses.dataclass(frozen=True, slots=True)
class Topbar:
    """TinySesam's top bar data reduced to what an application may render. Do not cache it across sessions."""

    brand: str = ""
    signed_in: bool = False
    name: Optional[str] = None
    links: tuple[TopbarLink, ...] = ()
    menu_links: tuple[TopbarLink, ...] = ()
    account: Optional[str] = None
    admin_panel: Optional[str] = None
    logout: Optional[str] = None
    approvals: Optional[TopbarApprovals] = None
    frame: TopbarFrame = TopbarFrame()

    def to_dict(self) -> dict[str, Any]:
        """The normalized form of spec §8 (`links` and `menu_links` as lists of `{title, href}`, `approvals` as
        `{pending, href}` or None, `frame` as `{layout, name, home, links}`)."""
        approvals = None if self.approvals is None else {"pending": self.approvals.pending, "href": self.approvals.href}
        return {
            "brand": self.brand,
            "signed_in": self.signed_in,
            "name": self.name,
            "links": [{"title": link.title, "href": link.href} for link in self.links],
            "menu_links": [{"title": link.title, "href": link.href} for link in self.menu_links],
            "account": self.account,
            "admin_panel": self.admin_panel,
            "logout": self.logout,
            "approvals": approvals,
            "frame": {
                "layout": self.frame.layout,
                "name": self.frame.name,
                "icon": self.frame.icon,
                "home": self.frame.home,
                "links": [{"title": link.title, "href": link.href} for link in self.frame.links],
            },
        }


def _safe_href(href: Any) -> bool:
    if not isinstance(href, str) or _client()._has_control(href) or any(c.isspace() for c in href):
        return False
    if href.lower().startswith(("https://", "http://")):
        return True
    return href.startswith("/") and not href.startswith(("//", "/\\"))


def _topbar_links(raw: Any) -> tuple[TopbarLink, ...]:
    """The safe `{title, href}` entries of a link list; anything that is no list counts as none."""
    return tuple(
        TopbarLink(link["title"], link["href"])
        for link in (raw if isinstance(raw, list) else [])
        if isinstance(link, dict) and isinstance(link.get("title"), str) and _safe_href(link.get("href"))
    )


def parse_topbar(data: Any) -> Topbar:
    """Normalize the answer of `/.tinysesam/topbar.json` (or `/auth/topbar.json`): signed out on any doubt, unsafe
    links (`javascript:`, `data:`, `//host`) dropped."""
    if not isinstance(data, dict):
        return Topbar()
    brand = data["brand"] if isinstance(data.get("brand"), str) else ""
    if data.get("signed_in") is not True or not isinstance(data.get("name"), str):
        return Topbar(brand=brand, frame=_topbar_frame(data.get("frame"), signed_in=False))
    links, menu_links = _topbar_links(data.get("links")), _topbar_links(data.get("menu_links"))
    slots: dict[str, Optional[str]] = {}
    for slot in ("account", "admin_panel"):
        entry = data.get(slot)
        ok = isinstance(entry, dict) and entry.get("shown") is True and _safe_href(entry.get("href"))
        slots[slot] = entry["href"] if ok and isinstance(entry, dict) else None
    logout = data.get("logout")
    slots["logout"] = logout["href"] if isinstance(logout, dict) and _safe_href(logout.get("href")) else None
    return Topbar(
        brand=brand,
        signed_in=True,
        name=data["name"],
        links=links,
        menu_links=menu_links,
        approvals=_topbar_approvals(data.get("approvals")),
        frame=_topbar_frame(data.get("frame"), signed_in=True),
        **slots,
    )


def _topbar_frame(raw: Any, *, signed_in: bool) -> TopbarFrame:
    """`frame` of spec §8d: `layout` exactly `side` or else `top`, `name` text or None; `home` a safe href and `links`
    the safe `{title, href}` entries — both only signed in. Anything that is no object reads as no frame."""
    if not isinstance(raw, dict):
        return TopbarFrame()
    layout = "side" if raw.get("layout") == "side" else "top"
    name, icon = _text(raw.get("name")), _icon(raw.get("icon"))
    if not signed_in:
        return TopbarFrame(layout=layout, name=name, icon=icon)
    return TopbarFrame(
        layout=layout, name=name, icon=icon, home=_href(raw.get("home")), links=_topbar_links(raw.get("links"))
    )


#: `frame.icon` as a `data:` address (spec §8d): one of the image types `apps[id].icon` takes, then printable ASCII
#: without a quote, `<`, `>` or a backslash.
_DATA_ICON = re.compile(r"data:image/(?:png|gif|jpeg|webp|svg\+xml)[;,][\x21-\x7e]+")
_ICON_REFUSED = frozenset("\"'<>\\")


def _icon(value: Any) -> Optional[str]:
    """`frame.icon`: an href of §8, or a `data:image/…` address of the five types; anything else None."""
    if not isinstance(value, str):
        return None
    data = _DATA_ICON.fullmatch(value) is not None and not _ICON_REFUSED.intersection(value)
    return value if _safe_href(value) or data else None


def _count(value: Any) -> Optional[int]:
    """A count or a time of the top bar and the account overview: a JSON integer from 0 to 2^53 − 1, else None."""
    return value if _client()._is_int(value) else None


def _topbar_approvals(raw: Any) -> Optional[TopbarApprovals]:
    """`approvals` of spec §8: a count of at least 0 and a safe `href`, or nothing at all."""
    if not isinstance(raw, dict):
        return None
    pending, href = _count(raw.get("pending")), raw.get("href")
    if pending is None or not isinstance(href, str) or not _safe_href(href):
        return None
    return TopbarApprovals(pending, href)


def _tinysesam_cookies(cookie_header: str) -> str:
    keep = []
    for part in cookie_header.split(";"):
        name = part.strip().partition("=")[0].strip()
        if name.startswith(("tinysesam_", "__Host-tinysesam_")):
            keep.append(part.strip())
    return "; ".join(keep)


def _fetch_json(url: str, what: str, cookie_header: str) -> Any:
    """GET with only TinySesam's cookies of the request, 5-second deadline, 64 KiB; the strict JSON of a 200 answer,
    or None on any failure."""
    gc = _client()
    target = gc._check_fetch_url(url, what)
    headers = {"Accept": "application/json"}
    cookies = _tinysesam_cookies(cookie_header or "")
    if cookies:
        headers["Cookie"] = cookies
    result = gc._read_limited(target, headers, gc._FETCH_TIMEOUT, gc._MAX_JWKS_BYTES)
    if result.error or result.status != 200 or result.body is None:
        return None
    try:
        return gc._strict_json(result.body)
    except gc.GateError:
        return None


def fetch_topbar(url: str, cookie_header: str = "") -> Topbar:
    """Fetch the top bar server-side, forwarding only TinySesam's cookies of the request (`tinysesam_*`,
    `__Host-tinysesam_*`); 5-second deadline, 64 KiB. Signed out on any failure."""
    data = _fetch_json(url, "fetch_topbar", cookie_header)
    return Topbar() if data is None else parse_topbar(data)


# ---------- the own account as data, spec §8a ----------

#: The normalized result for a person who is not signed in (any answer but a 200 with `signed_in: true`).
SIGNED_OUT_ACCOUNT: Mapping[str, Any] = {
    "signed_in": False,
    "account": None,
    "sign_in": None,
    "sessions": None,
    "programs": None,
    "approvals": None,
    "permissions": None,
    "links": None,
    "actions": None,
    "events": None,
    "admin": None,
}
_ACCOUNT_LINKS = (
    "account",
    "sessions",
    "totp",
    "passkeys",
    "devices",
    "app_passwords",
    "services",
    "trusted_browsers",
    "approvals",
)
#: The own action pages of spec §8c, the members of `actions`.
_ACCOUNT_ACTIONS = (
    "username",
    "email",
    "password",
    "pin",
    "totp",
    "recovery_codes",
    "passkeys",
    "api_keys",
    "app_passwords",
    "sessions",
    "trusted_browsers",
    "programs",
    "services",
)


def _text(value: Any) -> Optional[str]:
    return value if isinstance(value, str) else None


def _flag(value: Any) -> Optional[bool]:
    return value if isinstance(value, bool) else None


def _texts(value: Any) -> Optional[list[str]]:
    """A list of texts: its string entries in order, every other entry dropped; None when it is no list."""
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else None


def _href(value: Any) -> Optional[str]:
    return value if _safe_href(value) else None


def _group(value: Any) -> dict[str, Any]:
    """A member that is always an object in the answer: anything else reads as an empty one (every leaf None)."""
    return value if isinstance(value, dict) else {}


def _items(value: Any, fields: Mapping[str, Callable[[Any], Any]]) -> list[dict[str, Any]]:
    """The object entries of a list, each reduced to `fields`; an entry that is no object is dropped."""
    return [{k: read(e.get(k)) for k, read in fields.items()} for e in value if isinstance(e, dict)]


_USED = {"name": _text, "created_at": _count, "last_used": _count}
_APP_PASSWORD = {**_USED, "expires_at": _count}
_API_KEY = {"name": _text, "kind": _text, "created_at": _count, "last_used": _count, "expires_at": _count}
_EVENT = {"at": _count, "event": _text, "by_admin": _flag}
#: A trusted browser (T-212): its label, times and whether it is the browser of the request — never the digest.
_TRUSTED = {"label": _text, "created_at": _count, "expires_at": _count, "last_used": _count, "current": _flag}
_SESSION = {
    "created_at": _count,
    "last_seen": _count,
    "method": _text,
    "device": _text,
    "current": _flag,
    "handle": _text,
    "end": _href,
}


def _offered_list(value: Any, fields: Mapping[str, Callable[[Any], Any]]) -> Optional[list[dict[str, Any]]]:
    """A list that is None when the installation does not offer it."""
    return _items(value, fields) if isinstance(value, list) else None


def parse_account(data: Any) -> dict[str, Any]:
    """Normalize the answer of `/.tinysesam/account.json` (or `/auth/account.json`), spec §8a: signed out
    (`SIGNED_OUT_ACCOUNT`) unless it is an object with `signed_in` exactly True; otherwise every member of §8a is present,
    a member of the wrong type reads as missing (None), an `href` that is no safe link becomes None, unknown members are
    dropped. Every string is text, never markup. Do not cache it across sessions."""
    if not isinstance(data, dict) or data.get("signed_in") is not True:
        return dict(SIGNED_OUT_ACCOUNT)
    account, sign_in = _group(data.get("account")), _group(data.get("sign_in"))
    sessions, programs, links = _group(data.get("sessions")), _group(data.get("programs")), _group(data.get("links"))
    actions = _group(data.get("actions"))
    totp, passkeys, trusted = sign_in.get("totp"), sign_in.get("passkeys"), sign_in.get("trusted_browsers")
    approvals = data.get("approvals")
    pending = _count(approvals.get("pending")) if isinstance(approvals, dict) else None
    admin = data.get("admin")
    accounts = _href(admin.get("accounts")) if isinstance(admin, dict) else None
    return {
        "signed_in": True,
        "account": {
            "username": _text(account.get("username")),
            "display_name": _text(account.get("display_name")),
            "source": _texts(account.get("source")),
        },
        "sign_in": {
            "password": _text(sign_in.get("password")),
            "totp": {
                "enabled": _flag(totp.get("enabled")),
                "recovery_left": _count(totp.get("recovery_left")),
                "recovery_low": _flag(totp.get("recovery_low")),
            }
            if isinstance(totp, dict)
            else None,
            "passkeys": {
                "count": _count(passkeys.get("count")),
                "items": _items(passkeys.get("items"), _USED) if isinstance(passkeys.get("items"), list) else [],
            }
            if isinstance(passkeys, dict)
            else None,
            "pin": _flag(sign_in.get("pin")),
            "trusted_browsers": {
                "count": _count(trusted.get("count")),
                "items": _items(trusted.get("items"), _TRUSTED) if isinstance(trusted.get("items"), list) else [],
            }
            if isinstance(trusted, dict)
            else None,
        },
        "sessions": {
            "count": _count(sessions.get("count")),
            "items": _items(sessions["items"], _SESSION) if isinstance(sessions.get("items"), list) else [],
        },
        "programs": {
            "oauth": _offered_list(programs.get("oauth"), _USED),
            "services": _offered_list(programs.get("services"), _USED),
            "app_passwords": _offered_list(programs.get("app_passwords"), _APP_PASSWORD),
            "api_keys_active": _count(programs.get("api_keys_active")),
            "api_keys": _offered_list(programs.get("api_keys"), _API_KEY),
        },
        "approvals": None if pending is None else {"pending": pending},
        "permissions": _permissions_view(data.get("permissions")),
        "links": {name: _href(links.get(name)) for name in _ACCOUNT_LINKS},
        "actions": {name: _href(actions.get(name)) for name in _ACCOUNT_ACTIONS},
        "events": _items(data["events"], _EVENT) if isinstance(data.get("events"), list) else [],
        "admin": {"accounts": accounts} if accounts is not None else None,
    }


#: The administration actions of spec §8c, the members of `actions` of an account in the administration data (§8b).
_ADMIN_ACTIONS = (
    "admin_totp_reset",
    "admin_lock",
    "admin_unlock",
    "admin_roles",
    "admin_key_revoke",
    "admin_program_revoke",
    "admin_session_end",
    "admin_signin_link",
)


def _strings(value: Any) -> list[str]:
    """The string entries of a list, in order; `[]` when it is no list."""
    return _texts(value) or []


def parse_admin_accounts(data: Any) -> dict[str, Any]:
    """Normalize the answer of `/.tinysesam/admin/accounts.json` (spec §8b) — the administration data an application's
    page reads in the browser for a person who administers accounts inside its area (`admin.accounts` of
    `parse_account` names it). `{"app", "links": {"panel", "next"}, "accounts": [...]}` (`next`: the next page of the
    accounts, same-origin, None on the last; T-167): anything that is no object reads as
    nothing to show (`app` None, `accounts` `[]`); every account has `id`, `username`, `display_name` (text or None),
    `source` (texts or None), `roles` and `permissions` (texts, `[]` for no list), `disabled` and `totp` (bool or None)
    and `actions` — the eight administration actions of §8c, each an href that passes the rule of §8 or None. Unknown
    members are dropped; every string is text, never markup. Each address is a convenience, not a right: the action
    page checks the person's rights again."""
    data = _group(data)
    links = _group(data.get("links"))
    accounts = data.get("accounts") if isinstance(data.get("accounts"), list) else []
    return {
        "app": _text(data.get("app")),
        "links": {"panel": _href(links.get("panel")), "next": _href(links.get("next"))},
        "accounts": [
            {
                "id": _text(a.get("id")),
                "username": _text(a.get("username")),
                "display_name": _text(a.get("display_name")),
                "source": _texts(a.get("source")),
                "roles": _strings(a.get("roles")),
                "disabled": _flag(a.get("disabled")),
                "totp": _flag(a.get("totp")),
                "permissions": _strings(a.get("permissions")),
                "actions": {n: _href(_group(a.get("actions")).get(n)) for n in _ADMIN_ACTIONS},
            }
            for a in accounts
            if isinstance(a, dict)
        ],
    }


#: `state` of an action page (spec §8c): printable ASCII, at most this long.
_STATE_MAX = 128
_UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def _printable_ascii(text: str) -> bool:
    return all("\x21" <= c <= "\x7e" for c in text)


def _query_escape(text: str) -> str:
    """Every character but `A-Z a-z 0-9 - . _ ~` as `%XX` — the text is printable ASCII, one octet per character."""
    return "".join(c if c in _UNRESERVED else f"%{ord(c):02X}" for c in text)


def action_url(href: str, return_to: str, state: Optional[str] = None) -> str:
    """The address of an action page (spec §8c) with the way back: `href` is a member of `actions` or a session's
    `end` from `parse_account` — `action_url(session["end"], ...)` ends exactly that session —, `return_to` the
    absolute `http(s)` URL on the application's own host to come back to, `state` an optional value of the application
    (printable ASCII, at most 128 characters; `None` or empty for none). Send the person there by navigation; the page
    leads back with `ts_action`, `ts_result` and `state`. `ConfigError` for an href that fails the rule of §8 or carries
    a fragment, a `return_to` that is no absolute printable-ASCII `http(s)` URL, or a `state` outside the rule."""
    if not isinstance(href, str) or not _safe_href(href) or "#" in href:
        raise ConfigError("action_url: the href is no action page address")
    if (
        not isinstance(return_to, str)
        or not return_to.lower().startswith(("https://", "http://"))
        or not _printable_ascii(return_to)
    ):
        raise ConfigError("action_url: return_to must be an absolute http(s) URL in printable ASCII")
    if state is not None and (not isinstance(state, str) or len(state) > _STATE_MAX or not _printable_ascii(state)):
        raise ConfigError(f"action_url: state is printable ASCII of at most {_STATE_MAX} characters")
    url = f"{href}{'&' if '?' in href else '?'}return={_query_escape(return_to)}"
    return f"{url}&state={_query_escape(state)}" if state else url


#: Every name an action page hands back in `ts_action` (spec §8c): the own actions and the administration's.
_ACTION_NAMES = frozenset(
    {
        "username",
        "email",
        "password",
        "pin",
        "totp",
        "recovery_codes",
        "passkeys",
        "api_keys",
        "app_passwords",
        "sessions",
        "session_end",
        "trusted_browsers",
        "programs",
        "services",
        "admin_totp_reset",
        "admin_lock",
        "admin_unlock",
        "admin_roles",
        "admin_key_revoke",
        "admin_program_revoke",
        "admin_session_end",
        "admin_signin_link",
    }
)
#: Every result an action page hands back in `ts_result` — a hint for a message, never a proof.
_ACTION_RESULTS = frozenset({"done", "cancelled", "unavailable"})
_BACK_NAMES = ("ts_action", "ts_result", "state")
_HEX = frozenset("0123456789abcdefABCDEF")


class ActionReturnRefused(ValueError):
    """The address carries a way back that `parse_action_return` refuses. `reason` is `invalid` (not a way back an
    action page gives: an unknown action or result, a name twice, a broken escape) or `state` (a `state` the
    application did not issue). Show no message for it; the application reads the account overview again anyway."""

    def __init__(self, reason: str):
        super().__init__(f"action page way back refused: {reason}")
        self.reason = reason


def _form_decode(raw: str) -> Optional[str]:
    """A query value as written (printable ASCII) → its octets as a Latin-1 text (`+` a space, `%XX` an octet), or
    None for a character outside printable ASCII or a `%` without two hex digits."""
    if not _printable_ascii(raw):
        return None
    out, i = [], 0
    while i < len(raw):
        c = raw[i]
        if c == "%":
            if raw[i + 1 : i + 2] not in _HEX or raw[i + 2 : i + 3] not in _HEX:
                return None
            out.append(chr(int(raw[i + 1 : i + 3], 16)))
            i += 3
            continue
        out.append(" " if c == "+" else c)
        i += 1
    return "".join(out)


def parse_action_return(address: str, state: Optional[str] = None) -> Optional[dict[str, str]]:
    """Reads the way back of an action page (spec §8c) from the address the person came back on — an absolute URL, a
    path with its query or the query alone with its `?` (the query is what lies between the first `?` and the first
    `#`). `state` is the value the application issued with `action_url` (`None` or empty for none).

    Returns `{"action": <action name>, "result": <result>}`, or None when the address carries
    neither `ts_action` nor `ts_result` (an ordinary visit). Raises `ActionReturnRefused` — `invalid` for a way back no
    action page gives (an unknown action or result, one of the three names twice, one of them missing, a value outside
    printable ASCII, a broken escape, a `state` outside the rule), `state` when the `state` that came back is not the
    one issued (compared in constant time). Only the names `ts_action`, `ts_result` and `state` exactly as written
    count; every other parameter is the application's. The result is a hint for a message, never a proof."""
    query = address.split("#", 1)[0]
    query = query.split("?", 1)[1] if "?" in query else ""
    found: dict[str, list[str]] = {}
    for pair in query.split("&"):
        name, _, value = pair.partition("=")
        if name in _BACK_NAMES:
            found.setdefault(name, []).append(value)
    if "ts_action" not in found and "ts_result" not in found:
        return None
    values = {}
    for name in _BACK_NAMES:
        raw = found.get(name, [])
        if len(raw) > 1 or (not raw and name != "state"):
            raise ActionReturnRefused("invalid")
        decoded = _form_decode(raw[0]) if raw else ""
        if decoded is None:
            raise ActionReturnRefused("invalid")
        values[name] = decoded
    action, result, back = values["ts_action"], values["ts_result"], values["state"]
    if action not in _ACTION_NAMES or result not in _ACTION_RESULTS:
        raise ActionReturnRefused("invalid")
    if len(back) > _STATE_MAX or not _printable_ascii(back):
        raise ActionReturnRefused("invalid")
    if not hmac.compare_digest(back.encode("latin-1"), (state or "").encode("utf-8")):
        raise ActionReturnRefused("state")
    return {"action": action, "result": result}


def _permissions_view(value: Any) -> Optional[dict[str, Any]]:
    """§8a `permissions`: `{"app": text or None, "names": [texts]}` for an object (an entry that is no string is
    dropped, `names` that is no list reads as `[]`), otherwise None — the host belongs to no application."""
    if not isinstance(value, dict):
        return None
    names = value.get("names")
    return {
        "app": _text(value.get("app")),
        "names": [n for n in names if isinstance(n, str)] if isinstance(names, list) else [],
    }


def fetch_account(url: str, cookie_header: str = "") -> dict[str, Any]:
    """Fetch the own account overview server-side (`https://<auth host>/auth/account.json`, or
    `/.tinysesam/account.json` on the application's host), forwarding only TinySesam's cookies of the request;
    5-second deadline, 64 KiB. Signed out on any failure — a 401 (no full browser session), a 404, a 429 included."""
    data = _fetch_json(url, "fetch_account", cookie_header)
    return dict(SIGNED_OUT_ACCOUNT) if data is None else parse_account(data)
