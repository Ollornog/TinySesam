"""The account page (`/auth/account`): its sections, its CSS, its script and texts (T-237: until then part of
`templates.py`, which keeps the page's entry `account` in its registry and loads this module on the first render).

The action pages (T-105, `_actions.py`) use the same building blocks: `account_sections(auth, ctx)` (the sections by
name, in the order `ACCOUNT_ORDER`), `ACCOUNT_CSS` and `account_script(auth, ctx, back)`.
"""

from __future__ import annotations

import json
from urllib.parse import quote as _quote

from . import dialog as _dialog
from .templates import _app_q, _cf, _e, _page, _revoke_js


#: The order of the account page's sections (`account_sections`); `recovery_codes` is no section of its own there —
#: the TOTP section carries the button — only of the action page `recovery_codes` (T-105).
ACCOUNT_ORDER = (
    "username",
    "email",
    "password",
    "pin",
    "totp",
    "identities",
    "passkeys",
    "api_keys",
    "app_passwords",
    "sessions",
    "trusted",
    "programs",
    "pairing",
    "services",
    "events",
)


def _totp_section(auth, ctx, codes_only: bool = False) -> str:
    """The TOTP section; `codes_only` (the action page `recovery_codes`, T-105): only the codes, for an active TOTP."""
    t = auth.t
    # T-94: with `recovery_codes_enabled=False` no code action (the route answers 404 anyway).
    with_codes = getattr(auth.cfg, "recovery_codes_enabled", True)
    notice = ""
    if ctx.get("has_totp"):
        # How many one-time codes remain, the page says on its own (B2-7): a
        # used code was not tracked anywhere until T-13, and whoever used up the last one
        # only learned of it when they needed it.
        # B-9b: its own line below the buttons — inline it wrapped across two lines at 1280 px
        # and ran into the button row. "None" is told apart from "only n left" (B-9a).
        rest = ctx.get("recovery_left")
        if rest is not None:
            tight = rest <= ctx.get("recovery_warn", 3)
            key = "acc.recovery_none" if rest == 0 else ("acc.recovery_low" if tight else "acc.recovery_left")
            notice = f"<div id=rc_left class='rcleft {'err' if tight else 'ok'}'>{_e(t(key, n=rest))}</div>"
        codes = f" <button data-act=recovery>{_e(t('acc.recovery'))}</button>" if with_codes else ""
        if codes_only:
            return (
                (
                    f"<div class=sec><h2 id=recovery>{_e(t('acc.recovery'))}</h2>{codes.strip()}"
                    f"<span id=totp_msg class=msg></span>{notice}</div>"
                )
                if with_codes
                else ""
            )
        totp = (
            f"<span class=ok>{_e(t('acc.totp_active'))}</span> "
            f"<button class=warn data-act=deltotp>{_e(t('acc.totp_off'))}</button>{codes}"
        )
    else:
        if codes_only:
            return ""
        # On an action page the setup leads back to it (`totp_next`), marked as done.
        nxt = ctx.get("totp_next")
        query = _app_q(ctx) + (f"{'&' if _app_q(ctx) else '?'}next={_quote(nxt, safe='')}" if nxt else "")
        totp = f"<a class=btnlink href='__TS_P__/auth/totp/setup{_e(query)}'>{_e(t('acc.totp_setup'))}</a>"
    return f"<div class=sec><h2 id=totp>{_e(t('acc.totp'))}</h2>{totp}<span id=totp_msg class=msg></span>{notice}</div>"


def account_sections(auth, ctx) -> dict:
    """The account page's sections by name (`ACCOUNT_ORDER`), each an HTML block or "" when the page has none.

    One source for the account page and its action pages (T-105): an action page shows one or two of these blocks with
    the same script, so what a person can do there is exactly what the account page does."""
    u = ctx["user"]
    t = auth.t
    methods = ctx.get("methods", [])
    out = dict.fromkeys(ACCOUNT_ORDER, "")

    # Change username and address yourself (PO decision 2026-09-25) — fresh step-up; the
    # address only counts after the confirmation link sent to it.
    if ctx.get("username_change"):
        out["username"] = (
            f"<div class=sec><h2>{_e(t('acc.username'))}</h2>"
            f"<input id=un_new autocomplete=username value='{_e(u['username'])}'>"
            f"<button data-act=setname>{_e(t('acc.username_change'))}</button><span id=un_msg class=msg></span></div>"
        )
    if ctx.get("email_change"):
        current = u.get("email") or ""
        out["email"] = (
            f"<div class=sec><h2>{_e(t('acc.email'))}</h2>"
            + (f"<div class=msg>{_e(current)}</div>" if current else "")
            + f"<input id=mail_new type=email autocomplete=email placeholder='{_e(t('acc.email_new'))}'>"
            f"<button data-act=setmail>{_e(t('acc.email_change'))}</button><span id=mail_msg class=msg></span></div>"
        )

    # Set password (B-10): an account without one has no current password to type — the
    # server asks for a fresh sign-in or step-up instead (`set_initial_password`).
    if "password" in methods and ctx.get("password_initial"):
        out["password"] = (
            f"<div class=sec><h2>{_e(t('acc.password'))}</h2>"
            f"<p class='msg evhint'>{_e(t('acc.pw_none'))}</p>"
            f"<input id=pw_new type=password autocomplete=new-password placeholder='{_e(t('acc.pw_new'))}'>"
            f"<button data-act=setpw>{_e(t('acc.pw_set'))}</button><span id=pw_msg class=msg></span></div>"
        )
    # The password lives in the directory (LDAP account without a local one): nothing to change here.
    elif "password" in methods and ctx.get("password_directory"):
        out["password"] = (
            f"<div class=sec><h2>{_e(t('acc.password'))}</h2>"
            f"<p class='msg evhint'>{_e(t('acc.pw_directory'))}</p></div>"
        )
    # Change password
    elif "password" in methods:
        out["password"] = (
            f"<div class=sec><h2>{_e(t('acc.password'))}</h2>"
            f"<input id=pw_cur type=password placeholder='{_e(t('acc.pw_cur'))}'>"
            f"<input id=pw_new type=password placeholder='{_e(t('acc.pw_new'))}'>"
            f"<button data-act=changepw>{_e(t('acc.pw_change'))}</button><span id=pw_msg class=msg></span></div>"
        )

    # PIN
    if "pin" in methods:
        state = t("acc.pin_set_state") if ctx.get("has_pin") else t("acc.pin_unset_state")
        out["pin"] = (
            f"<div class=sec><h2>{_e(t('acc.pin'))} <small>({_e(state)})</small></h2>"
            f"<input id=pin_new type=password inputmode=numeric placeholder='{_e(t('acc.pin_new'))}'>"
            f"<button data-act=setpin>{_e(t('acc.pin_set'))}</button> "
            f"<button class=warn data-act=delpin>{_e(t('acc.pin_remove'))}</button><span id=pin_msg class=msg></span></div>"
        )

    # TOTP / 2FA
    if auth.cfg.totp_enabled:
        out["totp"] = _totp_section(auth, ctx)
        out["recovery_codes"] = _totp_section(auth, ctx, codes_only=True)

    # T-99: link with the OIDC provider — a plain POST with the CSRF token (never a GET or a script call), a fresh
    # confirmation here and an active sign-in there; the identity belongs to this account afterwards.
    identities = []
    if ctx.get("oidc_link"):
        identities.append(
            f"<div class=sec><h2 id=link>{_e(t('acc.oidc_link_title', name=auth.cfg.oidc_name))}</h2>"
            f"<p class='msg evhint'>{_e(t('acc.oidc_link_hint', name=auth.cfg.oidc_name))}</p>"
            f"<form method=post action='__TS_P__/auth/oidc/link'>{_cf(ctx)}"
            f"<button type=submit>{_e(t('acc.oidc_link', name=auth.cfg.oidc_name))}</button></form></div>"
        )
    identities.extend(_identity_sections(auth, ctx))
    out["identities"] = "".join(identities)

    # Passkeys
    if "passkey" in methods:
        out["passkeys"] = (
            f"<div class=sec><h2 id=passkeys>{_e(t('acc.passkeys'))}</h2><ul id=pklist></ul>"
            f"<button data-act=addpk>{_e(t('acc.passkey_add'))}</button><span id=pk_msg class=msg></span></div>"
        )

    # API keys
    if auth.cfg.apikey_enabled:
        out["api_keys"] = (
            f"<div class=sec><h2>{_e(t('acc.keys'))}</h2><ul id=keylist></ul>"
            f"<input id=key_name placeholder='{_e(t('acc.key_name'))}'>"
            f"<button data-act=mkkey>{_e(t('acc.key_create'))}</button><span id=key_msg class=msg></span></div>"
        )

    # App passwords (T-66): for clients without a browser at the gate — only when an application takes them.
    out["app_passwords"] = _app_passwords_section(auth, ctx, u)

    # Active sessions (always)
    out["sessions"] = (
        f"<div class=sec><h2 id=sessions>{_e(t('acc.sessions'))}</h2><ul id=sesslist></ul>"
        f"<button class=warn data-act=revokeothers>{_e(t('acc.sessions_revoke'))}</button>"
        "<span id=sess_msg class=msg></span></div>"
    )

    # One session, ended by its handle (T-105: the action page `session_end`).
    target = ctx.get("target_session")
    if target:
        import datetime as _dt

        since = _dt.datetime.fromtimestamp(int(target["created_at"]), _dt.timezone.utc).strftime("%Y-%m-%d %H:%M")
        out["session_end"] = (
            f"<div class=sec><h2 id=session>{_e(t('acc.session_one'))}</h2>"
            f"<p class='msg evhint'>{_e(target.get('device') or '?')} · {_e(target.get('method') or '?')} · "
            f"{_e(since)} UTC</p>"
            f"<button class=warn data-act=endsess data-id='{_e(target['handle'])}'>{_e(t('acc.session_end'))}</button>"
            "<span id=se_msg class=msg></span></div>"
        )

    out["trusted"] = auth._trust_section(ctx) if ctx.get("trusted") is not None else ""  # T-209
    # Connected programs (OAuth, T-36) and services (T-60)
    out["programs"] = _devices_section(auth, ctx)
    out["pairing"] = _pairing_section(auth, ctx)
    out["services"] = _services_section(auth, ctx)

    # Own events (H-7): whoever sees that a sign-in happened at 3 a.m. from a foreign address
    # speaks up — the log so far lay only with the operator. Rendered
    # server-side (no further endpoint), time as UTC, because the page does not know the
    # reader's zone. `events` missing in the ctx of a custom template/preview → section omitted.
    # The spacing comes from a class in the page `<style>`, not from `style=`: the strict CSP
    # allows styles only via nonce, and that does not apply to attributes (integration finding 9).
    events = ctx.get("events")
    if events is not None:
        import datetime as _dt

        lines = (
            "".join(
                f"<li><code>{_e(_dt.datetime.fromtimestamp(int(ev['ts']), _dt.timezone.utc).strftime('%Y-%m-%d %H:%M'))}"
                f" UTC</code> {_e(ev['event'])} <small>{_e(_event_origin(auth, ev))}</small></li>"
                for ev in events
            )
            or f"<li>{_e(t('acc.events_none'))}</li>"
        )
        out["events"] = (
            f"<div class=sec><h2>{_e(t('acc.events'))}</h2>"
            f"<p class='msg evhint'>{_e(t('acc.events_hint'))}</p>"
            f"<ul id=eventlist>{lines}</ul></div>"
        )
    return out


#: The account page's CSS — the action pages (T-105) use it too.
ACCOUNT_CSS = """
    .tsmain{max-width:640px;margin:0 auto;padding:24px;display:block}
    .tsmain header{display:flex;justify-content:space-between;align-items:center;margin-bottom:18px}
    .tsmain header h1{font-size:20px;margin:0}
    .tsmain .sec{background:var(--ts-surface);border:1px solid var(--ts-line);
         border-radius:var(--ts-radius);padding:16px;margin-bottom:14px}
    .tsmain .sec h2{font-size:13px;color:var(--ts-muted);text-transform:uppercase;
         letter-spacing:.05em;margin:0 0 12px;scroll-margin-top:72px}
    .tsmain .sec small{text-transform:none;letter-spacing:0}
    .tsmain .sec input{margin:4px 0}
    .tsmain .sec button,.tsmain .btnlink{width:auto;display:inline-block;margin:8px 6px 0 0;padding:9px 14px}
    .tsmain button.warn{background:var(--ts-danger);color:var(--ts-danger-ink)}
    .tsmain .btnlink{background:var(--ts-neutral);color:var(--ts-neutral-ink);border-radius:8px;
         text-decoration:none;padding:9px 14px}
    .tsmain .msg{margin-left:8px;font-size:12px;color:var(--ts-muted)}
    .tsmain .msg.evhint{margin:0 0 8px}
    .tsmain .msg.good,.tsmain .ok{color:var(--ts-ok-ink);background:none;padding:0}
    .tsmain .msg.bad,.tsmain .bad{color:var(--ts-err-ink)}
    .tsmain .msg.again{display:block;margin:0 0 12px;font-size:14px}
    .tsmain ul{list-style:none;padding:0;margin:0 0 8px}
    .tsmain li{padding:4px 0;font-size:13px;border-bottom:1px solid var(--ts-line-soft)}
    .tsmain a{color:var(--ts-link)}
    .tsmain .rcleft{display:block;margin:12px 0 0;font-size:13px}
    .tsmain form.devrevoke{margin:0}
    .tsmain fieldset.apapps{border:0;padding:0;margin:8px 0}
    .tsmain fieldset.apapps legend{font-size:12px;color:var(--ts-muted);padding:0;margin-bottom:2px}
    .tsmain label.apapp{display:flex;gap:8px;align-items:center;min-height:36px;font-size:14px}
    .tsmain label.apapp input{width:auto;margin:0}
    .tsmain label.apdays{display:flex;gap:8px;align-items:center;font-size:13px;margin:4px 0}
    .tsmain label.apdays select{width:auto;min-height:44px;background:var(--ts-field-bg);color:var(--ts-ink);
         border:1px solid var(--ts-field-line);border-radius:8px;padding:8px 10px;font-size:14px}
    """


def account_script(auth, ctx, back: str) -> str:
    """The account page's script — dialogs, the write calls, the offer to end the other sessions — for the account
    page and its action pages (T-105). `back`: the JS expression of the page to return to after a reauth that ends the
    other sessions. Empty with `ctx["static"]` (preview/screenshot: show only, fetch nothing)."""
    if ctx.get("static"):
        return ""
    pkjs = _PASSKEY_REGISTER_JS if "passkey" in ctx.get("methods", []) else ""
    return (
        _dialog.assets(auth)
        + _ACCOUNT_JS.replace("__CSRFCK__", _e(auth.csrf_cookie_name)).replace("__TXT__", _account_texts(auth))
        + _revoke_js(auth, back)
        + _ACCOUNT_RETURN_JS.replace("__CONFIRM__", json.dumps(auth.t("acc.sessions_confirm")))
        + pkjs
    )


def page(auth, ctx) -> str:
    """ctx: user, methods, has_totp, has_pin, password_initial, password_directory, is_admin, admin_panel, admin_path, events. Self-service + logout.
    Fully replaceable via auth.set_template('account', fn)."""
    u = ctx["user"]
    t = auth.t
    name = _e(u["display_name"] or u["username"])
    sections = account_sections(auth, ctx)
    admin_link = (
        f"<a href='{_e('__TS_P__' + ctx.get('admin_path', '/auth/admin'))}'>{_e(t('acc.admin'))}</a>"
        if ctx.get("admin_panel", ctx.get("is_admin"))
        else ""
    )
    # Admin panel and sign-out live in the top bar's account menu (T-64); only without the bar
    # (`topbar_enabled=False`) the page carries the two links itself.
    own_links = (
        ""
        if getattr(auth.cfg, "topbar_enabled", True)
        else f"<div>{admin_link} <a href='__TS_P__/auth/logout'>{_e(t('logout'))}</a></div>"
    )
    body = (
        f"<header><h1>{_e(t('acc.title'))} · {name}</h1>{own_links}</header>"
        + "".join(sections[k] for k in ACCOUNT_ORDER)
        + account_script(auth, ctx, "location.pathname+'?revoke_others=1" + _app_q(ctx, "&") + "'")
    )
    # Account uses full width (no card) + account CSS + branding
    return _page(auth, t("acc.title"), f"<style>{ACCOUNT_CSS}</style>{body}", card=False, ctx=ctx, current="account")


def _event_origin(auth, ev: dict) -> str:
    """Who an own event came from, for the small text after it: the application whose service account acted through
    the account API ("by Example", T-249, its operator's name in the page's language, else its id), an administrator,
    or — the holder's own line — its IP."""
    if ev.get("app"):
        from .provisioning import app_name

        apps = getattr(auth.cfg, "apps", None)
        entry = apps.get(ev["app"]) if isinstance(apps, dict) else None
        return auth.t(
            "acc.events_by_app", app=app_name(entry if isinstance(entry, dict) else None, ev["app"], auth.cfg.lang)
        )
    return auth.t("acc.events_by_admin") if ev.get("by_admin") else (ev.get("ip") or "")


#: Texts of the account page's JavaScript (no keys in `messages.py` yet — they are chosen by
#: `config.lang`, fallback "en"; the "de" column is the earlier German wording).
_ACCOUNT_TEXT = {
    "en": {
        "locale": "en-GB",
        "error": "Error",
        "mail_sent": "Link sent — please confirm it in the new mailbox",
        "changed": "✓ changed",
        "set": "✓ set",
        "removed": "✓ removed",
        "confirm_2fa_off": "Really disable 2FA?",
        "confirm_recovery": "Generate new recovery codes? The old ones become invalid.",
        "recovery_title": "New recovery codes",
        "recovery_note": "Write these down safely now — they are shown only once.",
        "revoked": "(revoked)",
        "revoke": "revoke",
        "none": "none",
        "delete": "delete",
        "this": "(this one)",
        "key_title": "New API key",
        "key_note": "Copy it now — it is not shown again.",
        "confirm_end_others": "End all other sessions?",
        "confirm_end_one": "End this session? The device is signed out at once.",
        "end_one": "end",
        "ended": "✓ ended",
        "added": "✓ added",
        "failed": "failed",
        "aborted": "aborted: ",
        "ap_title": "New app password",
        "ap_note": "Copy it now — it is not shown again. Sign in with the user name "
        "“__USER__” and this password; it works only for the applications you chose.",
        "ap_created": "created",
        "ap_last": "last used",
        "ap_unused": "not used yet",
        "ap_expires": "expires",
        "ap_no_expiry": "no expiry",
        "ap_expired": "(expired)",
        "ap_confirm": "Revoke this app password? Devices that use it are signed out at once.",
        "ap_pick": "Choose at least one application.",
        "sv_title": "Pairing code",
        "sv_note": "Shown only now, valid for a few minutes and only once. On the service:",
        "sv_last": "last token",
        "sv_unused": "no token yet",
        "sv_key_expires": "key expires",
        "sv_key_expired": "(key expired)",
        "sv_confirm": "Revoke this service? Its key is deleted, its access ends at once.",
        "sv_pick": "Choose at least one application.",
        "pc_title": "Pairing code",
        "pc_note": "Enter it in the setup script now. It works once and for __MIN__ minutes; never pass it on.",
        "again": "Confirmed — but the action was not carried out. Please do it again.",
    },
    "de": {
        "locale": "de-DE",
        "error": "Fehler",
        "mail_sent": "Link verschickt — bitte in der neuen Adresse bestätigen",
        "changed": "✓ geändert",
        "set": "✓ gesetzt",
        "removed": "✓ entfernt",
        "confirm_2fa_off": "2FA wirklich deaktivieren?",
        "confirm_recovery": "Neue Recovery-Codes erzeugen? Alte werden ungültig.",
        "recovery_title": "Neue Recovery-Codes",
        "recovery_note": "Jetzt sicher notieren — sie werden nur einmal angezeigt.",
        "revoked": "(widerrufen)",
        "revoke": "widerrufen",
        "none": "keine",
        "delete": "löschen",
        "this": "(diese)",
        "key_title": "Neuer API-Key",
        "key_note": "Jetzt kopieren — er wird nicht erneut angezeigt.",
        "confirm_end_others": "Alle anderen Sitzungen beenden?",
        "confirm_end_one": "Diese Sitzung beenden? Das Gerät wird sofort abgemeldet.",
        "end_one": "beenden",
        "ended": "✓ beendet",
        "added": "✓ hinzugefügt",
        "failed": "fehlgeschlagen",
        "aborted": "abgebrochen: ",
        "ap_title": "Neues App-Passwort",
        "ap_note": "Jetzt kopieren — es wird nicht erneut angezeigt. Anmelden mit "
        "dem Benutzernamen „__USER__“ und diesem Passwort; es gilt nur für die gewählten Anwendungen.",
        "ap_created": "erstellt",
        "ap_last": "zuletzt genutzt",
        "ap_unused": "noch nicht genutzt",
        "ap_expires": "läuft ab",
        "ap_no_expiry": "ohne Ablauf",
        "ap_expired": "(abgelaufen)",
        "ap_confirm": "Dieses App-Passwort widerrufen? Geräte, die es nutzen, werden sofort abgemeldet.",
        "ap_pick": "Mindestens eine Anwendung wählen.",
        "sv_title": "Kopplungscode",
        "sv_note": "Wird nur jetzt angezeigt, gilt wenige Minuten und nur einmal. Auf dem Dienst:",
        "sv_last": "letztes Token",
        "sv_unused": "noch kein Token",
        "sv_key_expires": "Schlüssel läuft ab",
        "sv_key_expired": "(Schlüssel abgelaufen)",
        "sv_confirm": "Diesen Dienst widerrufen? Sein Schlüssel wird gelöscht, sein Zugriff endet sofort.",
        "sv_pick": "Mindestens eine Anwendung wählen.",
        "pc_title": "Kopplungscode",
        "pc_note": "Jetzt im Einrichtungsskript eingeben. Er gilt einmal und __MIN__ Minuten; nie weitergeben.",
        "again": "Bestätigt — die Aktion wurde aber nicht ausgeführt. Bitte noch einmal auslösen.",
    },
}


def _account_texts(auth) -> str:
    """The account page's JS texts as a JSON literal (ASCII-escaped, so it is safe inside `<script>`)."""
    texts: dict = dict(_ACCOUNT_TEXT.get(auth.cfg.lang) or _ACCOUNT_TEXT["en"])
    # The remainder after "generate" (B-9b): the same wording as the server-rendered line; `__N__`
    # is replaced in the browser.
    texts.update(
        rc_left=auth.t("acc.recovery_left", n="__N__"),
        rc_low=auth.t("acc.recovery_low", n="__N__"),
        rc_warn=getattr(auth, "_RECOVERY_WARN_THRESHOLD", 3),
    )
    return json.dumps(texts)


_ACCOUNT_JS = """
<script>
function tsCsrf(){return (document.cookie.match(/(?:^|; )__CSRFCK__=([^;]+)/)||[])[1]||''}
const TXT=__TXT__;
async function J(u,b){const r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':tsCsrf()},body:JSON.stringify(b||{})});
  // 403 + X-TinySesam-Reauth: factor management has required a fresh confirmation since R3-3.
  // Without this switch the button failed silently once the freshness had expired.
  const re=r.headers.get('X-TinySesam-Reauth');
  // B-35: the refused call is NOT replayed after the confirmation (a POST sent again on its own would act without the
  // person seeing it) — the way back carries ts_again=1, and the page says the action was not carried out.
  if(r.status===403&&re){const q=new URLSearchParams(location.search);q.set('ts_again','1');
    location.href=re+'?next='+encodeURIComponent(location.pathname+'?'+q);return r}
  return r}
// An action page (T-105) marks its way back as done after the first change that worked.
function done(){if(typeof tsActionDone==='function')tsActionDone()}
const say=(id,t,good)=>{if(good)done();const e=document.getElementById(id);if(e){e.textContent=t;e.className='msg '+(good?'good':'bad')}};
async function setname(){const r=await J('__TS_P__/auth/account/username',{username:un_new.value});
  const j=await r.json().catch(()=>({}));say('un_msg',r.ok?'✓':(j.detail||TXT.error),r.ok)}
async function setmail(){const q=new URLSearchParams(location.search).get('app');const r=await J('__TS_P__/auth/account/email'+(q?'?app='+encodeURIComponent(q):''),{email:mail_new.value});
  const j=await r.json().catch(()=>({}));say('mail_msg',r.ok?'✓ '+TXT.mail_sent:(j.detail||TXT.error),r.ok);if(r.ok)mail_new.value=''}
async function changepw(){const r=await J('__TS_P__/auth/password',{current:pw_cur.value,new:pw_new.value});
  say('pw_msg',r.ok?TXT.changed:(await r.json()).detail||TXT.error,r.ok);if(r.ok){pw_cur.value='';pw_new.value=''}}
// B-10: the first password — no current one; the reload then shows the regular change form.
async function setpw(){const r=await J('__TS_P__/auth/password/set',{new:pw_new.value});await offer(r);
  say('pw_msg',r.ok?TXT.set:(await r.json().catch(()=>({}))).detail||TXT.error,r.ok);
  if(r.ok){pw_new.value='';setTimeout(()=>location.reload(),600)}}
async function setpin(){const r=await J('__TS_P__/auth/pin/set',{pin:pin_new.value});await offer(r);
  say('pin_msg',r.ok?TXT.set:(await r.json()).detail||TXT.error,r.ok);if(r.ok)setTimeout(()=>location.reload(),600)}
// Check first, then report: both buttons used to say "done" UNCONDITIONALLY and reload —
// even on 403 (expired step-up freshness, missing CSRF token) or 500. The user saw
// "removed", the factor was still there.
async function delpin(){const r=await J('__TS_P__/auth/pin/disable');await offer(r);
  say('pin_msg',r.ok?TXT.removed:(await r.json().catch(()=>({}))).detail||TXT.error,r.ok);
  if(r.ok)setTimeout(()=>location.reload(),600)}
async function deltotp(){if(!await tsConfirm(TXT.confirm_2fa_off,{danger:true}))return;
  const r=await J('__TS_P__/auth/totp/disable');await offer(r);
  if(r.ok){done();location.reload()}else say('totp_msg',(await r.json().catch(()=>({}))).detail||TXT.error,false)}
async function recovery(){if(!await tsConfirm(TXT.confirm_recovery))return;
  const r=await (await J('__TS_P__/auth/totp/recovery')).json();
  if(r.codes){done();
    // B-9b: the remainder line still said the old number.
    const b=document.getElementById('rc_left'),n=r.codes.length,low=n<=TXT.rc_warn;
    if(b){b.textContent=(low?TXT.rc_low:TXT.rc_left).replace('__N__',n);b.className='rcleft '+(low?'err':'ok')}
    // Shown once, in the dialog with its copy button (T-35) — not left standing on the page.
    await tsSecret(TXT.recovery_title,r.codes.join('\\n'),TXT.recovery_note)}
  else say('totp_msg',r.detail||TXT.error,false)}
async function loadkeys(){const el=document.getElementById('keylist');if(!el)return;
  const ks=await (await fetch('__TS_P__/auth/apikeys')).json().catch(()=>[]);
  if(!Array.isArray(ks)){el.innerHTML='<li>—</li>';return}
  el.innerHTML=ks.map(k=>`<li>${esc0(k.prefix)} ${esc0(k.name)} ${k.revoked?'<span class=bad>'+TXT.revoked+'</span>':`<button class=warn data-act=revk data-id="${esc0(k.id)}">${TXT.revoke}</button>`}</li>`).join('')||'<li>'+TXT.none+'</li>'}
async function mkkey(){const r=await (await J('__TS_P__/auth/apikeys',{name:key_name.value})).json().catch(()=>({}));
  loadkeys();
  if(r.key){done();key_name.value='';await tsSecret(TXT.key_title,r.key,TXT.key_note)}
  else say('key_msg',r.detail||TXT.error,false)}
async function revk(id){if((await J('__TS_P__/auth/apikeys/'+id+'/revoke')).ok)done();loadkeys()}
// App passwords (T-66): created once, shown once in the dialog with its copy button, then only by name.
const dt0=t=>new Date(t*1000).toLocaleString(TXT.locale);
async function loadap(){const el=document.getElementById('aplist');if(!el)return;
  const ps=await (await fetch('__TS_P__/auth/app-passwords')).json().catch(()=>[]);
  if(!Array.isArray(ps)){el.innerHTML='<li>—</li>';return}
  el.innerHTML=ps.map(p=>`<li><b>${esc0(p.name)}</b> · ${esc0((p.hosts||[]).join(', '))}<br><small class=msg>${TXT.ap_created} ${dt0(p.created_at)} · ${p.last_used?TXT.ap_last+' '+dt0(p.last_used)+' · '+esc0(p.last_ip||'?'):TXT.ap_unused} · ${p.expires_at?TXT.ap_expires+' '+dt0(p.expires_at):TXT.ap_no_expiry}</small> ${p.revoked?'<span class=bad>'+TXT.revoked+'</span>':(p.expired?'<span class=bad>'+TXT.ap_expired+'</span>':`<button class=warn data-act=revap data-id="${esc0(p.id)}">${TXT.revoke}</button>`)}</li>`).join('')||'<li>'+TXT.none+'</li>'}
async function mkap(){const hosts=[...document.querySelectorAll('input[name=ap_host]:checked')].map(c=>c.value);
  if(!hosts.length){say('ap_msg',TXT.ap_pick,false);return}
  const r=await J('__TS_P__/auth/app-passwords',{name:ap_name.value,hosts,expires_days:parseInt(ap_days.value,10)});
  const j=await r.json().catch(()=>({}));loadap();
  if(j.secret){ap_name.value='';say('ap_msg','',true);
    await tsSecret(TXT.ap_title,j.secret,TXT.ap_note.replace('__USER__',document.getElementById('apsec').dataset.user))}
  else if(!(r.status===403&&r.headers.get('X-TinySesam-Reauth')))say('ap_msg',j.detail||TXT.error,false)}
async function revap(id){if(!await tsConfirm(TXT.ap_confirm,{danger:true}))return;
  if((await J('__TS_P__/auth/app-passwords/'+id+'/revoke')).ok)done();loadap()}
// Services (T-60): a pairing code is shown once; the service redeems it and keeps its key itself.
async function loadsv(){const el=document.getElementById('svlist');if(!el)return;
  const ss=await (await fetch('__TS_P__/auth/oauth/services')).json().catch(()=>[]);
  if(!Array.isArray(ss)){el.innerHTML='<li>—</li>';return}
  el.innerHTML=ss.map(s=>{const k=(s.keys||[]).find(x=>x.valid);return `<li><b>${esc0(s.name)}</b> <small><code>${esc0(s.client_id)}</code></small> · ${esc0((s.resources||[]).join(', '))}<br><small class=msg>${TXT.ap_created} ${dt0(s.created_at)} · ${s.last_used?TXT.sv_last+' '+dt0(s.last_used)+' · '+esc0(s.last_ip||'?'):TXT.sv_unused} · ${k?(k.expires_at?TXT.sv_key_expires+' '+dt0(k.expires_at):TXT.ap_no_expiry):TXT.sv_key_expired}</small> <button class=warn data-act=revsv data-id="${esc0(s.client_id)}">${TXT.revoke}</button></li>`}).join('')||'<li>'+TXT.none+'</li>'}
async function mksv(){const resources=[...document.querySelectorAll('input[name=sv_res]:checked')].map(c=>c.value);
  if(!resources.length){say('sv_msg',TXT.sv_pick,false);return}
  const r=await J('__TS_P__/auth/oauth/services/pairing',{name:sv_name.value,resources});
  const j=await r.json().catch(()=>({}));
  if(j.code){sv_name.value='';say('sv_msg','',true);await tsSecret(TXT.sv_title,j.code,TXT.sv_note+'\\ntinysesam-client pair '+j.issuer+' '+j.code);loadsv()}
  else if(!(r.status===403&&r.headers.get('X-TinySesam-Reauth')))say('sv_msg',j.detail||TXT.error,false)}
// Pairing code for a program (ADR-14): shown once; the setup script redeems it right before the program signs in.
async function mkpc(){const sel=document.getElementById('pc_res');
  const r=await J('__TS_P__/auth/oauth/pairing',sel&&sel.value?{resource:sel.value}:{});
  const j=await r.json().catch(()=>({}));
  if(j.code){say('pc_msg','',true);await tsSecret(TXT.pc_title,j.code,TXT.pc_note.replace('__MIN__',
    document.getElementById('pcsec').dataset.minutes))}
  else if(!(r.status===403&&r.headers.get('X-TinySesam-Reauth')))say('pc_msg',j.detail||TXT.error,false)}
async function revsv(id){if(!await tsConfirm(TXT.sv_confirm,{danger:true}))return;
  if((await J('__TS_P__/auth/oauth/services/'+encodeURIComponent(id)+'/revoke')).ok)done();loadsv()}
async function loadpk(){const el=document.getElementById('pklist');if(!el)return;
  const ps=await (await fetch('__TS_P__/auth/passkey/list')).json();
  el.innerHTML=ps.map(p=>`<li>${esc0(p.name||'Passkey')} <button class=warn data-act=delpk data-id="${esc0(p.id)}">${TXT.delete}</button></li>`).join('')||'<li>'+TXT.none+'</li>'}
async function delpk(id){const r=await J('__TS_P__/auth/passkey/delete',{id});if(r.ok)done();await offer(r);loadpk()}
async function loadsess(){const el=document.getElementById('sesslist');if(!el)return;
  const ss=await (await fetch('__TS_P__/auth/sessions')).json().catch(()=>[]);
  if(!Array.isArray(ss)){el.innerHTML='<li>—</li>';return}
  el.innerHTML=ss.map(s=>`<li>${new Date(s.created_at*1000).toLocaleString(TXT.locale)} · ${esc0(s.method)} · ${esc0(s.ip)||'?'} ${s.current?'<b>'+TXT.this+'</b>':(s.handle?`<button class=warn data-act=endsess data-id="${esc0(s.handle)}">${TXT.end_one}</button>`:'')}<br><small class=msg>${esc0(s.user_agent)}</small></li>`).join('')||'<li>'+TXT.none+'</li>'}
// Every value from the API goes through esc0 before it lands in innerHTML (R8-6): key and
// passkey names are set by the user, and up to 0.19.0 they stood raw in the markup — a name
// like <img src=x onerror=…> ran as code. All five characters, because values also appear in attributes.
function esc0(s){return (s??'').toString().replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
// One session by its handle (T-105): a fresh confirmation like "end the others"; the list reloads.
async function endsess(id){if(!await tsConfirm(TXT.confirm_end_one,{danger:true}))return;
  const r=await J('__TS_P__/auth/sessions/end',{handle:id});
  if(r.ok)say(document.getElementById('se_msg')?'se_msg':'sess_msg',TXT.ended,true);
  else if(!(r.status===403&&r.headers.get('X-TinySesam-Reauth')))say(document.getElementById('se_msg')?'se_msg':'sess_msg',(await r.json().catch(()=>({}))).detail||TXT.error,false);
  loadsess()}
async function revokeothers(){if(!await tsConfirm(TXT.confirm_end_others,{danger:true}))return;
  if(await tsRevokeOthers())say('sess_msg',TXT.ended,true);loadsess()}
// A program's revocation (a form with the CSRF field) is sent by script and the page reloads (T-105): it stays the page
// it was — the account page in its frame, an action page that then marks its way back as done. A trusted browser's
// revocation the same way (T-212).
document.addEventListener('submit',async function(e){const f=e.target.closest('form.devrevoke,form.tbrevoke');if(!f)return;
  e.preventDefault();const r=await fetch(f.action,{method:'POST',body:new FormData(f),headers:{'Accept':'application/json'}});
  if(r.ok){done();location.reload()}});
// One delegated listener instead of inline click handlers — otherwise the strict CSP
// blocks the buttons. The buttons loaded later via JS (data-act=revk/delpk) are reached as well.
document.addEventListener('click',function(e){var b=e.target.closest('[data-act]');if(!b)return;
  var f=window[b.dataset.act];if(typeof f==='function'){e.preventDefault();f(b.dataset.id)}});
loadkeys();loadap();loadsv();loadpk();loadsess();
</script>
"""

_PASSKEY_REGISTER_JS = """
<script>
async function addpk(){
  try{
    // B-12: a new passkey wants a fresh confirmation — J() follows X-TinySesam-Reauth to the reauth page.
    const rb=await J('__TS_P__/auth/passkey/register/begin');if(!rb.ok){say('pk_msg',(await rb.json().catch(()=>({}))).detail||TXT.failed,false);return}
    const o=await rb.json();
    o.challenge=Uint8Array.from(atob(o.challenge.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
    o.user.id=Uint8Array.from(atob(o.user.id.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
    (o.excludeCredentials||[]).forEach(c=>c.id=Uint8Array.from(atob(c.id.replace(/-/g,'+').replace(/_/g,'/')),x=>x.charCodeAt(0)));
    const cred=await navigator.credentials.create({publicKey:o});
    const enc=a=>btoa(String.fromCharCode(...new Uint8Array(a))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
    const payload={id:cred.id,rawId:enc(cred.rawId),type:cred.type,response:{
      clientDataJSON:enc(cred.response.clientDataJSON),attestationObject:enc(cred.response.attestationObject),
      transports:(cred.response.getTransports&&cred.response.getTransports())||[]}};
    const r=await fetch('__TS_P__/auth/passkey/register/finish',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':tsCsrf()},body:JSON.stringify(payload)});
    // T-56: a refused registration (no user verification) says why instead of a bare "failed".
    say('pk_msg',r.ok?TXT.added:((await r.clone().json().catch(()=>({}))).detail||TXT.failed),r.ok);loadpk();await offer(r);loadsess();
  }catch(e){say('pk_msg',TXT.aborted+e,false)}
}
</script>
"""


# Back from reauth with `?ts_again=1` (B-35): the action that asked for the confirmation was not carried out — say
# so once and take the marker out of the address. Back with `?revoke_others=1`: ask once more, then end. Not silently
# executed — otherwise every foreign link to this address would end the other sessions.
_ACCOUNT_RETURN_JS = """<script>
if(new URLSearchParams(location.search).get('ts_again')==='1'){
  const keep=new URLSearchParams(location.search);keep.delete('ts_again');
  history.replaceState(null,'',location.pathname+(keep.toString()?'?'+keep.toString():''));
  const n=document.createElement('p');n.id='ts_again';n.className='msg bad again';n.setAttribute('role','status');
  n.textContent=TXT.again;const h=document.querySelector('header')||document.querySelector('h1');
  if(h)h.insertAdjacentElement('afterend',n);else document.body.prepend(n)}
if(new URLSearchParams(location.search).get('revoke_others')==='1'){
  const keep=new URLSearchParams(location.search);keep.delete('revoke_others');
  history.replaceState(null,'',location.pathname+(keep.toString()?'?'+keep.toString():''));
  tsConfirm(__CONFIRM__,{danger:true}).then(yes=>{if(yes)tsRevokeOthers().then(ok=>{if(ok)say('sess_msg',TXT.ended,true);loadsess()})})}
</script>"""


def _identity_sections(auth, ctx) -> list:
    """The account page's providers (T-99): the linked ones with "Unlink" — or, for the last way in, the reason instead
    of a button that refuses —, and the links SAML and LDAP offer. Every action is a POST with the CSRF token; the
    status is a symbol AND a word, never colour alone."""
    t = auth.t
    names = {"oidc": auth.cfg.oidc_name, "saml": auth.cfg.saml_name, "ldap": t("acc.ldap_name")}
    linked, offers = "", []
    for item in ctx.get("identities") or []:
        source = str(item.get("source") or "")
        name = names.get(source, source)
        if item.get("linked"):
            action = (
                f"<form method=post action='__TS_P__/auth/identities/unlink'>{_cf(ctx)}"
                f"<input type=hidden name=source value='{_e(source)}'>"
                f"<button type=submit class=warn>{_e(t('acc.identity_unlink', name=name))}</button></form>"
                if item.get("can_unlink")
                else f"<p class='msg evhint'>{_e(t('acc.identity_last'))}</p>"
            )
            linked += f"<li id=idl_{_e(source)}><span class=ok>✓ {_e(t('acc.identity_linked', name=name))}</span>{action}</li>"
        elif source == "saml":
            offers.append(
                f"<div class=sec><h2 id=link_saml>{_e(t('acc.oidc_link_title', name=name))}</h2>"
                f"<p class='msg evhint'>{_e(t('acc.oidc_link_hint', name=name))}</p>"
                f"<form method=post action='__TS_P__/auth/saml/link'>{_cf(ctx)}"
                f"<button type=submit>{_e(t('acc.oidc_link', name=name))}</button></form></div>"
            )
        elif source == "ldap":
            offers.append(
                f"<div class=sec><h2 id=link_ldap>{_e(t('acc.ldap_link_title'))}</h2>"
                f"<p class='msg evhint'>{_e(t('acc.ldap_link_hint'))}</p>"
                f"<form method=post action='__TS_P__/auth/ldap/link'>{_cf(ctx)}"
                f"<label for=ldl_user>{_e(t('login.user'))}</label>"
                f"<input id=ldl_user name=username autocomplete=off required>"
                f"<label for=ldl_pw>{_e(t('login.password'))}</label>"
                f"<input id=ldl_pw name=password type=password autocomplete=off required>"
                f"<button type=submit>{_e(t('acc.ldap_link'))}</button></form></div>"
            )
    head = (
        f"<div class=sec><h2 id=identities>{_e(t('acc.identities'))}</h2><ul id=idlist>{linked}</ul></div>"
        if linked
        else ""
    )
    return ([head] if head else []) + offers


def _app_passwords_section(auth, ctx, u) -> str:
    """App passwords (T-66) on the account page: list (loaded by script), name, applications, lifetime, create.

    The applications are checkboxes and the first one is ticked: an app password is bound as narrowly as its
    use — one device, one application — unless the holder ticks more. The lifetime offers a month, a quarter, a
    year and the operator's default; "no expiry" only with `app_password_allow_unlimited`."""
    ap = ctx.get("app_passwords")
    if not ap or not ap.get("apps"):
        return ""
    t = auth.t
    apps = ""
    for i, app in enumerate(ap["apps"]):
        host = _e(app["host"])
        label = _e(app["name"]) + ("" if app["name"] == app["host"] else f" <small>({host})</small>")
        apps += (
            f"<label class=apapp><input type=checkbox name=ap_host value='{host}'"
            f"{' checked' if i == 0 else ''}> {label}</label>"
        )
    default = int(ap.get("default_days") or 365)
    choices = sorted({30, 90, 365, default})
    options = "".join(
        f"<option value={d}{' selected' if d == default else ''}>"
        f"{_e(t('acc.ap_year') if d == 365 else t('acc.ap_days', n=d))}</option>"
        for d in choices
    )
    if ap.get("allow_unlimited"):
        options += f"<option value=0>{_e(t('acc.ap_never_expires'))}</option>"
    return (
        f"<div class=sec id=apsec data-user='{_e(u['username'])}'><h2 id=app-passwords>{_e(t('acc.app_passwords'))}</h2>"
        f"<p class='msg evhint'>{_e(t('acc.app_passwords_hint'))}</p><ul id=aplist></ul>"
        f"<input id=ap_name maxlength=80 autocomplete=off placeholder='{_e(t('acc.ap_name'))}'>"
        f"<fieldset class=apapps><legend>{_e(t('acc.ap_for'))}</legend>{apps}</fieldset>"
        f"<label class=apdays>{_e(t('acc.ap_expires'))} <select id=ap_days>{options}</select></label>"
        f"<button data-act=mkap>{_e(t('acc.ap_create'))}</button><span id=ap_msg class=msg></span></div>"
    )


def _devices_section(auth, ctx) -> str:
    """Connected programs (OAuth grants, T-36) on the account page — server-rendered, one form per device."""
    devices = ctx.get("oauth_devices")
    if devices is None:
        return ""
    import datetime as _dt

    t = auth.t

    def when(ts):
        return _dt.datetime.fromtimestamp(int(ts), _dt.timezone.utc).strftime("%Y-%m-%d %H:%M") + " UTC" if ts else "—"

    lines = (
        "".join(
            f"<li><b>{_e(d['client_name'])}</b> <small><code>{_e(d['client_id'])}</code></small><br>"
            f"<small class=msg>{_e(t('acc.device_created'))} {_e(when(d['created_at']))} · "
            f"{_e(t('acc.device_last'))} {_e(when(d['last_used']))} · {_e(d['last_ip'] or '?')} · {_e(d['resource'])}"
            + (f" · <span class=devvia>{_e(t('acc.device_via_pairing'))}</span>" if d.get("via") == "pairing" else "")
            + "</small>"
            f"<form method=post class=devrevoke action='__TS_P__/auth/oauth/devices/{int(d['id'])}/revoke'>{_cf(ctx)}"
            f"<button type=submit class=warn>{_e(t('acc.device_revoke'))}</button></form></li>"
            for d in devices
        )
        or f"<li>{_e(t('acc.devices_none'))}</li>"
    )
    return (
        f"<div class=sec><h2 id=devices>{_e(t('acc.devices'))}</h2>"
        f"<p class='msg evhint'>{_e(t('acc.devices_hint'))}</p><ul id=devlist>{lines}</ul></div>"
    )


def _pairing_section(auth, ctx) -> str:
    """Pairing code for a program (ADR-14) on the account page: the consent given in advance for ONE following
    sign-in of a program such as Claude Code — fetched here, in the own session, redeemed by the setup script."""
    pairing = ctx.get("oauth_pairing")
    if not pairing:
        return ""
    t = auth.t
    resources = pairing.get("resources") or []
    choose = ""
    if len(resources) > 1:
        options = f"<option value=''>{_e(t('acc.pairing_any'))}</option>" + "".join(
            f"<option value='{_e(r)}'>{_e(name or r)}</option>" for r, name in resources
        )
        choose = f"<label class=apdays>{_e(t('acc.pairing_for'))} <select id=pc_res>{options}</select></label>"
    return (
        f"<div class=sec id=pcsec data-minutes='{int(pairing.get('minutes') or 0)}'>"
        f"<h2 id=pairing>{_e(t('acc.pairing'))}</h2>"
        f"<p class='msg evhint'>{_e(t('acc.pairing_hint', minutes=int(pairing.get('minutes') or 0)))}</p>"
        f"{choose}<button data-act=mkpc>{_e(t('acc.pairing_create'))}</button>"
        f"<span id=pc_msg class=msg></span></div>"
    )


def _services_section(auth, ctx) -> str:
    """Services (T-60) on the account page: the list (loaded by script) and a pairing code for a new one. The
    applications are checkboxes, the first one ticked — a service is bound as narrowly as its use."""
    resources = ctx.get("service_resources")
    if not resources:
        return ""
    t = auth.t
    boxes = "".join(
        f"<label class=apapp><input type=checkbox name=sv_res value='{_e(r)}'"
        f"{' checked' if i == 0 else ''}> {_e(r)}</label>"
        for i, r in enumerate(resources)
    )
    return (
        f"<div class=sec id=svsec><h2 id=services>{_e(t('acc.services'))}</h2>"
        f"<p class='msg evhint'>{_e(t('acc.services_hint'))}</p><ul id=svlist></ul>"
        f"<input id=sv_name maxlength=80 autocomplete=off placeholder='{_e(t('acc.service_name'))}'>"
        f"<fieldset class=apapps><legend>{_e(t('acc.service_for'))}</legend>{boxes}</fieldset>"
        f"<button data-act=mksv>{_e(t('acc.service_pair'))}</button><span id=sv_msg class=msg></span></div>"
    )
