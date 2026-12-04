"""The tenant's own sign-in in its admin panel (T-187, ADR-20 point 7): a tab "Sign-in" where the tenant's
administrators choose the methods their accounts sign in with — within what the hoster allows
(`Tenants.set_tenant_sign_in_methods`), through the same check as the hoster API (`Tenants.set_tenant_sign_in`).

A building block of the admin panel, registered only on a tenant's instance (`Tenants` hands it the tenant's own
`get_tenant_sign_in` / `set_tenant_sign_in` as `auth._tenant_sign_in`); an instance without tenants loads none of it:

    GET  <admin>/api/sign_in    {"allowed", "methods", "effective", "known", "providers", "own_providers", "oidc"?,
                                 "ldap"?}
    POST <admin>/api/sign_in    {"methods": [method, …] | null, "oidc"?: {…}, "ldap"?: {…}}

Administrators only (a delegated admin gets 403), a fresh confirmation for every change (`_require_fresh`: the choice
decides how every account gets in), CSRF and the step-up of `admin_require_mfa` as everywhere in the panel. The answer
names whether the tenant has an own OIDC provider or LDAP directory, never its address or secret. **The tenant's own
providers stay the hoster's** (`set_tenant_sign_in` with `oidc`/`ldap`, hoster API): a provider is a server the
instance connects to, and a customer must not point the instance into the hoster's network. A body with `oidc` or
`ldap` is refused; choosing `oidc` or `ldap` uses the provider the hoster set (or the instance's). **Unless the hoster
lets them** (`Tenants.set_tenant_own_providers`, T-239): then the body may carry the tenant's own `oidc` / `ldap`
(the keys of `set_tenant_sign_in`), every connection to it passes the outbound guard (`_outbound`), and the answer
shows their settings without the secret. `null` goes back to
the sign-in the instance configures — refused (409) while the hoster has set an own provider, which it would drop. Every change is an event `tenant.sign_in` in the hoster database (actor
`admin:<name>`) and `sign_in_changed` in the tenant's audit log.
"""

from __future__ import annotations

import asyncio
import json

from fastapi import HTTPException, Request

from ._hoster_store import SIGN_IN_METHODS, Refused

#: The texts of the tab (`tsi.<key>` in `messages.py`), one label per method (`tsi.m.<method>`).
KEYS = (
    "tab",
    "title",
    "note",
    "configured",
    "own",
    "offered",
    "allowed",
    "save",
    "saved",
    "confirm",
    "provider",
    "keep",
)

#: HTTP status of a refused choice by its code.
STATUS = {"invalid": 400, "not_allowed": 409, "in_use": 409}


def available(auth) -> bool:
    """Is this instance a tenant whose administrators choose its sign-in?"""
    return auth.__dict__.get("_tenant_sign_in") is not None


def _view(info: dict) -> dict:
    """What the panel shows: the providers only as yes/no — and, when the hoster lets the tenant set its own
    (`own_providers`, T-239), its providers' settings without their secrets (`client_secret_set`,
    `bind_password_set`)."""
    out = {
        "allowed": list(info["allowed"]) or list(SIGN_IN_METHODS),
        "methods": info["methods"],
        "effective": info["effective"],
        "known": list(SIGN_IN_METHODS),
        "providers": {kind: bool(info.get(kind)) for kind in ("oidc", "ldap")},
        "own_providers": bool(info.get("own_providers")),
    }
    if out["own_providers"]:
        out.update({kind: info.get(kind) for kind in ("oidc", "ldap")})
    return out


def register(ar, auth, guard, json_body_of) -> None:
    """`GET` and `POST <admin>/api/sign_in` on the panel's router."""
    get, choose = auth._tenant_sign_in

    @ar.get("/api/sign_in")
    async def sign_in_view(request: Request):
        guard(request)
        return _view(await asyncio.to_thread(get))

    @ar.post("/api/sign_in")
    async def sign_in_set(request: Request):
        me = guard(request)
        b = await json_body_of(request)
        if set(b) - {"methods", "oidc", "ldap"} or "methods" not in b:
            raise HTTPException(400, auth.t("tsi.provider"))
        view = _view(await asyncio.to_thread(get))
        if ("oidc" in b or "ldap" in b) and not view["own_providers"]:
            # Own providers stay the hoster's unless it lets the tenant set them (T-239).
            raise HTTPException(400, auth.t("tsi.provider"))
        auth._require_fresh(request, me)  # the choice decides how every account gets in
        methods = b["methods"]
        if methods is None and any(view["providers"].values()) and not view["own_providers"]:
            # Back to the configured sign-in would drop the provider the hoster set — the tenant cannot set it again.
            raise HTTPException(409, auth.t("tsi.keep"))
        try:
            info = await asyncio.to_thread(
                choose, methods, actor=f"admin:{me['username']}", oidc=b.get("oidc"), ldap=b.get("ldap")
            )
        except Refused as e:
            raise HTTPException(STATUS.get(e.code, 400), str(e)[:300]) from None
        shown = "configured" if methods is None else ",".join(info["methods"] or [])
        auth.audit("sign_in_changed", me["username"], auth.client_ip(request), f"methods={shown}")
        return _view(info)


def assets(auth) -> str:
    """The tab's script for the panel page: `window.tsSignInTab = {label, show(ctx)}`; the page's nonce reaches it
    like every other script of the page."""
    texts = {k: auth.t(f"tsi.{k}") for k in KEYS}
    texts.update({f"m.{m}": auth.t(f"tsi.m.{m}") for m in SIGN_IN_METHODS})
    return (
        "<script>window.tsSignInTab=("
        + _JS
        + ")("
        + json.dumps(texts, ensure_ascii=False).replace("<", "\\u003c")
        + ");</script>"
    )


# The tab renders into the panel's view and keeps its own listeners; values are escaped with the panel's `esc`.
_JS = r"""function(T){
const name=m=>T["m."+m]||m;
async function show(c){const s=await c.g("/api/sign_in");if(!s||!s.known)return;
  const own=Array.isArray(s.methods),chosen=new Set(own?s.methods:s.effective),kept=s.providers.oidc||s.providers.ldap;
  const box=m=>`<label class=row><input type=checkbox name=tsi value="${c.esc(m)}" ${chosen.has(m)?"checked":""} ${own?"":"disabled"}> ${c.esc(name(m))}</label>`;
  c.V(`<div class=card id=tsi-card><h2>${c.esc(T.title)}</h2><div class="muted small">${c.esc(T.note)}</div>
    <label class=row><input type=radio name=tsi-mode value=configured ${own?"":"checked"} ${kept?"disabled":""}> ${c.esc(T.configured)}</label>${kept?`<div class="muted small">${c.esc(T.keep)}</div>`:""}
    <label class=row><input type=radio name=tsi-mode value=own ${own?"checked":""}> ${c.esc(T.own)}</label>
    <fieldset id=tsi-methods class=card><legend class="muted small">${c.esc(T.allowed)}</legend>${s.allowed.map(box).join("")}</fieldset>
    <div class="muted small" id=tsi-offered>${c.esc(T.offered)} ${c.esc(s.effective.map(name).join(", ")||"—")}</div>
    <div class=row><button id=tsi-save>${c.esc(T.save)}</button></div></div>`);
  const card=document.getElementById("tsi-card");
  card.querySelectorAll("input[name=tsi-mode]").forEach(r=>r.addEventListener("change",()=>{
    const on=card.querySelector("input[name=tsi-mode]:checked").value==="own";
    card.querySelectorAll("input[name=tsi]").forEach(x=>{x.disabled=!on})}));
  document.getElementById("tsi-save").addEventListener("click",async()=>{
    const on=card.querySelector("input[name=tsi-mode]:checked").value==="own";
    const methods=on?[...card.querySelectorAll("input[name=tsi]:checked")].map(x=>x.value):null;
    if(!await tsConfirm(T.confirm,{danger:true}))return;
    const r=await c.p("/api/sign_in",{methods});
    if(c.rejected(r))return;
    await tsAlert(T.saved);show(c)})}
return {label:T.tab,show}}"""
