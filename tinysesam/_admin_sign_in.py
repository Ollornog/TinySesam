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

The tab's form for the own provider (T-245), shown only when the hoster lets the tenant: OIDC issuer, client ID and
client secret; LDAP directory URL, StartTLS, bind DN, bind password and user base. A secret is never sent to the page —
its field starts empty and says whether one is set; left empty, the stored secret stays; a new issuer or directory URL
asks for it again (the field says so at once, the server refuses without it). A provider goes out only with its method
chosen and its address filled in; the keys the form does not show (scopes, group mapping …) are sent back as stored.
The tab's question names the hosts the instance will connect to.
"""

from __future__ import annotations

import asyncio
import json

from fastapi import HTTPException, Request

from ._hoster_store import SIGN_IN_METHODS, Refused

#: The texts of the tab (`tsi.<key>` in `_messages_tenants.py`), one label per method (`tsi.m.<method>`).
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
    "note_own",
    "oidc",
    "ldap",
    "f.issuer",
    "f.client_id",
    "f.client_secret",
    "f.url",
    "f.start_tls",
    "f.bind_dn",
    "f.bind_password",
    "f.user_base",
    "secret_set",
    "secret_unset",
    "secret_new",
    "confirm_provider",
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
        # The provider form's fields fill their column (layout only — the colours stay the panel's tokens).
        "<style>.tsadmin .tsi-f{display:flex;flex-direction:column;gap:4px;min-width:0}"
        ".tsadmin .tsi-f input{width:100%}</style>"
        "<script>window.tsSignInTab=("
        + _JS
        + ")("
        + json.dumps(texts, ensure_ascii=False).replace("<", "\\u003c")
        + ");</script>"
    )


# The tab renders into the panel's view and keeps its own listeners; values are escaped with the panel's `esc`.
_JS = r"""function(T){
const name=m=>T["m."+m]||m;
// T-245: the own provider's form — the fields shown, the secret of each kind and the key that names its address.
const FIELDS={oidc:[["issuer","url"],["client_id","text"],["client_secret","password"]],
  ldap:[["url","url"],["start_tls","checkbox"],["bind_dn","text"],["bind_password","password"],["user_base","text"]]};
const SECRET={oidc:"client_secret",ldap:"bind_password"},ADDRESS={oidc:"issuer",ldap:"url"};
function form(c,s,kind){const v=s[kind]||{},sk=SECRET[kind];
  const field=([k,type])=>type==="checkbox"
    ?`<label class=row><input type=checkbox data-k="${k}" ${v[k]?"checked":""}> ${c.esc(T["f."+k])}</label>`
    :`<label class=tsi-f><span class="muted small">${c.esc(T["f."+k])}</span><input type=${type} data-k="${k}" autocomplete=${type==="password"?"new-password":"off"} value="${type==="password"?"":c.esc(v[k]??"")}">`+
      (k===sk?`<span class="muted small" data-secret>${c.esc(v[sk+"_set"]?T.secret_set:T.secret_unset)}</span>`:"")+`</label>`;
  return `<fieldset class=card data-kind=${kind}><legend class="muted small">${c.esc(T[kind])}</legend>
    <div class=form>${FIELDS[kind].filter(f=>f[1]!=="checkbox").map(field).join("")}</div>${FIELDS[kind].filter(f=>f[1]==="checkbox").map(field).join("")}</fieldset>`}
// What goes out for one kind: the stored settings without the markers, the form's fields over them; an empty secret
// field leaves the stored secret (the server keeps it for the same address only). Null: nothing of this kind is sent.
function provider(card,s,kind,methods){const box=card.querySelector(`fieldset[data-kind=${kind}]`);
  if(!box||!methods.includes(kind))return null;
  const get=k=>box.querySelector(`[data-k=${k}]`),out={};
  for(const [k,v] of Object.entries(s[kind]||{}))if(k!=="set_by"&&!k.endsWith("_set"))out[k]=v;
  for(const [k,type] of FIELDS[kind]){const el=get(k);
    if(type==="checkbox")out[k]=el.checked;else if(el.value.trim())out[k]=el.value.trim();else delete out[k]}
  return out[ADDRESS[kind]]?out:null}
async function show(c){const s=await c.g("/api/sign_in");if(!s||!s.known)return;
  const own=Array.isArray(s.methods),chosen=new Set(own?s.methods:s.effective),kept=s.providers.oidc||s.providers.ldap;
  const box=m=>`<label class=row><input type=checkbox name=tsi value="${c.esc(m)}" ${chosen.has(m)?"checked":""} ${own?"":"disabled"}> ${c.esc(name(m))}</label>`;
  const forms=s.own_providers?["oidc","ldap"].filter(k=>s.allowed.includes(k)).map(k=>form(c,s,k)).join(""):"";
  c.V(`<div class=card id=tsi-card><h2>${c.esc(T.title)}</h2><div class="muted small">${c.esc(s.own_providers?T.note_own:T.note)}</div>
    <label class=row><input type=radio name=tsi-mode value=configured ${own?"":"checked"} ${kept&&!s.own_providers?"disabled":""}> ${c.esc(T.configured)}</label>${kept&&!s.own_providers?`<div class="muted small">${c.esc(T.keep)}</div>`:""}
    <label class=row><input type=radio name=tsi-mode value=own ${own?"checked":""}> ${c.esc(T.own)}</label>
    <fieldset id=tsi-methods class=card><legend class="muted small">${c.esc(T.allowed)}</legend>${s.allowed.map(box).join("")}</fieldset>
    ${forms}
    <div class="muted small" id=tsi-offered>${c.esc(T.offered)} ${c.esc(s.effective.map(name).join(", ")||"—")}</div>
    <div class=row><button id=tsi-save>${c.esc(T.save)}</button></div></div>`);
  const card=document.getElementById("tsi-card");
  card.querySelectorAll("input[name=tsi-mode]").forEach(r=>r.addEventListener("change",()=>{
    const on=card.querySelector("input[name=tsi-mode]:checked").value==="own";
    card.querySelectorAll("input[name=tsi]").forEach(x=>{x.disabled=!on})}));
  // A new address: the stored secret does not go along — the field says so at once.
  for(const kind of ["oidc","ldap"]){const fs=card.querySelector(`fieldset[data-kind=${kind}]`);if(!fs)continue;
    const addr=fs.querySelector(`[data-k=${ADDRESS[kind]}]`),hint=fs.querySelector("[data-secret]"),was=(s[kind]||{})[ADDRESS[kind]]||"";
    addr.addEventListener("input",()=>{const moved=addr.value.trim()!==was,set=(s[kind]||{})[SECRET[kind]+"_set"];
      hint.textContent=moved?T.secret_new:(set?T.secret_set:T.secret_unset);fs.querySelector(`[data-k=${SECRET[kind]}]`).required=moved})}
  document.getElementById("tsi-save").addEventListener("click",async()=>{
    const on=card.querySelector("input[name=tsi-mode]:checked").value==="own";
    const methods=on?[...card.querySelectorAll("input[name=tsi]:checked")].map(x=>x.value):null;
    const body={methods},hosts=[];
    if(on&&s.own_providers)for(const kind of ["oidc","ldap"]){const pr=provider(card,s,kind,methods);
      if(!pr)continue;body[kind]=pr;try{hosts.push(new URL(pr[ADDRESS[kind]]).hostname)}catch(e){hosts.push(pr[ADDRESS[kind]])}}
    const ask=hosts.length?T.confirm+"\n\n"+T.confirm_provider.split("{hosts}").join(hosts.join(", ")):T.confirm;
    if(!await tsConfirm(ask,{danger:true}))return;
    const r=await c.p("/api/sign_in",body);
    if(c.rejected(r))return;
    await tsAlert(T.saved);show(c)})}
return {label:T.tab,show}}"""
