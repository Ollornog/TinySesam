"""The hoster panel (T-173, ADR-20 point 6): the hoster's administrators manage the tenants in the browser.

Hoster administrators are the administrators of the reserved tenant `hoster`, signed in on its host
(`tenants.hoster_host`) through that tenant's own sign-in pages. `Tenants.app` hands the panel the requests there whose
path is `/auth/hoster` or below it (the hoster API `/auth/hoster/api/*` aside); on any other tenant's host the panel does
not exist (404). It calls the hoster methods of `Tenants` directly, with `actor="panel:<username>"` in the events:

    GET    /auth/hoster                                 the page
    GET    /auth/hoster/panel/tenants?offset=&limit=    the tenants with their numbers, 100 at a time
    POST   /auth/hoster/panel/tenants                   create_tenant      {"id", "hosts", "name"?, "quotas"?}
    PUT    /auth/hoster/panel/tenants/{id}/name         rename_tenant      {"name"}
    PUT    /auth/hoster/panel/tenants/{id}/state        set_tenant_state   {"state"}
    PUT    /auth/hoster/panel/tenants/{id}/hosts        set_tenant_hosts   {"hosts"}
    PUT    /auth/hoster/panel/tenants/{id}/quotas       set_tenant_quotas  {"quotas"}
    PUT    /auth/hoster/panel/tenants/{id}/sign_in_methods set_tenant_sign_in_methods {"sign_in_methods"} (T-188)
    PUT    /auth/hoster/panel/tenants/{id}/own_providers set_tenant_own_providers {"own_providers"} (T-245)
    GET    /auth/hoster/panel/tenants/{id}/sign_in      get_tenant_sign_in (T-243: the tenant's own choice)
    DELETE /auth/hoster/panel/tenants/{id}/sign_in      set_tenant_sign_in(id, None) — back to the configured sign-in
    DELETE /auth/hoster/panel/tenants/{id}?confirm={id} delete_tenant

What a hoster administrator sees of a tenant: ID, name, state, host names, quotas, the sign-in methods it allows the
tenant (T-188; none listed: the instance's configuration) and whether its administrators may set their own OIDC
provider or LDAP directory (T-245, `own_providers`), times and two numbers — accounts of people and service
accounts; on request the sign-in the tenant's administrators chose within that (T-243: methods, their own OIDC provider
or LDAP directory without its secret), with the way back to the configured sign-in — after its administrators locked
themselves out, only the hoster can take it (a fresh confirmation, `_require_fresh`, as for every change that decides
how accounts get in). Never an account, a secret or an audit row of a tenant, and no way to act as a tenant's
administrator: the panel has no route that reaches into a tenant's accounts, and a session of the tenant `hoster` is
unknown in every other tenant's database.

Who may: a signed-in **administrator of the tenant `hoster`** with a session (an API key is no panel caller — the hoster
API is the way for keys), CSRF on every change, the step-up of `admin_require_mfa` as in the admin panel.
"""

from __future__ import annotations

import asyncio
import html
import json
import secrets

from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from . import dialog as _dialog
from . import security as _security
from . import topbar as _topbar
from ._hoster_api import STATUS, HosterApiError
from ._hoster_store import SIGN_IN_METHODS, Refused
from .router import hardened_route
from .templates import brand, favicon_link, inject_nonce
from .theme import TOKENS, c22_css, c22_head, theme_head

#: The path of the panel on the hosts of the tenant `hoster`.
PANEL_PATH = "/auth/hoster"

#: How many tenants one list request returns at most (the numbers are read from each tenant's file).
PAGE_MAX = 100

#: The panel texts (`hoster.<key>` in `_messages_tenants.py`, taken into `messages.MESSAGES`).
_KEYS = (
    "title note new f.id f.hosts f.name f.max create th.id th.name th.state th.hosts th.accounts th.services "
    "th.quota th.sign_in th.actions state.active state.locked state.archived reserved btn.rename btn.hosts btn.quota "
    "btn.sign_in btn.lock btn.unlock btn.archive btn.activate btn.delete prompt.rename prompt.hosts prompt.quota "
    "prompt.sign_in sign_in_any confirm.lock btn.choice choice.none choice.methods choice.oidc choice.ldap "
    "confirm.reset reset_done btn.own own_on confirm.own_on confirm.own_off "
    "confirm.archive confirm.activate prompt.delete created deleted no_limit more empty err"
).split()


def is_panel_path(path: str) -> bool:
    """Is this a path of the panel (and not of the hoster API, which `Tenants.app` routes first)?"""
    return path == PANEL_PATH or path.startswith(PANEL_PATH + "/")


def texts(auth) -> dict:
    """The panel's texts; the question for the sign-in methods names the known ones (`SIGN_IN_METHODS`)."""
    out = {k: auth.t(f"hoster.{k}") for k in _KEYS}
    out["prompt.sign_in"] = out["prompt.sign_in"].replace("{methods}", ", ".join(SIGN_IN_METHODS))
    return out


def build(tenants, auth) -> FastAPI:
    """The panel as an application of its own, for the open tenant `hoster` (`auth`)."""
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    router = APIRouter(route_class=hardened_route(auth))
    cfg = auth.cfg

    def hoster_admin(request: Request) -> dict:
        """The signed-in administrator of the tenant `hoster` — the one place every panel route goes through."""
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            auth.require_csrf(request, request.headers.get("x-csrf-token"))
        u = auth._enforce(request)
        if u.get("_via") == "apikey":
            # A key is no panel session: the hoster API is the way for keys, and it takes only service keys.
            raise HTTPException(403, auth.t("hoster.err_session"))
        if not auth.is_admin(u):
            auth.audit("hoster_panel_denied", u["username"], auth.client_ip(request), "reason=not_admin")
            raise HTTPException(403, auth.t("api.admin"))
        if cfg.admin_require_mfa and not auth.stepup_fresh(request, u):
            auth._deny_stepup(request)
        return u

    async def body_of(request: Request) -> dict:
        try:
            body = _security.json_body(await request.body())
        except Exception:
            raise HTTPException(400, auth.t("hoster.err")) from None
        if not isinstance(body, dict):
            raise HTTPException(400, auth.t("hoster.err"))
        return body

    async def run(work) -> JSONResponse:
        """A hoster method in a thread; a refusal as its code and the hoster methods' own text (as the hoster API
        gives it), an unknown tenant as 404."""
        try:
            try:
                out = await asyncio.to_thread(work)
            except Refused as e:
                raise HosterApiError(e.code, STATUS.get(e.code, 400), str(e)[:300]) from None
            except KeyError:
                raise HosterApiError("not_found", 404, auth.t("api.not_found")) from None
        except HosterApiError as e:
            return JSONResponse(
                {"error": e.code, "detail": e.detail or auth.t("hoster.err")},
                status_code=e.status,
                headers={"Cache-Control": "no-store"},
            )
        return JSONResponse(out, headers={"Cache-Control": "no-store"})

    def actor(u) -> str:
        return "panel:" + str(u["username"])

    @router.get(PANEL_PATH + "/panel/tenants")
    async def panel_tenants(request: Request, offset: int = 0, limit: int = PAGE_MAX):
        hoster_admin(request)
        offset, limit = max(0, offset), min(max(1, limit), PAGE_MAX)

        def work():
            every = tenants.list_tenants()
            page = every[offset : offset + limit]
            return {
                "tenants": [
                    {**t, **tenants._numbers(t["id"]), "own_providers": tenants._known(t["id"])["own_providers"]}
                    for t in page
                ],
                "total": len(every),
            }

        return await run(work)

    @router.post(PANEL_PATH + "/panel/tenants")
    async def panel_create(request: Request):
        u = hoster_admin(request)
        b = await body_of(request)
        return await run(
            lambda: tenants.create_tenant(
                b.get("id"), b.get("hosts"), name=b.get("name") or "", quotas=b.get("quotas"), actor=actor(u)
            )
        )

    def setter(field: str, method):
        async def route(request: Request, tenant_id: str):
            u = hoster_admin(request)
            b = await body_of(request)
            if field not in b:
                raise HTTPException(400, auth.t("hoster.err"))
            return await run(lambda: method(tenant_id, b[field], actor=actor(u)))

        route.__name__ = f"panel_set_{field}"
        return route

    router.put(PANEL_PATH + "/panel/tenants/{tenant_id}/name")(setter("name", tenants.rename_tenant))
    router.put(PANEL_PATH + "/panel/tenants/{tenant_id}/state")(setter("state", tenants.set_tenant_state))
    router.put(PANEL_PATH + "/panel/tenants/{tenant_id}/hosts")(setter("hosts", tenants.set_tenant_hosts))
    router.put(PANEL_PATH + "/panel/tenants/{tenant_id}/quotas")(setter("quotas", tenants.set_tenant_quotas))
    # T-188: the library's method, as the hoster API calls it — the same check (known methods, the tenant's
    # configuration must still start), the same refusals.
    router.put(PANEL_PATH + "/panel/tenants/{tenant_id}/sign_in_methods")(
        setter("sign_in_methods", tenants.set_tenant_sign_in_methods)
    )

    # T-245: whether the tenant's administrators set their own provider (T-239). Allowing it lets them point the
    # instance at a server of their choice (behind the outbound guard) — a fresh confirmation first; taking it back
    # narrows and needs none.
    @router.put(PANEL_PATH + "/panel/tenants/{tenant_id}/own_providers")
    async def panel_own_providers(request: Request, tenant_id: str):
        u = hoster_admin(request)
        b = await body_of(request)
        if "own_providers" not in b:
            raise HTTPException(400, auth.t("hoster.err"))
        if b["own_providers"] is True:
            auth._require_fresh(request, u)
        return await run(lambda: tenants.set_tenant_own_providers(tenant_id, b["own_providers"], actor=actor(u)))

    # T-243: the tenant's own choice (`set_tenant_sign_in` by its administrators, T-187) and the hoster's way back
    # after they locked themselves out — the hoster API's `PUT …/sign_in {"methods": null}`, here behind a fresh
    # confirmation: it decides how every account of the tenant gets in, and it drops a provider the tenant set.
    @router.get(PANEL_PATH + "/panel/tenants/{tenant_id}/sign_in")
    async def panel_sign_in(request: Request, tenant_id: str):
        hoster_admin(request)
        return await run(lambda: tenants.get_tenant_sign_in(tenant_id))

    @router.delete(PANEL_PATH + "/panel/tenants/{tenant_id}/sign_in")
    async def panel_sign_in_reset(request: Request, tenant_id: str):
        u = hoster_admin(request)
        auth._require_fresh(request, u)
        return await run(lambda: tenants.set_tenant_sign_in(tenant_id, None, actor=actor(u)))

    @router.delete(PANEL_PATH + "/panel/tenants/{tenant_id}")
    async def panel_delete(request: Request, tenant_id: str, confirm: str = ""):
        u = hoster_admin(request)

        def work():
            tenants.delete_tenant(tenant_id, confirm=confirm, actor=actor(u))
            return {"deleted": tenant_id}

        return await run(work)

    @router.get(PANEL_PATH, response_class=HTMLResponse)
    def panel_page(request: Request):
        me = hoster_admin(request)
        nonce = secrets.token_urlsafe(16)
        csrf = auth.csrf_token(request) if cfg.csrf_enabled else ""
        resp = HTMLResponse(inject_nonce(render(auth, viewer=me, csrf=csrf, prefix=auth._prefix(request)), nonce))
        auth._set_csp(resp, nonce, auth._prefix(request))
        auth.ensure_csrf(request, resp)
        return resp

    app.include_router(router)
    auth.install_error_pages(app)
    return app


def render(auth, *, viewer=None, csrf: str = "", prefix: str = "") -> str:
    """The panel page. Its data come from the JSON routes; the page carries texts and the CSRF cookie name only."""
    cfg = auth.cfg
    bar = ""
    if getattr(cfg, "topbar_enabled", True):
        bar = (
            _topbar.render(auth, viewer=viewer, csrf=csrf, current="hoster", layout=_topbar.layout_for(auth)).replace(
                "__TS_P__", prefix
            )
            + _topbar.assets()
        )

    def js(value) -> str:
        return json.dumps(value, ensure_ascii=False).replace("<", "\\u003c")

    return (
        _PAGE.replace("__TOKENS__", TOKENS)
        .replace("__THEMEHEAD__", theme_head())
        .replace("__BRANDHEAD__", c22_head(cfg) + (getattr(cfg, "brand_head", "") or ""))
        .replace("__ICON__", favicon_link(getattr(cfg, "brand_icon", "")))
        .replace("__RP__", html.escape(cfg.rp_name))
        .replace("__TITLE__", html.escape(auth.t("hoster.title")))
        .replace("__NOTE__", html.escape(auth.t("hoster.note")))
        .replace("__LANG__", cfg.lang)
        .replace("__BASE__", js(prefix + PANEL_PATH + "/panel"))
        .replace("__CSRFCK__", auth.csrf_cookie_name)
        .replace("__I18N__", js(texts(auth)))
        .replace("__BRANDCSS__", c22_css(cfg) + (getattr(cfg, "brand_css", "") or ""))
        .replace("__HEADER__", brand(getattr(cfg, "brand_header", ""), auth))
        .replace("__FOOTER__", brand(getattr(cfg, "brand_footer", ""), auth))
        # Last: the top bar and the dialog building block carry texts of their own; no later replace touches them.
        .replace("__BAR__", bar)
        .replace("__DIALOG__", _dialog.assets(auth))
    )


_PAGE = r"""<!doctype html><html lang=__LANG__><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">__THEMEHEAD____ICON__<title>__RP__ — __TITLE__</title>
<style>
__TOKENS__
*{box-sizing:border-box}
body{font-family:var(--ts-font);margin:0;background:var(--ts-bg);color:var(--ts-ink);min-height:100vh;
  display:flex;flex-direction:column}
.tshoster{flex:1;max-width:1100px;width:100%;margin:0 auto;padding:18px 16px}
.tshoster h1{font-size:20px;font-weight:600;margin:4px 0 4px}
.tshoster .note{color:var(--ts-muted);font-size:13px;margin:0 0 16px}
.tshoster .card{background:var(--ts-surface);border:1px solid var(--ts-line);
  border-radius:calc(var(--ts-radius) - 2px);padding:14px;margin-bottom:14px}
.tshoster h2{font-size:13px;color:var(--ts-muted);text-transform:uppercase;letter-spacing:.05em;margin:0 0 10px}
.tshoster form.new{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;align-items:end}
.tshoster label{display:flex;flex-direction:column;gap:4px;font-size:12px;color:var(--ts-muted)}
.tshoster input{background:var(--ts-field-bg);color:var(--ts-ink);border:1px solid var(--ts-field-line);
  border-radius:6px;padding:9px 10px;font-size:14px;min-height:44px;width:100%}
.tshoster button{cursor:pointer;background:var(--ts-accent);color:var(--ts-accent-ink);border:0;border-radius:6px;
  padding:8px 12px;font-family:inherit;font-size:13px;min-height:44px}
.tshoster button.sec{background:var(--ts-neutral);color:var(--ts-neutral-ink)}
.tshoster button.warn{background:var(--ts-danger);color:var(--ts-danger-ink)}
.tshoster .tablewrap{overflow-x:auto;max-width:100%}
.tshoster table{width:100%;border-collapse:collapse;font-size:13px}
.tshoster th{text-align:left;color:var(--ts-muted);font-weight:600}
.tshoster td,.tshoster th{padding:8px;border-bottom:1px solid var(--ts-line-soft);vertical-align:top}
.tshoster td.num{text-align:right;white-space:nowrap}
.tshoster td.acts{display:flex;flex-wrap:wrap;gap:6px}
.tshoster code{font-size:12px}
.tshoster .hosts{display:flex;flex-direction:column;gap:2px}
.tshoster .badge{display:inline-block;padding:1px 8px;border-radius:20px;font-size:11px;font-weight:600;
  background:var(--ts-chip);color:var(--ts-muted);white-space:nowrap}
.tshoster .badge.active{background:var(--ts-ok-bg);color:var(--ts-ok-ink)}
.tshoster .badge.locked{background:var(--ts-warn-bg);color:var(--ts-warn-ink)}
.tshoster .badge.archived{background:var(--ts-err-bg);color:var(--ts-err-ink)}
.tshoster .muted{color:var(--ts-muted)}
.tshoster [hidden]{display:none!important}
@media (max-width:700px){
  .tshoster table,.tshoster tbody,.tshoster tr,.tshoster td{display:block;width:100%}
  .tshoster thead{display:none}
  .tshoster tr{border-bottom:1px solid var(--ts-line);padding:8px 0}
  .tshoster td{border:0;padding:3px 0}
  .tshoster td.num{text-align:left}
  .tshoster td[data-label]::before{content:attr(data-label) ": ";color:var(--ts-muted)}
}
__BRANDCSS__
</style>__BRANDHEAD__</head><body>
__HEADER__
__BAR__
<main class=tshoster>
<h1>__TITLE__</h1>
<p class=note>__NOTE__</p>
<div class=card><h2 id=new-title></h2>
<form class=new id=new-form>
<label><span id=l-id></span><input name=id required autocomplete=off pattern="[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?"></label>
<label><span id=l-hosts></span><input name=hosts required autocomplete=off></label>
<label><span id=l-name></span><input name=name autocomplete=off></label>
<label><span id=l-max></span><input name=max type=number min=1 inputmode=numeric></label>
<button type=submit id=create></button>
</form></div>
<div class=card><div class=tablewrap><table id=list><thead><tr id=head></tr></thead><tbody id=rows></tbody></table></div>
<p class=muted id=empty hidden></p>
<button class=sec id=more hidden></button></div>
</main>
__FOOTER__
__DIALOG__
<script>
const B=__BASE__;
const L=__I18N__;
function csrf(){return (document.cookie.match(/(?:^|; )__CSRFCK__=([^;]+)/)||[])[1]||''}
const reauth=r=>{const re=r.headers&&r.headers.get("X-TinySesam-Reauth");
  if(r.status===403&&re){location.href=re+"?next="+encodeURIComponent(location.pathname);return true}return false};
async function call(method,path,body){
  const r=await fetch(B+path,{method,headers:{"Content-Type":"application/json","X-CSRF-Token":csrf()},
    body:body===undefined?undefined:JSON.stringify(body)});
  let j=null;try{j=await r.json()}catch(e){}
  if(r.ok)return j||{};
  if(reauth(r))return new Promise(()=>{});
  await tsAlert((j&&typeof j.detail==="string"&&j.detail)||L.err);
  return null}
const esc=s=>(s??"").toString().replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fill=(s,id)=>s.split("{id}").join(id);
const on=(f,id)=>`data-on="${f}" data-id="${esc(id)}"`;
let ROWS=[],TOTAL=0;
function row(t){
  const reserved=t.id==="main"||t.id==="hoster";
  const acts=[`<button class=sec ${on("rename",t.id)}>${esc(L["btn.rename"])}</button>`,
    `<button class=sec ${on("hosts",t.id)}>${esc(L["btn.hosts"])}</button>`,
    `<button class=sec ${on("quota",t.id)}>${esc(L["btn.quota"])}</button>`,
    `<button class=sec ${on("signin",t.id)}>${esc(L["btn.sign_in"])}</button>`,
    `<button class=sec ${on("choice",t.id)}>${esc(L["btn.choice"])}</button>`,
    `<button class=sec ${on("own",t.id)}>${esc(L["btn.own"])}</button>`];
  if(!reserved){
    if(t.state==="active")acts.push(`<button class=sec ${on("lock",t.id)}>${esc(L["btn.lock"])}</button>`,
      `<button class=sec ${on("archive",t.id)}>${esc(L["btn.archive"])}</button>`);
    if(t.state==="locked")acts.push(`<button class=sec ${on("activate",t.id)}>${esc(L["btn.unlock"])}</button>`,
      `<button class=sec ${on("archive",t.id)}>${esc(L["btn.archive"])}</button>`);
    if(t.state==="archived")acts.push(`<button class=sec ${on("activate",t.id)}>${esc(L["btn.activate"])}</button>`,
      `<button class=warn ${on("del",t.id)}>${esc(L["btn.delete"])}</button>`)}
  const quota=t.quotas&&t.quotas.max_accounts?t.quotas.max_accounts:L.no_limit;
  const num=v=>v===null||v===undefined?"—":v;
  return `<tr data-tenant="${esc(t.id)}"><td data-label="${esc(L["th.id"])}"><code>${esc(t.id)}</code>`+
    (reserved?` <span class=badge>${esc(L.reserved)}</span>`:"")+`</td>`+
    `<td data-label="${esc(L["th.name"])}">${esc(t.name)||"—"}</td>`+
    `<td data-label="${esc(L["th.state"])}"><span class="badge ${esc(t.state)}">${esc(L["state."+t.state]||t.state)}</span></td>`+
    `<td data-label="${esc(L["th.hosts"])}"><span class=hosts>${t.hosts.map(h=>`<code>${esc(h)}</code>`).join("")}</span></td>`+
    `<td class=num data-label="${esc(L["th.accounts"])}">${esc(num(t.accounts))}</td>`+
    `<td class=num data-label="${esc(L["th.services"])}">${esc(num(t.services))}</td>`+
    `<td class=num data-label="${esc(L["th.quota"])}">${esc(quota)}</td>`+
    `<td class=signin data-label="${esc(L["th.sign_in"])}">${(t.sign_in_methods||[]).length?`<span class=hosts>${t.sign_in_methods.map(m=>`<code>${esc(m)}</code>`).join("")}</span>`:`<span class=muted>${esc(L.sign_in_any)}</span>`}`+
    (t.own_providers?` <span class="badge own">${esc(L.own_on)}</span>`:"")+`</td>`+
    `<td class=acts>${acts.join("")}</td></tr>`}
function draw(){
  document.getElementById("rows").innerHTML=ROWS.map(row).join("");
  const empty=document.getElementById("empty");empty.hidden=ROWS.length>0;empty.textContent=L.empty;
  const more=document.getElementById("more");more.hidden=ROWS.length>=TOTAL;more.textContent=L.more}
async function load(append){
  const j=await call("GET",`/tenants?offset=${append?ROWS.length:0}&limit=100`);
  if(!j)return;
  ROWS=append?ROWS.concat(j.tenants):j.tenants;TOTAL=j.total;draw()}
const find=id=>ROWS.find(t=>t.id===id);
const put=(id,field,value)=>call("PUT",`/tenants/${encodeURIComponent(id)}/${field}`,{[field]:value});
const hostsOf=s=>s.split(/[\s,]+/).map(h=>h.trim()).filter(Boolean);
const ACT={
  async rename(id){const v=await tsPrompt(fill(L["prompt.rename"],id),find(id).name);
    if(v!==null&&await put(id,"name",v))load()},
  async hosts(id){const v=await tsPrompt(fill(L["prompt.hosts"],id),find(id).hosts.join(", "));
    if(v!==null&&await put(id,"hosts",hostsOf(v)))load()},
  async quota(id){const q=find(id).quotas.max_accounts;const v=await tsPrompt(fill(L["prompt.quota"],id),q?String(q):"",{type:"number"});
    if(v===null)return;const n=v.trim();if(await put(id,"quotas",n?{max_accounts:Number(n)}:{}))load()},
  async signin(id){const v=await tsPrompt(fill(L["prompt.sign_in"],id),(find(id).sign_in_methods||[]).join(", "));
    if(v!==null&&await put(id,"sign_in_methods",hostsOf(v)))load()},
  async choice(id){const s=await call("GET",`/tenants/${encodeURIComponent(id)}/sign_in`);if(!s)return;
    if(!Array.isArray(s.methods)){await tsAlert(fill(L["choice.none"],id));return}
    const lines=[fill(L["choice.methods"],id)+" "+s.methods.join(", ")];
    if(s.oidc)lines.push(L["choice.oidc"]+" "+(s.oidc.issuer||"—"));
    if(s.ldap)lines.push(L["choice.ldap"]+" "+(s.ldap.url||"—"));
    lines.push("",fill(L["confirm.reset"],id));
    if(!await tsConfirm(lines.join("\n"),{danger:true}))return;
    if(await call("DELETE",`/tenants/${encodeURIComponent(id)}/sign_in`)){await tsAlert(fill(L.reset_done,id));load()}},
  async own(id){const on=!find(id).own_providers;
    if(await tsConfirm(fill(L[on?"confirm.own_on":"confirm.own_off"],id),{danger:on})&&await put(id,"own_providers",on))load()},
  async lock(id){if(await tsConfirm(fill(L["confirm.lock"],id),{danger:true})&&await put(id,"state","locked"))load()},
  async archive(id){if(await tsConfirm(fill(L["confirm.archive"],id),{danger:true})&&await put(id,"state","archived"))load()},
  async activate(id){if(await tsConfirm(fill(L["confirm.activate"],id))&&await put(id,"state","active"))load()},
  async del(id){const v=await tsPrompt(fill(L["prompt.delete"],id),"");
    if(v!==null&&await call("DELETE",`/tenants/${encodeURIComponent(id)}?confirm=${encodeURIComponent(v)}`)){
      tsAlert(fill(L.deleted,id));load()}}};
document.addEventListener("click",e=>{const el=e.target.closest("[data-on]");
  if(!el||!Object.prototype.hasOwnProperty.call(ACT,el.dataset.on))return;ACT[el.dataset.on](el.dataset.id)});
document.getElementById("more").addEventListener("click",()=>load(true));
document.getElementById("new-form").addEventListener("submit",async e=>{e.preventDefault();
  const f=e.target,v=k=>f.elements.namedItem(k).value.trim(),max=v("max");
  const body={id:v("id"),hosts:hostsOf(v("hosts")),name:v("name"),quotas:max?{max_accounts:Number(max)}:{}};
  const j=await call("POST","/tenants",body);
  if(j){f.reset();tsAlert(fill(L.created,j.id));load()}});
for(const [id,key] of [["new-title","new"],["l-id","f.id"],["l-hosts","f.hosts"],["l-name","f.name"],["l-max","f.max"],["create","create"]])
  document.getElementById(id).textContent=L[key];
document.getElementById("head").innerHTML=["th.id","th.name","th.state","th.hosts","th.accounts","th.services","th.quota","th.sign_in","th.actions"]
  .map(k=>`<th>${esc(L[k])}</th>`).join("");
load();
</script>
</body></html>"""
