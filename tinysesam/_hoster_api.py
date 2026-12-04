"""The hoster API (T-172, ADR-20 point 4): the hoster methods of `Tenants` over HTTP, for the hoster's own tooling and
for applications that keep no tenant list of their own.

It answers only on the host names of the reserved tenant `hoster` (`tenants.hoster_host`) — `Tenants.app` hands it the
requests there whose path starts with `/auth/hoster/api` — and only for an **automation key of a service account of
the tenant `hoster`** (the service key with scope `hoster`: whoever holds an account there is the hoster; a person's
key, a session cookie or a key of any other tenant is no caller):

    GET    /auth/hoster/api/tenants                     list_tenants       (+ "accounts", "services"; T-189)
    POST   /auth/hoster/api/tenants                     create_tenant      {"id", "hosts", "name"?, "quotas"?}
    GET    /auth/hoster/api/tenants/{id}                get_tenant         (+ "accounts", "services"; T-189)
    PUT    /auth/hoster/api/tenants/{id}/name           rename_tenant      {"name"}
    PUT    /auth/hoster/api/tenants/{id}/state          set_tenant_state   {"state"}
    PUT    /auth/hoster/api/tenants/{id}/hosts          set_tenant_hosts   {"hosts"}
    PUT    /auth/hoster/api/tenants/{id}/quotas         set_tenant_quotas  {"quotas"}
    PUT    /auth/hoster/api/tenants/{id}/sign_in_methods set_tenant_sign_in_methods {"sign_in_methods"}
    PUT    /auth/hoster/api/tenants/{id}/own_providers  set_tenant_own_providers {"own_providers"} (T-239)
    GET    /auth/hoster/api/tenants/{id}/sign_in        get_tenant_sign_in
    PUT    /auth/hoster/api/tenants/{id}/sign_in        set_tenant_sign_in {"methods", "oidc"?, "ldap"?}
    POST   /auth/hoster/api/tenants/{id}/key/rotate     rotate_tenant_key  (no body; T-206)
    POST   /auth/hoster/api/tenants/{id}/export         export_tenant      (no body; a sealed package, T-190)
    PUT    /auth/hoster/api/tenants/{id}/restore        restore_tenant     (the package as the body; T-190)
    DELETE /auth/hoster/api/tenants/{id}?confirm={id}   delete_tenant
    GET    /auth/hoster/api/events?after=&limit=        tenant_events

JSON only, `Cache-Control: no-store`, errors as `{"error": <code>, "error_description": …}` like the account and the
permission API: `unauthenticated` 401, `not_hoster` 403, `not_found` 404, `invalid` 400, `taken`, `reserved`,
`not_archived`, `confirm`, `in_use`, `not_allowed`, `key_mismatch`, `other_tenant` 409, `too_large` 413, `too_many` 429.
Export and restore (T-190, `_hoster_transfer`) move one tenant as a package sealed with the instance key, never a key
in clear, under a budget of their own per key and hour. The events name the calling service account as
`actor`.

The key rotation (T-206) is the library's `rotate_tenant_key` (T-185): a new vault key for the tenant, every secret of
its file encrypted again, the previous key retired — answered with `{"kid", "reencrypted", "retired", "kept"}`, never a
key. `main` keeps the instance key and its command line way (409 `reserved`); a tenant a request is using right now is
refused (409 `in_use`, ask again). The event `tenant.key_rotated` names the caller.

A limiter of its own (T-186), like the permission API's: `PER_ADDRESS_MINUTE` requests per minute and calling address
(IPv6 per /64), counted before the key is checked, and `PER_KEY_MINUTE` per minute and key, after it — beyond either
429 `too_many` with `Retry-After`. Another address or another key keeps its own budget. An operator who needs other
values sets `tenants.hoster_api_per_address_minute` and `tenants.hoster_api_per_key_minute` (T-207); both are read per
request, the constants are the defaults.
"""

from __future__ import annotations

import asyncio
import os
import shutil
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse

from . import security
from ._hoster_store import Refused

#: Requests per minute and calling address (IPv6 per /64), before the key is checked (T-186).
PER_ADDRESS_MINUTE = 300
#: Requests per minute and key, after it is checked (T-186) — the hoster's tooling, also a bulk import, stays below it
#: by backing off on 429.
PER_KEY_MINUTE = 120

#: HTTP status of a refused change by its code.
STATUS = {
    "invalid": 400,
    "taken": 409,
    "reserved": 409,
    "not_archived": 409,
    "confirm": 409,
    "in_use": 409,
    "not_allowed": 409,
    "key_mismatch": 409,
    "other_tenant": 409,
}


class HosterApiError(Exception):
    def __init__(self, code: str, status: int, detail: str = "", retry: int = 60):
        super().__init__(code)
        self.code, self.status, self.detail, self.retry = code, status, detail, retry


def caller(auth, request: Request) -> str:
    """The name of the calling service account of the tenant `hoster` — resolved through `verify_api_key` alone (a
    session cookie is no caller), like the permission API. Anything else: 401 or 403."""
    key = auth._extract_api_key(request) if getattr(auth.cfg, "apikey_enabled", False) else None
    if not key:
        raise HosterApiError("unauthenticated", 401, "an automation key of a service account of the tenant hoster")
    auth._remember_request(request)
    u, _scope = auth.verify_api_key(key)
    if u is None:
        raise HosterApiError("unauthenticated", 401, "an automation key of a service account of the tenant hoster")
    auth._remember_request(request, u)
    if auth.api_key_kind(key) != "automation" or u.get("is_service") != 1:
        auth.audit("hoster_api_denied", u["username"], auth.client_ip(request), "reason=not_a_service_key")
        raise HosterApiError("not_hoster", 403, "only an automation key of a service account calls the hoster API")
    return str(u["username"])


def build(tenants, auth) -> Any:
    """The hoster API as an application of its own, for the open tenant `hoster` (`auth`)."""
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    no_store = {"Cache-Control": "no-store"}

    def error(e: HosterApiError) -> JSONResponse:
        body = {"error": e.code}
        if e.detail:
            body["error_description"] = e.detail
        return JSONResponse(
            body,
            status_code=e.status,
            headers={**no_store, **({"Retry-After": str(e.retry)} if e.status == 429 else {})},
        )

    def budget(name: str, default: int) -> int:
        """A budget of `tenants` (T-207, checked by config_check), else the module's default — read per request."""
        value = (getattr(tenants.cfg, "tenants", None) or {}).get(name)
        return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else default

    def throttle(request: Request, key=None) -> None:
        """429 beyond the budget of the address (`key` None) or of the key (T-186). The limiter keeps the key's stored
        digest (HMAC with the pepper, `Store.token_digest`), never the key."""
        if key is None:
            bucket, most, per = (
                f"hoster_api_address:{security.ip_bucket(auth.client_ip(request))}",
                budget("hoster_api_per_address_minute", PER_ADDRESS_MINUTE),
                "address",
            )
        else:
            bucket, most, per = (
                f"hoster_api_key:{auth.store.token_digest(key, 'apikey')}",
                budget("hoster_api_per_key_minute", PER_KEY_MINUTE),
                "key",
            )
        if not auth.rl.allow(bucket, most, 60):
            raise HosterApiError("too_many", 429, f"at most {most} requests per minute and {per}")

    async def body_of(request: Request) -> dict:
        try:
            body = security.json_body(await request.body())
        except Exception:
            raise HosterApiError("invalid", 400, "a JSON object") from None
        if not isinstance(body, dict):
            raise HosterApiError("invalid", 400, "a JSON object")
        return body

    async def run(request: Request, work) -> JSONResponse:
        """The caller first, then the work; a refusal as its code, an unknown tenant as 404."""
        try:
            throttle(request)
            actor = caller(auth, request)
            throttle(request, auth._extract_api_key(request))
            try:
                out = await work("api:" + actor)
            except Refused as e:
                raise HosterApiError(e.code, STATUS.get(e.code, 400), str(e)[:300]) from None
            except KeyError:
                raise HosterApiError("not_found", 404) from None
        except HosterApiError as e:
            return error(e)
        return JSONResponse(out, headers=no_store)

    def counted(info: dict) -> dict:
        """A tenant with the two numbers the hoster panel shows (T-189): `accounts` (people) and `services` (service
        accounts), counted read-only in its file — None each when the file cannot be read."""
        return {**info, **tenants._numbers(info["id"])}

    prefix = "/auth/hoster/api"

    @app.get(prefix + "/tenants")
    async def hoster_tenants(request: Request):
        async def work(actor):
            return {"tenants": await asyncio.to_thread(lambda: [counted(t) for t in tenants.list_tenants()])}

        return await run(request, work)

    @app.post(prefix + "/tenants")
    async def hoster_create(request: Request):
        async def work(actor):
            b = await body_of(request)
            return await asyncio.to_thread(
                lambda: tenants.create_tenant(
                    b.get("id"), b.get("hosts"), name=b.get("name") or "", quotas=b.get("quotas"), actor=actor
                )
            )

        return await run(request, work)

    @app.get(prefix + "/tenants/{tenant_id}")
    async def hoster_tenant(request: Request, tenant_id: str):
        async def work(actor):
            info = await asyncio.to_thread(tenants.get_tenant, tenant_id)
            if info is None:
                raise KeyError(tenant_id)
            return await asyncio.to_thread(counted, info)

        return await run(request, work)

    def setter(field: str, method):
        async def route(request: Request, tenant_id: str):
            async def work(actor):
                b = await body_of(request)
                if field not in b:
                    raise HosterApiError("invalid", 400, f"a JSON object with {field!r}")
                return await asyncio.to_thread(lambda: method(tenant_id, b[field], actor=actor))

            return await run(request, work)

        route.__name__ = f"hoster_set_{field}"
        return route

    app.put(prefix + "/tenants/{tenant_id}/name")(setter("name", tenants.rename_tenant))
    app.put(prefix + "/tenants/{tenant_id}/state")(setter("state", tenants.set_tenant_state))
    app.put(prefix + "/tenants/{tenant_id}/hosts")(setter("hosts", tenants.set_tenant_hosts))
    app.put(prefix + "/tenants/{tenant_id}/quotas")(setter("quotas", tenants.set_tenant_quotas))
    app.put(prefix + "/tenants/{tenant_id}/sign_in_methods")(
        setter("sign_in_methods", tenants.set_tenant_sign_in_methods)
    )
    app.put(prefix + "/tenants/{tenant_id}/own_providers")(setter("own_providers", tenants.set_tenant_own_providers))

    @app.get(prefix + "/tenants/{tenant_id}/sign_in")
    async def hoster_sign_in(request: Request, tenant_id: str):
        async def work(actor):
            return await asyncio.to_thread(tenants.get_tenant_sign_in, tenant_id)

        return await run(request, work)

    @app.put(prefix + "/tenants/{tenant_id}/sign_in")
    async def hoster_set_sign_in(request: Request, tenant_id: str):
        async def work(actor):
            b = await body_of(request)
            if "methods" not in b:
                raise HosterApiError("invalid", 400, "a JSON object with 'methods'")
            return await asyncio.to_thread(
                lambda: tenants.set_tenant_sign_in(
                    tenant_id, b["methods"], oidc=b.get("oidc"), ldap=b.get("ldap"), actor=actor
                )
            )

        return await run(request, work)

    @app.post(prefix + "/tenants/{tenant_id}/key/rotate")
    async def hoster_rotate_key(request: Request, tenant_id: str):
        async def work(actor):
            return await asyncio.to_thread(lambda: tenants.rotate_tenant_key(tenant_id, actor=actor))

        return await run(request, work)

    # ---------- export and restore of one tenant (T-190) ----------
    from . import _hoster_transfer as transfer

    def transfer_gate(request: Request) -> str:
        """The caller as on every route, then the transfer budget of its key (per hour, export and restore together)."""
        throttle(request)
        actor = caller(auth, request)
        key = auth._extract_api_key(request)
        throttle(request, key)
        most = budget("hoster_api_transfer_per_key_hour", transfer.PER_KEY_HOUR)
        if not auth.rl.allow(f"hoster_api_transfer:{auth.store.token_digest(key, 'apikey')}", most, 3600):
            raise HosterApiError("too_many", 429, f"at most {most} exports and restores per hour and key", retry=3600)
        return "api:" + actor

    def refused(e: Refused) -> HosterApiError:
        return HosterApiError(e.code, STATUS.get(e.code, 400), str(e)[:300])

    @app.post(prefix + "/tenants/{tenant_id}/export")
    async def hoster_export(request: Request, tenant_id: str):
        try:
            actor = transfer_gate(request)
            try:
                await asyncio.to_thread(transfer.check_tenant, tenants, tenant_id)
                pieces = await asyncio.to_thread(transfer.export_pieces, tenants, tenant_id, actor)
            except Refused as e:
                raise refused(e) from None
            except KeyError:
                raise HosterApiError("not_found", 404) from None
        except HosterApiError as e:
            return error(e)
        return StreamingResponse(
            pieces,
            media_type="application/octet-stream",
            headers={**no_store, "Content-Disposition": f'attachment; filename="{tenant_id}.tstx"'},
        )

    @app.put(prefix + "/tenants/{tenant_id}/restore")
    async def hoster_restore(request: Request, tenant_id: str):
        folder = None
        try:
            actor = transfer_gate(request)
            try:
                await asyncio.to_thread(transfer.check_tenant, tenants, tenant_id)
                most = budget("hoster_api_restore_max_mib", transfer.RESTORE_MAX_MIB) << 20
                length = request.headers.get("content-length", "")
                if length.isdigit() and int(length) > most:
                    raise transfer.TooLarge(most)
                folder = await asyncio.to_thread(transfer.workspace, tenants)
                db = os.path.join(folder, "tenant.db")
                opener = transfer.Opener(tenants._instance, tenant_id, db, db + ".key", most)
                try:
                    async for chunk in request.stream():
                        opener.feed(chunk)  # counted before it is kept: beyond `most` nothing more is read
                    opener.finish()
                finally:
                    opener.close()
                try:
                    out = await asyncio.to_thread(
                        lambda: tenants.restore_tenant(tenant_id, db, key_file=db + ".key", actor=actor)
                    )
                except Refused as e:  # its reasons name the files: the caller sees "the package", never a path
                    raise Refused(e.code, str(e).replace(db, "the package").replace(folder, "")) from None
            except transfer.TooLarge as e:
                raise HosterApiError("too_large", 413, f"a package of at most {e.most >> 20} MiB") from None
            except Refused as e:
                raise refused(e) from None
            except KeyError:
                raise HosterApiError("not_found", 404) from None
        except HosterApiError as e:
            return error(e)
        finally:
            if folder is not None:
                shutil.rmtree(folder, ignore_errors=True)
        return JSONResponse(out, headers=no_store)

    @app.delete(prefix + "/tenants/{tenant_id}")
    async def hoster_delete(request: Request, tenant_id: str):
        async def work(actor):
            confirm = request.query_params.get("confirm", "")
            await asyncio.to_thread(lambda: tenants.delete_tenant(tenant_id, confirm=confirm, actor=actor))
            return {"deleted": tenant_id}

        return await run(request, work)

    @app.get(prefix + "/events")
    async def hoster_events(request: Request):
        async def work(actor):
            try:
                after = int(request.query_params.get("after", "0"))
                limit = int(request.query_params.get("limit", "100"))
            except ValueError:
                raise Refused("invalid", "after and limit: whole numbers") from None
            return {"events": await asyncio.to_thread(tenants.tenant_events, after, limit)}

        return await run(request, work)

    return app
