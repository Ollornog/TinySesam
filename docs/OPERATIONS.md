# Operations — what TinySesam does when something fails

This page is for the operator: what happens when a component drops out, how to manage sessions and
foreign identities, and how strong the individual sign-in methods really are. The READMEs show how
to build TinySesam in; this page says what to expect afterwards.

Every statement here has been reproduced against the code. Where a behaviour is a known weakness, the
backlog ID is given ([T-13](../backlog/T-13-audit-2026-09-22-round-3.md)).

## Failure behaviour

Basic rule: **if a checking component fails, nobody is signed in** (fail-closed). Two deliberate
exceptions are listed explicitly below (Redis, security log): there a *throttle* becomes weaker or a
*log* is lost, not the check itself.

| What fails | What the user sees | What the operator sees |
|---|---|---|
| **Database read-only** (a read-only FILE in a writable folder, permissions after a restore; on a read-only **mounted folder** SQLite cannot open a WAL database at all — `unable to open database file`, old and new version alike — and the service does not start) | Sign-in fails with 500 as soon as a session is written. Existing sessions keep reading. | Gateway: `/healthz` → **503** `degraded` (write probe, B6-4). Log: `Healthcheck: database not writable`. |
| **Database volume full** | as above, as soon as SQLite needs new space | `/healthz` → 503, **if** the write probe needs space. A probe that writes into pages that are already allocated does not see an almost full disk — disk space belongs in the host's monitoring as well. |
| **Database locked** (second writer: another worker, `tinysesam` on the command line, a backup) | The request waits up to **10 s** (`Store.BUSY_TIMEOUT_MS`, B6-11), then 500 (`database is locked`). The next request runs normally: a failed write rolls back and leaves no transaction open. | the 500 appears in the ASGI server's log. `/healthz` waits the same way and reports 503 only after 10 s — the image's HEALTHCHECK therefore waits 12 s. Until T-13 was integrated, such a failure (also of the write probe of `/healthz`) left a transaction open, and every following sign-in ended with 500 until some other write happened to commit. If the sign-in path finds one anyway, it discards it and writes `Open transaction found on the database connection …` to the log — that then points to a bug elsewhere. |
| **Redis** (`redis_url`) unreachable | nothing: sign-ins continue | **throttled per process** — a built-in in-memory limiter takes over (with `--workers N` up to N times as generous, but still a limit; B6-1). The switch is reported, not every request: once `Redis rate limit unreachable …`, once on return (`Redis rate limit reachable again …`; B6-2); the start already asks Redis with `ping`. After an error Redis rests for 30 s, then the next attempt follows. The account lockout (in the database) applies unchanged. |
| **SMTP / mailer** | Magic link and "forgot password": the same success page as always (no account enumeration), but no mail. Registration with confirmation mail: likewise the usual page ("Mail on its way"); the account just created is removed again and the registration can be repeated (B6-5). If no mailer is set up at all (no `smtp_host`, no `set_mailer`), registration with confirmation is rejected immediately with 500. | Audit: `magic_send_error`, `reset_send_error` or `verify_send_error` (with "account removed"). The token of the undelivered mail has expired immediately (B6-12) — a relay that delivers the mail after all carries a dead link. |
| **OIDC provider** | New sign-ins via OIDC fail (error page). Existing sessions keep running until `session_ttl_hours`. | With several applications and `oidc_revalidate_minutes`: after the period expires, forward-auth sends the user to the provider — if that is gone, access to **this** application ends (fail-closed). |
| **LDAP server** | 503 "directory not reachable" — the same answer for every account. Local accounts with their own password (the emergency admin) keep signing in. | An outage is not a failed attempt: no lockout, no `failed login` (F-23); a wrong **local** password still counts (A-1). Audit `ldap_unavailable`, in the security log `LDAP unreachable user=… ip=… reason=…`. After the first failure that affects the directory as a whole (connection setup, TLS, service account, or a question that hung until the timeout), TinySesam **does not ask the directory at all for 30 s** (`ldap_.FAILURE_PAUSE_SEC`), after that a single sign-in probes again. If the directory aborts only **one** request quickly after its inputs were sent (e.g. slapd on a PDU above `sockbuf_max_incoming`), only that one gets 503 (`reason=LDAP: only this request aborted …` in the security log) — otherwise a crafted sign-in would switch LDAP off for everyone. User names above 256 and passwords above 1024 characters (`ldap_.LDAP_NAME_MAX`, `LDAP_PASSWORD_MAX`) never reach the directory and count like a wrong password (401, `failed login`); outage and return are logged once each (`LDAP directory unreachable (…)`, `LDAP directory reachable again …`). Without this pause, with a directory that drops packets, every attempt hung until the timeout (10 s, `ldap_.CONNECTION_TIMEOUT`). **The first window** (until the first timeout, per outage and process) still hangs, but no longer locks anyone out (G9): the pre-booking of an LDAP sign-in stays pending (`login_attempt.pending`) until the directory has answered. Anyone who would fail only because of pending pre-bookings — the colleagues behind the same NAT address, the emergency admin — waits until they are decided: at most 12 s, at most 8 waiters per process. After that 503 or the sign-in; anyone who gets no waiting slot or exceeds the deadline gets 429 with `deferred login user=… ip=… reason=pending` in the security log — **no** lockout, no `failed login` (fail2ban does not ban), no lockout notice. A salvo of wrong passwords waits along and then gets the real lockout (R7-2). An open pre-booking that nobody has completed after 30 s (`Store.PREBOOKING_PENDING_SEC`, process died) counts as a failed attempt. So that a sign-in that is still running never counts that way, every question to the directory has **at most 25 s in total** (`ldap_.TOTAL_DEADLINE_SEC`, since 2026-09-27): each answer gets its share — the service account at most half of the remainder, the user connection the rest, at most 10 s per answer. With search-then-bind and StartTLS that is 2 s per service-account answer (ldaps 3 s, without TLS 4 s), then up to 5 s for the user connection (ldaps 6 s, without TLS 8 s). A directory that answers more slowly counts as unreachable (503, no failed attempt). A directory on the same network needs milliseconds. |
| **Extra missing at runtime** (`[oidc]`, `[saml]`, `[ldap]`) | Sign-in via this method fails with a readable message | At start a warning line with `pip install 'tinysesam[…]'` (the start itself remains possible — a custom client can be set); on the first attempt `MissingExtra` with the package name instead of a 500 from deep inside. |
| **Extra `[passkey]` missing** with `passkey_enabled` | nothing — the service does not come up | At start the warning line with `pip install 'tinysesam[passkey]'`, then building the router (`auth.router()`, the gateway's start) stops with `MissingExtra` (T-160): passkeys have no client to replace, and a sign-in page offering a method without routes would be worse. Install the extra or set `passkey_enabled = false`. |
| **Extra `[services]` missing** with `oauth_service_clients` | Services cannot pair or get a token: `server_error` (fail-closed); everything else runs | At start the warning line with `pip install 'tinysesam[services]'`. |
| **Extra `[argon2]` missing** (new image, venv rebuilt) | Every account with an argon2 hash: "wrong password". | At start a line with the number of affected hashes and `pip install 'tinysesam[argon2]'`; during operation the same remedy once per process (B6-8). Every installation verifies scrypt hashes. |
| **System clock jumps back** (NTP, Pi without backup battery, VM snapshot) | nothing — deadlines keep running normally | Warning line `The system clock is … s behind the last time used`. TinySesam keeps counting monotonically; expired sessions, one-time tokens and step-ups do not come back to life (B6-9). Across a **restart** the database carries the state: it saves it at most once a minute (`clock_state`, on every write and on the write probe of `/healthz`). What expired in the time after that — the last minute, or the whole idle period of an instance without healthcheck and without sign-ins — is valid again after a boot with an old date, until the clock has caught up that gap. If the clock once jumped wrongly **forward**, timestamps stay there until the wall clock catches up. The gate token is the exception: the proxy checks its `iat`/`nbf`/`exp` against its own clock, so it is stamped with the wall clock (since 0.25.5, B-7) — before, a step back of ~1 s after boot left `iat` in the future and caddy-jwt logged `"iat" not satisfied` for the first requests after each new token. |
| **Security log** (`security_log`) not writable | nothing | At start: `security_log … not writable — fail2ban gets nothing to read`. Sign-in continues anyway — a missing log is no reason to shut the service down. |

**Healthcheck.** The gateway (`python -m tinysesam.gateway`) ships `/healthz`: reachable without
sign-in, also over HTTP with `https_mode="force"`, answer 200 `{"status": "ok"}` or 503
`{"status": "degraded"}` — the error text stays in the log, not on the network, and so does the version (since
T-52, ASVS 13.4.6; `TINYSESAM_HEALTH_VERSION=1` adds `"version"` for monitoring that reads it).

**Shutdown.** The gateway closes in order: at the end of the process its lifespan calls `auth.close()` — background
jobs (mails, notices, the OIDC re-check) finish within 10 s, then the database closes. An embedding app does the same
with `FastAPI(lifespan=auth.lifespan)`; never close `auth.store.db` directly (a worker inside SQLite crashes the
process, T-67). If you embed
TinySesam as a library, build the same check with `auth.store.write_probe()` (internals —
without commitment, like everything under `auth.store`): it raises the sqlite3 exception if no commit
goes through. A `SELECT 1` is not enough — it also succeeds on a read-only file.
It writes at most every 5 s (`Store.WRITE_PROBE_SEC`, a commit of a sign-in counts too), in between
the probe only checks the connection: `/healthz` is reachable without sign-in, and one commit per call
would let anyone who floods it occupy the write lock. A database that has just become read-only is
therefore reported by the check after 5 s at the latest.

**Housekeeping.** Expired sessions, flows, one-time tokens and old failed attempts stay around until
someone calls `auth.gc()` or `tinysesam gc` (regularly, e.g. by timer). They are no longer read —
but the tables grow. `gc` deliberately does not clean up the audit log (B5-11).

**Deleting and the audit log.** A deleted account becomes `deleted#<id>` in the audit log (H-13) —
also in the detail text (`actor=<name>`, the address). Name and time are searched by an index; the
search in the detail text is a substring search that no index narrows down, and for a confirmed
address (deleting in the panel) it reads the whole log — whose size grows without
`audit_retention_days` (default 0 = unlimited). Since 2026-09-26 it runs in blocks of 5000 rows
without a write lock in between (G4): sign-ins and other workers no longer wait out the whole
search; the deletion itself takes as long as the log is large. Since 2026-09-27 (audit round, F4)
also: every spelling under which someone typed the identifier (`login_fail` writes the raw input —
compared in the counting bucket, not if a remaining account shares it), earlier names and addresses
of the account (from its `username_changed`/`email_changed` rows, each for the time it carried them)
and, in its own rows, the values of `old=`, `new=` and `to=`.
Not covered: an address that came and
went without `email_changed` (added later from OIDC/LDAP), and the name in the directory.

## Security log contract (fail2ban and log shipping)

Since the PO decision of 2026-10-29 (M-5) the security log is part of the stability promise, tier A. What a
filter or a log shipper may rely on:

- **The logger** `tinysesam.security` (and its parent `tinysesam`; `tinysesam.mail` for mail; `tinysesam.client`
  for the reference client of services on the service's machine, T-60; `tinysesam.gate_client` for the gate client
  inside an application, T-86: one INFO line per refused request with the error class and the `kid`, never the token
  or a header value). `security_log` writes the first to a file.
- **The format of that file:** `%(asctime)s %(levelname)s %(message)s` — so a line starts with the date, then
  the level, then the message. The shipped filters strip the date and anchor on the level (`^\s*WARNING …`).
- **The event word** at the start of the message and **the keys behind it, in this order:**

  | Level | Event word | Keys |
  |---|---|---|
  | WARNING | `failed login` | `user=` `ip=` `method=` and, with a cause, `reason=` |
  | WARNING | `failed verification` | `user=` `ip=` `method=` and, with a cause, `reason=` |
  | WARNING | `deferred login`, `deferred verification` | `user=` `ip=` `reason=` |
  | INFO | `repeated login` | `user=` `ip=` `method=` |
  | INFO | `login ok` | `user=` `ip=` `method=` `unban=` |
  | INFO | `second factor skipped` | `user=` `ip=` `method=` (T-209: a trusted browser skipped the TOTP step after a correct first factor; `method=trusted_browser`) |

- **Literal values** a filter can match on: `method=` `blocked`, `claim_admin`, `oidc`, `passkey`, `password`,
  and for `failed verification` the methods that are not a sign-in (`password_change`, `reauth`, `resource`,
  `totp_setup`); `reason=` `account_locked`, `pending`, `unknown_key`; `unban=` `yes`, `no`. A `reason=` or
  `method=` that is not listed may take other values — match it with `\S+`, as the shipped filters do.

**Not promised:** everything after the keys (free text), the values of `user=` and `ip=`, every line that does
not start with one of these event words (LDAP outage, API key denied, configuration notices, …), the audit
event names (`login_fail`, …) in the database, and the file permissions beyond what `deploy/fail2ban/` says.

If one of these changes, it is a break of a tier-A name: it resets the 1.0 clock and the CHANGELOG names the old
and the new line. `tests/test_api_surface.py` holds the lines against `tests/api_surface.json`,
`tests/test_fail2ban_reason.py` holds them against the shipped filters. For these entries the clock starts with
the release that introduces them (the one after 0.24.13), not with 0.22.0.

## HTTP contract for proxies

The forward and gate endpoints are tier A as well: `GET /auth/forward` and its alias `/auth/verify` (`200` with
the identity headers, `401` with `X-TinySesam-Location` and `WWW-Authenticate`, `403` with
`X-TinySesam-Reason: role`), the `/.tinysesam/*` paths on the application's host (`start`, `callback`, `logout`,
`after-logout`) and `/auth/gate/*` on the gateway, the `X-TinySesam-*` headers and the cookie names the gate
sets. Tier A too, because other systems have registered or poll them by hand: the OIDC callback
(`oidc_callback_path`), `POST /auth/saml/acs`, `GET /auth/saml/metadata` and `GET /healthz` (the image's health
check) — moving one would cost you a reconfiguration at the provider or in the orchestrator.

**What a proxy has to set or pass on (tier A):** `Host`, `Authorization`, `X-Api-Key`, `Cookie`, `X-Forwarded-For`,
`X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Forwarded-Uri` (or `X-Original-Uri` / `X-Original-Url`) and, if you
require roles, `X-TinySesam-Roles` — to TinySesam (the forward-auth sub-request). The shipped templates under
`deploy/forward-auth/` do exactly that, and towards the application they drop `Authorization` and `X-Api-Key` again
(SECURITY.md, "Credentials at the application"). The headers
a browser sends on its own (`Accept`, `Referer`, `Sec-Fetch-Mode`, `Sec-Fetch-Site`, `X-Csrf-Token`) are read as
well, but they are **not** an operator contract (tier B): no proxy rule is needed for them, and no proxy rule may
strip them.

The exact list, with every observed status, is in [API.md](../API.md), section “HTTP contract”. The HTML pages are
tier B: path and method stay, the HTML does not.

**Removing or renaming a tier-B path** (a route cannot raise a `DeprecationWarning`): the CHANGELOG announces it
under “Deprecated” at least **two minor versions** before the release that removes it. Tier A follows the 1.0
rule — before 1.0 a break resets the clock.

**Stability promise:** From 1.0.0, tier A breaks only in a new major version; tier B keeps its rule (a `DeprecationWarning` for
two minor versions, a tier-B route announced in the CHANGELOG under “Deprecated” two minor versions ahead);
tier C and everything unnamed carry no promise.

**The query parameter that marks a sign-out** is `signed_out=1` (`/.tinysesam/start`, `/auth/login`); up to this
release it was `abgemeldet=1`. A bookmarked or in-flight link with the old name still works, but without the hint
“You have been signed out”.

## Managing sessions

A session is a row in `session`; the cookie holds the token, the database only an HMAC of it with the pepper
(the **handle**, T-71; up to 0.26.0 its plain sha256). With a handle a session can be named and ended, but not taken
over — and since the pepper is never readable from the file alone, write access to the database does not mint one
either. No start rewrites a stored handle (0.27–0.30 did so once for the handles of 0.26.0; since the schema baseline
a planted plain sha256 row stays worthless across restarts).

| Who | What | How |
|---|---|---|
| User | view own sessions | `GET /auth/sessions` (created, IP, method, browser, "this one") |
| User | end other own sessions | `POST /auth/sessions/revoke` with `{"scope": "others"}` — API keys stay, the response gives their count |
| User | end everything (panic button) | `{"scope": "all"}` — also ends the current session **and revokes all API keys** |
| Admin | see all sessions | panel or `GET <admin_path>/api/sessions` (`full` is the handle) |
| Admin | end one / all of an account | `POST <admin_path>/api/sessions/revoke` with `{"token": <handle>}` or `{"user_id": …}` |
| Admin | disable account | `POST <admin_path>/api/users/{id}/disable` — ends all sessions, revokes API keys and discards open one-time tokens (sign-in, confirmation, reset link). The block carries the operator flag: even a confirmation link that only comes into existence afterwards does not lift it — only "Unlock" in the panel does (H-18). |
| Code | disable account | `auth.set_disabled(user_id, True)` (tier A, since 0.22.0) — exactly the effect of the panel, which calls this method: operator flag, end sessions, revoke API keys, discard open one-time tokens, audit `user_disable`. `auth.set_disabled(user_id, False)` unlocks. An owner cannot be disabled (`StateError`), an unknown ID returns `False`. Up to 0.21.x this read `auth.store.set_disabled(user_id, True, through_operator=True)` — that only set the flag; sessions, keys and links stayed valid. |
| Code | sessions without HTTP | only via the internals (`auth.store` — no commitment, may change with every release): `auth.store.list_sessions(user_id)`, `delete_session_by_handle(handle)`, `delete_user_sessions(user_id)`, `delete_user_sessions_except(user_id, handle)` |

What ends a session **by itself**: inactivity (`session_idle_minutes`, default 8 h — for every
session where "Stay signed in" was not **explicitly** ticked, also a permanent one from OIDC or a
sign-in link; `session_idle_minutes_remember`, default off), a no from the identity provider
during the re-check (4a, OIDC) and its expiry (`session_ttl_hours`, default 7 days with
"Stay signed in", otherwise `session_ttl_transient_hours`; counted from the sign-in, or with
`session_ttl_sliding` from the last visit, see below), the account's own password change (all
other sessions — via `POST /auth/password` as well as via an own page with `change_password`;
only from a session, an API key does not change a password), a password reset by link (all), an
admin reset of the password, the disabling of the account. A session whose account is disabled opens
nothing any more, even if it has not yet expired — and no sign-in method creates a new one for a
disabled account (H-18).

**Sliding lifetime** (`session_ttl_sliding`, default off, T-268): the lifetime counts from the last visit instead
of from the sign-in (gateway without a configuration file: `TINYSESAM_SESSION_TTL_SLIDING=1`, the lifetime
`TINYSESAM_SESSION_TTL_HOURS`, the cap `TINYSESAM_SESSION_MAX_DAYS`). Every request with the session renews it to a full lifetime from now — TinySesam's pages and API
as well as every check of an application behind the gate, whether through the gateway's own cookie or an app host's
connection (T-26); at most one write a minute. With `session_ttl_hours=24*30` whoever visits at least once in 30 days
stays signed in, and 30 days without a visit end the session (the row is deleted). A half session (a factor of the
chain still missing) and a superseded token in its grace period never slide. `session_max_days` is the hard cap from
the sign-in (ASVS 7.3.2), never passed by a visit; without one the persistent cookie lives 400 days (RFC 6265bis, the
most a browser keeps) and is set anew at every sign-in and step-up, so a session in constant use ends after 400 days
at the latest. With a cap the cookie ends with it. Without sliding `session_max_days` has no effect (the check
warns), and a cap not longer than `session_ttl_hours` leaves nothing to slide (it warns too).

A **step-up** (reauth, renewed factor) gives the session a new token (F-06). The old one stays valid
for `session_rotation_grace_sec` (default 10) seconds, so that a request from a second tab that was
already in flight at that moment does not fail (A-6) — without step-up freshness (no sudo route), not
as a session of its own in the list, and it ends with the new one. `0` = dead immediately.
An app's own step-up page (`confirm_password`, `confirm_pin`, `confirm_totp`, since 0.22.0)
behaves the same way — `/auth/reauth` calls the same building blocks: failed attempts count in the
bucket `reauth` (`reauth_max_attempts`, per account only) and appear as `failed verification` in the
security log (fail2ban does not ban on this line); the lockout affects the step-up, not the sign-in,
and expires with the window (`lockout_window_sec`).

What it does **not** end — named deliberately, because one expects it:

- **With "Stay signed in" no inactivity timeout** (default of
  `session_idle_minutes_remember`): the session lives until its absolute expiry, even unused.
- **The identity provider without a refresh token.** If it issues none, the session stays valid
  there after a block until expiry (4a does not apply). The per-application re-check
  (`oidc_revalidate_minutes`, only with several clients) limits that for forward-auth; otherwise
  the way is: disable in the panel or end the account's sessions.
- **API keys** hang on no session: "end others" leaves them standing, "end everything", the
  block and the admin reset revoke them — **a no from the identity provider (4a) does not**.
- **Step-up** is a deadline on the session (`stepup_max_age_sec`, default 15 min), not a session
  of its own: it lapses, the session stays.

### Lifetimes against NIST SP 800-63B-4, parallel sessions (T-50)

ASVS 5.0 7.1.1 asks for the inactivity timeout and the absolute lifetime to be documented with a reason for every
deviation from the re-authentication rules of NIST SP 800-63B-4 §2.1.3/§2.2.3/§2.3.3 ("Reauthentication"). Their limits: **AAL1** overall timeout SHOULD be no more than 30 days,
an inactivity timeout MAY apply; **AAL2** overall SHOULD be no more than 24 hours, inactivity SHOULD be no more than
1 hour; **AAL3** overall SHALL be no more than 12 hours, inactivity SHOULD be no more than 15 minutes.

| Setting | Default | AAL1 | AAL2 |
|---|---|---|---|
| `session_ttl_transient_hours` (without "Stay signed in") | 12 h | ✅ | ✅ |
| `session_idle_minutes` (without "Stay signed in") | 8 h | ✅ (MAY) | ❌ deviation (SHOULD ≤ 1 h) |
| `session_ttl_hours` (with "Stay signed in") | 7 days | ✅ | ❌ deviation (SHOULD ≤ 24 h) |
| `session_idle_minutes_remember` (with "Stay signed in") | off | ✅ (MAY) | ❌ deviation (SHOULD ≤ 1 h) |
| `session_ttl_sliding` · `session_max_days` | off · none | ✅ with a cap ≤ 30 days, otherwise ❌ (SHOULD ≤ 30 days overall) | ❌ deviation (SHOULD ≤ 24 h overall) |

A sign-in with only a password or a PIN is AAL1 — the defaults meet it (a provider round counts with the provider's
strength). With a second factor
(`login_chain=["password", "totp|passkey"]`, a passkey with user verification) a session is AAL2, and the defaults
deviate in three places. The reasons, in this order:

1. **A session alone opens no new way in.** Everything that creates lasting access (passkey, TOTP, PIN, API key,
   app password, service pairing, cross-device approval, OAuth consent), removes a factor or changes the name or
   address wants a confirmation within `stepup_max_age_sec` (15 min, `_require_fresh`, `require_mfa`) — tighter
   than the AAL2 inactivity limit. The admin panel asks for the same (`admin_require_mfa`).
2. **"Stay signed in" is the person's choice per sign-in**, not a default: unticked, 12 h and 8 h inactivity
   apply; `remember_me_enabled=False` removes the box and the long session with it.
3. **Sessions are server-side and end on demand:** the person sees them and ends the others or all of them
   (table above), every own password change ends the others, a reset or a block ends all, an OIDC session follows
   the provider every 15 minutes (`oidc_session_refresh_minutes`). New access and a sign-in after failed attempts
   reach the holder (`notify_new_access`, `notify_login_failures`, T-47/T-63).

**Sliding lifetime** (off by default) trades the overall limit for staying signed in while the person keeps coming
back. It rests on reason 1 below — a session alone opens no new way in — and is meant for applications where a
signed-out person is the bigger cost; at AAL1 keep `session_max_days` at 30 or less (with a shorter
`session_ttl_hours`, say 7 days, the session still slides within those 30).

**AAL2 to the letter:** `session_ttl_hours=24`, `session_idle_minutes=60`, `session_idle_minutes_remember=60` (with
the chain above). AAL3 additionally wants `session_ttl_hours=12`, `session_ttl_transient_hours=12`, both
inactivity values at 15 and hardware-bound authenticators only — TinySesam claims no AAL3.

**Parallel sessions (ASVS 7.1.2).** An account may hold any number of sessions at once — one per browser or
device; there is no limit and therefore no "oldest one is pushed out". Reason: a limit would let whoever signs in
(also with a stolen password) silently end the holder's session, or keep the holder from signing in on a new
device. Instead every session is visible to the holder (`GET /auth/sessions`, account page) and to the operator
(panel), and ends as described above. A cross-device sign-in (QR) and a sign-in link are reported to the holder
(`device_signed_in`, `signin_link_issued`). A per-account limit (`session_max_per_account`) is not built; it is a
backlog item for whoever needs it.

## Changing username and address (self-service)

Since 2026-09-25 everyone changes both on the account page, with a fresh step-up — the
username not alongside LDAP (`ldap_enabled`, since 2026-09-27): there the names come from the
directory, and a local account could take the name of a person who has never signed in
and thereby lock them out (an identifier belongs to exactly one account). Renaming there
only as operator (panel, `tinysesam rename`); for the same reason `allow_signup` alongside LDAP is a
setup error. Everything that hangs on the
account — sessions, keys, factors, roles, bindings to OIDC/LDAP/SAML — hangs on the
**account ID** and stays. Outwardly `Remote-User` and `Remote-Email` change; stable is
**`Remote-Id`** — an app should map users by that.

> **Names become free again.** If an account is deleted or renamed, another account can take over
> the name (or address) and then carries it as `Remote-User` into every app. An app that ties rights
> to the name ("alice may use project X") hands them to the successor. Always bind rights
> to `Remote-Id`.
>
> Inside TinySesam itself, an identifier starts for the account with its **joining** — creation,
> renaming, address change, adding an address later (G2, since 2026-09-26; until then with the creation
> of the account). What stood under it before does not belong to it: failed attempts by a stranger under the
> then free name are not cleared by the new holder's sign-in (they keep counting in the
> throttle of the IP they came from), the account page shows no sign-in of the previous owner, and
> deleting does not rewrite that owner's audit rows. The series of consecutive failed attempts (B2-6),
> by contrast, ends entirely with the first full sign-in: it has no IP and protects only whoever the
> identifier now belongs to. Accounts from before then have no such boundary stored — for them the
> creation still applies.

| | Rule |
|---|---|
| Username | free in names AND addresses; no control characters, at most 150 characters; no `@`, except the own confirmed address; no name from `admin_identifiers` (same answer as "taken"); in the mode `login_identifier="email"` not changeable by oneself — the name follows the address. A self-chosen name never binds via LDAP/SAML (G2-N, see "Managing federated identities"). Switch `self_service_username_change` |
| Username, as operator (G13) | panel "Rename" or `POST <admin_path>/api/users/{id}/username` with `{"username": …}` — the same rules (400 with reason), plus the owner protection: an owner account is renamed only by an owner. Independent of `self_service_username_change`. The name counts as assigned by the operator: the "self-chosen" flag (G2-N) is dropped, the audit row says `by=operator actor=<admin>`. Without a running service: `tinysesam rename --db <file> <name> <new-name>` (`#<id>` instead of the name, e.g. for a name with control characters) — the same basic rules; the CLI knows neither a name from `admin_identifiers` nor the mail mode (it reads no configuration), and `on_security_event` does not fire there. Audit `username_changed … source=cli` |
| Address | link to the NEW one (`email_change_ttl_min`, default 60); only the click makes it the account's address, with proof. An address already taken gets no link — otherwise everything is the same (no oracle, G12b): the same answer, the same notice to the own address, the same quota of the account, the same display on the account page and the same work of the database (a throwaway token that has already expired at creation; `gc()` clears it). An address from `admin_identifiers` likewise gets no link — otherwise a foreign account would, after the holder's good-faith click, carry the allowlist address in use and be first admin. At the click both are checked once more (409). The mail names the account; the request itself already goes as a notice (without link) to the previous confirmed address — for every target, also a taken one. An open change falls with every defence: password reset (also by the admin), password change, "end all/other sessions" — otherwise an intruder who requested it from their session would click their link afterwards. Afterwards: open links to the old address invalid, notice to the old one (ASVS 6.3.7). Needs a mailer. Switch `self_service_email_change` |

Events: `username_changed`, `email_changed` (`on_security_event`), audit rows
`username_changed`, `email_change_requested`, `email_change_taken`, `email_change_reserved`
(allowlist address), `email_changed`, `federation_email_confirm` (link to an address from
LDAP/SAML, written only after sending, detail `account=<id> source=… to=…`); the rows
`email_change_*` from this path begin with `account=<id> source=…`. The account page
always shows a request as `email_change_requested` and `federation_email_confirm` not at all
(G12b) — the real names appear only in the operator's audit log; a rejection at confirmation
(`on_confirmation=1`, 409) keeps its name there. The links
of a change have their own quota per target address (bucket `change`) — requests by strangers for
an address do not use up that of the sign-in link — and one per account
(`mail_per_address_max` in the window `mail_per_address_window_sec`, audit `mail_ratelimit`), so that
an account does not scatter mails to arbitrarily many foreign addresses. The same path confirms addresses from LDAP and
SAML (table under "Managing federated identities").

## Identifier space: name and address belong together

`find_user` looks an identifier up in usernames AND addresses, and the lockout counter folds more
coarsely than the database (NFKC, lowercase, IDNA: `Alice`/`alice`, `Émile`/`émile`, `ｂｏｂ`/`bob`,
`u@bücher.example`/`u@xn--bcher-kva.example`). Both columns are therefore **one** space: no
identifier belongs to two accounts.

- **Since 2026-09-26 the database enforces this** (triggers `trg_users_identifier_insert` and
  `trg_users_identifier_update` over the counting buckets `folded_name`/`folded_mail`). Before, only
  TinySesam checked before writing; two simultaneous requests for the same identifier (two workers, one as
  name, one as address) both got through or ended with a 500. Now the loser gets
  the same answer as for a taken identifier — 409, with registration with confirmation the
  neutral page. Whoever calls the store directly (`store.create_user`, `set_username`, `set_email`)
  gets `sqlite3.IntegrityError` ("tinysesam: identifier taken").
- **Collisions in existing data** (from a version before the triggers, a raw UPDATE, a row from a
  foreign writer) stay in place — the start does not fail on them, and nothing is renamed
  automatically, because which account keeps the identifier is for the operator to decide. They cannot
  be made worse any more. The start reports each with the accounts involved
  (`identifier '<x>': user_id=…, user_id=…`) until it is resolved. Resolve: in the panel
  ("Rename"), with `tinysesam rename --db <file> '#<user_id>' <new-name>` (G13), the holder
  on the account page; from the embedding service `auth.change_username(user_id, new_username,
  by_operator=True)` or
  `store.set_email(user_id, address)` (stores the address unconfirmed, `verified=True` for
  proof); as a last resort a manual UPDATE with the instance stopped — TinySesam then recomputes the bucket
  itself.
- **Limits:** A row from a foreign writer (raw SQL,
  the sqlite3 tool) carries no bucket and counts for the triggers only once TinySesam has
  filled it in — at start and before every creation. If a foreign writer changes name or
  address, the identifier counts as having only just joined (triggers `trg_users_folded_name`/`_mail`):
  stricter, never looser. A raw UPDATE that renames into a collision
  is not prevented, only reported at the next start. If the triggers cannot
  be created (file read-only), TinySesam starts anyway and says so in the log.

## The gateway image: no shell inside

Since T-59 the runtime stage of `ghcr.io/ollornog/tinysesam` is **distroless** (`gcr.io/distroless/base-debian13`,
pinned by digest): glibc, OpenSSL, zlib, zstd, CA certificates and tzdata from the base, the Python interpreter of the
`python:3.x-slim` build stage, the five Debian libraries its modules need (SQLite, mpdecimal, bzip2, xz, libgcc — each
with its dpkg record, so SBOM and scan see them) and the venv. **No shell, no package manager, no coreutils, no pip.**
Whoever gets code execution in the container finds no tool to fetch more. Unchanged: uid/gid 1000 (`tinysesam`, existing
`/data` volumes keep working), `/data` as the volume, the `HEALTHCHECK` (exec form, Python), the entrypoint
`python -m tinysesam.gateway`, the security log path for fail2ban (`TINYSESAM_SECURITY_LOG`, a bind mount like in
`deploy/forward-auth/docker-compose.yml`).

What changes for the operator:

| Task | Before (python:3.x-slim) | Now |
|---|---|---|
| Operator commands (`backup`, `unlock`, `audit`, `keys …`, `gc`, `owner`, `delete`) | `docker exec <c> tinysesam …` | the same — `tinysesam` is a program, not a shell feature |
| Commands without a running container (backup before an update) | `docker compose run --rm --no-deps --entrypoint tinysesam tinysesam …` | the same |
| Read a file in the container (the claim token) | `docker exec <c> cat /data/app.db.claim` | `docker exec <c> python -c "print(open('/data/app.db.claim').read())"` |
| Look around inside | `docker exec -it <c> sh` | `docker exec -it <c> python` (a Python prompt as `tinysesam`: `os.listdir`, `open`, `sqlite3`), or a side-car below |
| Anything with `sh -c '…'` (your own healthcheck, a cron wrapper) | worked | fails with `exec: "sh": executable file not found` — call `python` or `tinysesam` directly, in exec form |

**Debugging with tools (side-car).** Start a throwaway container with a shell in the namespaces of the running one;
nothing is installed into the gateway image, and nothing stays behind:

```bash
docker run --rm -it --pid container:<c> --network container:<c> --volumes-from <c> busybox:<version> sh
# inside: ps (the gateway is PID 1), ls -la /data, wget -qO- http://127.0.0.1:8000/healthz, netstat -tln
```

`--volumes-from` brings `/data` (and the security log mount), `--network` the gateway's loopback, `--pid` its
processes. Pin the side-car image like any other; for a compose service, `<c>` is the container name from
`docker compose ps`. The image itself proves on every build that it has no shell or package manager
(`deploy/gateway/image_setup.py`) and on every PR that the running container cannot start `sh` (`image-probe`).

## A server image with SAML (your own)

The published image has no SAML (T-97): python3-saml needs libxmlsec1, and the distroless runtime carries no more than
the OIDC server needs. Whoever wants SAML at the server builds an own image from the recipe
[`deploy/saml-server/Dockerfile`](../deploy/saml-server/Dockerfile) (T-134): `python:3.15-slim` by digest, a venv with
`tinysesam[gateway,saml]` (libxmlsec1 and libxml2 come inside the `xmlsec` and `lxml` wheels, amd64 and arm64 —
`--only-binary` keeps them matched), uid/gid 1000 and `/data` as in the published image, the same health check and
entry point:

```bash
docker build -t my-tinysesam-saml --build-arg TINYSESAM="tinysesam[gateway,saml]==<version>" deploy/saml-server
docker run -d -p 127.0.0.1:8000:8000 -v tinysesam-data:/data \
    -v ./tinysesam.toml:/etc/tinysesam.toml:ro -e TINYSESAM_CONFIG=/etc/tinysesam.toml my-tinysesam-saml
```

The configuration is the server's TOML file (`TINYSESAM_CONFIG`, like the one of example Ex1 in [`deploy/ex1`](../deploy/ex1/)) with the SAML
fields of `CONFIGURATION.md`:

```toml
db_path = "/data/tinysesam.db"
base_url = "https://auth.example.com"
saml_enabled = true
saml_idp_sso_url = "https://idp.example.com/sso"
saml_idp_entity_id = "https://idp.example.com/realms/example"   # when it differs from the SSO URL
saml_idp_x509cert = "MIIC…"                                      # the IdP's signing certificate, PEM body
```

The build refuses to run without a pinned version (`--build-arg TINYSESAM=…==<version>`); the base is pinned by
digest (Dependabot keeps the repository's copy current — keep yours current as well).
**The image is yours:** nobody but you rebuilds it when Debian, Python, TinySesam, python3-saml, xmlsec or lxml ship a
fix, and nobody scans it but you (the published image's SBOM, provenance and Grype scan do not cover it). The repository
builds the recipe from its checkout on every PR into `main` and signs in through the suites' SAML test identity provider
(`tests/test_saml_image.py`, CI job `gate-caddy`).

## First-admin one-time token

If there is no admin (fresh instance, or the identity provider withdrew the last one),
TinySesam issues a one-time token for `/auth/claim-admin?token=…` — at start and at the moment of
such a withdrawal. Where it goes is decided by who reads along ([T-17](../backlog/T-17-claim-token-not-in-container-log.md)):

| Situation | Where the token goes | What the log says |
|---|---|---|
| `admin_claim_token_file` set | that file, `0600` (also on a console) | the path |
| stderr is a console (`isatty`) | stderr | "is on the console (stderr), not in this line" |
| stderr is not a console (container, journal, pipe) | `<db_path>.claim`, `0600` | the path |
| … without database file (`:memory:`) or file cannot be created | stderr (fallback) | honestly: stderr is not a console, so the value stands in the service's log |

In a container therefore: `docker exec <container> python -c "print(open('/data/app.db.claim').read())"` (path from
the log; the gateway image has no `cat`, see [the image](#the-gateway-image-no-shell-inside)), sign in,
open the URL. After redemption TinySesam deletes `<db_path>.claim`; if there is an admin at start,
it clears a leftover. If the token expires, the file content is invalid,
and the next start writes a new one. A self-chosen `admin_claim_token_file` stays
(its path may be a mounted secret), its content is no longer valid after redemption.
Up to 0.21.x the token without `admin_claim_token_file` always went to stderr — in a container it
therefore stood in `docker logs`, directly before the line "The value is deliberately NOT in the log". Whoever ran such an
instance before an admin existed: the log counts as an accomplice; the token was valid only until
the first admin.

## Owner

Owners are admins who cannot be deleted, disabled or stripped of their rights. There is always at least
one; the role can be passed on, several can be owners. Only an owner grants it, and
only an owner changes an owner account (password, API keys, passkeys, sessions, block, roles) — otherwise
an admin would set the owner's password and be one themselves.

| What | How |
|---|---|
| Grant / give up owner | panel "Make owner" / "Give up owner" or `POST <admin_path>/api/users/{id}/owner` `{"owner": true|false}` — only as owner; giving up only if another remains |
| Code | `auth.set_owner(uid, True|False)` (`StateError` for the last owner, `ConfigError` for a service / disabled account) |
| Hardening values (lockout thresholds, rate limits, password lengths, PIN attempts) | only an owner saves them (`POST <admin_path>/api/security`, otherwise 403); any admin may read. With no owner in the data as before any admin |
| Delete an account, as operator | panel "Delete", or without a panel / a running service `tinysesam delete --db <file> <user>` (`#<id>` instead of the name) — the same route (`Store.remove_account`, audit anonymised as `deleted#<id>`) and the same protection (an owner and the last admin are not deleted; the rule is `Store.deletion_guard`, shared by both). Asks on a terminal, `--yes` for scripts, no terminal and no `--yes` refuses. Audit `user_delete … source=cli` |
| Emergency route (no owner can reach it any more) | `tinysesam owner --db <file> <user>` — whoever has the database operates the instance anyway |
| First owner | the first admin (`/auth/claim-admin`, `admin_identifiers`, `ensure_admin`); in existing data the oldest **active**, manually set admin — no service account, not disabled (`owner_grant` in the audit log). If there is none (only admins from the identity provider or disabled ones), the instance stays without owner and the log names the emergency route |

An owner is always an admin "by hand" (`is_admin=1`): no identity provider takes the right from them (H-5).

## Keys

Since T-48 ([ADR-12](../backlog/ADR-12-key-purposes-keyrings-and-rotation.md)) every key has one purpose. Up to 0.25.x a
single base key encrypted the secrets AND was, by HKDF, the gate signing key and the OAuth pepper — whoever could read
`<db>.key` could mint a gate token for any account, and the key could not be changed.

### Inventory (ASVS 11.1.1, 11.1.2)

| Purpose | Protects | Algorithm | Material | Source, in this order | Lifetime of what it made |
|---|---|---|---|---|---|
| `vault` | TOTP secrets, OIDC refresh and ID tokens, an OAuth successor pair in its grace window, the two keys below when kept in the database | AES-256-GCM, 96-bit random nonce, AAD = key ID + table/column/row | 32 random bytes | `TINYSESAM_SECRETS_KEY` (+ `TINYSESAM_SECRETS_KEY_PREVIOUS`), `secrets_key_file`, `<db_path>.key` (created at the first start, 0600) | as long as the row |
| `gate` | signature of the gate tokens (ADR-9) | Ed25519 (`EdDSA`), header `typ: tinysesam-gate+jwt`, `kid` | 32-byte random seed — **never derived** from the vault key | `TINYSESAM_GATE_KEY` (+ `_PREVIOUS`), `gate_key_file`, otherwise the table `key_material`, encrypted with the vault key | `gate_token_ttl_sec`, at most 3600 s |
| `oauth-pepper` | HMAC-SHA-256 of the stored OAuth codes and tokens (ADR-11), of the app passwords (T-66), of the session handles, app-host links and area unlocks (T-71), and of the API keys, one-time tokens (sign-in, invitation, confirmation and reset links, service and consent pairing codes, QR sign-in codes), the QR device secret (T-72), the recovery codes and the code and browser binding of the app-host code exchange (T-26) | HMAC-SHA-256 | ≥ 32 random bytes | `TINYSESAM_OAUTH_PEPPER` (+ `_PREVIOUS`), `oauth_pepper_file`, otherwise `key_material` | refresh tokens: `oauth_refresh_idle_days`; app passwords and API keys: until their next use (then the active pepper), at most their expiry; sessions: `session_ttl_hours`; one-time tokens: their lifetime; recovery codes: until used or replaced |
| `identity` | signature of the identity token, a signed copy of the `Remote-*` headers for every request `/auth/forward` lets through (ADR-21) | Ed25519 (`EdDSA`), header `typ: tinysesam-identity+jwt`, `kid` | 32-byte random seed — never the gate key | `TINYSESAM_IDENTITY_KEY` (+ `_PREVIOUS`), `identity_key_file`, otherwise `key_material` (created at the first start with `identity_token_enabled`) | `identity_token_ttl_sec`, 10–300 s |
| `approval` | signature of the approval confirmations of application actions (T-89, stage B) | Ed25519 (`EdDSA`), header `typ: tinysesam-approval+jwt`, `kid` | 32-byte random seed — never the gate key | `TINYSESAM_APPROVAL_KEY` (+ `_PREVIOUS`), `approval_key_file`, otherwise `key_material` (created at the first start with `approvals_enabled`) | `approval_token_ttl_sec`, at most 300 s |
| `vault` of a tenant (T-171) | the same secrets in the database of one tenant besides `main` (tenants, ADR-20) | AES-256-GCM as above; wrapped in the hoster database by the instance key in the vault format, AAD = instance key ID + tenant ID + position | 32 random bytes per tenant, made when the tenant is created | only wrapped, table `tenant_key` of the hoster database; the instance key is the vault keyring of `main` | as long as the tenant (deleted with it) |
| (per process) | the in-memory fingerprints of repeated wrong passwords | PBKDF2-HMAC-SHA-256 | 32 random bytes per start | never stored | `password_repeat_window_sec` |

Each purpose is a **keyring**: the first key is active (encrypts, signs, digests), the others are *previous* (decrypt,
verify, look up) until they are retired. A key file holds one Base64 key per line, the active one first; older lines
may carry `since=<unix time>` and `note=<word>`; comments start with `#`. A file of 0.25.x (one line) is a keyring with
one key — nothing to convert. `tinysesam keys list --db <file>` shows every key with purpose, ID (`kid`) and state, and
for the vault how many stored values still need it — never key material.

- **Where it lives.** The vault key is NOT in the database. The gate key and the pepper, without an own source, are in
  the database, encrypted with the vault key: the database alone gives neither, the vault key alone (a leaked
  environment, a key backup) gives no gate key either. The default `<db>.key` beside the database gives both to whoever
  can read the directory — `config_check` says so when the gate is on. For real separation: the vault key from the
  environment or a file in another place (Docker secret), and if the proxy's trust matters most, the gate key from its
  own source (`TINYSESAM_GATE_KEY`, `gate_key_file`).
- **Back up the keys separately from the database.** Without the vault key all TOTP setups are lost, the OIDC sessions
  must sign in again and the gate key and pepper kept in the database are gone (new ones are made only after their rows
  are removed: `DELETE FROM key_material`, then the start creates them; connected OAuth programs must reconnect).
  `tinysesam backup` reminds you of this.
- **Wrong or incomplete key** → the start aborts (`ConfigError`) instead of letting every TOTP sign-in fail silently:
  every key ID a stored value names must be in the vault keyring, and a value in a format before 0.26 stops the start
  ("Updating" below). SQLite overwrites deleted data (`secure_delete`).
- **`config_check` warns** when a key file is readable or writable by group or others (not for `/run/secrets/` and
  `/run/credentials/`, where Docker and systemd put them), when a configured key file lies in the database's directory,
  and when the gate is on while the vault key sits beside the database and the gate key in it. A gate key or pepper
  derived from the vault key by 0.25.x (`note: derived-v1`) stops the start ("Updating" below).

### The vault format (T-54)

`v2:<kid>:<Base64url(nonce ‖ ciphertext ‖ tag)>`. The associated data binds a value to its place: the key ID, the
table and column, and what identifies the row for its whole life — the account for a TOTP secret, client and subject
for a refresh token, client and account for an ID token (the session handle rotates), the token row for an OAuth
successor, purpose and key ID for a key. A value copied into another account's row or into another column, or with an
edited key ID, does not decrypt.

The service reads `v2:` only. Values of 0.25.x (`v1:`, no binding) and plain text were rewritten by the releases up to
0.30.0; this version stops with *"… stored secret(s) are still in a format before 0.26 …"* if it finds one ("Updating"
below: re-encrypt with 0.30.0). A start that finds anything but `v2:` in `key_material` stops too (*"key_material holds … value(s) that
are not vault ciphertext"*): TinySesam has only ever written that table encrypted, so the database was written by
someone without the vault key, or is damaged — restore it from a backup; the rows are never used.

### Rotation — nothing is lost, nobody is signed out

Run the commands as the service's user with the same environment and options as the service (`--secrets-key-file`,
`--gate-key-file`, `--oauth-pepper-file`, `--approval-key-file`, `--identity-key-file`). They write the keyring file atomically and keep its owner and mode; a key
from an environment variable is changed there (the command says how). Every rotation and retirement is in the audit
log (`key_rotated`, `key_retired`).

- **Vault:** `tinysesam keys rotate --purpose vault` → restart the service (all workers) → `tinysesam keys reencrypt`
  (re-encrypts every stored value with the active key, prints its progress per column, compares and swaps per row so a
  value the service changed meanwhile is not overwritten; a running service that meets a value of a key it has not
  loaded re-reads its key file) → `tinysesam keys retire --purpose vault`, which refuses while any stored value still
  names the old key. Then back up the key file again. From the environment: the new key into
  `TINYSESAM_SECRETS_KEY`, the old one into `TINYSESAM_SECRETS_KEY_PREVIOUS`, restart, `reencrypt`, then drop it.
- **Gate:** `tinysesam keys rotate --purpose gate` → restart. Nothing to do at the proxy: the template's `jwk_url`
  fetches `/auth/gate/jwks.json` (the active and the previous key). The first token of the new key names a `kid` Caddy
  does not know yet: it takes the fallback path once (nobody is signed out) and makes Caddy fetch the set again; from
  then on such tokens pass Caddy alone, and tokens of the old key keep passing until they expire. After the overlap:
  `tinysesam keys retire --purpose gate` (refuses earlier; `--force` cuts tokens that may still live — they take the
  fallback path once). A proxy with a fixed key instead (`sign_key`, the value of `tinysesam gate-key`) needs the
  printed value; until it has it, tokens of the new key take the fallback path.
- **OAuth pepper:** `tinysesam keys rotate --purpose oauth-pepper` → restart. Codes and tokens are looked up with the
  active pepper and then with the previous ones, so every connected program stays connected; its next refresh issues
  tokens under the new pepper. `tinysesam keys retire --purpose oauth-pepper` refuses while a code or token from before
  the rotation is still valid (`--force`: those programs must connect again). The same pepper keys the digests of the
  **app passwords** (T-66, with a label of its own): an app password is found with the previous pepper and moves to
  the active one on its next use; `retire` also refuses while an app password not used since the rotation still
  needs the old one (`--force`: it stops working and must be created anew). **Session handles** (T-71) keep the pepper
  they were made with until the session ends (a new session takes the active one); `retire` refuses while a session
  or an app-host link from before the rotation still runs (`--force`: those people sign in again). **Recovery codes**
  keep the pepper they were made with until they are used or replaced; `retire` refuses while one from before the
  rotation is unused (`--force`: those codes stop working, the people generate new ones on their account page).
  **Trusted browsers** (T-209) keep the pepper they were made with until they expire; they are no refusal — after the
  retirement those people type their authenticator code once more and may trust the browser again. `keys list` shows
  on each previous pepper how many live trusted browsers it still carries (`trusted browsers: N`), and `retire` warns
  with their number (T-214).
- **Approval:** `tinysesam keys rotate --purpose approval` → restart. Applications that check confirmations fetch
  `/auth/approvals/jwks.json` (active key + previous keys for `keys.APPROVAL_OVERLAP_SEC`, 10 minutes) and follow by
  themselves: a confirmation with an unknown `kid` makes them fetch once more. An application configured with a fixed
  key needs the new one. After the overlap: `tinysesam keys retire --purpose approval` (refuses earlier; `--force`: a
  confirmation picked up but not yet checked fails, the person confirms again).
- **Identity:** `tinysesam keys rotate --purpose identity` → restart (with tenants on `main`: one identity key per
  instance, like the gate key). Applications in signed header mode fetch
  `/auth/identity/jwks.json` (active key + previous keys for `keys.IDENTITY_OVERLAP_SEC`, 10 minutes) and follow by
  themselves; one configured with a fixed key needs the new one. After the overlap: `tinysesam keys retire --purpose
  identity` (refuses earlier; `--force`: requests in flight with a token of the old key are refused once).

## Gate token in front of third-party applications (ADR-9)

With `gate_token_enabled=True` (gateway: `TINYSESAM_GATE=1`) the proxy checks a short-lived
cookie itself and asks `/auth/forward` only when it is missing or expires. Template:
`deploy/forward-auth/Caddyfile.gate`.

- **Caddy needs the plugin caddy-jwt.** The official image does not have it; every release publishes
  `ghcr.io/ollornog/tinysesam-caddy-gate:<version>` with it (built from `deploy/forward-auth/caddy-gate/`, Caddy and
  plugin pinned in its go.mod, Dependabot bumps both). A Caddy without the plugin does not start at all with the
  template (`unrecognized directive: jwtauth`).
- **Public keys for the proxy:** the template fetches them, `jwk_url http://{$TS_AUTH_UPSTREAM}/auth/gate/jwks.json`
  (the active key and the previous ones within their overlap; `tinysesam gate-key --jwks` prints the same set). The
  token's `kid` picks the key, and the key's `alg: EdDSA` decides the algorithm. **caddy-jwt 1.5.0 or later**: with
  1.4.0 one failed first fetch (TinySesam not up yet, a 404) made every later request with a gate token hang — the
  plugin waited for the set without a deadline while holding a lock (ggicci/caddy-jwt#117). 1.5.0 gives a fetch five
  seconds, lets that request take the fallback path and fetches again with the next token (measured in
  `tests/test_gate_caddy.py`: the key set answers 404 first, then TinySesam comes up). 0.26.2 to 0.30.0 used a fixed
  `sign_key` (`TS_GATE_PUBKEY`) because of that hang; it still works (`tinysesam gate-key --db <file>`, anew after
  every gate rotation), but a proxy that has it needs no change to keep working. A token with a `kid` the set does not
  have (a forgery, or a key Caddy has not fetched yet) makes Caddy fetch the set again in the background — at most one
  extra request to TinySesam per such token, besides the fallback path it takes anyway.
- **Type:** every token carries `typ: tinysesam-gate+jwt` (RFC 8725 §3.11, T-53). caddy-jwt does not check `typ`
  (measured with 1.4.0: `JWT` and `at+jwt` pass alike); at the proxy the separation rests on the key, which signs
  nothing but gate tokens, and on `aud`, which is a bare host (`app.example.com|roles=…`) where an RFC 8707 audience is
  a URL. `gate.check` (TinySesam's reference check) refuses any other type.
- **Issuer:** `base_url` without a trailing slash (`TS_GATE_ISSUER`); without `base_url`
  `tinysesam`.
- **Audience:** the application's host, with required roles including their specification:
  `app.example.com|roles=admin,editors` (roles sorted, several `X-TinySesam-Roles` entries joined
  with `;`). If `audience_whitelist` contains a different string, every request falls back to the
  fallback path — safe, just as slow as without the gate. One role specification per host is the simple case;
  several paths with different roles on the same host overwrite each other's cookie.
- **When a token is issued:** only for a full session (no API key), only for hosts from
  `trusted_redirect_hosts`, `oidc_clients` or `base_url`, only after the check has passed
  (approval of the application, roles).
- **Revocation:** signing out, blocking, an approval withdrawn at the provider take effect at the proxy only when
  the token expires (`gate_token_ttl_sec`, default 300, allowed 30–3600). If you must block immediately:
  in the Caddyfile temporarily set `audience_whitelist` to a value that no token carries, and
  reload Caddy — then every request goes through `/auth/forward`, where the revocation is already
  effective. Restore after the lifetime has expired. **Do not** change the base key: the
  TOTP secrets hang on it, TinySesam does not start with a different one (above).
- **Caddy log:** An expired or foreign token is written by caddy-jwt as `invalid token` at level
  `error` — that is the fallback path, not an outage. `Authorization` is no token source
  (`disable_authorization_fallback`, caddy-jwt 1.5.0): an API or MCP call with a key or an access token leaves no line
  of caddy-jwt, and no line carries token text (`token_string` is gone in 1.5.0).

- **Token mode (T-84):** an application whose gate client checks the token itself (spec §4) gets it in the request
  header `X-TinySesam-Gate-Token`. `/auth/forward` answers it next to `X-TinySesam-Gate-Cookie` (the same token, bare)
  whenever it issues one; the proxy passes it on only for a host where the template's lines marked `token mode` are
  switched on — Caddy: three lines in `Caddyfile.gate` (fast path: the verified cookie; way back: the fresh token),
  two in the plain `Caddyfile`; nginx: `$ts_gate_token` instead of `""` (`nginx-path.conf`: in the FastCGI params of
  the protected part); Traefik: a copy of `tinysesam-strip-credentials` without its `X-TinySesam-Gate-Token` line.
  Every template removes the client's header of that name. nginx and Traefik ask `/auth/forward` on every request,
  so with `gate_token_enabled` TinySesam signs a token for every request of a session there (an Ed25519 signature,
  well below a millisecond). The application's client reads the header (Go `TokenHeader`, Rust/JS/PHP `tokenHeader`,
  Python `token_header`) with the audience the proxy would name (`host` or `host|roles=…`); requests with an API key,
  an OAuth token or an app password carry no gate token.

### `Remote-Kind` and gate clients after spec v2: the upgrade

`Remote-Kind: user|service` (what the account is; claim `ts_kind` in the gate token) is new and always sent.
Applications on a gate client after spec version 2 refuse a request without it — so the order matters:

1. **TinySesam and the proxy** — the templates of this release (or your own rules: strip `Remote-Kind` on every path,
   share paths included; set it only from TinySesam's answer, or in `Caddyfile.gate`'s fast path from
   `{http.auth.user.ts_kind}` with `ts_kind` in `meta_claims`; nginx/FastCGI `fastcgi_param HTTP_REMOTE_KIND`, Traefik
   `"Remote-Kind"` in `authResponseHeaders` of every middleware). Check with `deploy/forward-auth/acceptance.sh`.
2. **Wait `gate_token_ttl_sec`** (default 300 s). A gate token issued before the update has no `ts_kind`, and caddy-jwt
   still accepts it on the fast path: the application then gets `Remote-Kind` with an empty value (measured with Caddy
   2.11.9 and caddy-jwt 1.4.0, again with 1.5.0, in `tests/test_gate_caddy.py`; never placeholder text), and a spec v2 client refuses the
   request (401) until the token expires. The proxy does **not** fall back to `/auth/forward` for it.
3. **The applications** on clients after spec v2.

An application switched too early: its users get 401 until their gate token expires, or they sign out at the
application once (`/.tinysesam/logout`, which deletes the gate cookie) and sign in again. Clients after spec v1 keep
working throughout: they ignore the new header and claim. `forward_headers` sends `kind` even when your own mapping
leaves it out; rename it with `{"kind": "X-Account-Kind"}` and carry the new name through the proxy and the clients'
header names. No schema change, nothing to roll back in the database.

### `Remote-Permissions` (T-101): the same order

`Remote-Permissions` (the account's permissions for the application of the host, `apps[id].hosts`; claim `ts_perms`)
is in the default header set. It is empty — and the templates then set nothing — for a host of no application, so a
client must never read its absence as anything but "no permissions". The order is the one above: first the proxy
(strip `Remote-Permissions` on every path, set it only from TinySesam's answer or from `{http.auth.user.ts_perms}` with
`ts_perms` in `meta_claims`; nginx/FastCGI `HTTP_REMOTE_PERMISSIONS`, Traefik `"Remote-Permissions"`), then wait
`gate_token_ttl_sec` (an older token has no `ts_perms`: the fast path sends the header empty), then the applications
that read it. An application behind an older template must not read the header: the client could send its own. A set
above `PERMISSIONS_VALUE_MAX` (2048 bytes) is refused with 403 and a security-log line, never cut.

### Top bar: account menu links and the logo's tooltip (gateway)

`TINYSESAM_TOPBAR_MENU_LINKS` takes the links of the account menu in the JSON form of `TINYSESAM_TOPBAR_LINKS`
(`[["My collections", "/collections"], ["Moderation", "/mod", {"role": "moderators"}]]`); broken JSON ends the start.
`TINYSESAM_BRAND_ICON_TITLE` sets the tooltip of the logo image (`brand_icon_title`, at most 200 characters, no control
characters). `/auth/topbar.json` and `/.tinysesam/topbar.json` answer the menu links as `menu_links` (always present).

## Managing federated identities

A foreign identity is **bound** to a local account — via an identifier that belongs to the foreign
side and does not change:

| Source | Bound via | Table |
|---|---|---|
| OIDC | `iss` + `sub` | `oidc_identity` |
| LDAP | `objectGUID` / `entryUUID` (`_stable_identifier`) | `federated_identity` (`source="ldap"`) |
| SAML | `NameID` | `federated_identity` (`source="saml"`) |

- **First sign-in**: If there is no binding yet, the account is looked up by name or created with
  `*_auto_create` and then bound. An existing, still unbound account binds the
  sign-in via its **name** only within a deadline (G1, since 2026-09-26):
  `federation_name_binding_days` (default 30) days from the first start with the source switched on —
  for existing data therefore from the update — or from the creation of the account, whichever is later (a
  pre-creation in the panel has its own deadline). After that it is rejected: a dormant account
  (someone has left) would otherwise fall, with roles and admin right, to the next person who gets the same
  name in the directory. The rejection writes `<source>_name_binding_closed` to the audit log
  and a line to the security log with identifier and remedy. `0` = only explicitly,
  `-1` = unlimited as up to 0.20.x (the configuration check warns). The same applies to the replacement
  of an origin placeholder and — for a source without a stable identifier — to the first
  assignment of an existing account. **Never by the name, whatever the deadline** (B-32): an account with its own
  local password or passkey (`reason=local_sign_in`) or with the administrator, owner or service right
  (`reason=privileged_account`) — its name says who it is here, not who has that name at the identity provider or in
  the directory. A pre-created account without own credentials keeps binding; the source's own origin placeholder is
  replaced as before. Switching local accounts over to LDAP or SAML: open each with
  `auth.federation_unbind(source, user_id)` (the rejection's log line names the call); `federation_bind_existing`
  reports accounts with a local password only, as before.
- **Linking local and OIDC, pre-created OIDC accounts** (T-99, ADR-18) — never by an address alone:
  - *By the person:* the account page offers "Link with <provider>" (a form, `POST /auth/oidc/link` with the CSRF
    token). It needs a fresh confirmation here (`_require_fresh`) and an active sign-in at the provider
    (`prompt=login`, `max_age=0`; the ID token's `auth_time` must lie after the request); the callback binds only in
    the session that started it, only an identity that belongs to nobody else, and only one per account at the
    provider. Refusals: audit `oidc_link_refused` with `reason=session|stale|identity_taken|already_linked`; success:
    `oidc_linked by=holder`. *By an administrator:* hand the person a sign-in link (panel or `issue_login_link`);
    signed in by it, the session is fresh and the person links as above.
  - *SAML and LDAP, by the person* (T-99): the same rules. SAML: "Link with <provider>" (`POST /auth/saml/link`) sends
    an AuthnRequest with `ForceAuthn`; the ACS binds the assertion's stable identifier (`NameID`, or `saml_attr_id`)
    only in the starting session, after an `AuthnInstant` from after the request, through `saml_allowed_groups` — a
    link flow never signs anyone in and never creates an account. LDAP: "Link directory account"
    (`POST /auth/ldap/link`, name and password of the directory entry) binds the entry's stable identifier
    (`ldap_attr_id`; without one nothing is bound) after a bind with that password — booked like a sign-in under the
    typed name (throttle, lock, `failed login` for fail2ban; an outage is a 503 and no attempt), refused when the
    typed name is another local account's. Audit `saml_linked`/`ldap_linked by=holder`, refusals
    `saml_link_refused`/`ldap_link_refused` with `reason=session|stale|group|identity_taken|already_linked|
    identifier|credentials|identifier_of_other_account`.
  - *Unlinking, by the person* (T-99): the account page lists the linked providers with "Unlink"
    (`POST /auth/identities/unlink`, `source=oidc|saml|ldap`, CSRF, a fresh confirmation) — never the last way in: a
    password, a passkey, a PIN as first factor, or an identity at another switched-on provider must remain (409, audit
    `<source>_unlink_refused reason=last_way_in`; the page shows the reason instead of the button). Success:
    `<source>_unlinked by=holder`. Unlinking OIDC drops, in the same transaction, the re-check rows of every session
    of the account (B-18): the sessions stay and run on through the way in that is left, the provider is no longer
    asked about the released identity (audit `oidc_unlinked by=holder rechecks_dropped=<n>`, an INFO line in the
    security log when rows went). A released SAML or LDAP identity is never bound back by the name at a later sign-in
    (`unlinked_by_holder` in `NAME_BINDING_REFUSALS`) until the person links again or the operator opens it with
    `auth.federation_unbind(source, user_id)`.
  - *By the operator, by `sub`:* `tinysesam oidc-link --db <file> <user> --issuer <issuer> --sub <sub>` pre-registers
    the identity; its first sign-in lands in that account (audit `oidc_linked by=cli`).
  - *By the verified address, opt-in:* `oidc_bind_precreated = true` binds a first sign-in whose provider sends
    `email_verified` explicitly true to the account with that address — only when the operator created it and nobody
    ever used it (never signed in, no password, passkey, PIN or TOTP, no other identity, not self-registered, not an
    administrator, owner, service or application account). Audit `oidc_bound_precreated`. Any other account with that
    address keeps the old rule (no binding; a new account or 409 when the address is taken).
- **A self-chosen name never binds via the name** (G2-N): accounts from registration
  (also with an invitation) and accounts that were renamed on the account page
  (`users.name_self_chosen`) are bound by no sign-in via LDAP/SAML — otherwise a
  local account names itself after someone from the directory and, at that person's sign-in, inherits identifier and
  groups. An account created by the operator does not carry the flag; panel and `tinysesam rename`
  rename as operator (the flag is dropped), whoever renames from the embedding service passes
  `auth.change_username(uid, new_username, by_operator=True)`. For existing
  data the first start fills in the flag once from the audit log (`signup`,
  `username_changed` under today's name, from creation on) — what the retention has already
  deleted remains undetected.
- **A name from another source likewise never binds** (attack round 2026-09-26): An account
  that OIDC, SAML or LDAP created carries the name the person has there — with an IdP
  with self-registration a self-chosen one (`preferred_username`, NameID, `uid`). The creation
  remembers the source (`users.name_source`), and another source never binds the account via the
  name (`name_from_other_source`, in the audit `reason=name_from_other_source`); otherwise someone picks
  `boss` at the IdP and, at the
  LDAP sign-in of the real boss, gets their identifier and groups. The same source keeps replacing its
  placeholder (switching on `ldap_attr_id` later, see below). Renaming resets the origin.
  Existing data: the first start fills it in once where it is documented — OIDC accounts (the
  callback creates every linked account itself) and bindings from the second of creation; accounts
  from before the identifiers (up to 0.19) stay without and hang on the deadline. **Several sources from the
  same directory** (Keycloak in front of LDAP, plus the direct LDAP login): the second source does not bind
  an account of the first via the name; individual accounts are opened with
  `auth.federation_unbind(source, user_id)`. Whoever creates their own accounts from a further identity
  provider passes `create_user(…, self_chosen_name=True)`.
- **Binding existing accounts** (F-11, G1): without waiting for the sign-in — dormant accounts
  never sign in. While the deadline runs, the start message names the number of accounts without
  identifier per source. Once after the update, from the embedding service:

  ```python
  report = auth.federation_bind_existing("ldap")          # dry run: writes nothing
  for part in ("bound", "conflict", "ambiguous", "not_in_directory", "no_identifier",
               "refused", "local_password"):
      print(part, [(e["username"], e.get("local"), e.get("directory"), e.get("reason"))
                   for e in report[part]])
  auth.federation_bind_existing("ldap", apply=True)       # only after reading
  ```

  LDAP searches, for each account without identifier, in the directory (service account or anonymous; with
  `ldap_user_dn_template` a BASE search on the DN — the directory must allow reading) and
  requires exactly one entry; an outage aborts before the first write. SAML has no
  search path: `mapping={"accountname": "nameid", …}` (e.g. from an export of the IdP) — the same works
  for individual LDAP accounts. Accounts with a local password are only reported (`local_password`),
  self-chosen names and names from another source are rejected (`refused`, `reason`). **Before
  `apply=True` read the report:** if a name had already been reused before the run, this path too
  binds the wrong person; `local` and `directory` therefore appear side by side. Up to 0.21.x
  the parts and fields were German (`gebunden`, `abgewiesen`, `lokal`, `verzeichnis`, `grund` …;
  table in the CHANGELOG for 0.22.0). Every binding is in the audit log (`<source>_identifier_bound
  detail=migration`), the run as a summary line in the security log. A CLI command is deliberately missing:
  LDAP and SAML run only embedded.
- **An account carries exactly one identifier per source.** If a new identifier appears in the directory under the same
  name (account deleted and recreated), the local account is **not** taken over.
- **Move in the directory** (the old identifier is really dead) and **opening explicitly** (deadline
  missed, self-chosen name, name from another source, pre-creation with `0`): `auth.federation_unbind(source,
  user_id)` dissolves the binding for LDAP/SAML and opens binding via the name for the next
  sign-in — for `max(federation_name_binding_days, 1)` days or until it is in place. The operation
  is in the audit log (`<source>_identifier_unbound`). For OIDC there is no call of its own — there
  the identifier `sub` of the provider is stable by definition.
- **Switching on `ldap_attr_id` later** (source has so far run without identifier): The accounts then carry only
  the origin placeholder and bind via the name only within the deadline — after it run
  `federation_bind_existing("ldap")` first.
- **Approvals per application** (several OIDC clients): `auth.store.drop_oidc_grants_for_user(user_id,
  client=None)` withdraws them immediately without ending the session — the way when the provider
  has excluded someone from an application. There is no public method for it yet;
  `auth.store` is internals (without commitment).
- **Groups from the provider** (`apply_idp_groups`) are taken over at every sign-in and
  withdrawn when they disappear at the provider — mapped roles always, since H-5 also the
  admin flag, **provided the provider granted it** (`users.is_admin=2`). An admin from panel,
  CLI, `admin_identifiers` or `/auth/claim-admin` stays, an owner anyway. If it was the last
  admin, the allowlist stays closed afterwards (G6, below).
- **Groups come only if the provider sends them** ([T-16](../backlog/T-16-group-scope-warning.md)).
  PocketID (also Authentik, Keycloak without its own mapper) sends the claim `groups` only with the
  scope `groups`; the default `oidc_scopes="openid profile email"` does not request it. Then
  `oidc_allowed_groups` rejects everyone (audit `oidc_group_denied`), and `oidc_group_role_map`
  assigns no role. The start warns as soon as a group rule runs via the claim `groups` and
  the scope is missing — per client, also for `oidc_clients` with their own `scopes`. Remedy:
  `oidc_scopes="openid profile email groups"` (gateway: `TINYSESAM_OIDC_SCOPES`). TinySesam
  requests nothing on its own: if a provider delivers the claim through a mapper without a scope, the
  warning is moot, and Entra ID even rejects a scope `groups` (AADSTS650053; there
  groups come via "optional claims", the check stays silent for this issuer). **SAML and LDAP**
  have no counterpart in the configuration: whether the IdP releases the attribute `saml_attr_groups`
  or the directory delivers `ldap_group_attr` (`memberOf`; with OpenLDAP only with the memberof overlay)
  is decided on the other side. The symptom is the same — `saml_denied reason=group`
  or `ldap_group_denied` in the audit log for everyone.
- **Revocation follows the provider (4a).** An OIDC session carries its refresh token (encrypted);
  every `oidc_session_refresh_minutes` (default 15) the next request triggers the exchange — one row
  per client, in the background (the request does not wait for the provider; the result applies
  from the request after), and of many parallel requests exactly one exchanges. Disabled accounts
  are not asked about. If the provider refuses, the session ends (`oidc_revoked`), and the
  account's API keys **rest** (below); fresh groups are re-evaluated (a group
  claim that is missing entirely changes nothing). Not reachable → session stays, new attempt after one
  minute. **Prerequisite:** The provider issues refresh tokens. If it issues none, it stays at the earlier state: the
  session runs until `session_ttl_hours`. **`offline_access`** (`oidc_offline_access`, default on, B-39): TinySesam adds
  the scope to every client's authorization request where the provider lists it in `scopes_supported`. Without it
  Pocket ID and Keycloak bind the refresh token to their own browser session: when that ends (Pocket ID's "session
  duration", fixed from the sign-in), the provider revokes the grant, the next exchange is answered with
  `invalid_grant`, and the session ends with `oidc_revoked reason=invalid_grant` in the audit log — an hour after the
  sign-in with a one-hour provider session, whatever `session_ttl_hours` says. With the scope the grant lives as long
  as the provider's refresh token (Pocket ID: 30 days per client, renewed with every exchange, so a session in use
  does not run out). Revocation is unchanged: a blocked or deleted account, a withdrawn group and "sign out
  everywhere" at the provider end offline grants too. What no longer ends the TinySesam session is the provider's own
  session running out or being signed out on one device. A provider with a consent screen asks once per client for
  the new scope; Keycloak needs the role `offline_access` for the account (default). **Upper limit without a yes:** If the provider has not confirmed a session
  for `oidc_session_max_unverified_hours` (default 25) — permanent client error,
  provider gone —, it ends (`oidc_unconfirmed` in the audit log). That is not a no from the
  provider: the API keys do not rest because of it. Price: if the provider is away for longer than the limit,
  all OIDC sessions are signed out afterwards. `0` = no limit. **A pause is no failed re-check** (B-37): the
  re-check runs only on a request, so whoever made none for longer than the limit was never asked. Their next request
  asks the provider first and waits for the answer (the one exception to "the request does not wait"; a parallel
  request waits for the same exchange): a yes lets it in and the session goes on, a no or no answer ends it. Up to
  0.38.x that request was signed out before the provider was asked, so an OIDC session never outlived a day without
  a visit, whatever `session_ttl_hours` said. How long the provider accepts its refresh token stays the outer bound
  (PocketID: 30 days per client, renewed with every exchange).
- **Provider session shorter than `oidc_revalidate_minutes`** (T-31). Symptom: with several clients, people see the
  provider's login form once per release period although their TinySesam session is alive (the re-check of an
  application takes a trip through the provider, and its session is gone). TinySesam cannot detect this up front:
  OIDC publishes no session lifetime (the ID token's `exp` is the token's, not the session's), so neither the
  configuration check nor the start warns. What to set, in this order: (1) refresh tokens — a successful refresh
  exchange renews the client's release, so the trip does not happen (`offline_access`, which TinySesam asks for where
  the provider lists it, above; with `allowed_groups` the refresh answer must carry the groups claim); (2) the
  provider's session lifetime at least `session_ttl_hours` (PocketID: "session duration", 60 minutes in older
  installations, fixed from the sign-in and not renewed by use; every first visit of an application and every trip
  still goes through it) — price: longer for every client of
  the provider, including applications without the gate, and a stolen provider cookie lives longer; revocation is
  unaffected, the provider still decides on every trip and refresh; (3) otherwise accept the form once per period.
  `oidc_revalidate_minutes=0` is no remedy: a withdrawn group then counts only when the session ends.
- **API keys follow the provider (finding 8).** For accounts with an OIDC binding a key is valid only as long as
  the provider backs the account: if it says no at 4a (also: removed from the allowed group),
  the keys rest immediately (`api_keys_dormant` in the audit log, rejection `idp_no`). And without confirmation
  within `oidc_apikey_confirm_days` (default 30; login via the provider or refresh exchange with
  yes) they rest as well (`idp_unconfirmed`) — so someone who now works only by script
  and has no session that 4a could re-check is caught too. **Nothing is deleted**: an
  `invalid_grant` does not distinguish between "blocked" and "expired" (RFC 6749 5.2) — the
  next sign-in via the provider wakes the keys. Pure automation belongs on a service account
  (no OIDC binding, not affected). Existing data: the deadline starts with the update. `0` switches off only
  the deadline, the no still counts. With Keycloak note: if the SSO session expires there through
  idling, the refresh likewise answers `invalid_grant` — then the
  TinySesam session ends too, and the keys rest until the next login. **A client error is not a
  no**: `invalid_client` (after a secret rotation), `unauthorized_client`,
  `unsupported_grant_type`, every 401 and every 5xx count like an unreachable provider and
  appear as a warning in the security log; every other 4xx is a no. If an application is taken out of
  `oidc_clients` or recreated at the provider (different `client_id`), 4a discards its
  rows — the sessions then run until their expiry, without re-check.
- **Series lockout (B2-6) and LDAP renaming:** Counting happens under the typed name.
  If an account is meanwhile named differently in the directory than locally (bound via the stable identifier),
  every successful sign-in records the directory name on the binding
  (`federated_identity.directory_name_folded`, only the most recent), and all fallback paths clear it too: the full
  sign-in, the password reset in the panel, `tinysesam passwd` and `tinysesam unlock` (G5, since
  2026-09-26; until then they cleared only the local name and the address, and
  `unlock <directory name>` aborted with "no account"). `tinysesam unlock` takes the identifier as
  typed — name, address or directory name. If it finds no account (existing data: the name is not yet
  recorded, and the sign-in that would record it is blocked), it still clears the
  counters under this identifier and says so; return 1 only if nothing stood there. If the
  directory name locally belongs to ANOTHER account (as name or address), that account's series stays.
  Since 2026-09-27 (audit round lockouts/counters): **An identifier never checks the secrets of two
  accounts.** If the typed identifier locally belongs to one account and the LDAP entry leads to another,
  the sign-in is rejected (failed attempt, `ldap_identifier_rejected reason=identifier_of_two_accounts
  local=<id> directory=<id|new>`); the remedy is to rename the local account (panel, `tinysesam
  rename`) or the name in the directory. The name on an account's binding is taken for all others
  (registration, renaming, admin API, CLI, database), and whoever renames an LDAP account
  whose name was the directory name leaves it standing as the directory name — the panel reset
  keeps clearing the series under it. Only the account that last signed in this way carries the name;
  if two carry it (existing data), it counts for neither, and `unlock` clears under it without naming an
  account.
- **`admin_identifiers` after an IdP withdrawal (H-5, G6):** If the provider withdraws the instance's
  **last** admin, the allowlist promotes nobody afterwards — neither this person nor any
  other account from the list (setting `allowlist_after_idp_revocation`, audit `admin_bootstrap_denied
  after_idp_withdrawal`). Until 2026-09-26 it promoted the person back in the same login, as admin "by
  hand" and first owner — a right that no provider withdraws any more and that can be neither deleted nor
  disabled. The emergency routes lead back into the panel: the one-time token that TinySesam issues at the moment of
  the withdrawal (on a console to stderr, otherwise in `<db_path>.claim` or
  `admin_claim_token_file`, valid `admin_claim_ttl_min`, after that renewed at the next start; see
  [First-admin one-time token](#first-admin-one-time-token)),
  and `tinysesam owner --db <file> <user>`. If the provider accidentally no longer delivers the
  admin group (mapping, scope), all admins from the provider lose the right
  at once — **therefore keep at least one owner by hand.**
- **Addresses without proof** (OIDC without `email_verified=true`) are not used: no account name,
  no address in the account, no `Remote-Email` (H-3). If the provider delivers the proof later, it is
  filled in if it is free. For a provider that never sends the claim but verifies every address:
  `oidc_email_verified_default=True`.
- **SAML and LDAP deliver no proof** — the operator says per source whether to trust its addresses
  (PO decisions 2026-09-24 and 2026-09-25):

  | Switch | Default | trusted | not trusted |
  |---|---|---|---|
  | `ldap_email_trusted` | **off** | Address counts as proven: into the account, as `Remote-Email`, carries rights up to first admin via `admin_identifiers` | Address not used directly (as H-3); confirmation by link (below) |
  | `saml_email_trusted` | **off** | as above | as above; in addition an account name with `@` (NameID emailAddress, UPN) gives way to a substitute name `saml-<hash>` |

  Three ways to trust, from the weakest to the strongest demand on the source:

  1. **Confirmation by link — the normal way**, as soon as mail is set up
     (`federation_email_confirm`, default on; needs mailer and `base_url`). After the sign-in
     a link goes to the address from the source; only the click makes it the account's address,
     with proof. The same path as the address change of self-service. Only for accounts without a
     proven address, none while an address-change link of the account is open — to whatever address
     (since 2026-09-27; before only to the same one: as long as the first link sat in the outbox,
     a second worker sent one to a `mail` that had meanwhile changed, and whether it arrived revealed whether
     the first address was taken) —, and at most one **delivered** link per
     account and day (if a link lives longer, `email_change_ttl_min`, for that long) — across all workers,
     counted on the audit row `federation_email_confirm`, which comes into being only after sending
     (G12a). A throttled address or a failed send is retried after
     `mail_per_address_window_sec`. If the address already belongs to another account
     (or is in `admin_identifiers`), no link goes out; the rejection
     (`email_change_taken` or `_reserved`, detail `account=<id> source=…`) counts like a send,
     likewise across all workers — otherwise its count on the account page would reveal whether a foreign
     address is taken (attack round 2026-09-26). Remaining: if sending to a free
     address fails, the next sign-in tries again after the window. The same applies if the
     outbox is full: the link expires immediately, instead of holding up the next one as an open one until its
     expiry (likewise for the address change of self-service).
  2. **Proof attribute** for IdPs that carry one: `ldap_attr_email_verified` or
     `saml_attr_email_verified` names an attribute whose true value (`true`, `1`, `yes`) proves
     the address of THIS login — e.g. a Keycloak mapper on `emailVerified`. Viable only
     if users cannot set the attribute themselves. It proves the **address, not the
     name**: with SAML an account name with `@` (NameID emailAddress) stays only if it is exactly the
     proven address — otherwise substitute name `saml-…` and no assignment via the name, as with
     OIDC with `email_verified`.
  3. **Blanket switch** for maintained sources: `ldap_email_trusted=True` for a directory
     in which nobody changes their `mail` attribute themselves; `saml_email_trusted=True` for a
     company IdP without self-registration. Whoever sets it where users maintain their address themselves
     reopens F-14: someone enters the address from `admin_identifiers` and is first admin at the
     first login.

  A trusted login that proves the same address already on the account only upgrades it; an account
  without an address gets it if it is free. A new value in the source does not change the address
  of an existing account — the holder does that themselves via the account page.
  With a source that is not trusted, an unproven name is **never assigned via the name** to an existing
  account — only via the stable identifier, otherwise rejected. Unproven: with SAML a name
  with `@` (NameID emailAddress) or one from the address attribute itself (`saml_attr_username` =
  `saml_attr_email`); with LDAP an input that equals the `mail` value of the entry found
  (a filter like `(|(uid={username})(mail={username}))`, also with `mail=boss` without `@`). A UPN
  as bind identifier remains an account name. If such a filter hits the identifier of ANOTHER local
  account, the sign-in of the directory entry is rejected (since 2026-09-27,
  `reason=identifier_of_two_accounts`; from 2026-09-26 on it merely did not clear the holder's failed attempts,
  before that every sign-in of the third party reset her account window). New accounts with an
  unproven name are named `saml-…` or `ldap-…`. Whoever does not want these
  names and trusts the IdP sets the switch. An identifier with edge whitespace or
  control characters is rejected by TinySesam instead of trimmed (it would otherwise fall onto a foreign binding).
- **First admin**: A federated address makes an admin only with proof (`email_verified` for OIDC;
  for SAML/LDAP the switch above). The safe way is `/auth/claim-admin` (F-14).

### Measured (T-24, 2026-10-07)

`scripts/gate_measurement.py`: TinySesam as one process (like the gateway image), Caddy 2.11.7 with
caddy-jwt v1.4.0 and `Caddyfile.gate`, the application a static response; load with `hey`, 3000
requests per row, all on a desktop machine (6 cores):

| concurrent | Path | Throughput | Median | 95 % |
|---|---|---|---|---|
| 1 | `/auth/forward` per request | 2 450 /s | 0.40 ms | 0.60 ms |
| 1 | gate token | 7 500 /s | 0.10 ms | 0.20 ms |
| 20 | `/auth/forward` per request | 3 200 /s | 6.30 ms | 7.50 ms |
| 20 | gate token | 40 000 /s | 0.40 ms | 0.90 ms |

For single requests the gate saves about 0.3 ms. The difference arises under concurrency,
that is exactly when a browser loads a page's assets in parallel: a check per request
puts them in a queue at TinySesam (about 3 000 checks per second, median 6 ms), the token
is checked by Caddy itself (factor 12 to 13). If TinySesam sits on a different machine than the proxy, the network path
is added per check — it is missing here. A first attempt with a Python client measured its
thread management instead of the gate; hence `hey`.

### Acceptance per application

`deploy/forward-auth/acceptance.sh` checks a real deployment from outside: sign-in required, a
self-supplied `Remote-User` opens nothing, `/.tinysesam/*` reaches TinySesam, the share path
is open and its path tricks stay shut; with the session cookie of a test account additionally gate token,
tampered token, "sign out only here". With `ECHO=1` (an application that reflects the headers it receives, like the
quickstart's whoami) it also checks that a `Remote-Kind`, `Remote-Permissions` or `Remote-Tenant` the client forges
never reaches the application — on the share path and with a session (T-141, T-176). `tests/test_gate_caddy.py` runs the script against the
test setup, including counter-checks (a wrong expectation, a proxy that does not strip, must turn it red);
`tests/test_acceptance_script.py` runs it against a stand-in proxy that forgets to strip `Remote-Permissions` or
`Remote-Tenant`.

```bash
APP=https://app.example.com SHARE=/s/abc123 SESSION='__Host-tinysesam_session=…' deploy/forward-auth/acceptance.sh
```

## One central gateway for many applications (code exchange, T-26)

`gate_link_enabled=True`, `base_url` = address of the gateway, **no** `cookie_domain`, `gate_token_enabled=True`.
On every app host the proxy forwards `/.tinysesam/*` to the gateway (both templates do this) and serves
the gateway itself under its `base_url`.

- **Flow:** app without a connection → `/.tinysesam/start` (flow + binding cookie only for the app host) →
  `/auth/gate/authorize` at the gateway (session, otherwise sign-in; approval of the app at the provider; "signed out
  only here" → page with "Continue as …") → one-time code, 120 s → `/.tinysesam/callback` (code, host and
  binding must match) → connection cookie `__Host-tinysesam_link`, host-only, until the end of the session.
- **What the app sees:** none of this — the proxy removes all `tinysesam_*` cookies before it. A
  connection cookie that it picked up anyway would be valid only for its own host.
- **App with its own TinySesam behind it** (0.24.12): It sets `cookie_prefix` (e.g. `"myapp_"`), otherwise the
  proxy removes its cookies too — the OIDC return then fails for lack of the flow cookie, and one lands at the
  login again. The gateway itself stays with `tinysesam_`.
- **Revocation:** session ended (sign out everywhere, block, admin) → every connection ends with it; at the proxy
  as before only when the gate token expires.
- **Sign out everywhere without a connection** (the app was already signed out "only here"): The app host forwards to
  `/auth/gate/logout?host=…` at the gateway, where the session ends. From a foreign site, the confirmation
  prompt on the app host comes first (logout CSRF).
- **Language:** `TINYSESAM_LANG=de` for German gateway pages (default `en`).
- **Schema 14:** table `gate_link`.

## Public paths of an application (share links, T-20)

Both Caddy templates have a block `@share` that lets paths through without sign-in — without
identity and without the TinySesam cookies. By default it is off (`^$`); it is switched on
with `TS_SHARE_PREFIX`, a regular expression over the beginning of the path:

```
TS_SHARE_PREFIX='^/(s|index\.php/s|apps/files_sharing/publicpreview)/'
```

- **Measure instead of guess.** A share page loads its own scripts and calls its own APIs. Open the
  page in the browser (without signing in), look in the developer tools at every request that goes with
  302 to the sign-in, and include only what belongs to the share page.
- **Never by file extension** (`\.js$`): Many applications serve dynamic content
  under `/admin/x.css`.
- **What the rule rejects** (measured with Caddy 2.11.7, `tests/test_gate_caddy.py`): `.` and
  `..` segments in the raw path (`/x/../s/a` — Caddy would otherwise compare the cleaned path, the
  application would get the raw one), also with a path parameter (`/s/..;/admin` is read by Tomcat and Spring as
  `/admin`), backslash, NUL and their encoded forms, wrong upper/lower case (`/S/`), `//s/`. A `..` in the
  query and in a file name (`a.b..c`) remains allowed, and so does a `;` or `%3B` in a file name
  (`/s/<token>/file_%3B%29.bin`; the rule rejected every `;` until B-3 was fixed — copied templates need the new line).
- **What stays open:** These paths are publicly reachable. A vulnerability of the application there is not protected
  by the gate — keep them as narrow as possible.

## Signing out at the application — checklist per application (T-22)

For each application behind the gate, in this order:

1. **Proxy:** `/.tinysesam/*` to TinySesam (contained in both Caddy templates), before the gate.
2. **Application:** its sign-out link or its redirect after signing out points to
   `https://<app>/.tinysesam/logout` (with `?scope=app` or `?scope=all`, otherwise `forward_logout` applies).
   If it signs out at the provider itself (RP logout), its Logout Callback URL points to
   `https://<app>/.tinysesam/after-logout`.
3. **Provider:** enter `https://<app>/.tinysesam/after-logout` as Logout
   Callback URL in the OIDC client of the **gateway** — for every application where "sign out everywhere" should be possible. Without
   the entry PocketID ends its session anyway, but afterwards shows its own page instead of
   redirecting back. With several clients (`oidc_clients`) the address belongs to the client through which the
   sign-in ran.
4. **Counter-check:** sign out; afterwards the application must lead to the sign-in, and with `all` a second
   application in the same browser at the latest after `gate_token_ttl_sec`. In mode `direct` "Signed out"
   is shown for `forward_logged_out_sec` seconds (default 10), then the provider's sign-in page follows — **with**
   a click on Sign in. If the provider instead silently signs in again, its logout has not taken effect
   (check the Logout Callback URL from point 3).

`app` and `direct` together: signing out "only here" holds because the application afterwards always shows the
login page (never the direct path to the provider) — with "Continue as …" for the way back.

## Switching tenants on

Tenants (ADR-20, T-170) let one instance serve many customers: each tenant is found by its host name and has a
database of its own. They are optional — without a `tenants` table nothing of it is loaded, no hoster database exists,
and an installation behaves as it always did.

**Switching on keeps an existing installation as it is.** The database at `db_path` becomes the reserved tenant `main`,
with the host of `base_url` as its primary host name. Nothing is copied and no row migrates: accounts, sessions,
passkeys (the RP ID stays, because the host stays), TOTP setups, API keys and open links keep working, under the same
vault key. The hoster database — tenants, host names, state, quotas, allowed sign-in methods; no account and no secret
of a tenant — comes into being at the first start with tenants. It carries a schema stamp of its own (2 since T-204,
the key generation of each tenant; 3 since T-239, the hoster's switch `own_providers` of each tenant, 0 for all): a
version with this change takes a hoster database of schema 1 or 2 to 3 at its start in one transaction; an older
version refuses a hoster database of a newer schema ("written by a newer version") and touches nothing — going back
means the hoster database of a backup taken before the update:

```toml
# the server's file (TINYSESAM_CONFIG) — the rest stays as it was; base_url is required
base_url = "https://auth.example.com"
db_path = "/data/tinysesam.db"          # becomes the tenant "main"

[tenants]
hoster_db = "/data/hoster.db"           # created on the first start
directory = "/data/tenants"             # <tenant>.db of every other tenant (default: tenants/ next to hoster_db)
open_max = 64                           # tenant databases kept open at once (designed for 1,000 tenants)
```

As a library, the configuration with `tenants` is built with `Tenants(config)` instead of `TinySesam(config)`;
`Tenants.app(factory)` is the ASGI application of all tenants — `factory(auth)` builds the application for one tenant's
`TinySesam` exactly as without tenants — and `Tenants.open(tenant_id)` lends a tenant's `auth` to a job or script
(`with tenants.open("main") as auth: …`); `Tenants.close()` closes them all. `TinySesam(config)` with `tenants` set
refuses to start.

**Which tenant a request belongs to.** The host name is read only from a peer in `trusted_proxies` and must match a
registered name exactly (case, port and a trailing dot aside). Anything else — an unknown host, a peer outside
`trusted_proxies` — gets `404` and opens no tenant file. The proxy passes the `Host` header on unchanged (Caddy and
Traefik do by default, nginx with `proxy_set_header Host $host`). Every other tenant's `base_url` is built from its
primary host name with the scheme, port and path of the configured `base_url`; its passkey RP ID is that host name.
`/healthz` of the server answers for any host and writes the hoster database.

**Isolation by construction (T-175).** What a tenant gets apart from every other, without a filter to forget:

- **Session cookies are host-only** on each tenant host: a sign-in sets no `Domain`. A `cookie_domain` with tenants
  stops the start — one cookie for a whole domain would travel between the hosts of different tenants.
- **Passkeys:** the RP ID is the tenant's primary host, on every one of its hosts. An alias under the primary host's
  domain (`sso.acme.example.com` for `acme.example.com`) is a passkey origin too. An alias of another domain
  (`login.acme-corp.example.org`) is a **related origin** (T-191, WebAuthn Level 3 "related origin requests", https
  only): the tenant's primary host serves `GET /.well-known/webauthn` with `{"origins": [the aliases of other
  domains]}`, and a browser that supports it (Chrome/Edge 128+, Safari 18+) lets the alias use the tenant's passkeys
  with the primary host as RP ID. Another browser refuses the ceremony there, and the alias signs in by the tenant's
  other methods; a browser takes at most five registrable domains from the document. A new primary host means
  passkeys registered on the old one no longer sign in (register them again).
- **Limits:** failed attempts and lockouts are counted in the tenant's own file. In memory, every key of a tenant
  (account IDs, names, addresses of its throttles) lives in a namespace of its own; only the **sign-in budget per
  address** (`rate_limit_max` per `rate_limit_window_sec`) is one for the whole instance — an address that sprays
  sign-ins across tenants meets the budget a single-tenant instance gives it, and it is refused on the next tenant at
  once. The instance's values are `main`'s (its panel); a tenant's administrator may set a lower `rate_limit_max` for
  the tenant, a higher one counts as the instance's, and the window is always the instance's (B-25).
- **OAuth (MCP clients):** one issuer per tenant — its base URL, in its metadata and tokens; a client registered in one
  tenant is in that tenant's database only and unknown in every other.
- **Redirect targets (T-192):** a tenant trusts its own host names only — the primary one and its aliases from the
  hoster database. `trusted_redirect_hosts` is `main`'s list: no other tenant follows a `next=`, an account-API target
  or a `welcome_url` to a host of `main`. An application host of a tenant is one of its host names
  (`Tenants.set_tenant_hosts`) — the same list its forward-auth decisions are routed by and its gate tokens are issued
  for. `forward_apps` and `oidc_clients` apply to a tenant only for its own hosts. An absolute `totp_path`,
  `reset_path` or top bar link on the host of `base_url` follows every tenant to its primary host (as `base_url` does);
  one on any other host stops the start with tenants, since no tenant but `main` could follow it. `main` keeps its
  configured lists and also trusts its aliases.

**Measured (T-178).** `tests/test_tenant_acceptance.py` tries every credential one tenant hands out — session, every
one-time link, API key, OAuth access and refresh token, authorization code and client, gate token, passkey, recovery
code, consent and service pairing code — on every route of another tenant, as a library (`Tenants.app`) and as the
server built from a TOML file; each is worth nothing there and works in its own tenant. A database of a single-tenant
installation keeps every credential and its schema stamp across switching tenants on and off. Each guard (the file of a
tenant, unknown host, trusted proxy, `X-Forwarded-Host` for forward auth, redirect hosts, gate `iss` and `ts_tenant`,
passkey RP ID, `cookie_domain`, the gate client's tenant mapping, the tenant's base URL) has a mutation that turns it red.

**OAuth resources per tenant (T-193).** `oauth_resources` is `main`'s list. Every other tenant gets the **path of each
configured resource on each of its alias hosts** — scheme and port as configured, the host replaced; never its primary
host (that is its TinySesam address, `base_url`). With `oauth_resources = ["https://app.example.com/mcp"]` and the
tenant `acme` on `acme.example.com` plus the alias `mcp.acme.example.com`, acme issues tokens for
`https://mcp.acme.example.com/mcp`, with its own issuer `https://acme.example.com`. Forward auth on that host decides
for acme, so its own store checks the token; the proxy routes the alias like any application host of the tenant,
including `/.well-known/oauth-protected-resource*` to TinySesam. The hoster gives a tenant a resource host with
`set_tenant_hosts` (hoster API `PUT …/hosts`) — there is no list per tenant to keep. **A tenant without an alias has
no resource, and OAuth is off for it** (T-203): no `/.well-known/oauth-authorization-server`, no authorize, token or
registration endpoint (404), no service tokens and no pairing consent — instead of tokens that no resource would
accept. Its grants stay in its file; the next request after `set_tenant_hosts` gives it an alias switches OAuth on
again (and removing its last alias off). With `oauth_enabled` the start logs one warning naming the tenants in service
without an alias (ten IDs, the rest counted; `main` and `hoster` left out), and `create_tenant` or `set_tenant_hosts`
(hoster API alike) log it for the tenant they leave without one: `configuration: oauth_enabled=True, but 1 tenant(s)
have no alias host: acme — …`.
Isolation holds: a tenant's token at another tenant's resource is unknown there (`tests/test_tenant_acceptance.py`).

**Open databases.** A tenant's database opens on its first request and stays open while it is used; above `open_max`
the idle one used longest ago closes (a tenant in use is never closed). The in-memory rate limiter is one for all
tenants (each in its namespace, the per-address budget shared), so closing a tenant does not reset it. A registered tenant whose file is missing answers `503` and is **not**
recreated empty — restore the file.

**Housekeeping (T-180).** The server cleans up (expired sessions, flows, links, old attempts, the audit deadline) every
hour without opening every tenant: a run cleans every tenant used since the last run, and of the others those not
cleaned within a day — the longest ago first, at most one in 24 of all tenants per run, so a day of runs reaches every
tenant (1,000 tenants: 42 a run). A tenant opened only for the housekeeping is the first to close again; the tenants
requests are using keep their place among the open ones. A tenant whose housekeeping fails is tried again in the next
run; an archived tenant is never cleaned. After a restart the day starts again. A library installation with its own
scheduler runs the same with `Tenants.gc()` every hour (T-198): it answers `{"cleaned": [ID, …], "failed": [ID, …]}`
and logs a failed tenant on `tinysesam.security`; `with tenants.open(id) as auth: auth.gc()` cleans one tenant now.

**A key per tenant (T-171).** Every tenant besides `main` encrypts its secrets at rest (TOTP secrets, provider tokens,
its pepper kept in its database — not the gate key, which is the instance's, below) with a vault key of its own: 32 random bytes made when the tenant is
created and kept only **wrapped** — encrypted with the instance key, bound to the tenant's ID — in the hoster database,
never in a file beside the tenant's database. The instance key is the vault keyring of `main`
(`TINYSESAM_SECRETS_KEY`, `secrets_key_file` or `<db_path>.key`, as without tenants). So a tenant's file copied into
another tenant does not open there, and the hoster database alone opens nothing.

- **`main` keeps the instance key itself**, unwrapped, exactly as in the single-tenant mode: switching on needs no
  re-encryption and switching off no key step, and its key material exists in one place only.
- **The configuration check names a key file for `main` only** (B-30): a tenant has no `<tenant>.db.key`, so the warning "the
  vault key is next to the database" (with `gate_token_enabled`) is given once, for `main`'s file.
- **Rotating the instance key** (`tinysesam keys rotate --db <db_path>`, or a new `TINYSESAM_SECRETS_KEY` with the old
  one in `TINYSESAM_SECRETS_KEY_PREVIOUS`): the next start rewraps every tenant key with the new active key and touches
  no tenant file. `main` follows the single-tenant way — `tinysesam keys reencrypt --db <db_path>` — and once that is
  done the previous key may go. `reencrypt` rewrites the provider secret of a tenant's sign-in choice too (the setting
  `tenant_sign_in`), and `keys retire` refuses a key that secret still needs (B-24). A wrapped key that does not open with the instance keyring stops the start.
- **Rotating a tenant's own key** (T-185) takes the instance key's steps with `--tenant` instead of `--db`:
  `tinysesam keys rotate --purpose vault --tenant <id> --config <file>` adds the new key in the hoster database (the old
  one stays previous, nothing in the tenant's file changes) → restart the service (all workers) → `tinysesam keys
  reencrypt --tenant <id> --config <file>` rewrites every secret of the tenant's file, the provider secrets of its
  sign-in choice included → `tinysesam keys retire --purpose vault --tenant <id> --config <file>`, which refuses while a
  value of the file still names the old key. `Tenants.rotate_tenant_key(tenant_id)` does the three steps at once (over
  HTTP: `POST /auth/hoster/api/tenants/{id}/key/rotate`, T-206):
  refused while a request of this process uses the tenant, and its requests to the tenant wait while it runs.
  **Several processes on one hoster database** (T-204): every change of a tenant's wrapped keys raises its key
  generation in the hoster database, and a process that has the tenant open reads that one number before it encrypts a
  value for it and when it meets a value of a key it has not loaded — it re-reads the keys only when the number moved
  (not on a plain read). So after a rotation elsewhere — `rotate_tenant_key` in another process, or the command line's
  steps while the service runs — its next write uses the new key, never a retired one, and its write between
  `reencrypt` and `retire` does not make `retire` refuse. A write that had read the number just before the rotation:
  if it commits before `retire` counts, `retire` sees its value and keeps the old key (`kept`); if `retire` counted
  and removed the key first, the writer reads the number again after its commit, finds it moved and writes its value
  anew with the new key while the old one is still in memory (B-31, a warning in the log). Other
  tenants and `main` stay as
  they are; `main` keeps the instance key and its way (`--tenant main` points to `--db`). Each rotation is an event
  (`tenant.key_rotated`) and an audit line (`key_rotated`, `key_retired`) in the tenant's file.
- **Back up the instance key and the hoster database together with the tenant files**: a tenant's file is useless
  without its wrapped key and the instance key that opens it — or take each tenant as an export with its own key
  (`tinysesam tenants export`, below). A tenant whose wrapped key is missing is refused, never
  given a new key.
- **Deleting a tenant** removes its wrapped key with its file (the hoster database overwrites deleted rows,
  `secure_delete`).

**The tenant in the gate (T-176, ADR-20 point 9).** Behind the proxy an application learns the tenant from TinySesam,
signed, and keeps no host-to-tenant list of its own:

- **Forward auth** of a tenant sends `Remote-Tenant: <tenant ID>`, and the gate token carries the claim `ts_tenant`
  (`main` says `main`; without tenants neither exists). For `/auth/forward` and `/auth/verify` the tenant is the one of
  the **application's host** in `X-Forwarded-Host` (from a peer in `trusted_proxies`): nginx's `auth_request` and
  Traefik's `forwardAuth` send the check to TinySesam's own address, so its `Host` names no tenant. An unknown
  application host gets `404`; without `X-Forwarded-Host` the `Host` decides. The forward-auth slot is `tenant`:
  `forward_headers = {…, "tenant": "X-Tenant"}` renames it, it is never dropped, and naming it without tenants stops the
  start.
- **One gate key per instance:** every tenant signs its gate tokens with `main`'s gate keyring
  (`TINYSESAM_GATE_KEY`, `gate_key_file` or `main`'s database) — one JWKS, served at `/auth/gate/jwks.json` on every
  host, for every proxy and gate client: also on a host that names no tenant (TinySesam's service address, which the
  templates' `jwk_url` asks, an unknown or archived host) and for any peer, like `/healthz` — the public keys only, no
  tenant file opened (T-202). Rotate it on `main`: `tinysesam keys rotate --purpose gate --db <db_path>`
  (with `--tenant` the command refuses). The tenants stay apart by `iss` (each tenant's base URL), `aud` (its host) and
  `ts_tenant`, and a tenant issues gate tokens **only for its own host names** — `main`'s `trusted_redirect_hosts` and
  `oidc_clients` are `main`'s. A tenant created before this version may still hold a gate key row of its own; it is no
  longer read.
- **The proxy templates** (Caddy, nginx, nginx-path, Traefik, quickstart, home network) strip a client's
  `Remote-Tenant` and set TinySesam's; `Caddyfile.gate` names `ts_tenant` in `meta_claims` and sets the header on the
  fast path (empty for a token without the claim). `deploy/forward-auth/acceptance.sh` with `ECHO=1` checks that a
  forged `Remote-Tenant` never reaches the application.
- **The application's gate client** checks the tenant against a mapping host → tenant ID (spec §3.5): a header or token
  of another tenant, or a host outside the mapping, is refused (class `tenant`). It needs the original `Host` — nginx:
  `proxy_set_header Host $host;` in the application's location (the default of `nginx.conf` since T-200). In token mode
  issuer and audience are one pair per client, or — one client for many tenant hosts — a pair per host (`token_hosts`,
  T-199, spec §3.5), or the application uses header mode.

**Switching off** (remove the `[tenants]` table) works while `main` is the only customer tenant: the same file runs in
the single-tenant mode again. The reserved tenant `hoster` does not count (T-173) — it holds the hoster's own accounts,
no customer's; its file and the hoster database stay where they are, and switching on again finds them. With other
tenants the start stops and names them (they would become unreachable). The
database of `main` records where its hoster database is (setting `tenants_hoster_db`); a hoster database that is gone
is said once and not recreated.

## Managing tenants

TinySesam is the source of the tenant list (ADR-20 point 4, T-172): the hoster creates, renames, locks, archives and
deletes tenants and edits their host names and quotas through TinySesam, and an application reads the list there
instead of keeping its own. In Python these are the methods of `Tenants` (`create_tenant`, `list_tenants`,
`get_tenant`, `rename_tenant`, `set_tenant_state`, `set_tenant_hosts`, `set_tenant_quotas`, `delete_tenant`,
`tenant_events`); the server serves the same as the **hoster API**.

**The hoster host.** `hoster_host` in `[tenants]` names the host of the reserved tenant `hoster` (a host of its own,
not the host of `base_url`):

```toml
[tenants]
hoster_db = "/data/hoster.db"
hoster_host = "hoster.example.com"      # the hoster API and the hoster's accounts
```

At the first start with it, the tenant `hoster` comes into being with its own database and key. Its accounts are the
hoster's: nobody registers there whatever `allow_signup` says, and API keys are on for it. Create a service account and
an automation key there (its admin panel, or `with tenants.open("hoster") as h: h.create_service(…)` and
`h.create_api_key(…)`) — that key is the service key with scope `hoster`. A person's key (`kind="human"`), a session
cookie or a key of any other tenant is no caller, and on a tenant's host the hoster API does not exist (`404`). Without
`hoster_host` there is no tenant `hoster` and no hoster API; the methods work in Python.

| Route | Method | Body / query | Answer |
|---|---|---|---|
| `GET /auth/hoster/api/tenants` | `list_tenants` | — | `{"tenants": [tenant + numbers, …]}` |
| `POST /auth/hoster/api/tenants` | `create_tenant` | `{"id", "hosts", "name"?, "quotas"?}` | tenant |
| `GET /auth/hoster/api/tenants/{id}` | `get_tenant` | — | tenant + numbers |
| `PUT /auth/hoster/api/tenants/{id}/name` | `rename_tenant` | `{"name"}` | tenant |
| `PUT /auth/hoster/api/tenants/{id}/state` | `set_tenant_state` | `{"state": "active"\|"locked"\|"archived"}` | tenant |
| `PUT /auth/hoster/api/tenants/{id}/hosts` | `set_tenant_hosts` | `{"hosts": [primary, …]}` | tenant |
| `PUT /auth/hoster/api/tenants/{id}/quotas` | `set_tenant_quotas` | `{"quotas": {"max_accounts": n}}` | tenant |
| `PUT /auth/hoster/api/tenants/{id}/sign_in_methods` | `set_tenant_sign_in_methods` | `{"sign_in_methods": [method, …]}` | tenant |
| `PUT /auth/hoster/api/tenants/{id}/own_providers` | `set_tenant_own_providers` | `{"own_providers": true\|false}` | the tenant's sign-in |
| `GET /auth/hoster/api/tenants/{id}/sign_in` | `get_tenant_sign_in` | — | the tenant's sign-in |
| `PUT /auth/hoster/api/tenants/{id}/sign_in` | `set_tenant_sign_in` | `{"methods", "oidc"?, "ldap"?}` | the tenant's sign-in |
| `POST /auth/hoster/api/tenants/{id}/key/rotate` | `rotate_tenant_key` | — | `{"kid", "reencrypted", "retired", "kept"}` |
| `POST /auth/hoster/api/tenants/{id}/export` | `export_tenant` | — | the sealed package (`application/octet-stream`, T-190) |
| `PUT /auth/hoster/api/tenants/{id}/restore` | `restore_tenant` | the package as the body | `{"accounts", "schema"}` |
| `DELETE /auth/hoster/api/tenants/{id}?confirm={id}` | `delete_tenant` | the ID typed again | `{"deleted": id}` |
| `GET /auth/hoster/api/events?after=&limit=` | `tenant_events` | last event ID seen, 1–1000 | `{"events": [event, …]}` |

A tenant is `{"id", "name", "state", "hosts", "quotas", "sign_in_methods", "created_at", "changed_at"}` — names and
numbers, nothing of its accounts. The two reading routes add the numbers the hoster panel shows (T-189): `"accounts"`
(accounts of people) and `"services"` (service accounts), counted read-only in the tenant's file — `null` each when the
file cannot be read; the Python methods `list_tenants` and `get_tenant` give the tenant fields only.
An event is `{"id", "at", "event", "tenant_id", "actor", "data"}` with `tenant.created`, `tenant.renamed`,
`tenant.state`, `tenant.hosts`, `tenant.quotas`, `tenant.sign_in_methods`, `tenant.sign_in`, `tenant.key_rotated`, `tenant.deleted`; the hoster API records the calling service account
as `actor` (`api:<name>`), and the hoster database keeps the newest 10,000 events. Every answer is JSON with
`Cache-Control: no-store`; errors are `{"error": <code>, "error_description": …}`: `unauthenticated` 401, `not_hoster`
403, `not_found` 404, `invalid` 400, `taken` (an ID or host name in use), `reserved`, `not_archived`, `confirm` (the
typed ID does not match), `in_use` (a request uses the tenant), `not_allowed` (a sign-in method the hoster does not
allow) 409, `too_many` 429. The key rotation (T-206) is `rotate_tenant_key` in one call — a hosting panel needs no shell
for it; the answer names the new key ID and the retired ones, never a key. `main` keeps the instance key and its command
line way (`reserved`), and the tenant `hoster` is in use by the call itself (`in_use`): rotate its key on the command
line (`keys rotate|reencrypt|retire --tenant hoster`).

**Export and restore over the hoster API (T-190).** `export_tenant` writes a tenant's database and its own key as a
key file on the host, protected by the file's permissions; over HTTP the two travel as one **sealed package**: encrypted
with AES-256-GCM in blocks of 1 MiB under a fresh data key, the data key wrapped with the instance key (like the tenant
keys in the hoster database, bound to the tenant's ID). Every block is bound to the format version, the tenant, the key
ID of the instance key, its position and the end marker, so a changed byte, a block cut off, moved or taken from another
package, a package of another tenant or of another instance key does not open (`400 invalid`, "the package does not
open"), and an unknown format version is refused before anything is unpacked. No key ever leaves in clear — the
package is useful only to an instance with the same instance key (back the instance key up separately, as always).
`PUT …/restore` reads the body as it arrives, at most `hoster_api_restore_max_mib` (default 256 MiB, counted on the
stream, not taken from `Content-Length`; beyond it `413 too_large`), opens it into a private folder beside the tenant
databases and hands the files to `restore_tenant`: readable, whole, a schema this version knows, every stored secret
opens with the key, the key file is this tenant's (`409 key_mismatch`, `other_tenant`), then the replacement. On any
failure the tenant keeps its state; a request using the tenant gives `409 in_use`. Both share a budget of their own,
`hoster_api_transfer_per_key_hour` (default 10 per key and hour, `429` with `Retry-After: 3600`), after the budgets
below. `main` and `hoster` keep the command line (`409 reserved`). The events `tenant.exported` and `tenant.restored`
name the caller; no key, hash or package byte reaches a log.

```toml
[tenants]
hoster_api_transfer_per_key_hour = 20   # default 10, exports and restores together
hoster_api_restore_max_mib = 1024       # default 256
```

**A limiter of its own (T-186).** The hoster API counts every request per calling address (IPv6 per /64) before the key
is checked — 300 per minute, so guessed keys meet it — and per key after it — 120 per minute. Beyond either it answers
`429 too_many` with `Retry-After: 60`; another address or another key keeps its budget. The counters live in the
instance's rate limiter (in memory per process, or Redis with `redis_url`) in the namespace of the tenant `hoster`.
Tooling that creates many tenants backs off on 429. Other budgets (T-207), only when a hoster's tooling needs them —
in the `[tenants]` table, read per request:

```toml
[tenants]
hoster_db = "/data/hoster.db"
hoster_host = "hoster.example.com"
hoster_api_per_address_minute = 600   # default 300
hoster_api_per_key_minute = 300       # default 120; at most the address's budget (the address is counted first)
```

Whole numbers from 1 to 100,000; anything else, or a key budget above the address budget, stops the start.

**The hoster panel (T-173).** The hoster's administrators manage the tenants in the browser at
`https://<hoster_host>/auth/hoster`. A hoster administrator is an **administrator of the tenant `hoster`**, signed in
on its host through that tenant's own sign-in pages (with its sign-in methods and the step-up of `admin_require_mfa`).
The first one comes from the command line — nobody registers into the tenant `hoster`:

```bash
tinysesam tenants admin --config /etc/tinysesam/server.toml olga   # owner of the tenant hoster; asks for a password
```

It creates the account if it is missing, makes it an owner of the tenant `hoster` (never of `main`) and sets its
password with the rules of `tinysesam passwd` (`--stdin` for scripts). Further hoster administrators are created in
the admin panel of the tenant `hoster` (`https://<hoster_host>/auth/admin`). The panel lists every tenant — ID, name,
state, host names, quota, the sign-in methods the hoster allows it ("as configured" when the list is empty) and two
numbers, the accounts of people and the service accounts, counted read-only in the tenant's file — and creates,
renames, sets the host names, the quota and the allowed sign-in methods (T-188, a list separated by commas), locks,
archives, puts back into service and deletes (with the ID typed again) through the same methods as the hoster API,
with its checks and its reasons; its events name the administrator (`panel:<name>`). The button **Tenant's choice**
(T-243) shows the sign-in a tenant's administrators chose in their tab "Sign-in" — its methods and an own OIDC provider
or LDAP directory by its address, never the secret — and sets it back to the configured sign-in: the hoster's way back
after they locked themselves out (the hoster API's `PUT …/sign_in {"methods": null}`). It asks first, wants a fresh
confirmation (an older one leads to the confirmation page) and drops the tenant's own provider with the choice; the
event `tenant.sign_in` names the administrator. What it never shows
or does: an account, an address, a secret or an audit row of a tenant, and acting as a tenant's administrator — a
session of the tenant `hoster` is unknown in every other tenant's database, so it opens nothing there; every tenant has
administrators of its own. An API key is no panel caller (the hoster API is the way for keys), and on any other host
the panel does not exist (`404`).

- **ID and name.** The ID (lower-case letters, digits, inner hyphens, at most 32) names the tenant's file, binds its
  key and is the tenant the gate reports; it never changes. `rename_tenant` changes the display name.
- **Host names.** The first is the primary one: the tenant's `base_url` and passkey RP ID. A change takes effect at
  once — the old host answers `404`, the tenant is rebuilt on the new one — and a new primary host means passkeys
  registered on the old one no longer sign in. `main` keeps the host of `base_url` and `hoster` the `hoster_host` as
  primary host; their aliases may change.
- **Quotas.** `max_accounts`: accounts of people the tenant may hold (service accounts do not count). Reached, every
  path that creates an account — panel, registration, invitation, provider sign-in, account API — is refused; the
  accounts that exist stay. The quota is counted again in the statement that inserts the account (B-26): two
  creations at once never take one place twice.
- **Sign-in per tenant (T-174).** Two levels. The hoster **allows** methods per tenant with
  `set_tenant_sign_in_methods` — a list of `passkey`, `password`, `totp`, `oidc`, `ldap`, `signup`; `[]` (the default)
  restricts nothing. Within it, the tenant's sign-in is **chosen** with `set_tenant_sign_in(tenant_id, methods,
  oidc=…, ldap=…)`: its methods (`totp` = TOTP required after a password, through the factor chain), its own OIDC
  provider (`issuer`, `client_id`, `client_secret`, optional `name`, `scopes`, `group_claim`, `group_role_map`,
  `allowed_groups`, `auto_create` — groups come from the claim, accounts by `preferred_username`) and its own LDAP
  directory (`url`, `user_dn_template` or `bind_dn` + `bind_password` + `user_base`, optional `start_tls`,
  `user_filter`, `attr_email`, `attr_name`, `group_attr`, `group_role_map`, `allowed_groups`, `auto_create`). The
  provider's secret is stored in the tenant's own database, encrypted with the tenant's key — never in the hoster
  database, never in an answer (`get_tenant_sign_in` shows `client_secret_set` / `bind_password_set`); a provider or a
  secret left out of a change keeps the stored one; `methods: null` goes back to the configured sign-in. A method the
  hoster does not allow is off whatever was chosen and whatever the instance configures; being allowed switches
  nothing on. Every change is checked like a configuration first (`invalid` with the finding, nothing stored) —
  including an allowance that would leave a tenant without a way to sign in. It takes effect at the tenant's next
  request. Without allowance and choice a tenant, and `main` of an existing installation, signs in exactly as
  configured. SAML stays per instance. A provider left out keeps the stored one also while its method is off
  (T-187): switching `ldap` off and on again keeps the directory.
- **The tenant's administrators choose too (T-187).** The admin panel of every tenant has a tab **Sign-in**
  (`GET`/`POST <admin>/api/sign_in`, administrators only, a fresh confirmation for every change): the methods the
  hoster allows as boxes, "as configured" or an own choice, and what the sign-in pages offer now. It calls
  `set_tenant_sign_in` with the methods only — **an own OIDC provider or LDAP directory is set by the hoster** unless
  it lets the tenant (next point; a provider is a server the instance connects to, a customer must not point it into
  the hoster's network):
  choosing `oidc` or `ldap` uses the hoster's provider or the instance's, a body with `oidc`/`ldap` is refused, and
  going back to "as configured" is refused while the hoster has set a provider (it would drop it). A choice that would
  leave the tenant without a way in is refused like any other (`invalid`); one that locks out an account using a method
  switched off is the tenant's — the hoster sets it back with `set_tenant_sign_in(id, None)`. Events: `tenant.sign_in`
  with `admin:<name>` in the hoster database, `sign_in_changed` in the tenant's audit log.
- **Own providers of a tenant, under the outbound guard (T-239).** `set_tenant_own_providers(tenant_id, True)` (hoster
  API `PUT …/own_providers {"own_providers": true}`) lets a tenant's administrators set their own OIDC provider or
  LDAP directory in the tab — the body of `POST <admin>/api/sign_in` may then carry `oidc`/`ldap` with the keys of
  `set_tenant_sign_in`, the answer shows their settings without the secret, and `get_tenant_sign_in` names the switch
  (`own_providers`). A provider they set is stored with `set_by: tenant`, and **every connection to it passes the
  outbound guard** (`oidc_outbound_guard` / `ldap_outbound_guard` in the tenant's configuration): https only for
  OIDC (discovery, JWKS, token, refresh, userinfo — no redirect followed, no proxy of the environment), `ldaps://` or
  StartTLS for LDAP (bind and search, the certificate always verified); the host is resolved once at the connection,
  and a loopback, private, shared (100.64.0.0/10), link-local (with the metadata address), ULA, unspecified,
  multicast or reserved address — also inside IPv6 — is refused; the connection goes to exactly the checked address
  and TLS is checked against the host name, so a name that resolves to a public address at the check and a private
  one later (DNS rebinding) gets no further. `tenants.provider_hosts` (`["idp.example.com", "*.example.org"]`) narrows
  the hosts the hoster accepts. When saved, an http issuer, `ldap://` without StartTLS, a non-public literal address
  and a host off the list are refused (`invalid`), and a new address never keeps the stored secret — it is given
  again. A refused connection is an unreachable provider (never a wrong password) and a warning `Outbound guard: …` on
  `tinysesam.security`. Every change of a provider — by the hoster or the tenant — is an event `tenant.provider`
  (`kind`, `host`, `secret`: `changed`/`kept`/`removed`/`none`, `set_by`) and `provider_changed` in the tenant's audit
  log; never the secret. A provider the hoster sets stays unguarded (the hoster trusts itself); switched off again,
  the switch leaves a provider the tenant set in place — still guarded — until one of them changes it.
  **In the panels (T-245):** the hoster panel's button **Own providers** switches it per tenant (the row says "own
  providers" while it is on); switching it on asks first and wants a fresh confirmation, switching it off only asks.
  The tab "Sign-in" then shows a form for each kind the hoster allows: OIDC issuer, client ID and client secret; LDAP
  directory URL, StartTLS, bind DN, bind password and user base. A secret never reaches the page: its field starts
  empty and says whether one is set, left empty the stored one stays, and a new issuer or URL says at once that the
  secret is needed again (the server refuses without it). A provider is sent only with its method chosen and its
  address filled in, the settings the form does not show go back as stored, and the tab's question names the hosts
  the instance will connect to.
- **Lifecycle (T-177).** `active`, `locked`, `archived` in either direction; the reserved tenants stay `active`.
  - *locked*: every request on the tenant's hosts gets `403` (`{"detail": "Tenant locked"}`) — no sign-in, no session
    counts, no forward-auth answer, so the applications behind the gate are closed too. The data stay; unlocked, the
    sessions that were open count again.
  - *archived*: the tenant is out of service — its hosts answer `404` like an unknown host, and housekeeping skips it.
  - Neither stage opens the tenant's file at a request; `Tenants.open` (a job, an export) still reaches it.
  - *deleted*: only from `archived`, only with the ID typed again, never while a request uses the tenant: its database
    and its wrapped key are destroyed, its ID and host names become free.

**Export and restore of one tenant (T-177).** `Tenants.export_tenant(tenant_id, destination)` writes a consistent copy
of the tenant's database (also while it serves) and its own vault key beside it as `<destination>.key` (a keyring file,
mode 0600, each key noted `tenant:<id>`): a single-tenant TinySesam backup that opens with `secrets_key_file` set to
that file — what a customer who leaves takes along. `main` keeps the instance key, which wraps every tenant's key; its
export carries no key file (back the instance key up on its own). `Tenants.restore_tenant(tenant_id, source)` takes an
export back into **the same** tenant: it checks the backup first (readable, `integrity_check`, a schema this version
knows, every stored secret under a key of the key file, the key file noted for this tenant), then replaces the
tenant's file and rewraps the export's key with the instance key — also into a tenant deleted and created anew. Refused
while a request uses the tenant; every other tenant's file, key and rows stay untouched. Both are events
(`tenant.exported`, `tenant.restored`). **A stop at any point leaves the old or the new state, both readable**
(T-240 — the library, the command line and the hoster API alike): the backup is copied beside the tenant's file
(`<db>.restore-new`), a marker (`<db>.restore-mark`) names the key IDs before and after, the tenant holds both keyrings
while the copy takes the file's place in one rename, and the old keys go last. The next start (the service, or the
next `tenants restore`) finishes what a stop left: before the rename back to the old state, after it on to the new one
(a warning on `tinysesam.security` says which). **Two restores of one tenant never overlap** (T-242): a restore holds
an exclusive lock on `<db>.lock` across processes (the operating system's file lock — a process that dies releases it;
the empty file stays beside the database and goes with the tenant), so a second restore — another worker, or the
command line while the hoster API restores — is refused as `in_use` (409 over the hoster API, exit 1 on the command
line) and a start that finds a restore running leaves it to that process. **The same lock holds every other change of
a tenant's file and keys** (T-244): a key rotation (`rotate_tenant_key`, the hoster API's `key/rotate`, `tinysesam keys
rotate|retire --tenant`) and `delete_tenant` — whichever comes second is refused as `in_use`, so a rotation never writes
its keys over a restore's. A restore or rotation that waited behind a deletion finds no tenant (404 over the hoster API,
exit 1 on the command line) and writes nothing back. On the command line, with the configuration of the service:

```bash
tinysesam tenants list    --config /etc/tinysesam/server.toml                      # ID, state, host names
tinysesam tenants export  --config /etc/tinysesam/server.toml acme /backup/acme.db  # + /backup/acme.db.key
tinysesam tenants restore --config /etc/tinysesam/server.toml acme /backup/acme.db  # service stopped
tinysesam keys list       --config /etc/tinysesam/server.toml --tenant acme         # the tenant's own keys
```

`tinysesam diagnose` (and the gateway's `diagnose`) knows tenants (T-179): with `[tenants]` it reports the hoster
database and, per tenant, its state, the schema of its file, where its key comes from and whether it opens with the
instance key, and its update blockers — a broken key or a missing file shows on its tenant. Tenant IDs are numbered in
ID order (`tinysesam tenants list` shows the same order), so the report names no customer.

`--config` takes the server's TOML file or `module:attr` (default `TINYSESAM_CONFIG`). The instance key comes from
where the service takes it (`TINYSESAM_SECRETS_KEY`, `secrets_key_file`, `<db_path>.key`) and is never created. The
key commands (`keys`, `gate-key`) take `--tenant <id>` instead of `--db`: they open the tenant's file with its key
unwrapped from the hoster database (a tenant has no `<file>.key`); `keys rotate|retire --purpose vault` changes the
tenant's own key there (T-185, above).

## Updating: the schema baseline (two steps)

**Try the update on a copy first.** Take the copy with `tinysesam backup --db auth.db copy/auth.db` — not `cp`: the
database runs in WAL mode, and a plain copy of the file can miss what is still in `auth.db-wal`. Copy the key next to it
too (`cp auth.db.key copy/auth.db.key`, mode 0600; or set the same `TINYSESAM_SECRETS_KEY` / `secrets_key_file`): without
it the copy starts, but TOTP secrets, provider tokens and every other secret in the vault cannot be read. Then run
`tinysesam diagnose --db copy/auth.db` and start the new version on the copy. `tests/test_upgrade_release.py` does
exactly this with a database made by 0.30.0 (T-195). Before a release is tagged, the same step runs from the release before
it (`tests/test_release_case.py`, T-228): a single installation and one with tenants made by the previous
release open with the new one, every password, vault value and API key works, and without the key both are refused.

**One list per release series, worked through from yours up.** "Upgrading from 0.30.x" holds every break of 0.31.0;
"Upgrading from 0.31.x" every break since 0.31.0 (the next release). Whoever comes from 0.30.x works through both lists,
in this order; whoever is on 0.31.x only the second. A series without a breaking change has no list.

### Upgrading from 0.30.x

<!-- upgrade-list 0.30.x:start -->
In this order. The start of this version refuses a database with a blocking point (marked **blocks**) and names the
command that clears it; `tinysesam diagnose --db auth.db` lists every blocking point at once, without starting.

1. **Back up** with 0.30.x: `tinysesam backup --db auth.db auth-before.db` (not `cp`: WAL).
2. **Be on 0.30.x** (T-111) — **blocks**. A database below schema 26 (or without a stamp, before 0.18) is refused and
   left untouched: update to 0.30.0 first and start it once with write access.
3. **No secret in a format before 0.26** (T-111) — **blocks**. With 0.30.x, `tinysesam keys list --db auth.db` shows
   no line `… value(s) in a format before 0.26`; otherwise run its `tinysesam keys reencrypt --db auth.db`.
4. **Retire the keys derived from the vault key** (T-111) — **blocks**. For every key `tinysesam keys list` shows with
   `note: derived-v1`: `tinysesam keys retire --db auth.db --purpose gate --kid <kid>` on 0.30.x (this version names
   and accepts the same command); for the OAuth pepper `--purpose oauth-pepper --kid <kid> --force` (programs still
   connected with OAuth tokens of 0.25.x connect again). A key in a keyring file or `*_PREVIOUS` variable: remove it
   there.
5. **Re-issue the API keys** (T-72). Every API key of 0.30.x is refused after the update; the audit and security log
   name the key and its owner with `reason=pre_pepper`. Note before the update which keys are in use (panel,
   `list_api_keys`), create them anew afterwards — the service accounts of applications with the account API or
   approvals included — and revoke the old entries (they stay in the list until then).
6. **Open one-time links end** (T-72): sign-in links (also the account API's), invitations, address confirmations,
   reset links, open QR sign-in requests, service and consent pairing codes. People ask for a new link; issue new
   pairing codes.
7. **Recovery codes end** (@344f94). TOTP keeps working; tell the people with TOTP to generate new codes on their
   account page after the update. Whoever has lost the authenticator too needs the panel's access reset.
8. **A gateway code exchange running at the update fails once** (@51b7a1, `gate_link_enabled`): reloading the
   application starts a new one. Nothing to do.
9. **Code on removed names** (T-111): the 38 tier-C warning aliases of 0.22.0 are gone — use `login_password`,
   `login_pin`, `login_totp`, `confirm_*`, `complete_totp`, `require_csrf`, `current_user`/`session_user`,
   `all_security()`, `demo_mode`, `admin_identifiers`/`ensure_admin` (the full table and the removed internal names
   are in the changelog, "Removed"). `tinysesam keys reencrypt --to v1` is gone.
10. **Audit rows in German** that 0.24.x or older wrote after schema 15 (a rollback without restore) keep their old
    names in the panel and `tinysesam audit` (T-111).

Not affected: sessions, passkeys, TOTP itself, app passwords, OAuth access and refresh tokens issued by 0.26 or later.
Going back to 0.30.0 needs no SQL (the schema is the same, 26); the API keys and links this version issued are unknown
there.
<!-- upgrade-list 0.30.x:end -->

### Upgrading from 0.31.x

<!-- upgrade-list 0.31.x:start -->
1. **SAML: a silent round through the provider no longer makes a session fresh** (T-70, `saml_reauth_check`, default
   on). A new SAML session counts as confirmed from the assertion's `AuthnInstant`, and a SAML round on a full session
   no longer refreshes it: people signed in through the provider's running session are asked to confirm before new
   access (passkey, TOTP, API key, OAuth consent) and in the panel with `admin_require_mfa`. They confirm with their own
   factors or the new "Confirm with <provider>" button, which sends `ForceAuthn`. Nothing to do for most installations;
   an identity provider that ignores `ForceAuthn` makes the button fail with a message — then the account confirms
   with its own factors or by signing in again. `saml_reauth_check = false` restores the behaviour up to 0.31.x.
2. **A new reason in `NAME_BINDING_REFUSALS`: `unlinked_by_holder`** (T-99, tier B). A person who unlinks a SAML or
   LDAP identity on the account page is never bound back by the name at a later sign-in; the refusal carries the new
   code in the audit line `<source>_name_binding_closed reason=…` and in the report of `federation_bind_existing`.
   Code that matches the reasons exhaustively handles it; nothing changes for existing data.
3. **A new forward-auth header `Remote-Permissions` and claim `ts_perms`** (T-101, ADR-17,
   `FORWARD_HEADERS_DEFAULT`, tier A). Forward auth sends the account's permissions for the application of the
   request's host (`apps[id].hosts`), joined with `,`; empty, and so not set by the templates, for a host of no
   application. Update your proxy configuration from `deploy/forward-auth/` (or `deploy/quickstart/`,
   `deploy/home-network/`) **before** an application reads the header: the templates strip a `Remote-Permissions` the
   client sends and set TinySesam's — an older template passes the client's own through. Behind a `Caddyfile.gate`
   add `ts_perms` to `meta_claims` and the `header_up Remote-Permissions` line. An own `forward_headers` mapping is
   the complete list and sends no permissions until it names the slot `perms`. A set above `PERMISSIONS_VALUE_MAX`
   (2048 bytes) is refused with 403, never cut.
4. **The Python gate client's `Identity` and `SIGNED_OUT_ACCOUNT` gain `permissions`** (T-101, spec §3.4/§8a, tier
   B). `Identity` has a new last field `permissions` (default `()`), `parse_account` and `SIGNED_OUT_ACCOUNT` a member
   `permissions`. Code that builds an `Identity` by position or compares a whole normalized account dict takes the
   new member; everything else is unchanged.
5. **The gate clients normalise `actions` and the session handle** (T-148, spec §8a/§8c, tier B). The account
   overview of every client (`parse_account`/`SIGNED_OUT_ACCOUNT` in Python, `Account` in Go, Rust, JavaScript and
   PHP) gains the member `actions` (the own action pages, `null` signed out) and every session `handle` and `end`.
   Code that compares a whole normalized account, or builds a Rust `account::Session` by a struct literal, takes the
   new members; everything else is unchanged.
6. **The gate clients normalise the top bar's `frame`** (T-143, spec §8d, tier B). The top bar of every client
   (`Topbar`/`TopbarFrame` in Python, `Topbar.Frame` in Go, `TopBar::frame` in Rust, `Topbar.frame` in JavaScript,
   `Topbar::$frame` in PHP) gains the always-present member `frame` (`layout`, `name`, `icon`, `home`, `links`; `icon`
   since T-151). Code that
   compares a whole normalized bar, or builds a Rust `topbar::TopBar` by a struct literal, takes the new member;
   everything else is unchanged.
7. **The quickstart reads a configuration file** (T-133, deploy/quickstart/tinysesam.toml). `docker-compose.yml` mounts the file and sets
   `TINYSESAM_CONFIG`; the network, the database path and the gateway's switches moved there, `.env` stays as it is
   and overlays the file. Pull the new compose file together with the file. Whoever runs the WebDAV profile (app
   passwords, `TS_FORWARD_APPS` with `"app_passwords": true`) sets `account_enabled = true` in that file: the
   account page no longer switches itself on from the variable. An own copy of the old compose file keeps working
   unchanged.
8. **The gate clients normalise `events`, `programs.api_keys` and `admin`** (T-161, spec §8a, tier B). The account
   overview of every client (`parse_account`/`SIGNED_OUT_ACCOUNT` in Python, `Account` in Go, Rust, JavaScript and
   PHP) gains the members `events` (a list signed in, `null` signed out) and `admin` (`{"accounts"}` or `null`), and
   `programs` gains `api_keys` (a list or `null`); they used to be dropped. Code that compares a whole normalized
   account, or builds a Rust `account::Account` or `account::Programs` by a struct literal, takes the new members;
   everything else is unchanged.
<!-- upgrade-list 0.31.x:end -->

**Schema 27** (T-100, permissions) is additive: this version adds the tables `app_permission` and `role_permission` at
the first start and stamps the file 27. Going back to 0.31.x needs no SQL: it opens a 27 file with the warning "comes
from a newer version" and never reads the two tables — assigned permissions are then simply not asked for.

**Schema 28** (T-102, IdP group import) is additive too: the tables `idp_role` and `idp_role_membership` at the first
start, stamp 28 (a 26 or 27 file reaches it in the same start). Going back to 0.31.x or to a schema-27 version needs no
SQL: it opens the file with the "newer version" warning and never reads the two tables. Imported roles stay on the
accounts as plain roles and in the role catalog as plain catalog rows — nothing withdraws them any more until the
version with the import runs again.

**Schema 29** (T-105, session handle) is additive: the table `session_handle` (one opaque reference per session, the
target of ending one session from an action page) and the trigger `trg_session_handle` that gives every new session
one; the existing sessions get theirs at the first start, stamp 29 (a 26, 27 or 28 file reaches it in the same start).
Going back to a schema-28 version needs no SQL: it opens the file with the "newer version" warning and never reads the
table; the trigger still hands its new sessions a handle, so nothing is missing when this version runs again.

**Schema 30** (T-209, trusted browsers) is additive: the table `trusted_browser` and its index at the first start, stamp
30 (a 26 to 29 file reaches it in the same start). Going back to a schema-29 version needs no SQL: it opens the file
with the "newer version" warning and never reads the table — every browser is asked for the TOTP code again.

**Schema 31** (T-68, DPoP for service tokens) is additive: the tables `oauth_token_dpop` (the key a token is bound to)
and `oauth_dpop_proof` (the `jti` of every accepted proof) at the first start, stamp 31 (a 26 to 30 file reaches it in
the same start). Going back to a schema-30 version needs no SQL: it opens the file with the "newer version" warning
and never reads the tables — a DPoP-bound token counts as a bearer token there until it expires (15 min), and the
service gets bearer tokens (the reference client refuses them: `dpop_not_bound`) until this version runs again.

## Trusted browsers (T-209)

`mfa_remember_days = 30` (0 = off, the default; at most 365) offers "trust this browser for 30 days" on the TOTP page
at sign-in. Ticked with a correct code, the browser gets a random token in the HttpOnly cookie
`__Host-tinysesam_trust` (`tinysesam_trust` without HTTPS; SameSite=Lax, path `/`); the table `trusted_browser` keeps
its peppered digest (the OAuth pepper of `tinysesam keys`, the same keyed digest as API keys and one-time links), the
account, the expiry and a label from the user agent. At the next sign-in the password (or PIN) goes through the
sign-in building blocks as always — throttle, lock, `failed login` for fail2ban unchanged — and only the TOTP step after
it is skipped: audit `trusted_browser_used`, security log `INFO second factor skipped … method=trusted_browser`. The
session is signed in but not freshly confirmed: new access (a passkey, a key, an OAuth consent), the panel with
`admin_require_mfa` and an administration action still ask.

- **Who:** accounts with an authenticator app. Not accounts that administer (the owner, the admin flag, an area
  administrator role) unless `mfa_remember_admins = true`. A tenant switches it with the sign-in method
  `trusted_browser` (with `totp`) in its sign-in choice; the days are the instance's.
- **End of trust:** the expiry; a new password or PIN, the PIN removed; the authenticator app reset or removed;
  "sign out everywhere"; a lock; the account deleted; on the account page "Trusted browsers" one by one or all (and
  on its action page `/auth/act/trusted_browsers` for an application that draws its own settings page, T-212); in
  the panel (account → authenticator app) all of an account (`POST <admin>/api/users/{uid}/trusted-browsers/revoke`).
- **Bound to the browser's key** (T-208): granting needs WebCrypto in the browser (a non-extractable ECDSA P-256 key
  in IndexedDB; the row's column `public_key`); each trusted sign-in fetches a one-time challenge from
  `POST /auth/trusted-browsers/challenge` and signs it (cookie `__Host-tinysesam_trust_proof`, one minute). A copied
  cookie alone, a cleared browser storage or a private window asks for the code again. A browser without WebCrypto gets
  a cookie-only trust only with `mfa_remember_without_webcrypto = true` (and such rows count only while it is on).
- **Own pages** (T-213): an application's own TOTP page grants trust with `login_totp(…, trust=…)` and includes the
  page script `GET /auth/trusted-browsers.js` (with its CSP nonce); its own sign-in form carries
  `data-ts-trust="prove"`. README, "Trust this browser on your own pages".
- **Headless** (T-212): `account.json` names them under `sign_in.trusted_browsers` (count; label, times and
  `current` per browser — never the digest or an id; `current` is `null` on an application's host, which never gets
  the host-only trust cookie), `null` with the feature off; `actions.trusted_browsers` is the action page that lists
  and revokes them.
- **Pepper rotation:** retiring the OAuth pepper (`tinysesam keys retire --purpose oauth-pepper`) makes the rows made
  with it unreadable — those browsers are asked for the code again; nothing else breaks. `keys list` counts them on the
  previous pepper, `retire` warns with their number (T-214).
- `gc()` deletes expired rows (key `trusted_browsers`, with the switch on).

### From a version before 0.30.0: two steps

**0.30.0 is the last release with database migrations.** Since the schema baseline (T-111) a new database is created
in one step with schema 26, and this version opens schema 26 and newer only. Whoever runs an older version updates in
**two steps**:

1. **Back up** (`tinysesam backup --db auth.db auth-before.db`, not `cp`: WAL), then update to **0.30.0** and start it
   once with write access: it migrates the database to schema 26, rewrites every stored secret in the format `v2`
   and moves the session handles to the pepper. Run `tinysesam keys reencrypt --db auth.db` with 0.30.0 if it could
   not write at start.
2. **Check** with `tinysesam keys list --db auth.db` (same environment as the service): no line `… value(s) in a format
   before 0.26`, and no key with `note: derived-v1`. Such a note marks a gate key or OAuth pepper that 0.26–0.30 took
   over from the single base key of 0.25.x (derived from the vault key) and kept as a previous key. Remove each with
   `tinysesam keys retire --db auth.db --purpose gate --kid <kid>` (for the pepper `--purpose oauth-pepper --kid <kid>
   --force`: programs still connected with tokens of 0.25.x connect again). Then update to this version.

This version refuses, with a message that names the way out, and never with a partial upgrade:

| At start | Message | Way out |
|---|---|---|
| a database below schema 26 (or without a stamp, before 0.18) | `… carries schema N; this TinySesam version opens schema 26 and newer only …` — **nothing is written**, the file stays as it was | step 1 above |
| a stored secret in `v1:` or plain text | `N stored secret(s) are still in a format before 0.26 …` | 0.30.0 once with write access, or its `tinysesam keys reencrypt` |
| a key with the note `derived-v1` in the gate or pepper keyring | `A key derived from the vault key … ` with the kid and the exact `tinysesam keys retire …` command | that command (with this version or 0.30.0); a keyring file or environment variable: remove the key there |

The command line answers the same with exit code 1 (no traceback). A file that holds only another program's tables
(none of TinySesam's) is not refused: it gets the schema.

**Once with this version: API keys and open links end** (T-72). API keys, sign-in links (also the account API's),
invitations, address confirmations, reset links, open QR requests and pairing codes are stored as an HMAC with the
pepper now; the plain sha256 of 0.30.0 is not carried over. Issue the API keys anew (services, scripts, the service
account of an application) and tell people to ask for a new link. **Recovery codes end too** (same reason): TOTP keeps
working, the people generate new codes on their account page. Sessions, app passwords and OAuth connections are not
affected.

**Going back from this version to 0.30.0** needs no SQL: the schema is the same (26); only the API keys and links this
version issued are unknown there (it looks for their plain sha256) — issue them again. Going back further: first to
0.30.0, then follow the docs of that release (the backup from before step 1 is the way back across the migrations).

**Later schema changes** start from the baseline: each raises `Store.SCHEMA_VERSION` with one migration step from the
state before and says here what an older version does with the file.

## OAuth for MCP clients: tables

The tables `oauth_client`, `oauth_request`, `oauth_code`, `oauth_grant` and `oauth_token` (T-36).

- **Pepper:** the token digests are keyed with `TINYSESAM_OAUTH_PEPPER` / `oauth_pepper_file`, otherwise with a
  random pepper of its own kept in the database (encrypted with the vault key). Rotation keeps every program
  connected ("Keys" above). Back an own pepper up next to the vault key, apart from the database.
- **Housekeeping:** `gc()` / `tinysesam gc` removes expired codes and tokens, connections without a live token,
  revoked connections after a week and registrations that never led to a connection after a day (`oauth_*` in the
  result).
- **Audit events:** `oauth_client_registered`, `oauth_authorize`, `oauth_authorize_denied`, `oauth_consent`
  (`decision=allow|deny`), `oauth_token`, `oauth_refresh`, `oauth_code_reuse`, `oauth_refresh_reuse`,
  `oauth_revoked` (`reason=user|admin|client|account_disabled|code_reuse|refresh_reuse`), `oauth_devices_read` (panel),
  and `forward_denied` with `reason=oauth_token_<why>` for a rejected token at the proxy.

## Start secret from the admin

The column `users.password_must_change` (H2, T-46) is set when an administrator sets a password in the panel (new account, reset) and `admin_password_must_change` is on;
the next password sign-in then stays half until the holder has chosen an own password on `/auth/setup` (audit
`password_renewed`). To clear the mark of one account by hand: `UPDATE users SET password_must_change=0 WHERE
id=?` (or set the password again with `auth.set_password(uid, …)`, which clears it).

H2 also changed defaults — the way back is a configuration field each:
`admin_require_mfa=False` (panel without a fresh confirmation; `config_check` warns),
`qr_login_require_second_factor=False` (single-factor accounts may approve a cross-device sign-in again),
`admin_password_must_change=False`, `notify_new_access=False` (no mail about new access; the hook stays).

## Approvals: table

The table `approval` (T-89, stage A) holds one request per row; `DROP TABLE approval` would remove them all.

- **Switch:** `approvals_enabled` (needs `base_url`, API keys and CSRF — `config_check` refuses otherwise). Without it
  there are no routes, no menu entry, no `approvals` member in `topbar_data`, and `gc()` leaves the table alone.
- **Housekeeping:** `gc()` / `tinysesam gc` sets open requests past `approval_pending_sec` to `expired` (one
  `approval_expired` line each, `source=gc`) and deletes closed rows after `audit_retention_days` — 30 days when that is
  0 (`approvals_expired`, `approvals_deleted` in the result).
- **Audit events:** `approval_requested`, `approval_approved` (`amr=`), `approval_rejected`, `approval_withdrawn`,
  `approval_expired`, `approval_executed` (`result=`), `approval_reported` (an application's report through
  `POST /auth/api/approvals/{id}/executed`, `app=`, `result=ok|failed`, once per approval — the mark lives in the table
  `flow` as long as closed approvals are kept), `approval_throttled` (`reason=open_per_account|open_per_token|
  per_hour|rejections`), `approval_denied` (`reason=token|other_account|stepup|payload_changed|no_approver`) — id, type,
  asking key and payload hash, never the field values (they stay in the row). The executed action writes its own panel
  line too (`user_roles`, `user_disable`, `apikey_revoke`) with the confirming person as actor.
- **A flood of requests** from one key: revoke the key (`/auth/apikeys`, the panel). The limits answer `429` before.
- **Step-up through the provider** needs `oidc_reauth_check` (default on) and a provider that sends `auth_time` with
  `max_age=0`; for SAML (T-99) `saml_reauth_check` (default on) and an identity provider that honours `ForceAuthn`
  (a fresh `AuthnInstant`). Without it an account that has only the provider cannot confirm (fail-closed) — give it a
  passkey or a TOTP. A refused SAML round sends the person back to the approval page with the reason (audit
  `saml_reauth_stale approval=…`).

## Account API for applications: columns and lock value

The account API (stage A) uses three columns of `users` — `managed_by` (the id of the application that
created the account, indexed), `last_login_at` (the last complete sign-in) and `delete_after` (deletion with a grace
period, used from stage B on) — and a fourth value of `users.disabled`: `3` = locked by the application that manages the
account. Existing rows get `NULL` and keep their lock values. Stage B (deletion, take over, release) needs **no further
schema change**: it writes `delete_after` and `managed_by`.

- **Switch:** an application in `apps` with a `provisioning` block. Without one there are no routes and nothing reads
  the columns besides `last_login_at`, which is written on every complete sign-in from now on.
- **Library or gateway:** whoever embeds TinySesam as a library (an own `TinySesamConfig(...)` in the application's
  code) can set `apps` now. The ready-made gateway container (`python -m tinysesam.gateway`, configured only by
  `TINYSESAM_*` variables on the `oidc_gateway` preset) cannot yet: it needs a variable `TINYSESAM_APPS` and the
  switches the preset turns off — API keys, the sign-in link and a way to set up a factor (backlog T-90, "Later").
- **Service account:** create it as a service account (panel "New service account", or `auth.create_service`) and
  issue an automation key for it (panel: the account's API keys, or `auth.create_api_key`). If it is
  missing or is a person, the start writes one security-log line (`Account API for application … is shut`) and every
  call is refused (403) — fail-closed.
- **Revoke an application at once:** revoke the key of its service account (panel). The API is shut from that moment;
  the accounts stay.
- **An application disappears from `apps`:** its accounts stay as they are, `managed_by` keeps its id. The start log
  says so once per application (`N account(s) are managed by the application X, which is not configured`), the panel
  shows "Managed by X (not configured)". Configure it again, or release them: `tinysesam accounts release --db auth.db
  --app X` (or "Release" on the account page).
- **Deletion with a grace period (stage B, scope `users:delete`):** an account that never signed in is deleted at once
  (`user_delete`, through the panel's path). Any other is locked (`disabled=3`, the effect of every lock) and gets
  `delete_after` = now + `delete_grace_days` (default 7; 0 = at once; at most 30); the name stays taken. **The cleanup
  deletes it:** `auth.gc()` or `tinysesam gc` (the systemd timer of `deploy/` runs it daily) — result key
  `provisioning_deleted`, audit `user_delete` with `reason=delete_after app=<id>`, the account's audit lines anonymised
  (`deleted#<id>`). Without a regular cleanup, accounts past their deadline stay locked in the database (the application
  already sees them as gone, `404`). An account that is no longer the application's at the deadline (released, made
  administrator, owner or service account) is not deleted: the mark goes (`provision_delete_cancelled`), a lock stays.
- **Way back for a deletion** (until the cleanup has run): the application restores within the period
  (`POST /auth/api/users/{id}/restore`); the operator at any time before the cleanup — panel "Cancel deletion",
  `tinysesam accounts restore --db auth.db <user>`, or unlocking the account (which also ends the deletion). All three
  lift the application's lock (`3`); a lock of the operator stays. After the cleanup only a backup brings the account
  back (`tinysesam restore`, whole database). A deletion request under Art. 17 GDPR that must take effect at once is the
  operator's: panel "Delete" (no grace period). A grace period of 7 days stays far below the one-month deadline of
  Art. 12(3) GDPR (a hint for the documentation, not legal advice).
- **Taking accounts over, releasing them:** an application owns only what it created or what the operator hands it.
  Panel (administrators, step-up): "Take over for …" on the account page — refused with the reason unless every role of
  the account lies in the application's allowlist (at least one; never an administrator, owner, service account or
  delegate) — and "Release". CLI, on the database file (no running service needed):
  `tinysesam accounts adopt --db auth.db --config myapp:cfg --app example --with-role example-member --dry-run` (then
  without `--dry-run`; `--user NAME` repeatable; it never takes every account without a selector),
  `tinysesam accounts release --db auth.db --app example [--user NAME] [--dry-run]`,
  `tinysesam accounts list --db auth.db [--app example] [--config myapp:cfg]`. Audit `account_adopted` /
  `account_released` under the account (`source=cli` or `actor=<admin>`). Releasing ends a pending deletion.
  `--config module:attr` (here and for `roles` and `diagnose`) points at a `TinySesamConfig` **or** at your
  `TinySesam` object (`auth = TinySesam(...)` → `--config myapp:auth`; its `cfg` is taken) or a function returning
  one; any other type stops with the type named.
- **Panel hint:** when applications with the account API are configured, the account page shows a note on an
  unmanaged account that no application could take over (no role, or roles outside every allowlist — the rule of
  "Take over for …"). Only a note, nothing is blocked; delegates do not see it.
- **The application's sign-in links** (creation, `signin-link`, access reset) carry the application's id: the door
  refuses one once the account holds a role outside the allowlist, has become administrator or delegate, is released,
  or someone signed in to it after the link was issued — audit `magic_app_link_refused` under the account. So making
  an application account an approver (or granting it any foreign role) never leaves the application a way in through a
  link it still holds. A link the operator issues is not affected.
- **Audit events:** the panel's names where the panel has the action — `user_create`, `user_roles` (before → after),
  `user_disable`/`user_enable`, `signin_link_issue` — each with `app=<id> actor_claimed=<name>#<id>` (or
  `actor_claimed=-` for a job), under the service account (`actor=`, the only proven actor). Only the account API's own:
  `provision_display_name`, `provision_name_taken` (`field=`), `provision_throttled`
  (`action=create|disable|link|taken|delete window=hour|day`, plus a security-log warning), `provision_denied`
  (`reason=not_a_provisioning_app|scope|role|not_found`), `provision_delete_scheduled` (`delete_after=`),
  `provision_restore` (`by=operator` from the panel, CLI or an unlock), `provision_delete_cancelled`,
  `account_adopted`, `account_released`, `magic_app_link_refused`. Never the link, the token or field values beyond the
  name.
- **Signals of a leaked key:** a rate of `provision_name_taken` or `provision_denied reason=not_found` lines, `429`
  answers (`provision_throttled`), and the hourly `apikey_use` line of the service account's key from a new address.
- **Limits** count per application and hour in the `flow` table (shared by every worker on the file, cleared by the
  flow cleanup): `create_per_hour` 60, `disable_per_hour` 60 (lock and unlock), `link_per_hour` 30, `taken_per_hour` 30
  (answers "taken" and `actor_invalid`; beyond it even a free name answers 429), `delete_per_hour` 20 and
  `delete_per_day` 100 (every `DELETE` that deletes or schedules; asking again during the period is free).
  `max_accounts` (1000) caps the accounts with `managed_by` = the application — an account in its grace period still
  counts.
- **Access reset (approval `tinysesam.account.reset_access`):** no schema change — it uses the `approval` table of
  schema 22 (`requester_kind='app'`, `requester_ref` = the service account's id, `app_id` = the application). Switch:
  the scope `users:reset` plus `provisioning.approver_role` plus `approvals_enabled=True`; `config_check` refuses an
  approver role that any application may grant. Grant the role in the panel only to the people who may reset accounts
  of the application (their team admins). Audit: `approval_requested` (`account=<id>`, under the subject, with
  `actor=` the service account), `approval_approved`, `approval_executed` (`result=`), `account_access_reset` (under
  the account: `app=`, `approved_by=<name>#<id>`, the counts `password= pin= totp= recovery_codes= passkeys=
  api_keys=` and `approval=`), then `signin_link_issue` when the application picks the link up (with it a setup window
  for the link's lifetime plus an hour). Never the link.
- **Many team admins of one application:** the approval limits count per asking key, and every request of an
  application counts against its service account — `approval_open_per_token` (default 3) open resets of the whole
  application at once, and `approval_reject_limit` (3) rejections of the type within an hour block the application from
  asking for that type for an hour. With many team admins who may reset at the same time, raise
  `approval_open_per_token` (up to 50); `approval_open_per_account` and `approval_requests_per_hour` still bound each
  confirming person.

## Approvals for application actions: column

Application actions (T-89, stage B) use the column `approval.nonce` — the `state` an application sends with the browser
entry (it goes back in the return address and into the confirmation as `nonce`). Existing rows get `NULL`. Application
actions use the `approval` table of schema 22 otherwise: `class='app'`, `app_id`, `requester_kind='app'`,
`requester_ref` = the service account's id, `return_url` for the browser entry, `issued_at` when the confirmation was
handed out. The confirmation itself is never stored.

- **Switch:** `approvals_enabled=True` and an `approvals` block in the application's `apps` entry (`types` or
  `types_file`, optional `return_urls`, or `types_from`). Without it nothing changes; without `approvals_enabled` there
  is no approval key and no `/auth/approvals/jwks.json`.
- **Types:** the operator writes them (an application ships its types as a JSON snippet in its docs). A `types_file` is
  read at the start and again when it changes (size or modification time); `config_check` checks it at construction —
  a file broken later loses only the broken types (fail-closed), and a type that disappears ends open requests of it in
  `consumed`/`forbidden` without a confirmation.
- **Audit events (in addition to stage A):** `approval_requested` (`app=`, `entry=browser` for the browser entry),
  `approval_approved` (`app=`), `approval_issued` (id, type, application, hash — the pickup; never the confirmation),
  `approval_denied` (`reason=foreign_type|app_gone`), `approval_throttled` (`reason=per_app_hour`). No field values.
- **Limits:** `approval_app_requests_per_hour` (120) per application and hour in the `flow` table — every request,
  refused ones included; then the limits of stage A per account and per asking service account
  (`approval_open_per_token` counts the application's open requests as a whole).
- **A flood of requests** from an application: revoke its service account's key (panel). Open requests expire.

## Role catalog: table

The table `role_catalog` (`name`, `name_compare` = the casefold for the uniqueness check, `created_at`,
`created_by`); nothing existing changes. Administrators fill it in the panel (*Accounts → Roles*), with
`auth.create_role`, or from the command line; the panel then offers these roles next to `available_roles`. It grants
nothing — accounts hold their roles in `users.roles` as before.

- **Command line** (works on the database file, starts no TinySesam; changing needs the configuration, which says what
  it owns):

  ```
  # --config: a TinySesamConfig or a TinySesam object (its configuration is taken)
  tinysesam roles list   --db auth.db [--config mod:attr]
  tinysesam roles create --db auth.db --config mod:attr editor
  tinysesam roles delete --db auth.db --config mod:attr editor
  ```

- **Deleting** is refused while anything holds or waits for the role: accounts, API key scopes (not revoked, not
  expired), OAuth service scopes, open invitations and pairing codes, pending approvals that would add it, permissions
  assigned to it (T-100). Remove it there first; nothing cascades. A role that is one level of a role level entry goes with the whole entry (panel).
- **Start messages:** a catalog row with a comma, a control character or surrounding spaces (written by hand; never
  offered); a catalog role the configuration names too (redundant — delete the row, the role stays known); a role
  level ladder without an entry or an entry missing a level role among the known roles.
- **Audit events:** `role_created`, `role_deleted` (`name=` percent-encoded, `via=panel|cli|code`, `entry=` for a role
  level entry) and `role_delete_refused` (`where=users|keys|services|links|approvals|permissions`).

## Permissions: tables (schema 27)

Schema 27 (T-100, ADR-17) adds two tables; nothing existing changes.

- `app_permission` — what an application declares: `app` (the id in `apps`), `name`, `label` and `description` (JSON
  language → text), `danger`, `suggested_roles` (JSON), `source` (`config` = `apps[id].permissions`, registered at
  every start; `app` = `register_permissions`), `registered_at`, `orphaned_at` (set when it left its manifest; then it
  grants nothing).
- `role_permission` — which role holds which permission of which application: `role`, `app`, `name`, `active` (0 = the
  permission was orphaned meanwhile, or its role left the configuration and the catalog; shown, grants nothing, also
  after it comes back, until an administrator assigns it anew), `granted_at`, `granted_by`. Deleting a permission deletes its rows (only an orphaned one can be deleted).
- **Audit events:** `permissions_registered` (`app= source= added=… updated=… returned=… orphaned=…`, only when
  something changed), `permission_granted`, `permission_revoked` (`app= permission= role=`), `permission_deleted`,
  `permissions_suspended` (`reason=role_removed <role>:<app>/<permission> …`, B-19).
- **Start:** the configuration's manifests are registered; an application whose configured permissions are gone gets
  an empty manifest — its configured permissions become orphaned, never deleted silently. Assignments of a role that
  is neither in the configuration nor in the catalog any more are suspended (B-19; audited once) and named in a
  security-log warning at every start until an administrator withdraws them (panel: the column marked "Role removed",
  or `auth.revoke_permission(role, permission, app=…)`). Such a role grants nothing even before that start.
- **While running** (B-20): when a role leaves the configuration (a changed `available_roles`) or the catalog, its
  assignments are suspended at the next permission check or assignment read — audited and named as at a start — so
  the role coming back without a start in between holds nothing until an administrator assigns again. Named limit: a
  role that leaves and returns with no check in between is not seen gone.

## Pairing code for people's programs: columns

The columns `oauth_code.consent_via` and `oauth_grant.consent_via` (`NULL` for
every existing row = allowed on the consent page, `pairing` = through a pairing code). The codes themselves live in
`magic_token` (purpose `oauth_consent_pairing` until redeemed, `oauth_consent_armed` after), only as a digest, and go
with the account's other one-time tokens on a lock, a reset or "end all sessions" and in `gc()`.

- **Switch:** `oauth_pairing_consent_enabled` (off), `oauth_pairing_consent_minutes` (15, 1–60). Off again: both routes
  answer `404`, an armed code skips nothing, connected programs stay connected.
- **Audit events:** `oauth_consent_pairing_issued` (`resource=`, `expires_at=`), `oauth_consent_pairing_redeemed`,
  `oauth_consent_pairing_denied` (`reason=malformed|unknown|kind|used|expired|account`), `oauth_consent_pairing_unused`
  (an armed code did not cover a request: `reason=fetch_site|redirect|client|resource`), `oauth_consent … via=pairing`
  (or `via=page`) with `fetch_site=`, and `fetch_site=` on `oauth_authorize`. The security log has
  `reason=oauth_consent_redeem_<why>` for every failed redemption (fail2ban).

## First sign-in through a one-time link: codes, hint, target (T-94)

Three settings shorten the first sign-in of a person who got a link (account API, panel, `create_signin_link`). **No
schema change**: the target lives in the token's existing payload (`magic_token.payload`, key `next`), as it did for
the mailed link.

- **`recovery_codes_enabled=False`** — the TOTP setup goes straight on without the code page and creates no codes;
  `/auth/totp/recovery` answers `404`, the account page offers no code action, `generate_recovery_codes` raises
  `ConfigError`, and a code typed at `/auth/totp` counts as a wrong code (neither accepted nor used up, no
  `recovery_used` line). Codes created before stay in `recovery_code`; switching back on makes them valid again —
  that is the way back. A lost authenticator then needs a reset: the admin panel's TOTP reset (account page, with a
  step-up, T-98), `tinysesam reset-totp --db <file> <user>`, an application's `reset_access` (scope `users:reset`) or
  the application's own code (`totp_disable`, `grant_mfa_enrollment`, `create_signin_link`). The start warns when the
  panel is off and no application has `users:reset`.
- **`totp_app_hint`** — `{"en": …, "de": …}`, shown escaped above the QR code (`lang`, else `en`, else the first
  entry). A text longer than 300 characters, with a control or format character or a line break is a start error.
- **`next` / `apps[…].provisioning.welcome_url`** — where the link leads once the setup is complete. Checked when it is
  given (`400 next_invalid`, start error for `welcome_url`) and again at the door against the configuration of the
  moment: a host removed from `trusted_redirect_hosts` meanwhile sends the person to `login_redirect`. Audit
  `signin_link_issue … next_host=<host>` (or `next=path` for a relative target), never the address.

## Sign-in methods and their strength

**By default TinySesam is single-factor:** a password alone signs in completely. A second
factor applies only when the user sets up TOTP (then it is required at every login) or the
operator enforces a chain (`login_chain=["password", "totp"]`, `login_chain_strict=True`).

Without a chain the **classic policy** applies: one identifying factor, plus TOTP *if* the
account has one. From this follow ways of differing strength to the same account:

| Way (factor) | What it proves | TOTP afterwards (without chain) | Remark |
|---|---|---|---|
| Password (`password`) | knowledge | yes, if set up | LDAP also runs as `password` |
| PIN (`pin`, with `pin_login`) | knowledge (short) | yes, if set up | weaker than a password, deliberately allowed as first factor (ADR-8); lockout via `pin_max_attempts` and the series (`account_max_consecutive_failures`). If a strict chain requires the PIN behind another factor, it is never first factor: no field on the login page, `/auth/pin` without a session 404 (G7, `pin_as_first_factor()`) |
| Passkey (`passkey`) | possession + user verification (`passkey_user_verification="required"`) | **no** — counts as fully valid on its own | strongest way when UV is enforced (B2-10) |
| Sign-in link (`magic`) | access to the mailbox | yes, if set up — likewise a passkey, also in a chain like `["magic"]` and in route chains `require(factors=[…])` (`magiclink_require_second_factor`, default on) | without a second factor the mailbox is the only factor (ASVS 6.3.6) |
| OIDC (`oidc`) / SAML (`saml`) | what the provider has checked | yes, if set up locally | TinySesam does not see whether the provider demanded MFA |
| Password reset by link | mailbox → new password | yes, at the subsequent login | ends all sessions, does not sign in by itself |
| Recovery code | replacement for TOTP, one-time | — | only in the TOTP step; none with `recovery_codes_enabled=False` (T-94) |
| API key | possession of the key | never (no interactive factor) | as an automation key carries no admin flag, reaches no step-up route (R6-5, R3-3) and changes no password (`POST /auth/password`, `change_password`: 403, since 0.22.0) |

**The PIN as follow-up factor** (G7, since 2026-09-26): After the first factor of a chain,
`/auth/pin` asks only for the PIN of the account of the half-open session, without a name field — also with `pin_login=False`
(before a dead end); likewise with a full session in a route chain. The half-open session counts there
only if the global `login_chain` requires the PIN, it is still missing and — in a strict
chain — it is the next step (since 2026-09-27): In classic mode with `pin_login=False`, `/auth/pin`
otherwise checked the PIN for everyone who had only the password (wrong 401, right 303), and in
`password → totp → pin` a PIN stood in the session before the TOTP whose order could afterwards never be
fulfilled. Otherwise it is the guest path (or 404). Failed attempts there count in the
series as `pin_chain`: A self-service reset does not clear them (like TOTP — only whoever has
the first factor produces them), the full sign-in, the password reset in the panel and `tinysesam unlock`
do. Failed attempts of a PIN as first factor (without a session) are still cleared by the reset (R2-2). In a
**non**-strict chain the PIN with `pin_login=True` remains at the same time a first factor, even if it comes
last — guessable without a password, and the reset clears these failed attempts; the configuration check warns
there. If it should be only a follow-up factor: `pin_login=False`.

**The way out of the series lockout** (since 2026-09-27): If the failed attempts after the password
(TOTP, `pin_chain`) alone reach the limit, a password reset does not lift the lockout. Lockout notice
and security log (`Sign-in for user=… locked: … Lift: …`) then do not name the reset: the
notice names only the operator (`tinysesam unlock`, password reset in the panel), the log in addition the sign-in
by another way; the
sign-in page shows everyone the same text ("Ask the operator for approval; if the failed attempts
were for the password, a password reset also helps") — a separate text per kind would reveal that someone is guessing the
second factor and the account therefore exists. The audit row `lockout_series` arises exactly at the
transition of the settled state across the limit (since 2026-09-27; before also when a
simultaneous full sign-in had already ended the series).

**The strength of an account is that of its weakest enabled way.** An account with TOTP or
passkey is protected via the sign-in link just as well as via the password — without a second factor
the sign-in link is as strong as the mailbox. This also holds in a route chain like
`require(factors=["magic"])`: if the account has TOTP or a passkey, it requires it after the link
(G10, since 2026-09-26; until then the mailbox alone opened the route). **A route chain
only tightens the global rule** (PO decision 2026-09-27, "align"): if the session still owes the
global sign-in a factor — TOTP of an account that has one, or the next step
of the `login_chain` —, it goes there first, even with `require(factors=["password"])`; only afterwards
does the route's list count. Until then the route chain overrode the global policy, and
`["password"]` let an account with TOTP in with the password alone.
ASVS 6.3.4 ("all ways equally strong") is nevertheless **not** met by default — the sign-in link without a second factor stays
as strong as the mailbox; a chain does meet it.

## What is missing for ASVS Level 3

TinySesam targets Level 2. Four requirements from V6.3 (ASVS 5.0) belong to Level 3 (B1-12). Since
2026-09-24 three of them are met (6.3.5, 6.3.7, 6.3.8 with confirmation), 6.3.6 for accounts with
a second factor:

| ASVS | Requirement | Status |
|---|---|---|
| 6.3.5 | Notify users of suspicious sign-in attempts | met as soon as sending is configured: if an account lockout takes effect (window or series), a notice goes to the proven address — at most one per lockout window, without a link (`notify_login_failures`, default on). Looked up and sent in the background, the response reveals neither existence nor runtime |
| 6.3.6 | Email neither as sole nor as second factor | partly (PO decision 2026-09-24, option C): if an account has TOTP or passkey, the sign-in via the sign-in link requires it in addition (`magiclink_require_second_factor`, default on; `False` = the link suffices). Accounts without a second factor are still signed in by the link alone — there the mailbox is the only factor. Strictly met only without `magiclink_enabled` |
| 6.3.7 | Notify users after a change of their credentials | met via the opt-in hook `on_security_event` (H-6): it runs as soon as a sign-in factor is created, changed, removed or consumed (password including reset, PIN, TOTP, recovery codes, passkey), also when an admin intervenes in the panel, and since 2026-09-24 also on the revocation of API keys (`api_key_revoked`, collectively `api_keys_revoked`). The hook sends the mail (see SECURITY.md). Without a hook it only logs. Renaming (account page since 2026-09-25, panel since 2026-09-26) reports `username_changed`, the confirmed address change of the account page `email_changed` (the old address gets a notice anyway); `tinysesam rename` and `store.set_email` directly are operator tools and do not trigger the hook |
| 6.3.8 | Valid accounts not derivable from failures | met with `signup_verify_email=True`: same response and computing time at login (`dummy_verify`) and at registration (the same work in both branches, 2026-09-24). Without confirmation, registration inevitably reveals taken addresses (immediate sign-in vs. 409) — the configuration check warns |
