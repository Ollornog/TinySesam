# Changelog

All notable changes. Format loosely based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed

- ci: pin buildx `v0.37.1` → `v0.39.1` in `release.yml` (the `version` input is not seen by Dependabot).

## [0.41.2] — 2027-01-01

### Changed

Patch release cut by the release automation after Dependabot merges:

- deploy: bump the caddy-gate group (#747)

## [0.41.1] — 2027-01-01

### Changed

Patch release cut by the release automation after Dependabot merges:

- ci: bump the all group in /deploy/gateway with 2 updates (#746)
- ci: bump the repokit-workflows group with 3 updates

## [0.41.0] — 2027-01-01

No API break, no schema change. One behaviour changes for whoever signs in through an OIDC provider with the re-check
on (`oidc_session_refresh_minutes`, the default): TinySesam now asks for `offline_access` where the provider lists it,
so an OIDC session ends when the provider revokes it, not when the provider's own sign-in session runs out; a provider
with a consent screen asks once per client for the new scope. Who needs the release: anyone behind Pocket ID or
Keycloak whose OIDC sessions end an hour (or the provider's session duration) after the sign-in although
`session_ttl_hours` is longer (B-39). `oidc_offline_access=False` keeps the behaviour of 0.40.x.

### Fixed
- **An OIDC session no longer ends with the provider's own session** (B-39). Without the scope `offline_access`
  Pocket ID and Keycloak bind the refresh token to their browser session: when that ends (Pocket ID's "session
  duration", one hour in older installations, fixed from the sign-in and not renewed by use) the provider revokes the
  grant, the next re-check hears `invalid_grant`, and TinySesam had to end the session (`oidc_revoked
  reason=invalid_grant`) — in front of such a provider a 30-day sliding session lasted about an hour. New
  `oidc_offline_access` (default on; gateway `TINYSESAM_OIDC_OFFLINE_ACCESS=0` switches it off): with the re-check on,
  every client's authorization request (also those of `oidc_clients`) carries `offline_access` when the provider lists
  it in `scopes_supported`; a scope already in `oidc_scopes` is not added twice, a provider that does not list it is
  not asked. Revocation still follows the provider: a blocked or deleted account, a withdrawn group and "sign out
  everywhere" at the provider end offline grants too, and the session at the next re-check. Existing sessions keep
  their old refresh token until the next sign-in. Tests in `tests/test_oidc_offline_access.py`, against a provider
  stand-in with Pocket ID's rules.

## [0.40.0] — 2026-12-29

Nothing breaks: every addition is off by default, and an application in header or token mode sees no change. Who needs
the release: an application behind the gate that serves API keys, OAuth tokens or app passwords and does not want to
trust `Remote-*` by network address alone — it switches on the identity token and checks it with the Go client's
`SignedHeaderMode`; and an application that checks at start which roles carry its permissions.

### Added
- **A signed identity for every request let through: the identity token** (T-269, ADR-21; found by an application's
  review: header mode trusted `Remote-*` by the peer's network address, and one wrong trusted network gave an
  administrator without a sign-in). With `identity_token_enabled` (gateway: `TINYSESAM_IDENTITY_TOKEN=1`) every 200 of
  `/auth/forward` — browser session, API key, OAuth access token, app password — carries `X-TinySesam-Identity`: a JWS
  (`EdDSA`, `typ: tinysesam-identity+jwt`) whose claims are exactly the slots of the `Remote-*` headers of the same
  answer, `ts_auth` the real way in, `aud` the host with the required roles, valid `identity_token_ttl_sec` (default
  60, 10–300; gateway `TINYSESAM_IDENTITY_TTL_SEC`). It is signed with a key of its own (purpose `identity`:
  `TINYSESAM_IDENTITY_KEY`, `identity_key_file`, else `key_material`; `tinysesam keys list|rotate|retire --purpose
  identity`), served at `/auth/identity/jwks.json` (`TinySesam.identity_jwks()`, only with the switch on). Never a
  cookie, never verified by the gate key: the rule "no gate token for an API key" is unchanged. Issued only for the
  hosts a gate token is issued for; a token above 4096 bytes is not sent and logged. `diagnose` names the key's source,
  `config_check` refuses it without forward auth and warns without a protected host or with the identity key in the
  database next to `<db>.key`.
- **Signed header mode in the Go client** (`tinysesam.SignedHeaderMode`, spec `gate-client.md` §4a): the identity
  comes from the claims of the identity token (`IdentityJWKSURL` through `HTTPClient`, or `IdentityKeys`; the gate and
  approval key sets are refused), every configured `Remote-*` header must equal its claim byte for byte, a header twice
  or `Remote-*` without a token is refused — new error class `header_mismatch` — and the default clock leeway is 10 s.
  Tenants are checked as in the other modes, and `TokenHosts` serves many tenant hosts from one Gate: with tenants
  TinySesam signs every tenant with the instance's one identity key (lent by `main` like the gate key;
  `keys rotate --purpose identity --tenant` is refused). Vectors `spec/vectors/identity.json` (format 1) from
  TinySesam's own `/auth/forward` (`scripts/_identity_vectors.py`); the Python, Rust, JS/TS and PHP clients list them as not
  implemented yet (T-270). In token mode `JWKSURL` refuses the identity key set.
- **An application reads which role carries which of its permissions** (T-271): `GET /auth/api/apps/{id}/permissions`
  with the automation key of the application's own service account (scope `permissions:read`, the same as for an
  account's permissions) returns the effective mapping as the checks evaluate it — the current permissions, each role
  holding at least one with its names (a role that left the configuration is left out), `admin_implies_permissions`
  and what administrators get. Read-only, never another application's mapping, at most 30 reads per minute and
  application. Library: `TinySesam.permission_map(app)` (tier B); Go: `FetchPermissionMap`, `PermissionMap.Of`,
  `PermissionMap.RolesWith` (the group `admin` resolves to what administrators get), `PermissionMapError`,
  `AdminGroup`. Spec §3.4 names it as an optional client addition.
- **Proxy templates pass the identity token on** and strip one sent by the client on every path, share paths
  included (Caddy, Caddy with the gate, nginx, nginx by path, Traefik, the quickstart and home-network Caddyfiles);
  `deploy/forward-auth/acceptance.sh` checks a running gate for a forged `X-TinySesam-Identity` (with a session and on
  the share path).

### Fixed
- **The example READMEs read the claim token without `cat`** (`deploy/ex1`, `ex3`, `ex4`, English and German): the
  gateway image is distroless and has no `cat`; they now use `docker compose exec tinysesam python -c
  "print(open('/data/<db>.claim').read())"`, as `docs/OPERATIONS.md` does. `tests/test_repo.py` refuses a shell tool
  run inside the TinySesam container in any doc (with a self-probe).

## [0.39.1] — 2026-12-29

### Changed

Patch release cut by the release automation (image rebuilt).

### Fixed
- **The gateway can switch on the sliding lifetime** (B-38, found when rolling out T-268): 0.39.0 added
  `session_ttl_sliding` and `session_max_days`, but the gateway without a configuration file reads only its
  environment variables, and none set them — nor the lifetime, fixed at the preset's 7 days. New:
  `TINYSESAM_SESSION_TTL_SLIDING` (1 = on, default 0), `TINYSESAM_SESSION_MAX_DAYS` (default 0, no cap) and
  `TINYSESAM_SESSION_TTL_HOURS` (default 168; 720 = 30 days), also as an overlay over a configuration file.

## [0.39.0] — 2026-12-29

### Changed

Patch release cut by the release automation after Dependabot merges:

- ci: bump taiki-e/install-action from 2.91.8 to 2.91.9 (#728)
- ci: bump fastapi in /deploy/gateway in the all group (#727)
- deploy: bump github.com/cenkalti/backoff/v7
- ci: bump composer from 2.11.3 to 2.11.4 in /clients/php/ci (#725)
- deploy: bump the caddy-gate group (#723)
- ci: bump php in /clients/php/ci (#724)
- ci: bump taiki-e/install-action from 2.90.19 to 2.91.8
- ci: bump the repokit-workflows group across 1 directory with 3 updates (#680)
- ci: bump golang in /deploy/forward-auth/caddy-gate (#692)
- ci: bump composer from '5b2137f' to '7300b1d' in /clients/php/ci
- ci: bump golang in /clients/go/examples/ex1
- chore(deps): bump the all group across 2 directories with 6 updates (#684)
- ci: bump traefik from v3.8.0 to v3.8.1 in /tests/proxies
- ci: bump node in /clients/js/examples/ex3
- ci: bump node in /clients/js/examples/ex4 (#686)
- deploy: bump rclone/rclone from 1.76.0 to 1.76.1 in /deploy/quickstart (#679)
- chore(deps): bump the codeql group across 1 directory with 3 updates
- chore(deps): bump taiki-e/install-action from 2.90.18 to 2.90.19
- client-js: bump the all group across 1 directory with 2 updates

**No breaking API change, no schema change.** A 0.38.x database opens as it is. **Who needs it:** anyone who signs
in through an OIDC provider and wants a session to outlive a day without a visit — up to now the re-check signed such
a session out on the first request after 25 hours, whatever `session_ttl_hours` said (B-37) — and anyone who wants
"stay signed in" to count from the last visit instead of the sign-in (`session_ttl_sliding`, `session_max_days`,
T-268, off by default). Upgrading changes one behaviour: after a pause of more than
`oidc_session_max_unverified_hours`, the first request waits once for the provider's answer instead of being signed
out. Also: the test suite passes with SQLite 3.55.0.

### Added

- **Sliding session lifetime** (`session_ttl_sliding`, default off, T-268): `session_ttl_hours` and `session_ttl_transient_hours` count from the last visit instead of from the sign-in. Every request with the session renews it (TinySesam's pages and API and every check of an application behind the gate, at most one write a minute), so with a 30-day lifetime 30 days without a visit sign out. Half sessions and superseded tokens in their grace period never slide. `session_max_days` is the optional hard cap from the sign-in; without one the persistent cookie (and an app host's connection cookie) lives 400 days, the most a browser keeps. Tests in `tests/test_session_sliding.py`.

### Changed

- Dependency updates of 2026-12-28 in one pull request instead of 21 (#695–#720): the merge rule requires an up-to-date branch, so each Dependabot pull request would have rerun the full suite after every other merge. Includes all indirect modules of the caddy-gate image (first run of the new `gomod` setting), except quic-go/qpack, which now move only with Caddy: quic-go 0.67 breaks the build of Caddy 2.11.9 (`h3qlog.DefaultConnectionTracer`). client-js: fast-check 5 has no default export; the property test imports the namespace.
- Dependabot (`gomod`, `/deploy/forward-auth/caddy-gate`): the `x509roots/fallback` submodule of `x/crypto` moves with Caddy, like quic-go. Dependabot resolved it against `x/crypto` itself and failed every weekly run, though the grouped PR was still opened.
- Dependabot (`gomod`, `/deploy/forward-auth/caddy-gate`) now also bumps indirect modules (`allow: dependency-type: all`), grouped into one PR a week. Security updates only see the GitHub advisory database and missed a finding listed only in the Go vulnerability database (B-36).
- Dependabot: PyPI is now the only Python index of the `uv` entry (`registries:` with `replaces-base: true`), the cause fix for a failing hash refresh (`unknown url type: '/pypi/<name>/json'`, blank index URL of the `git_source` credential; upstream dependabot-core#12260). Test in `tests/test_repo.py`. To be removed once the upstream fix is released.
- CI `repeat`: the job sets `CI_KERNE=4` (the four vCPUs of a public repository's standard Linux runner), so `tests/run_all.py` runs four suites at a time instead of the default two. Both passes cover the same suites in the same tree; the job took 22–28 minutes before.

### Fixed

- **OIDC re-check after a pause** (B-37): the upper limit without a successful re-check (`oidc_session_max_unverified_hours`, 25 h) counted from the provider's last yes, and the re-check runs only on a request, so whoever made no request for more than 25 hours was signed out on the next one before the provider was asked. An OIDC session therefore never outlived a day without a visit, whatever `session_ttl_hours` said. When no exchange ran since the last yes, that request now asks the provider first and waits for the answer (a parallel request waits for the same exchange): a yes lets it in, a no or no answer ends the session as before. Tests in `tests/test_t13_decisions.py`.
- `test_tenant_lifecycle.py`: the probe for a backup whose damaged page makes SQLite's error message invalid UTF-8 found no such copy with SQLite 3.55.0 (the CPython standalone of uv 0.13.16), which answers every damaged copy with a readable `sqlite3.Error`, and failed. The guard in `check_backup` stays for older builds; the test now proves it on every build with a connection that raises the `UnicodeDecodeError` such a page raises, and with the real file where the SQLite still produces one. Red without the guard on 3.53.1 and 3.55.0. Test-only change.
- `tinysesam-caddy-gate` image: Go modules `x/net` 0.62.0 → 0.64.0 (GO-2026-7051, High, excessive CPU in IDNA processing), `x/crypto` 0.59.0 → 0.60.0 and `chi` 5.4.0 → 5.5.0 (GO-2026-6824). `image-probe` had been red on every pull request since 2026-12-17 (B-36).
- `test_stepup_browser.py` (S3): after the refused deletion the test waited only for the address `/auth/reauth`, which changes when Chrome commits the new document, and then set the password field the parser had not reached yet (`querySelector` gave null; red `repeat` on `main`, 2026-12-14). It now waits for the field too. Proven with a throttled download of the reauth page: red without the wait, green with it. Test-only change.
- Nightly fuzz job (`test_fuzz_admin.py`): the panel target compared every `setting` row before and after a request, so the store's own `clock_state` (rewritten by any write at most once a minute) turned a request that crossed that minute into "admin changed the hardening". The row is no longer part of the compared state, and every example now starts with the clock write due, so the short run covers the case. Test-only change.
- `scripts/check.sh`: a repo `.venv` made before the `[test]` extra existed lacked Hypothesis, so the fuzz suites skipped silently in the fast pre-push. `check.sh` now installs the extra into `.venv` (or fails loudly for another interpreter), and the repo pre-push extra turns a changed fuzz suite without Hypothesis red.
- CI: the auto-merge's `release_files` lacked `clients/go/README.md`, which `scripts/_release.py` bumps since #336, so a release PR of the automation waited without a merge (v0.38.1). The list now matches the release script, and `tests/test_repo.py` keeps the two equal.
- CI `gate-caddy`: the reference-stack step reads the release tag through the API with the job token instead of an anonymous `git ls-remote` (the checkout keeps no credentials), which GitHub once answered with 403. A missing tag is an empty list; any other failure stops the step.

## [0.38.1] — 2026-12-13

### Changed

Patch release cut by the release automation after Dependabot merges:

- ci: bump taiki-e/install-action from 2.90.11 to 2.90.18
- ci: bump actions/setup-node from 7.1.0 to 7.2.0 (#664)
- ci: bump registry from 3.1.2 to 3.1.3 in /tools/rehearsal (#669)
- ci: bump the all group across 1 directory with 5 updates (#670)
- client-rust: bump http in /clients/rust in the all group (#666)
- ci: bump cryptography from 50.0.2 to 51.0.1 in /deploy/gateway (#663)
- ci: bump the all group across 1 directory with 4 updates
- ci: bump node from '0b8e30c' to '454d0b0' in /clients/js/examples/ex4
- ci: bump node from '0b8e30c' to '454d0b0' in /clients/js/examples/ex3

Patch release: glibc fix in the gateway image, fuzz suite repairs, Rust client lockfile. Housekeeping: the contact
address is now mail@ollornog.de (no behaviour change).

### Security — glibc in the runtime base

- **The gateway image now carries glibc 2.41-12+deb13u6** (libc6): the distroless runtime base is pinned to its rebuilt `nonroot` digest `90ec1ffe…`. This closes two High findings in 2.41-12+deb13u5 (CVE-2026-136270, CVE-2026-84243) plus four Medium and two Low ones; no scan exception was added while waiting for the rebuild. The Go client example image moves with it.

### Fixed — fuzz suites

- `tests/test_fuzz_admin.py`: the planted error of the `hoster_api` self-probe now lets only host-name characters through. Its old stand-in ("any text is a host") also let a scheme through, which crashes the tenant's build (`base_url`); Hypothesis 6.17x finds that crash next to the broken rule, and a self-probe accepts only broken rules — red in `release` (verify) and in every full CI run since. The product is unchanged.
- `tests/test_fuzz_http.py`: the `approvals_api` target no longer expects anna's browser to open an approval whose `subject` the fuzzer turned into another active person (the account another target created) — that page is a 404 by design, and the check now pins exactly that (red in the nightly long run).

### Security — Rust client lockfile

- **Rust gate client lockfile**: `serde`, `serde_core`, `serde_derive` 1.0.229 → 1.0.230 (1.0.229 is yanked; `cargo audit --deny warnings` in `client-rust` was red on main). No behaviour change.
- CI: the `repeat` job (the suite twice) may take 45 minutes instead of 30. Two full runs took 22–28 min on `ubuntu-latest`, and the run of this change was cancelled at 30 min in its second pass.

## [0.38.0] — 2026-12-08

### Fixed
- **The reauth page confirms with a passkey** (B-33, found in the passkey acceptance T-261): `/auth/reauth` offered TOTP, PIN and password only, so a passkey could not refresh a session's step-up window, and an account with a passkey only was told to sign in again. The page now offers "Confirm with a passkey": `POST /auth/reauth/passkey` (new, tier B) returns WebAuthn options whose challenge is SHA-256(`"tinysesam-reauth:"` ‖ nonce ‖ session ‖ account), the nonce kept for one request of this session; the answer goes to `POST /auth/reauth` (new field `webauthn`) and is consumed whatever the outcome. A gesture made for the sign-in, an approval or an administration action does not fit, nor one of another session. Success makes the session fresh exactly like a typed secret (new token, audit `stepup`). `stepup_options()` names `passkey` (after `totp`, `pin`, `password`), and `stepup_methods`/`stepup_strict` accept the name (`passkey_enabled` must be on).
- **An account page action refused for step-up says so after the confirmation** (B-35): the browser went to the reauth page and back, but the refused action (deleting a passkey, for example) had not happened and nothing said so. The way back now carries `ts_again=1`, and the account page (and its action pages) shows "Confirmed — but the action was not carried out. Please do it again." (en/de), then takes the marker out of the address. The refused request is deliberately not replayed.
- **The rejection line of a name binding names only the way that works** (T-266): for the reasons `local_sign_in` and `privileged_account` it no longer points to `federation_bind_existing`, which refuses those accounts too — only `federation_unbind` lifts them.

### Changed
- **Sign-out no longer sends `Clear-Site-Data: "cache"`** (B-34, takes back that part of T-52): Chrome holds the sign-out's navigation until it has walked its whole disk cache — measured with headless Chrome 158 and a filled cache at 225 ms to 12.6 s (median 5.3 s over five runs) against 55–58 ms without the header. ASVS 14.3.1 rests on `Cache-Control: no-store`, which every TinySesam response already carries (pinned by `tests/test_csp.py` and now `tests/test_response_hardening.py`). An application whose own pages show account data sends `no-store` on them; one that wants the header anyway sets it on the response it passes to `auth.logout()`.
- **The audit line `stepup` names the method** (`amr=password|pin|totp|passkey`, B-33).
- **The tier-A clock is measured since 0.26.0** (T-267): both READMEs said "counted from 0.22.0"; `tests/test_api_surface_tags.py` measures it since v0.26.0.

### Security
- **Rust gate client lockfile**: `serde_json` 1.0.154 → 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650); `cargo audit` is green again.

## [0.37.1] — 2026-12-07

### Changed

Patch release cut by the release automation (image rebuilt).

### Security
- **The gateway image now carries OpenSSL 3.5.10** (libssl3t64 3.5.10-1~deb13u1): the distroless runtime base is pinned to its rebuilt `nonroot` digest. This closes nine High findings in 3.5.9 (CVE-2026-107493, CVE-2026-107494, CVE-2026-107496, CVE-2026-121482, CVE-2026-124709, CVE-2026-84786, CVE-2026-88823, CVE-2026-95691, CVE-2026-95692); the temporary scan exceptions are removed. The Go client example image moves with it.

## [0.37.0] — 2026-12-06

**No breaking API change, no schema change.** A 0.36.x database opens as it is. **Who needs it:** anyone who signs in
through SAML or LDAP federation — a security fix (B-32, affected 0.20.0 to 0.36.1): whoever controlled a name at the
configured SAML identity provider or in the LDAP directory could take over the local account of the same name, the
local administrator included. Installations with OIDC only were not affected. Upgrading changes one behaviour: a local
account with its own password, passkey or an administrator right is no longer bound by its name at the first SAML or
LDAP sign-in; `auth.federation_unbind(source, user_id)` opens it on purpose. New besides, on the way to 1.0: the CI
compares tier A with the latest release tag, the stability promise from 1.0.0 is written down, and releases are cut by
the release automation. The gateway image still carries Debian's OpenSSL 3.5.9 until its pinned base is rebuilt.

### Security
- **A local account is no longer bound to a SAML or LDAP identity by its name when it has a holder here or a large
  right** (B-32, affected 0.20.0 to 0.36.1). Whoever controlled a name at the configured SAML identity provider
  (self-registration, or an administrator there) or in the LDAP directory took over the local account of the same name
  within `federation_name_binding_days` — on a fresh installation the local administrator too, because the window runs
  from the first start and from each account's creation. Reproduced with really signed assertions through
  `/auth/saml/acs`: the NameID `admin` signed in as the local `admin` with its administrator right; via LDAP a
  directory entry `admin` with another password did the same. OIDC was not affected (it never binds by the name). Now
  the one decision for sign-in and existing-account binding (`_rebinding_reason`) refuses an account with its own local
  password or passkey (`local_sign_in`) or with the administrator, owner or service right (`privileged_account`), two
  new reasons in `NAME_BINDING_REFUSALS` (tier B, only members added); the source's own origin placeholder is replaced
  as before, and a pre-created account without own credentials keeps binding. `federation_bind_existing` reports
  accounts with a local password only, as before, and refuses administrators. The startup line counts only the
  accounts the next sign-in can really bind and is silent when there are none. **Upgrading:** an installation that
  switches local accounts over to LDAP or SAML no longer gets them bound at the first sign-in — the sign-in is refused,
  the audit line `<source>_name_binding_closed` carries the reason, and the security log line names
  `auth.federation_unbind(source, user_id)`, which opens the account for its next sign-in.

### Added
- **CI compares tier A with the latest release tag** (T-263, M-5): `tests/test_api_surface_tags.py` reads
  `tests/api_surface.json` at the latest release tag reachable from HEAD and in the checked-out tree and fails on every
  tier-A entry of the tag that went away, broke or dropped below tier A. Until now only the committed baseline was
  compared, and a tier-A break accepted with `--update` showed only in the diff. A break may land only with a breaking
  version in `pyproject.toml` (from 1.0 a new major, before 1.0 a new minor, which restarts the M-5 count). Without a
  release tag (a shallow clone) the suite fails with the cause instead of skipping; the CI jobs that run it check out
  the whole history with its tags. It also prints the M-5 clock: tier A has not changed since 0.26.0.
- **The stability promise from 1.0.0 is written down** (T-264, M-5): "From 1.0.0, tier A breaks only in a new major
  version; tier B keeps its rule (a `DeprecationWarning` for two minor versions, a tier-B route announced in the
  CHANGELOG under “Deprecated” two minor versions ahead); tier C and everything unnamed carry no promise." It stands
  word for word in the introduction of `API.md`, `README.md`, `docs/OPERATIONS.md` and the milestone, translated in
  `i18n/README.de.md`; `tests/test_repo.py` is red when one of the five places differs (source: `STABILITY_PROMISE` in
  `scripts/_api_docs.py`). `SECURITY.md` names the supported line after 1.0: security fixes only for the latest minor
  version of the current major version, no backports to the previous major version.

### Changed
- **A release is cut by the release automation, not by hand** (T-262, M-5): `scripts/_release.py` no longer ends with
  "Set the tag: `git tag -a …`" and "check the artifacts yourself". Its guidance leads to the automation: the
  maintainer's go is `gh workflow run release.yml -f automatik=vorbereiten -f stufe=<level>` (minor and major with the
  target version as `-f version=X.Y.Z`), the app's release pull request is merged after its required checks, `taggen`
  sets the tag, and the tag run's job `release-verify` checks what came out. `python3 scripts/_release.py --how
  patch|minor|major` prints the whole path with the next version. The summary at the top of a minor or major release
  ("who needs it") is written under `[Unreleased]` before, so nobody edits the release pull request; the convention is in
  `CONTRIBUTING.md`, "Releasing". `tests/test_repo.py` holds the script to it (no command of the hand path in its source
  or output, the dispatch per level, `taggen` and `release-verify` named). `tests/test_english_code.py` takes the kit's
  input in the form `-f stufe=<level>` as a kit name, in code and in the docs.
- **The surface guard calls a constant that only gained members an extension, not a break** (T-263):
  `SECURITY_EVENTS` with one more event, `FORWARD_HEADERS_DEFAULT` with one more header, `REASONS` with one more reason
  (`only_grown` in `tests/test_api_surface.py`). The guard stays red until `--update` either way; only the label
  changes, and the tag comparison above does not count such a change against tier A.
- **E2E stage: OIDC also against a provider that signs in with a password** (T-260, M-5): `tests/e2e_stage.py` takes
  `STAGE_OIDC_USER`/`STAGE_OIDC_PW` (the provider's sign-in form is filled like the SAML one, e.g. Keycloak) besides
  `STAGE_OIDC_CRED` for a passwordless provider. A provider on the stage's own origin is recognised by its path prefix,
  and a refused password stops the clicking, so the part turns red instead of wandering on. With it the 1.0 candidate
  `5c220d88` ran green on a freshly built stage (`passkey: green · saml: green · oidc: green`); a wrong password at the
  SAML and at the OIDC identity provider each exit 1. Nothing changes in the package.

## [0.36.1] — 2026-12-05

**No breaking change, no schema change, no change to the `tinysesam` package code.** A 0.36.0 database opens as it is.
**Who needs it:** anyone running the Caddy gate image — it is rebuilt with Alpine's current OpenSSL (the 0.36.0 image
carries 3.5.9 with known High findings). The gateway image still carries Debian's OpenSSL 3.5.9 until the pinned base
is rebuilt with 3.5.10 (time-boxed scan exceptions below; a further patch release follows the rebuilt base). Besides:
the `opentelemetry-api` exclusion of 0.36.0 is gone again (1.46.1 fixes FastAPI), and the CI's xmlsec package step
survives a flaky archive.

### Security
- **Image scan: time-boxed exceptions for the OpenSSL findings until the base carries the fix** (`.grype.yaml`): nine High
  findings in `libssl3t64` 3.5.9 of the gateway image (fixed in Debian 3.5.10), nine rules, each `until 2026-12-19`. The fixed
  package is published, but the pinned bases are not rebuilt yet, and a newer upstream digest does not carry the fix either.
  Every rule goes with Dependabot's digest bump; `scripts/_grype_exceptions.py --report` fails on a rule that matches nothing.

### Changed
- **Test kit synced to 0.92.0** with `repokit sync`, no hand edits in `tests/_kit`. The kit no longer names private infrastructure and `hygiene` and `manifest` no longer import each other; two backlog entries are reworded the same way. The backlog index lists milestones only.
- **The `opentelemetry-api` exclusion is gone** (T-257): `!=1.46.0` is removed from `pyproject.toml` and the gateway
  image's `requirements.in`, since 1.46.1 fixes the break with FastAPI 0.165.x. The floor `>=1.45.2` stays (without it the
  lowest resolution takes 1.0.0 with known vulnerabilities).

### Fixed
- **CI: the xmlsec system package step survives a flaky archive and names a runner without Ubuntu archives** (T-258):
  the step "System package for SAML (xmlsec)" in `ci.yml`, `nightly.yml` and `release.yml` runs
  `scripts/_install_xmlsec.sh` instead of an inline `apt-get`. It retries `update` + `install` together (3 tries with a
  pause) and, when the apt sources hold no Ubuntu archive, stops with that cause in the log instead of a bare exit 100.
  `tests/test_install_xmlsec.py` runs it against stand-ins for `apt-get` and `sudo`.

## [0.36.0] — 2026-12-04

**No breaking change, no schema change.** A 0.35.0 database opens as it is. **Who needs it:** anyone who installs
TinySesam with pip — since 2026-12-04 a fresh installation of 0.35.0 pulls `opentelemetry-api` 1.46.0, with which
FastAPI 0.165.x fails on every request; 0.36.0 excludes that version (and keeps at least 1.45.2). The container
images were not affected (their lock lists pin 1.45.3). New besides: the holder's account page shows locks and role
changes made to the account, and approval requests accept an `Idempotency-Key`.

### Added
- **The holder sees locks and role changes made to the account** (T-256): "Recent activity" on the account page and
  `own_events` now also list what another account did to this one — a lock, an unlock, a role change, a password or
  TOTP reset, a granted or revoked enrolment, a display name set by an application — logged under the acting account
  with `uid=` in the detail. They count from the account's creation, are always `by_admin`, never carry the actor's
  IP or the detail, and name the application when its service account wrote them ("by Example", T-249). The gate
  clients' account data (`events` of `account_overview`, spec §8a) is unchanged.
- **`Idempotency-Key` for approval requests** (T-251, draft-ietf-httpapi-idempotency-key-header): `POST
  /auth/api/approvals` with the header answers a retry after a lost answer with the approval made first — the same
  `id` and `match_code`, no second request for the person, no limit counted. The key with another body is `422
  idempotency_mismatch`, while the first request is still being created `409 conflict`; a key belongs to its requester
  (an application's service account, an account's own key) for `approval_pending_sec`, and a failed creation frees
  it. No schema change (the key lives in `flow`, `claim_flow` decides between two requests at once). README (en + de),
  `spec/approval-token.md` §1 step 1.

### Changed
- **The CI job `minimal` runs as three legs** (T-247): since T-246 it ran in the sprint lane of every pull request with
  code and took 9 to 10 minutes, the lane's longest job. `tests/run_all.py --shard K/N` runs leg K of N — the suites
  dealt out in turn, the long ones first (`LONG_FIRST`, measured again), so the legs together run every suite once;
  a broken value is an error, never a full run. The required check `minimal` is now the legs' aggregate, like
  `browser`; `tests/test_ci_aggregate.py` holds the matrix, the shard count and the aggregate's script to it.
- **The pre-push hook runs the pinned ruff when none is on PATH** (T-248): the kit's stage checks the changed
  Python files only with a `ruff` on PATH, so in S7 an unformatted file went out and the CI job `lint` was the first
  to say so. The repository's extra (`.githooks/pre-push.zusatz`) now installs the version of
  `.github/lint/requirements.txt` (hashes) once into the cache `scripts/check.sh` uses and runs `ruff check` and
  `ruff format --check` on the changed Python files; without network it says so and the CI job `lint` stays the gate.

### Fixed
- **A fresh installation works again: `opentelemetry-api` 1.46.0 is excluded** (T-257): released on 2026-12-04, it
  takes one positional argument in `get_logger`, while FastAPI 0.165.x passes three — every request of every FastAPI
  app ended in a `TypeError`. `pyproject.toml` (and the gateway image's input) now say
  `opentelemetry-api>=1.45.2,!=1.46.0`; a narrow exclusion, no cap, removed once FastAPI or OpenTelemetry ships a fix.
  The floor 1.45.2 comes with it: an exclusion alone let the lowest allowed resolution pick 1.0.0, with
  CVE-2026-114603 (fixed in 1.45.1) and CVE-2026-126360 (fixed in 1.45.2). The image keeps its pinned 1.45.3.

## [0.35.0] — 2026-12-04

**No breaking change.** A 0.34.0 database opens and is raised once at the start: the store to schema 31 (additive,
DPoP bindings), with `[tenants]` the hoster database to schema 3 (own providers per tenant). Passwords, TOTP secrets,
API keys and the tenants' keys keep working. An older version refuses the raised files — keep the backup of the update
until you are sure you stay. One thing you may notice: the nginx templates now pass the browser's `Host` and
`X-Forwarded-Method` to the gate; copy them again if you run your own copy.

Milestone M-4 sprints 3 and 4 and three upkeep sprints: export and restore of a tenant as an encrypted package through
the hoster API, restores, key rotations and deletions of one tenant that never overlap across processes, tenant
administrators who choose their sign-in in their own panel — with their own OIDC provider or LDAP directory when the
hoster allows it, behind an outbound guard —, DPoP for service tokens (RFC 9449), one token-mode gate client for many
tenant hosts (`token_hosts`), related origin requests for passkeys, and the modules split below their size limits.
Who needs it: anyone running tenants (export/restore, own providers), and services that want their token bound to
their key. Everything new is off until you switch it on.

### Changed
- **What to set when the provider's session is shorter than the release period** (T-31): the README section "A
  release follows the provider" (en + de) and `docs/OPERATIONS.md` ("Managing federated identities") name the ways
  out — refresh tokens first, then a provider session at least as long as `session_ttl_hours`, with its price (longer
  for every client of the provider, a stolen provider cookie lives longer; revocation unaffected). No configuration
  value: TinySesam cannot see the provider's session lifetime, OIDC publishes none.
- **The sprint lane runs `minimal`, the type check and the fuzz suites when a pull request changes code** (T-246):
  in S6 mypy (`tests/test_types.py`), a fuzz suite and the core install were first red in the closing pre-check — the
  sprint lane had skipped `full` and `minimal`. `minimal` now has its own classifier `classify-code`
  (`scripts/_client_scope.sh code`: any file outside the shared kit's text list is code) and installs mypy, so a sprint
  pull request with code runs every suite without the extras, the type check and the fuzz suites in their short run; a
  sprint pull request of text only still skips it. `tests/test_ci_aggregate.py` runs the classifier against both.
- **A key rotation and a restore of one tenant never overlap** (T-244): a key rotation (`rotate_tenant_key`, the
  hoster API's `key/rotate`, `tinysesam keys rotate|retire --tenant`) held only the locks of its own process — beside a
  restore in another process it could write its keys over the restore's and leave the tenant with keys its file was
  not written with. Rotation, retirement and `delete_tenant` now take the restore's lock across processes (`<db>.lock`,
  `_tenant_files.tenant_lock`); the second change is refused as `in_use` (409, exit 1). A restore or rotation that
  waited behind a deletion finds no tenant (404, exit 1) instead of writing a copy, a marker or keys back; a deletion
  also removes the copy and marker a stopped restore left. `tests/test_tenant_lock_concurrent.py` holds each change
  in one process while the other runs in a second one, both ways round, and races a rotation against a restore.
- **Two restores of one tenant never overlap** (T-242): two restores of the same tenant at once — two processes through
  `restore_tenant`, or `tinysesam tenants restore` while the hoster API restored — shared the copy beside the file and
  the marker of T-240: the second overwrote the first one's copy (or a starting process rolled a running restore back)
  and left the tenant with the keys of the other package, a file whose secrets no longer opened. A restore now holds an
  exclusive lock on `<db>.lock` across processes; a second one is refused as `in_use` (409, exit 1), a start leaves a
  running restore alone, `delete_tenant` removes the lock file. `tests/test_tenant_restore_concurrent.py` holds one
  restore after a step while the other runs (library, command line, hoster API) and races two unheld;
  `tests/test_tenant_admin_sign_in.py` now drives the hoster's way back after a tenant's administrators locked
  themselves out (T-187): `set_tenant_sign_in(id, None)` and the hoster API, until the administrator signs in again.
- **A tenant's restore stops nowhere half done** (T-240): `restore_tenant`, `tinysesam tenants restore` and the hoster
  API's restore used to write the export's keys first and copy the file after — a stop between the two left a tenant
  whose secrets no longer opened. Now the copy lies beside the file first, a marker names the key IDs before and
  after, the tenant holds both keyrings while the copy takes the file's place in one rename, and the old keys go last;
  the next start finishes an interrupted restore (back to the old state before the rename, on to the new one after
  it). `tests/test_tenant_restore_steps.py` stops after every step.
- **The nginx template passes the browser's `Host` to the application** (T-200): `deploy/forward-auth/nginx.conf` sets
  `proxy_set_header Host $host;` in the application's location by default (it was a commented line), as Caddy and
  Traefik do — a gate client with a tenant mapping (T-176) refused every request without it. An application that
  answers only to an internal name sets that name there instead. `tests/test_proxies.py` checks the `Host` the
  application receives and runs `deploy/forward-auth/acceptance.sh` against the real nginx with the template.
- **Four bugbear rules enforced** (T-232): `ruff check` now runs with B904, B905, B023 and B007 (out of `ignore` in
  `pyproject.toml`). Every `raise` inside an `except` names its cause (`from e`, 41 places, 36 in the library);
  `zip()` takes `strict=True` where both sides must be equally long (the role ladders and their entries, the passkey
  origins and their hosts, the sign-in watermarks), `itertools.pairwise` for neighbour pairs (the password sequence
  check), `strict=False` with its reason in one test; closures in tests bind their loop variable (16 places — each was
  called inside its own round, so no test checked the wrong value); unused loop variables are gone.
- **The modules over the old size limits are split** (T-237): the format pass (T-231) had pushed five modules over the
  limits of M-1, which T-231 raised to 2,500 / 2,000 lines. Split along their seams, every module of `tinysesam/` is
  back below 2,000 lines and `manager.py` and `store.py` below 1,500 (`tests/test_store_parts.py`): the account page
  moved from `templates.py` to `_account_page.py`, the SAML routes from `router.py` to `_routes_saml.py` (a building
  block of the feature `saml`), the indexes of the building blocks to `_parts_manager.py` and `_parts_store.py`, and the
  gate client's views (top bar, account, administration, action pages) and permission registration to
  `_gate_views.py` and `_gate_permissions.py`, the building blocks they share with the client (the errors, the strict
  JSON decoding, the bounded fetch) to `_gate_base.py`; the dependencies run one way, and `tinysesam.gate_client`
  re-exports every name with its type (`tests/test_gate_client.py`). The public surface is unchanged; the gate
  client's error classes now report the module `tinysesam._gate_base` (`GateError.__module__`). The fuzz target `approval_token` (`tests/test_fuzz_tokens.py`) draws the digest
  claim replaced by other text as a branch of its own: its self-probe (no digest check) had been caught only by chance
  — Hypothesis draws strings from the constants of the loaded package modules, and the split flipped it.

### Added
- **An application reports that it carried out a confirmed action** (T-250, from T-120): `POST
  /auth/api/approvals/{id}/executed` with the requester's key, an empty body or `{"result": "ok" | "failed"}` → `204`
  and one audit line `approval_reported` (id, type, app, result). Audit only — the approval does not change; only for an
  application action whose confirmation was handed out (`409 conflict` otherwise), recorded once per approval, a repeated
  report answers the same. No schema change. `spec/approval-token.md` §1 step 5 (optional), README en + de,
  `SECURITY.md`, `docs/OPERATIONS.md`; `tests/test_approval_executed.py`.
- **The holder's account page names the application** (T-249, from T-120): under "Recent activity" a line an application
  wrote through the account API (today: the sign-in links it issued) says "by Example" — the operator's name in the
  page's language, else the id — instead of "by an administrator". `own_events` gains the member `app`; `by_admin` and
  the account data of the gate clients stay as they were. `tests/test_app_origin_events.py`. T-120 is closed; its other
  leftovers are entries of their own (T-251 `Idempotency-Key`, T-252 to T-255 on demand), and T-256 records that a lock
  or a role change never reaches the holder's page.
- **Own providers in the panels** (T-245): the tab "Sign-in" of a tenant's admin panel has a form for its own OIDC
  provider (issuer, client ID, client secret) and LDAP directory (URL, StartTLS, bind DN, bind password, user base)
  once the hoster allows own providers (T-239) — a secret only as set / not set, left empty the stored one stays, a
  new address asks for it again at once; the tab's question names the hosts the instance will connect to. The hoster
  panel has a switch per tenant (**Own providers**, `PUT /auth/hoster/panel/tenants/{id}/own_providers`; the list
  carries `own_providers`): on wants a fresh confirmation, off only asks. Every connection still goes through the
  outbound guard of T-239. `tests/test_tenant_sign_in_browser.py` (S4), `tests/test_hoster_panel_browser.py` (P5),
  `tests/test_hoster_panel.py`.
- **The hoster panel sets a tenant's own sign-in choice back** (T-243): the button **Tenant's choice** shows the sign-in
  a tenant's administrators chose (methods, an own OIDC provider or LDAP directory by its address, never the secret)
  and sets it back to the configured sign-in — the way back after they locked themselves out, which until now only the
  library and the hoster API offered. Panel routes `GET`/`DELETE /auth/hoster/panel/tenants/{id}/sign_in`; the reset
  asks first, wants a fresh confirmation (`_require_fresh`) and is an event `tenant.sign_in` by `panel:<name>`.
  `tests/test_hoster_panel.py` (CSRF, a person, a key, a stale confirmation: refused, nothing changed) and
  `tests/test_hoster_panel_browser.py` (P4).
- **DPoP for service tokens** (T-68, RFC 9449, amendment to ADR-13): a service that sends a `DPoP` proof with its
  token request gets `token_type: DPoP`, its token bound to the proof's key (`cnf.jkt`); forward auth then accepts it
  only as `Authorization: DPoP <token>` with a fresh proof of that key for exactly the forwarded method and URL —
  `typ` `dpop+jwt`, `Ed25519`/`EdDSA`/`ES256` of the key's type, no private `jwk`, `htm`, `htu` (without query and
  fragment, RFC 3986 normalisation), `ath`, `iat` within 60 s, `jti` once per key (noted only after every other
  check). Method and URL come from `X-Forwarded-Method` and the forwarded URL, only from a peer in `trusted_proxies`;
  a refusal answers `WWW-Authenticate: DPoP`. Bearer tokens stay as they are; an unbound token in the `DPoP` scheme is
  refused. Reference client: `tinysesam-client pair --dpop`, `ServiceClient(…, dpop=True)`,
  `ServiceClient.authorization(method, url)`; it never falls back to a bearer token. Templates: nginx sets
  `X-Forwarded-Method`, Traefik passes `DPoP` (`authRequestHeaders`). Metadata: `dpop_signing_alg_values_supported`,
  `dpop_bound_access_tokens_required: false`. Schema 31 (additive): `oauth_token_dpop`, `oauth_dpop_proof`
  (docs/OPERATIONS.md "Updating"). `tests/test_oauth_dpop.py`, `tests/test_proxies.py` (nginx, Traefik),
  `tools/oauth-e2e/services_e2e.py` step 8 (Caddy). The CI job `gate-caddy` installs the extra `[services]`.
- **A tenant's administrators set their own OIDC provider or LDAP directory, under an outbound guard** (T-239): the
  hoster lets a tenant with `Tenants.set_tenant_own_providers(id, True)` (hoster API
  `PUT /auth/hoster/api/tenants/{id}/own_providers`; hoster schema 3, column `own_providers`, step from 1 and 2 at
  the start); then `POST <admin>/api/sign_in` takes `oidc`/`ldap`. Every connection to a provider the tenant set
  passes the guard (`tinysesam/_outbound.py`, new fields `oidc_outbound_guard`, `ldap_outbound_guard`,
  `outbound_guard_hosts`, tier B): the host resolved once at the connection, every address public (loopback, private,
  shared 100.64.0.0/10, link-local with the metadata address, ULA, unspecified, multicast, reserved refused — also
  inside IPv6), the connection to exactly the checked address, TLS against the host name; OIDC over https only for
  discovery, JWKS, token, refresh and userinfo, no redirect followed, no environment proxy; LDAP over `ldaps://` or
  StartTLS with the certificate verified, for bind and search. `tenants.provider_hosts` is the hoster's allow list.
  When saved: http, `ldap://` without StartTLS, a non-public literal and a host off the list are refused, and a new
  address never keeps the stored secret. Every change of a provider is an event `tenant.provider` and
  `provider_changed` in the tenant's audit log, without the secret. Providers the hoster sets stay unguarded.
  `tests/test_outbound_guard.py` (DNS rebinding, `::ffff:127.0.0.1`, `[::1]`, a redirect to a private address, a
  mutation per check).
- **Related origin requests in a real browser** (T-241): `tests/test_related_origins_browser.py` drives Chrome over TLS
  against a server with a certificate of a throwaway CA, which Chrome trusts by the hash of its public key alone
  (`--ignore-certificate-errors-spki-list`, no certificate check switched off: a host with another CA's certificate
  stays refused). A passkey of the RP ID in a virtual authenticator signs in on the listed alias of another domain
  after Chrome fetched `/.well-known/webauthn`; on an alias the document does not list Chrome refuses
  (`SecurityError` in the page's own dialog) and no signature reaches the server. Runs in the CI job `browser` (leg
  `pages`).
- **The hygiene test mirrors CodeQL's import-cycle and unused-global rules** (T-238): `tests/test_repo.py` (reading in
  `tests/_codeql_mirror.py`) flags an import that begins a cycle CodeQL reports (`py/unsafe-cyclic-import`,
  `py/cyclic-import`: imports that all run at load time, or an `if TYPE_CHECKING:` import of a module that imports back,
  even from a function) and a module-level variable no statement of its module reads (`py/unused-global-variable`: a
  private name not in `__all__`, or a public one bound only inside an `if`, a loop or a `try`). PR #580 was red three
  times only in the CodeQL sprint lane for them; measured against its commits and `main`, with self-probes.
- **Related origin requests for passkeys** (T-191, WebAuthn Level 3): `passkey_related_origins` (tier B) lists https
  origins of another domain that use the passkeys of `rp_id`; TinySesam serves them at `GET /.well-known/webauthn`
  (`{"origins": […]}`, 404 without any) and accepts them in every passkey ceremony. With tenants an alias host of
  another domain is listed automatically on the tenant's primary host (https only), so it signs in with the tenant's
  passkeys in Chrome/Edge 128+ and Safari 18+. The configuration check refuses http, a path, an origin under `rp_id`
  or one twice, and warns beyond five origins (a browser takes at most five registrable domains). The passkey rules of
  the configuration check (`rp_id`, `origin`, related origins) moved to `tinysesam/_config_check_passkey.py`:
  `config_check.py` had reached the limit of 2,000 lines.
- **One token-mode gate client for many tenant hosts** (T-199): `token_hosts` — host → `{issuer, audience}` — instead
  of one `issuer` and `audience`, in all five gate clients (Python `token_hosts`, Go `Config.TokenHosts`, Rust
  `TokenConfig::per_host`, JS `tokenHosts`, PHP `tokenHosts:`). It needs the tenant mapping with exactly the same hosts
  (else a configuration error naming the host); the request's host — normalized as for the tenant mapping — selects
  the pair before the token is read, a host outside it is `tenant`. Spec §3.5/§4.4 and 10 new vectors in
  `spec/vectors/tenant.json` (`token_hosts`), among them a token for host B with B's audience and A's issuer.
- **Export and restore of a tenant through the hoster API** (T-190): `POST /auth/hoster/api/tenants/{id}/export` and
  `PUT …/restore` move one tenant as a package sealed with the instance key — AES-256-GCM in blocks of 1 MiB under a
  fresh data key wrapped with the instance key, every block bound to format version, tenant, key ID, position and end
  marker; no key in clear. A restore reads at most `tenants.hoster_api_restore_max_mib` (default 256 MiB, counted on
  the stream, 413 beyond), checks like `restore_tenant` and keeps the tenant's state on any failure. A budget of their
  own, `tenants.hoster_api_transfer_per_key_hour` (default 10); the reserved tenants keep the command line; events
  `tenant.exported`/`tenant.restored` with the caller. `tinysesam diagnose` names both limits. A refusal of the restore
  check names "the package", never a server path.
- **Tenant administrators choose their sign-in in their own admin panel** (T-187): the tab "Sign-in"
  (`GET`/`POST <admin>/api/sign_in`, a building block loaded only on a tenant) shows the methods the hoster allows, the
  tenant's choice and what its sign-in pages offer, and sets the methods through `set_tenant_sign_in` — administrators
  only, a fresh confirmation for every change, events `tenant.sign_in` (`admin:<name>`) and `sign_in_changed`. **An own
  OIDC provider or LDAP directory is still set by the hoster**: a body with `oidc`/`ldap` is refused, and going back to
  the configured sign-in is refused while the hoster's provider would be dropped (an outbound guard for providers set by
  a tenant: T-239). `set_tenant_sign_in` keeps a stored provider also while its method is not chosen (before, switching
  `ldap` off dropped the directory). Browser test `tests/test_tenant_sign_in_browser.py` (CI job `browser`, `pages`).
- **The hoster panel shows and edits the allowed sign-in methods** (T-188): a column lists the sign-in methods the
  hoster allows each tenant ("as configured" for none), and the button "Sign-in" sets them —
  `PUT /auth/hoster/panel/tenants/{id}/sign_in_methods` calls `set_tenant_sign_in_methods` like the hoster API, with
  its check (known methods, the tenant's configuration must still start) and its reason in the panel's own dialog.
- **A public housekeeping hook for tenants** (T-198): `Tenants.gc()` (tier B) runs the server's hourly housekeeping
  across the tenants — every tenant used since the last run and a share of the others, so a day of hourly runs reaches
  every tenant — for a library installation with its own scheduler; it answers the tenants cleaned and the ones that
  failed. The server's own run calls it.
- **Account numbers in the hoster API** (T-189): `GET /auth/hoster/api/tenants` and `GET /auth/hoster/api/tenants/{id}`
  add `accounts` (people) and `services` (service accounts) to each tenant, as the hoster panel shows them — counted
  read-only in the tenant's file, `null` when it cannot be read. The changing routes answer with the tenant fields as
  before.
- **Ex4 follows `links.next` in the browser** (T-235): `tests/test_headless_browser.py` gives the administrator more
  accounts than one page of the administration data holds (100) and checks that Ex4's settings page shows the account
  of the second page and asked for it (`?after=`).
- **Every browser suite switches accounts through `Page.switch_account`** (T-233): the escaping, hybrid, headless,
  hoster-panel, shell (parts A and B), trusted-pages and CSP form-action suites leave the page before they change
  cookies (`tests/_cdp.py`, T-145); the hoster panel's own `answer()` and the hybrid suite's `leave()` are gone. A
  hygiene line in `tests/test_repo.py` keeps every DevTools cookie command inside `tests/_cdp.py` (with a self-probe).
- **The hygiene test mirrors CodeQL `py/import-and-import-from`** (T-234): `tests/test_repo.py` flags a module imported
  both as `import M` and `from M import …` in one file (any nesting, relative imports resolved), for the modules CodeQL
  resolves — this repository's and the standard library. PR #569 was red only in the CodeQL sprint lane for it; now
  the pre-push hook shows it. Self-probe: the case of #569 is caught, a third-party package is not.
- **A German README for every example deployment** (T-169): `deploy/ex1`, `deploy/ex3` and `deploy/ex4` have a
  `README.de.md` beside the English one (the English stays the reference; both link to each other).
  `tests/test_repo.py` requires one for every `deploy/ex*/README.md`, with the same heading structure — with a
  self-probe for a missing and a short one. `tests/test_english_code.py` reads them as German on purpose, like `i18n/`
  (only `deploy/ex*/README.de.md` beside its `README.md`, with a self-probe).
- **Invitations from the panel, with the application's frame** (T-157): the new-account form of the admin panel
  offers *Invite by link* (with `magiclink_enabled` and `allow_signup`; a delegate with `invite`): the address and
  roles of the form, a select of the configured app frames (`forward_apps[host]` with a name and `home` or `links`)
  for the registration page, the link shown once with a copy button. Until now the field existed only in the JSON
  API (`POST <admin>/api/invite`, `app`, T-152). `tests/test_browser.py` (`invite_panel`) invites from the panel and
  registers on the page the link opens, in that application's frame.
- **The administration data in pages, with a fixed number of database queries** (T-167):
  `/.tinysesam/admin/accounts.json` asked the database about fifteen times per account (106 statements for 7 accounts,
  781 for 52); now one answer takes 10 for an administrator and 9 for a delegate, however many accounts there are —
  every row of a kind is read once (`_admin_actions.Batch`; new store queries `Store.confirmed_totp_users`,
  `Store.role_permissions`, `Store.list_api_keys` without an account). It pages (spec §8b): `?limit=` (default 100,
  clamped to 1–500) and `?after=<username>`, and `links.next` names the next page (`null` on the last);
  `TinySesam.admin_overview` takes `limit=` and `after=`. The clients' normalizers (Python `parse_admin_accounts`, Go,
  Rust, JS, PHP) carry `links.next`; vectors `first-page` and `last-page`, and `unsafe-hrefs` covers `next`.
  `tests/test_admin_overview_queries.py` holds the count (the same for 3 and 40 more accounts, at most 14), compares
  every account with the rules for one account and walks the pages.
- **The unused-dependency check covers the JS gate client** (T-136): `clients/js/knip.json` names its entry files
  (the two exports, the tests, the examples), and the `audit` workflow installs the client's locked dependencies
  (`npm ci --ignore-scripts`) before the check, so knip maps `biome ci` to `@biomejs/biome`. The check reported
  `clients/js/package.json: NOT checked` until now. `tests/test_repo.py` (`knip_problems`) requires a knip config beside
  every tracked `package.json` and the install before the check.
- **ruff in CI** (T-197): the CI job `lint` runs `ruff check` in every lane (required through `suite-ok`), from a
  hash-pinned lock list (`.github/lint/requirements.txt`, Dependabot and the audit gate cover it), and
  `scripts/check.sh` runs the same version. The rule set adds the bug classes to T-184's defaults: pycodestyle warnings,
  bugbear, pylint errors (raw bidi and invisible characters in the source — the 33 literals with them are escapes now),
  single-line implicit string concatenation, version checks, debugger calls, logging misuse and RUF's bug rules. Four
  bugbear rules with findings wait in `ignore` for T-232; the format pass and `ruff format --check` follow in T-231.
- **Scorecard alerts 570 to 573 triaged** (T-227): none is a fix in code. Two Pinned-Dependencies alerts are CI
  installs of the tree under test (the browser job, the SAML image recipe's step), one is the SAML server recipe, which
  installs the version the operator names (the published image stays hash-locked); SAST counts the commits of the
  sprint lane, whose CodeQL run compares with main instead of uploading. Each recorded with its reason in
  `.github/codeql/accepted.md` and dismissed through the API.
- **Fuzz targets numbered uniquely, and a check that keeps them so** (T-226): the targets of
  `tests/test_fuzz_admin.py` are 14 to 16 (they shared 12 and 13 with `tests/test_fuzz_text.py`). `tests/test_fuzz_findings.py`
  now checks the numbers: every target has one number of its own, 1 to N without a gap, every section heading and every
  `_fuzz.run` of a suite names a target of that suite, both READMEs say N targets, and the findings are numbered 1 to M
  with one `ok` line each — with eight self-probes.
- **Factor secrets never come from the identity provider — now a test holds it** (T-225, ADR-7):
  `tests/test_factors_not_from_idp.py` signs in through OIDC (claims in the ID token and the userinfo document), SAML
  (attributes of a really signed assertion) and LDAP (the client's answer, and a directory entry through the real ldap3
  client) with a TOTP secret and a PIN under the names an operator might use. An account keeps its own factor rows byte
  for byte, an account without factors gets none, and neither the provider's PIN nor a code of its TOTP secret opens
  anything. The statement moves from "Gaps" to the promise table of `docs/threat-model.md` as P46.
- **Configurable budgets of the hoster API** (T-207): `tenants.hoster_api_per_address_minute` (default 300) and
  `tenants.hoster_api_per_key_minute` (default 120) set the hoster API's limiter (T-186), read per request. Only for an
  operator whose tooling needs other values; whole numbers from 1 to 100,000, the key's budget at most the address's
  (the address is counted first) — anything else is a configuration error at start (German too).
- **Rotate a tenant key through the hoster API** (T-206): `POST /auth/hoster/api/tenants/{id}/key/rotate` runs
  `Tenants.rotate_tenant_key` (T-185) for the calling service account of the tenant `hoster` — a new vault key, every
  secret of the tenant's file encrypted again, the previous key retired — and answers `{"kid", "reencrypted",
  "retired", "kept"}`, never a key. The same callers, limiter and codes as every hoster API route: `main` 409
  `reserved`, a tenant in use (and `hoster`, which the call itself uses) 409 `in_use`, an unknown tenant 404. The event
  `tenant.key_rotated` names the caller. A hosting panel needs no shell for it; the server entry of `rotate_tenant_key`
  in the surface now names the route (ADR-16).
- **A call for review to the community** (T-229): there is no budget for a paid audit, so `docs/call-for-review.md`
  (German: `i18n/call-for-review.de.md`) asks for an independent review on top of `docs/review-brief.md` — what to
  look at, the probe installation, private reporting of security findings (SECURITY.md), what counts as a review for
  T-123 (a written report covering at least sign-in and step-up, the gate and forward auth and the OAuth server, with
  version, method and findings), and credit with consent in the CHANGELOG and the list of reviewers. An issue template
  "Review report (non-security)" for everything that is not a vulnerability. The README (en/de) links it next to the
  security status ("Help wanted: independent review"). T-123 stays open until a report exists.
- **A release without manual steps** (T-228): what the maintainer checked by hand up to 0.34.0 is now part of the
  pipeline. Before the tag, the suite `tests/test_release_case.py` (CI on every pull request, the release pull request
  included, and release.yml `verify` on the tag) has the code of the previous release — derived from git, the highest
  `vX.Y.Z` up to HEAD's version that is not HEAD's own tag — make a single installation (account, password, TOTP in the
  vault, API key) and one with tenants (tenant `acme` with its own vault value and API key, an account in `main`); HEAD
  opens copies: current schema stamps, every password, vault value and API key works, neither tenant sees the other's
  account, and without the instance key both are refused with `ConfigError`. After publishing, the new last job
  `release-verify` runs `scripts/_release_verify.py`: release no draft or pre-release; wheel, sdist, SBOM and
  SHA256SUMS attached and matching; `gh attestation verify` for wheel, sdist and both images (provenance and SBOM,
  signer and tag ref pinned); both images one index for amd64 and arm64 with the digest the build pushed and no
  `latest`; PyPI with the same checksums, not yanked; the Go module proxy serving `clients/go` at the tag's commit.
  Self-probes: broken copies (foreign key file, deleted API key or vault value, swapped tenant file, an account across
  tenants, the key left in place) and a stand-in registry, PyPI, Go proxy and `gh` with one thing broken at a time
  (`tests/test_release_verify.py`) must each turn red. Checked live against v0.34.0: green, and red for a changed
  wheel, a missing SBOM, a wrong digest, `latest` and another commit.
- **A brief for an independent review** (T-123, own share): `docs/review-brief.md` — the scope (sign-in and step-up,
  sessions and tokens, the OAuth server, the gate and forward auth, the account and approval API, the admin panel,
  tenants, trusted browsers), the threat model as its start, a probe installation (library, quickstart with and without
  tenants, the test identity providers, the quickstart suite), how to run the suites and the fuzz targets, and private
  reporting with findings as `B-` entries. The review itself (who, budget, date) is open; T-123 stays open until a
  report exists.
- **A public threat model** (T-122): `docs/threat-model.md` names what is protected, the trust boundaries, seven
  attackers (network, user, compromised application, writer to the database file, malicious identity provider,
  compromised proxy, tenant against tenant and the hoster), 45 promises each with the test that holds it, what is left
  to the operator and the application, and the gaps — built only from SECURITY.md, the ADRs and `docs/crypto.md`.
  `tests/test_security_doc.py` (e) refuses a promise without a test link, a link to a missing test and an unknown ID
  (self-probes). A summary in SECURITY.md (en/de); the README (en/de) says "hardened, not independently reviewed".
- **Fuzzing of the remaining admin panel routes and the account page's JSON** (T-223): the target `panel_api`
  (`tests/test_fuzz_admin.py`) now also sends the hardening values, invitations, sign-in links, the permission matrix,
  resource secrets, the setup window, the owner role, deleting an account and service pairing — as the owner, as an
  administrator who is no owner and as a delegated admin — and checks the owner model, the hardening bounds, the
  delegate's scope and area, the roles of every new one-time token and that a refusal writes nothing. A new target
  `account_api` sends the account page's JSON routes (password, name, address, sessions, API keys, app passwords,
  PIN, pairing) and checks that nothing of another account changes and the own rights stay. Self-probes for both, in
  the short run and the nightly `fuzz` job.
- **`account.json` links to the trusted browsers** (T-224): `links.trusted_browsers` is the account page's section
  `#trusted` (with `app=<host>` on an application's host), `null` with `mfa_remember_days` off — the section's `id` and
  the link come from the same condition. The gate clients (Python, Go, JS/TS, PHP, Rust) normalize it, spec §8a and
  the account vectors name it; `tests/test_account_overview.py` (A14) pins link and anchor.
- **The sprint lane runs `gate-caddy` when a pull request changes the Docker scope** (T-205): the Docker suites
  (quickstart stack, nginx and Traefik templates, SAML image, Caddy with caddy-jwt, reference stacks) ran first in the
  closing pull request. A job `classify-docker` (scope `docker` of `scripts/_client_scope.sh`: `deploy/`, the images'
  Dockerfiles, the Docker suites and their helpers, `ci.yml`) now lets a sprint pull request that touches it run
  `gate-caddy`; any other leaves it skipped. `gate-caddy` stays a job of `ci.yml` (not a called workflow), so a skipped
  one is reported as skipped and no required check hangs. `tests/test_ci_aggregate.py` runs the classifier against
  throwaway pull requests.
- **The CodeQL sprint lane names the source of a finding** (T-210): `scripts/_codeql_sprint.py` prints the related
  locations of a new finding under it (for a taint flow its source), and AGENTS.md warns that CodeQL takes the result
  of a function with `auth`, `pass…`, `secret` or `trusted` in its name for a secret.
- **The quickstart suite takes a prefix for its compose project names** (T-211): `TINYSESAM_QUICKSTART_PROJECT_PREFIX`
  (default `tsqs`, checked against what Compose accepts) names the projects `<prefix>-<mode>-<pid>`, so a local run next
  to other stacks on the same Docker host keeps to the caller's names; label and per-project clean-up check stay.
  `tests/test_quickstart_names.py` tests the naming without Docker; `CONTRIBUTING.md` says how.
- **The escaping of the script-rendered pages in a real browser** (T-216): `tests/test_escaping_browser.py` stores
  the nine markers of the fuzz harness (now in `tests/_markers.py`, shared without Hypothesis) through TinySesam's own
  calls in every field the account page and the admin panel build in the browser — display names, user names, roles,
  API key names, app password names, passkey names, session user agents, connected programs, the audit log — opens
  the account page, the panel's account list, an account's page, the tabs sessions, connected programs, app passwords
  and audit log and the role catalog in headless Chrome, and searches the live DOM (shadow roots included) for an
  element or attribute out of a value; each field must be shown as text, and no console error, CSP violation or broken
  request is allowed. A self-probe takes one escape out of each page's script and must find the injected element. In
  the CI's browser leg `pages`. No finding.
- **Trusted browsers on the headless surface** (T-212): `account_overview` and `account.json` name the trusted
  browsers of T-209 under `sign_in.trusted_browsers` (`count`; per browser `label`, `created_at`, `expires_at`,
  `last_used`, `current` — never the digest or an id; `current` is `null` on an application's host, which never gets
  the host-only trust cookie; `null` without `mfa_remember_days`). A new action page
  `trusted_browsers` (scope `own`, class `window`, `actions.trusted_browsers`) lists and revokes them; its script sends
  the revocation (`POST /auth/trusted-browsers/revoke` answers `{"ok", "revoked"}` to `Accept: application/json`), so
  the page stays itself and its way back says `done`. The gate clients (Python, Go, Rust, JS/TS, PHP) normalize the
  member and the action (spec §8a, §8c: 22 action names); `spec/vectors/account.json` regenerated. Example Ex4 shows
  the trusted browsers and revokes one over the action page (`deploy/ex4/tinysesam.toml`: `mfa_remember_days = 30`).
- **Fuzzing of the hoster API and the admin panel's API** (T-215): `tests/test_fuzz_admin.py` with two targets —
  `hoster_api` (`/auth/hoster/api/*` with the hoster key: every route, any JSON, any tenant ID) and `panel_api`
  (`<admin>/api/*` with a session and CSRF, as an administrator and as a delegated admin: accounts, roles and the admin
  flag, lock, rename, a password, API keys, the role catalog). Properties: never a 5xx, every answer JSON; after any
  call every tenant host is a host name of exactly one tenant, `main` and `hoster` keep their configured primary host
  and stay active, names, quotas and sign-in methods follow their rules; a delegate never changes an account outside
  its scope, never grants a role outside it and makes nobody an administrator; every role is a valid name, every
  display name text without control characters, no service account is an administrator, an active administrator
  remains. A self-probe each (a host check that takes any text; a delegate
  scope that takes every account). 200 inputs per target in every suite run, two minutes each in the nightly `fuzz`
  job (new leg).

### Changed
- **The Python tree is formatted with ruff, and `ruff format --check` guards it** (T-231): one commit formats every
  Python file at the pinned ruff (`exclude = ["*.py"]` is gone from `[tool.ruff.format]`; `.git-blame-ignore-revs`
  keeps `git blame` past it), the CI job `lint` and `scripts/check.sh` run `ruff format --check` beside `ruff check`, and
  `tests/test_repo.py` (`ruff_problems`) requires both and an unexcluded tree, with four more self-probes. What the
  formatter moved that the repository reads as text was adapted: the `# type: ignore` of a wrapped call in `oauth.py`,
  two mutation anchors and the `ok(` pattern of the fuzz findings, and the secret scan reads a test's password literal,
  now alone on its line, as a test literal (token formats and plain assignments still count; nothing is exempt outside
  `tests/`). The fields of `TinySesamConfig` stay as written between `# fmt: off` and `# fmt: on`, because
  `scripts/_config_docs.py` reads that class line by line. The formatted files are longer (the package by 14 per cent,
  `manager.py` by 36), so the size limits of `tests/test_store_parts.py` moved from 2,000 / 1,500 lines to 2,500 / 2,000
  (documented in `CONTRIBUTING.md` and `AGENTS.md`); no module was split or grown for it. Reformatting changes the lines CodeQL fingerprints: the
  eleven accepted Python alerts whose line changed were dismissed again with the reason of their predecessor
  (`.github/codeql/accepted.md`).
- **Ex4 reads through the JS client's helpers** (T-168): the settings page of `clients/js/examples/ex4` imports
  `parseAccount`, `parseAdminAccounts` and `parseActionReturn` as module scripts from the client's build (`npm run
  build`, `dist/`, served under `/assets/gate/`; `TS_GATE_DIST` names another directory) instead of inlining the
  parser and normalizing `account.json` itself, and follows `links.next` of the administration data. The image
  builds the client in a first stage; the CI jobs that start Ex4 install the locked tools (`npm ci`), and
  `tests/test_headless_browser.py` builds the client into its sandbox and checks that the page imported it.
- **Top bar with `base_url`: the difference between the component and `auth.topbar()` is named and tested**
  (T-163): with `base_url` set, `topbar.json` (and so the shell component) names TinySesam's own pages as absolute
  addresses on it, because a page on another host reads it, while `auth.topbar(request)` names them as paths, drawn
  in the app TinySesam is mounted in. Kept on purpose and written down in spec §8d, both READMEs and the docstring;
  `tests/test_shell_browser.py` A1 now also compares both with `base_url` set — the same markup once the origin is
  taken off the component's links, and at least one absolute link there.
- Test kit 0.82.0 → 0.85.0 (`repokit sync`): the pre-push hook finds packages in deeper folders and
  single-file modules for the import path and reads a binary file without extension quietly.
- Rust gate client: `pin-project-lite` 0.2.18 → 0.2.19 (0.2.18 was yanked; `cargo audit` refuses yanked crates).
- **Pepper retirement counts the trusted browsers** (T-214): a trusted browser keeps the digest of the OAuth pepper it
  was made with, so `tinysesam keys retire --purpose oauth-pepper` ends its trust. It still does not refuse (the
  person types the code once more), but now warns with the number of live trusted browsers made before the rotation,
  and `keys list` shows that number on each previous pepper (`trusted browsers: N`). New store method
  `Store.remembered_browsers_before`.

### Fixed
- **Browser tests: an account switch leaves the page first** (T-145): `tests/test_browser.py` changed the cookies under
  a page that could still send a request (a panel reloading after a save, an account page reloading after an action) —
  the race that S6 #425 found in `tests/test_shell_browser.py`. Every switch now goes through
  `Page.switch_account` of the shared helper `tests/_cdp.py`: leave for `about:blank`, wait for the new document, then
  clear and set the cookies; every section's own tab leaves its page before it closes, and the first tab leaves before
  the sections with their own tabs begin. `tests/test_browser.py` runs on `tests/_cdp.py` now (`Chrome` with the
  start diagnosis `Chrome.state`, `Chrome.tab`, `Page.answer`); a new section `account_switch_probe` keeps a slow
  request in flight across a switch and is red when the leaving is dropped.
- **What the fuzzing of T-223 found** (`tests/test_fuzz_findings.py` 15–19): `POST <admin>/api/invite` with an
  address that is no text crashed — now 400. `POST /auth/sessions/revoke` with a `scope` that is no text ended the
  other sessions and then crashed on the audit line, and any other text ended them as `others` — now only `all` or
  `others`, else 400 before anything ends. `POST <admin>/api/resources` stored a name or label with a control character
  and crashed on a name or label that is no text — `set_resource_secret` now refuses both (`ConfigError`, 400), and a
  secret that is no text (it was turned into text before). A new password that is no text crashed the password rule
  on `POST /auth/password` — `password_policy_error` names it invalid, 400.
- **No warning about a tenant's vault key file** (B-30): the configuration check said of every tenant that its vault key
  `…/tenants/<name>.db.key` lay next to the database (with the gate token on). A tenant's key exists only wrapped in the
  hoster database, there is no such file; the warning is now given for `main` (whose key file does exist) only.
- **Seven findings of the T-215 fuzzing, each a 500 or a value past its rule in the admin panel** (regressions 8–14
  in `tests/test_fuzz_findings.py`): a key or a password for an account that does not exist (now 404); a user name,
  address, password or display name that is no text when an account is created, and a password that is no text at the
  password reset (now 400); a display name with a control character or above 150 characters was stored (now the rule
  of the account API, 400); an API key with a name that is no text, or a lifetime beyond any date
  (`create_api_key` now refuses with `ValueError` beyond 36500 days either way — the panel and `POST /auth/apikeys`
  answer 400).

## [0.34.0] — 2026-12-02

**No breaking change.** A 0.33.0 database opens and is raised once at the start: the store to schema 30 (additive,
trusted browsers), with `[tenants]` the hoster database to schema 2 (key generation per tenant). Passwords, TOTP
secrets, API keys and the tenants' keys keep working. An older version refuses the raised files — keep the backup
of the update until you are sure you stay. Two things you may notice: the `qr` field of a QR approval is now an SVG
instead of a PNG `data:` URL, and the extras no longer pull in `authlib` or `Pillow` (declare them yourself if your
code imported them).

Milestone M-4, sprints 1 and 2: tenants complete (OAuth per tenant, tenant key rotation also with several processes,
a rate limit for the hoster API, gate keys on every host, a container acceptance with two tenants), administration
actions confirmed by passkey or provider sign-in, "trust this browser" (optional, off by default: skip the TOTP step
for a set number of days, bound to a non-extractable WebCrypto key, also on your own pages), server fuzzing with
seven fixed findings, a crypto inventory with measured post-quantum TLS, and a smaller dependency set (joserfc instead
of Authlib, QR codes as SVG without Pillow).

### Added
- **`diagnose` says whether outgoing TLS is post-quantum** (T-221): a line "Outgoing TLS" with the OpenSSL of the
  `ssl` module and whether its default context offers the hybrid group X25519MLKEM768 (with a key share), read from
  the context's own ClientHello in a memory buffer — no network, nothing written. The gateway image says "offered"
  (OpenSSL 3.5, checked in `tests/test_quickstart.py`); a library install on OpenSSL below 3.5 says "not offered":
  its connections to the provider, the mail server and LDAP are classical only (docs/crypto.md, Transport).
- **Server fuzzing** (T-121): 13 fuzz targets with Hypothesis in `tests/test_fuzz_tokens.py` (gate token server and
  client side, confirmation token, `Remote-*` headers), `tests/test_fuzz_http.py` (`/auth/forward` headers, client
  registration, authorization, token endpoint, pairing code, account API, approval API with its page) and
  `tests/test_fuzz_text.py` (redirect targets, escaping of 16 built-in pages); harness `tests/_fuzz.py`, seeds in
  `tests/fuzz_corpus/` and the vectors of `spec/vectors/`. Each target states a property for every input and carries a
  self-probe with an error planted in the product. A few seconds with fixed inputs in every suite run, 120 s per
  target with fresh seeds in the new `fuzz` job of `nightly.yml`. New extra `test` (`hypothesis>=6.140`, a test group,
  not part of `all`); every CI job and `scripts/check.sh` install it. Hypothesis rather than Atheris: wheels for every
  Python of the matrix, no clang in the image, structured inputs that shrink (decision in `backlog/T-121`). The seven
  findings are under Fixed.
- **Trust this browser on your own pages** (T-213, PO 2026-12-02): `login_totp(…, trust=…)` (tier A, an added
  keyword, default `False`) grants the trusted browser of T-209/T-208 from an application's own TOTP page — the
  browser's public key (form field `trust_key`) or `True` for a browser without WebCrypto (only with
  `mfa_remember_without_webcrypto`); only when the code completes a sign-in, never at a step-up. The cookie goes out
  with `LoginResult.set_cookie`/`redirect()`. The page script for own pages is served as
  `GET /auth/trusted-browsers.js` (with the feature on; include it with the page's CSP nonce): it makes the key where
  a form has the box `name=trust` and signs the challenge before a form `data-ts-trust="prove"` is sent. The built-in
  TOTP page now takes the same path. README recipe "Trust this browser on your own pages", run in the browser by
  `tests/test_trusted_pages_browser.py` (U5) under a strict CSP.
- **Crypto inventory and post-quantum readiness** (T-124): `docs/crypto.md` lists every key, signature, MAC, hash and
  cipher of the package and the four gate clients — algorithm, size, where the key lives, how it rotates, the quantum
  risk (harvest-now-decrypt-later only for the TLS key exchange; signatures "forgery later"; symmetric, HMAC and
  password hashes not affected) and the deadlines of NIST IR 8547 and BSI TR-02102-1. `tests/test_crypto_inventory.py`
  is red when a cryptographic call appears without a row there (random tokens and constant-time comparison excepted)
  and when a shipped proxy template lists TLS groups without X25519MLKEM768. Measured: the quickstart's Caddy 2.11.9 and
  the gateway image's outgoing connections (Python 3.15.2, OpenSSL 3.5.9) negotiate the hybrid X25519MLKEM768;
  `tests/test_quickstart.py` checks it in the running stack. `tests/test_crypto_agility.py` pins the algorithm
  agility of every signed token (allow-lists, `alg`/`kid` in the header, a key set carrying the next algorithm's key);
  the key-set vectors `next-alg-ec` and `next-alg-akp` (an ML-DSA-65 key, RFC 9964) run in all four clients. The plan
  for hybrid post-quantum signatures is written down, not built (T-222).
- **Trusted browser bound to a non-extractable WebCrypto key** (T-208, `mfa_remember_without_webcrypto`, default
  False): granting trust makes an ECDSA P-256 key pair in the browser (`extractable: false`, IndexedDB) and stores the
  public key with the trust row; each trusted sign-in signs a fresh one-time challenge
  (`POST /auth/trusted-browsers/challenge`, the proof in the cookie `__Host-tinysesam_trust_proof`). Without a valid
  signature the TOTP step stays — a copied cookie alone no longer skips it (audit `trusted_browser_unproven`). A browser
  without WebCrypto gets a cookie-only trust only with the switch on. SECURITY.md says what it does not do, next to
  Device Bound Session Credentials.
- **Trust this browser** (T-209, `mfa_remember_days`, 0 = off by default, at most 365; `mfa_remember_admins`): after
  a correct authenticator code at sign-in the TOTP page offers to skip the TOTP step in this browser for N days. The
  cookie `__Host-tinysesam_trust` (HttpOnly, SameSite=Lax) holds a random token, the new table `trusted_browser`
  (schema 30, additive) its peppered digest, the account, the expiry and a label. The password or PIN still goes through
  `login_password`/`login_pin`; a skipped step writes the audit line `trusted_browser_used` and the security-log line
  `INFO second factor skipped … method=trusted_browser` (tier A). A trusted sign-in is not fresh. Not for
  administrators (owner, admin flag, area administrators) unless `mfa_remember_admins`; per tenant the sign-in method
  `trusted_browser`. Trust ends at its expiry, a new password or PIN, a reset of the authenticator app, "sign out
  everywhere", a lock, the account's deletion, and on revocation: the account page lists the trusted browsers
  (one or all), the panel revokes all of an account (`POST <admin>/api/users/{uid}/trusted-browsers/revoke`).
- **Administration actions confirmed by passkey or provider** (T-156): an administration action page (T-147) also
  takes a passkey — WebAuthn options from `POST /auth/act/<name>/<ticket>/passkey`, the challenge bound to the page's
  ticket, the person, the action and the account — or a fresh sign-in at the provider the account is linked to: the
  page's button starts `/auth/oidc/start?act=<ticket>` (`max_age=0`, `prompt=login`) or `/auth/saml/login?act=<ticket>`
  (`ForceAuthn`), the callback leaves a one-time grant for that ticket and person when `auth_time`/`AuthnInstant` is
  fresh, and comes back to the same page; a stale answer comes back with the notice and confirms nothing. An account
  without a local secret (provider only, passkey only) now administers from an application's pages too. The audit line
  says `amr=passkey`, `amr=oidc` or `amr=saml`. Ex4 confirms one action by passkey and one by provider in the browser
  (`tests/test_headless_browser.py` X10). Ex4 keeps the states it issued in localStorage instead of sessionStorage: after a round
  through a provider on another site Chrome can hand the tab an older copy of sessionStorage, and the way back looked
  foreign.
- **OAuth resources per tenant** (T-193): a tenant other than `main` gets the path of each `oauth_resources` entry on
  each of its alias hosts (scheme and port kept, never its primary host), so its access tokens are accepted at its own
  resources — forward auth there decides for the tenant and checks the token in its store. The hoster adds a resource
  host with `set_tenant_hosts`; no new setting. A tenant without an alias has OAuth off (T-203, below).
  `tests/test_tenant_acceptance.py` proves it: a tenant's token at its resource 200, at another tenant's 401.
- **Rotate the key of a tenant** (T-185): `Tenants.rotate_tenant_key(tenant_id)` (tier B) gives a tenant a new vault
  key, encrypts every secret of its file again — TOTP secrets, provider tokens, the keys in its database and the
  provider secrets of its sign-in choice (B-24) — and retires the old key; other tenants stay as they are. On the
  command line `tinysesam keys rotate|retire --purpose vault --tenant <id>` no longer refuses: rotate, restart,
  `keys reencrypt --tenant`, retire — the instance key's steps. A running service re-reads a tenant's keys from the
  hoster database when it meets a value of a key it has not loaded. `main` keeps the instance key and its way.
  Event `tenant.key_rotated`.

- **Quickstart with tenants** (T-194): `deploy/quickstart/docker-compose.tenants.yml` with `tenants.toml` and
  `Caddyfile.tenants` — one gateway, tenant hosts behind Caddy over TLS, the gate template per application host
  (`import tenant-app <primary host> <application host>`; issuer and audience are the tenant check at the proxy), the
  sessions host-only with the code exchange (T-26) to the application hosts. Caddy fetches the gate key set from the
  gateway's service address (T-202).
  `tests/test_quickstart.py` (CI job `gate-caddy`) runs it with two tenants and two identity providers (acme's own
  OIDC provider in a container, beta's passwords): each host's tenant, `Remote-Tenant` at the application, another
  tenant's session, connection and gate token refused at the proxy, `acceptance.sh` per application host. The test
  provider (`tests/_test_idp.py`) takes a fixed `issuer` and serves `app()` under it.

### Security
- **Rate limit for the hoster API** (T-186): `/auth/hoster/api/*` no longer relies on the key check alone — 300
  requests per minute and address (IPv6 per /64, counted before the key is checked) and 120 per minute and key; beyond
  either `429 too_many` with `Retry-After`, another address or key unaffected.
- **Rust gate client lockfile** (B-28): `curve25519-dalek` 5.0.0 → 5.1.0 (RUSTSEC-2026-0620, AVX-512 scalar multiplication
  bug) and `sha2` 0.11.2 → 0.11.3 (yanked); `cargo audit` is green again.

### Changed
- **OAuth off for a tenant without an alias host** (T-203): such a tenant has no OAuth resource (they lie on its alias
  hosts, T-193) and kept the instance list, so it issued access tokens that no resource accepted. Its configuration now
  has `oauth_enabled` (and `oauth_service_clients`, `oauth_pairing_consent_enabled`) off: no authorization server
  metadata, no authorize, token or registration endpoint (404). `set_tenant_hosts` with an alias switches it on at the
  tenant's next request. With `oauth_enabled` the start warns once about the tenants in service without an alias, and
  `create_tenant`/`set_tenant_hosts` (hoster API alike) warn for the tenant they leave without one (German with
  `lang = "de"`). **To do:** give every tenant that should speak OAuth an application host
  (`PUT /auth/hoster/api/tenants/<id>/hosts`).
- **Dependency diet: joserfc instead of authlib, QR code without Pillow** (T-110): the extras `[oidc]`, `[gateway]` and
  `[all]` check ID tokens with `joserfc` (already the library of `[services]`) instead of `authlib.jose`; every rule
  stays — the fixed list of asymmetric algorithms, `iss`, `aud`, `azp`, `exp` required, the nonce and 60 s of clock
  tolerance for `exp`/`iat`/`nbf`. Header fields joserfc does not know do not refuse a token (as before), `crit` with
  an unknown name does. The extra `[qr]` installs `qrcode` without Pillow: the QR codes (TOTP enrollment, sign-in link,
  cross-device sign-in) are drawn as SVG from the module matrix, so the `qr` field of `totp_start`, `qr_start` and the
  sign-in link is now a `data:image/svg+xml;base64,…` address instead of `data:image/png;…` — an `<img src>` shows it
  the same. The gateway image loses authlib (24 instead of 25 Python packages); `[all]` resolves 41 instead of 43
  packages. **To do:** nothing for the extras and the image. Code that imported `authlib` or `PIL` itself because
  TinySesam's extra brought it along must declare it on its own; code that decodes the QR as PNG must read SVG.
- **`manager.py` split before it grows again** (T-201): the constructor's tail — the clients of the sign-in methods a
  configuration switches on and the start checks of existing data — moves into the building block
  `_manager_startup.py`; `manager.py` goes from 1,495 to 1,297 of its 1,500 lines. No change in behaviour or public
  surface.
- Test kit 0.80.0 → 0.82.0 (`repokit sync`); `release.yml` gets the `stufe` input (patch|minor|major) for the release
  automation.

### Fixed
- **Seven findings of the server fuzzing** (T-121, regressions in `tests/test_fuzz_findings.py`): a lone surrogate from
  a JSON escape (`"\ud800"`) in a stored value — the open client registration's `client_name`, a field of a
  confirmation request, an account's display name — ended as a 500 after every check (SQLite cannot encode it); every
  JSON request body now goes through `security.json_body`, which refuses it like invalid JSON (400). `/auth/forward`
  with a target that is no URL (`X-Forwarded-Host: [`, a port that is no number) answered 500 with a traceback for any
  request; now `400` with `X-TinySesam-Reason: forwarded-malformed` (tier A) and one security-log line per address and
  five minutes, before any credential is read (with two disagreeing proxy headers it stays `forwarded-conflict`, without a
  sign-in address). `POST /auth/api/approvals` by an application with a `type` that is no
  string (`[]`) answered 500, now 4xx. An unknown member is quoted at most 40 characters in all three places.
  `approval_return_url_ok` no longer allows a backslash in a registered return address (a browser reads it as `/`).
  `gate.check` answers None instead of raising `OverflowError` for `exp: 1e400`, and `security.url_for_log` no longer
  raises on a URL `urlsplit` cannot read. `approval_token.verify` says what it raises: a `GateError` (`HeaderError` for
  the header) — the example already caught that.
- **OIDC: one key the library cannot load no longer stops every sign-in** (T-220): a provider key set with an entry
  joserfc refuses — a curve it does not know, a malformed key — failed as a whole (`KeyError`), and every sign-in at
  that provider failed until the provider removed the entry. The set is now loaded entry by entry when the whole
  import fails; a refused entry is skipped and logged (`OIDC: JWKS at … entry skipped (kid=… kty=… crv=…)`), the
  others carry the sign-in. A set with no usable key (also an empty one from a 200) is an error and not cached —
  until now an empty set was cached and failed every sign-in for an hour. The gate clients already skip such an
  entry; the key-set vector `skip-crv-unknown` pins it in all four.
- **Restoring a tenant from a damaged copy** (found with T-209): a damaged schema page can make SQLite's error
  message bytes that are not UTF-8; Python then raised `UnicodeDecodeError` instead of `sqlite3.DatabaseError`, and
  `restore_tenant` failed with it instead of refusing `invalid`. Both now refuse the copy as not readable.
- **The gate key set on every host with tenants** (T-202): `/auth/gate/jwks.json` answered only on a tenant's host, so
  a proxy fetching it from TinySesam's service address (`jwk_url http://tinysesam:8000/…`) got 404 and every gate token
  took the way back. `Tenants.app` now answers it on every host and for any peer, like `/healthz`, with the instance's
  public gate keys (one gate key per instance, ADR-20 point 9), without opening a tenant; nothing else answers on a host
  without a tenant. `deploy/quickstart/Caddyfile.tenants` drops its loopback site and fetches over the upstream
  (`tests/test_tenant_gate.py`, `tests/test_quickstart.py`).
- **Rotating a tenant's key with several processes** (T-204): a process that had the tenant open kept its key ring and
  could still encrypt with the old key after another process (or the command line) had rotated and retired it — a
  value no key opened any more. The hoster database now carries a key generation per tenant (schema 2, one step from 1
  at the start; an older version refuses the file), raised with every change of a tenant's wrapped keys; a tenant's
  vault reads that one number before it encrypts and when it meets an unknown key, and re-reads the keys only when it
  moved (the re-read on an unknown key is no longer limited to once a second). `rotate_tenant_key` is no longer
  limited to one process; a write that raced the rotation keeps the old key (`kept`) instead of losing the value.
- **A write racing a rotation elsewhere no longer names the retired key** (B-31): a process that had read a tenant's
  key generation just before another one rotated, and committed after that rotation's `retire` had counted the old
  key's values, stored a value nobody could read any more. The writer now reads the number again after every commit
  that sealed a value; when it moved, it writes the tenant's values that name no current key again with the active
  key, reading them with the old key still in memory (a warning in the log).
- **`acceptance.sh` with the code exchange** (T-194): `/.tinysesam/after-logout` answers TinySesam's own 303 to
  `/.tinysesam/start` on the host when `gate_link_enabled` is on — the script took that for the gate and failed; it
  now accepts the 200 or that 303, and still fails on the gate's 302 to the sign-in (`tests/test_acceptance_script.py`).
- **`test_tenant_acceptance` no longer depends on the clock** (B-29): the authorization code to redeem is made right
  before it is used instead of at set-up, so a slow runner can no longer let its 60 s lifetime run out during the sweep.

## [0.33.0] — 2026-11-29

**No break for a single installation:** without `[tenants]` everything behaves as in 0.32.0 and the database stays at
schema 29 — a 0.32.0 database opens unchanged, its API keys, links and recovery codes keep working. Whoever still runs
below 0.30.0 goes through 0.30.x first (unchanged since 0.32.0).

Milestone M-3: tenants ([ADR-20](backlog/ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)), optional.
One instance serves many customers: each tenant is found by its host name and has its own database, accounts,
administrators, sign-in choice and key for secrets at rest; switched on, the existing database becomes the tenant
`main`. A hoster manages tenants through the hoster methods, the hoster API and the hoster panel without seeing their
accounts; the gate hands the tenant to the application as `Remote-Tenant` / `ts_tenant` (all five gate clients). An
acceptance matrix proves that no session, link, key, token or passkey of one tenant opens anything of another, as a
library and as a server. Known limit: OAuth resources exist only for `main` for now (T-193). Also in this release:
fully headless building blocks (registration, reset, setup, TOTP confirmation, own pages for the second step and the
reset link), the gate token for the application (token mode), and small fixes.

### Added
- **Headless TOTP confirmation** (T-182): `auth.totp_confirm_setup(request, response, code=…, csrf=…)` confirms the
  authenticator `totp_start` began on an own page, with the checks of `POST /auth/totp/setup` — CSRF, session, fresh
  confirmation, the `totp_setup` throttle and lock, the log line — through the same inner step the route uses. Tier B.
- **Own pages for the second step and the reset link** (T-183): `totp_path` and `reset_path` (defaults `/auth/totp`,
  `/auth/reset`) — a path of the application or an absolute address on the host of `base_url` or of
  `trusted_redirect_hosts`; a foreign host, a query or a protocol-relative value stops the start. Example Ex2 headless
  serves its own `/sign-in/code` and `/password/reset`. Tier B.
- **Hourly housekeeping without opening every tenant** (T-180). A run cleans every tenant used since the last run and,
  of the others, at most one in 24 of all tenants (the ones cleaned longest ago), so a day reaches every tenant; a tenant
  opened only for it closes first and the tenants in use keep their place among the open ones (`open_max`). Before,
  every run opened every tenant and churned the open set. `docs/OPERATIONS.md` "Housekeeping".
- **The tenant in the gate** (T-176, ADR-20 point 9). Forward auth of a tenant sends `Remote-Tenant: <tenant ID>` and
  the gate token carries the signed claim `ts_tenant` — the tenant of the application's host (for `/auth/forward` the
  host in `X-Forwarded-Host`, so nginx and Traefik reach the right tenant), never a value from the request; slot
  `tenant` in `forward_headers` (renamable, never dropped; without tenants a configuration error). **One gate key per
  instance**: every tenant signs with `main`'s keyring and serves the same JWKS; `tinysesam keys rotate --purpose gate
  --tenant` refuses. A tenant issues gate tokens only for its own host names (aliases included, never `main`'s
  `trusted_redirect_hosts`). Every proxy template strips a client's `Remote-Tenant` and sets TinySesam's
  (`Caddyfile.gate`: `ts_tenant` in `meta_claims`), measured with real Caddy, nginx and Traefik;
  `acceptance.sh` probes a forged one. Spec §3.5 and `spec/vectors/tenant.json` (error class `tenant`); the five gate
  clients check the tenant against a mapping host → tenant ID (Python `GateClient(tenants=…)`, `Identity.tenant`,
  `TenantError`; Go `Config.Tenants`, `VerifyHost`; Rust `TenantMap`; JS/TS and PHP `tenants`) and ignore it without
  one. Without `[tenants]` nothing changes: no header, no claim, every earlier vector unchanged. `docs/OPERATIONS.md`
  "The tenant in the gate".
- **Tenants: isolation by construction** (T-175, ADR-20 points 10 and 11). Session cookies are host-only per tenant
  host, and a `cookie_domain` with tenants stops the start. A tenant's passkey RP ID is its primary host on every one of
  its hosts; aliases under its domain are passkey origins, an alias of another domain is none — before, such an alias
  with passkeys on stopped the tenant from starting (503). Every in-memory throttle key of a tenant lives in its own
  namespace — before, account 1 of one tenant shared mail and notice throttles with account 1 of every other — while
  the sign-in budget per address is one for the whole instance (an address spraying across tenants is refused on the
  next tenant at once); lockouts stay in the tenant's file. OAuth: one issuer per tenant, clients unknown across
  tenants. `docs/OPERATIONS.md` "Isolation by construction".
- **Sign-in per tenant within what the hoster allows** (T-174, ADR-20 point 7). The hoster allows methods per tenant
  (`Tenants.set_tenant_sign_in_methods`: `passkey`, `password`, `totp`, `oidc`, `ldap`, `signup`; `[]` restricts
  nothing), and within that list a tenant's sign-in is chosen (`Tenants.set_tenant_sign_in`): its methods (`totp` =
  TOTP required after a password), its own OIDC provider (groups from the claim, accounts by `preferred_username`) and
  its own LDAP directory. The provider's secret lives in the tenant's database encrypted with the tenant's key, never
  in the hoster database or an answer (`Tenants.get_tenant_sign_in` shows only that it is set). A method the hoster
  does not allow is off whatever was chosen; every change is checked like a configuration before it is stored. Hoster
  API: `PUT …/tenants/{id}/sign_in_methods`, `GET|PUT …/tenants/{id}/sign_in`; a tenant now carries
  `sign_in_methods`. SAML stays per instance. Without allowance and choice nothing changes. `docs/OPERATIONS.md`
  "Managing tenants". Tier B.
- **Hoster administrators and the hoster panel** (T-173, ADR-20 point 6). With `hoster_host` the administrators of the
  reserved tenant `hoster` manage the tenants in the browser at `/auth/hoster` on that host (library through
  `Tenants.app` and server alike): every tenant with ID, name, state, host names, quota and two numbers — accounts of
  people and service accounts, counted read-only in its file — and create, rename, lock, archive, back into service and
  delete (ID typed again) through the hoster methods, the events naming the administrator (`panel:<name>`). Never an
  account, address, secret or audit row of a tenant, no acting as a tenant's administrator: a session of the tenant
  `hoster` answers on every route of a tenant exactly like no cookie. Session only (an API key is refused — the hoster
  API is the way for keys), CSRF and the step-up of `admin_require_mfa` as in the admin panel; on any other host the
  panel does not exist. `tinysesam tenants admin --config … <user>` makes the first hoster administrator (owner of the
  tenant `hoster`, password with the rules of `passwd`). **Switching tenants off** now works while `main` is the only
  customer tenant — the reserved `hoster` no longer blocks it; its file and the hoster database stay for the next
  switch-on. `docs/OPERATIONS.md` "The hoster panel".
- **`diagnose` knows tenants** (T-179). With `[tenants]` the report lists the hoster database and, per tenant, its
  state, the schema of its file, its key source and whether the wrapped key opens with the instance key, and its update
  blockers; a broken key or a missing file shows on its tenant. Tenant IDs are numbered, not named.
- **Tenant lifecycle at the door, export and restore of one tenant** (T-177, ADR-20 point 5). A `locked` tenant refuses
  every request on its hosts with 403 (no sign-in, no session, no forward-auth answer; its data stay), an `archived`
  one answers 404 like an unknown host and is skipped by housekeeping — neither opens the tenant's file.
  `Tenants.export_tenant` writes a consistent copy of one tenant's database plus its own key as `<file>.key` (a
  single-tenant backup that opens with `secrets_key_file`; `main` keeps the instance key and exports without one),
  `Tenants.restore_tenant` checks a backup and takes it back into the same tenant with its key, leaving every other
  tenant untouched (tier B). Command line: `tinysesam tenants list|export|restore --config …`, and `keys`/`gate-key`
  take `--tenant <id>`: before, they looked for a `<tenant>.db.key` that never exists. `docs/OPERATIONS.md` "Managing
  tenants".
- **Managing tenants: the hoster methods and the hoster API** (T-172, ADR-20 points 4 and 5). TinySesam is the source
  of the tenant list: `Tenants.create_tenant`, `list_tenants`, `get_tenant`, `rename_tenant` (the ID stays),
  `set_tenant_state` (`active`, `locked`, `archived`), `set_tenant_hosts` (the first is the primary host; a change takes
  effect at once), `set_tenant_quotas` (`max_accounts`, held on every path that creates an account of a person) and
  `delete_tenant` (only an archived tenant, only with its ID typed again; database and wrapped key destroyed, ID and
  hosts free), tier B. The reserved tenants `main` and `hoster` cannot be deleted and stay active. Every change is an
  event in the hoster database (`Tenants.tenant_events(after=…)`, with the actor). With `hoster_host` in `[tenants]`
  the reserved tenant `hoster` comes into being on that host (nobody registers there), and the server — and
  `Tenants.app` for the library alike — serves the same as the hoster API `/auth/hoster/api/*` there, for an
  automation key of a service account of that tenant only; on a tenant's host it does not exist. Without `tenants`
  nothing changes. `docs/OPERATIONS.md` "Managing tenants", README.
- **Fully headless library: own pages for registration, reset and setup** (T-108). Building blocks for an application
  that runs TinySesam as a library and draws every form itself: `register`, `request_password_reset`,
  `reset_password`, `magic_link_request`, `qr_start`, `totp_start` (JSON starts of the authenticator setup, the sign-in
  link and the cross-device sign-in) and `setup_status` (what the account has and what the factor chain still asks),
  tier B. Each runs exactly the checks of its built-in route — CSRF, throttle, the answers that reveal no account, the
  fresh confirmation — and answers a JSON-ready dict; the routes `/auth/register`, `/auth/forgot`, `/auth/reset` and
  `/auth/magic/request` now call the same inner code (building block `_manager_selfservice`), so the two cannot drift
  apart. Library only; a server application keeps the action pages. Acceptance: example Ex2's headless variant
  (`examples/ex2/headless.py`) with no built-in page except the consent pages, also per tenant under
  `Tenants.app(factory)` (`tests/test_example_ex2_headless.py`). README "Own registration, reset and setup pages".
- **Token mode: the application gets the gate token in `X-TinySesam-Gate-Token`** (T-84, spec §4.2). Until now an
  application whose gate client checks the gate token itself never got a valid one: the templates strip the gate
  cookie, and on the way back the fresh token went only to the browser. `/auth/forward` now answers the same token
  bare in `X-TinySesam-Gate-Token`, next to `X-TinySesam-Gate-Cookie`, whenever it issues one (the API surface lists the
  extra header on the `http.forward` entries; a proxy needs no change). The proxy templates (`Caddyfile.gate`: fast
  path the verified cookie, way back the fresh token; `Caddyfile`, `nginx.conf`, `nginx-path.conf`, `traefik.yml`: way
  back) pass it on for a host whose lines marked `token mode` are switched on — off by default, header mode needs no
  credential — and every template, the quickstart and the home-network one included, removes the client's header of
  that name. The gate clients read it with their existing header source (Go `TokenHeader`, Rust/JS/PHP
  `tokenHeader`, Python `token_header`). Measured through real Caddy, nginx and Traefik, including that no token text
  reaches the proxies' logs or TinySesam's. `docs/OPERATIONS.md` "Gate token", `SECURITY.md`.
- **A key per tenant for secrets at rest, wrapped by the instance key** (T-171, ADR-20 point 8). Every tenant besides
  `main` has its own vault key, made when the tenant is created and kept only wrapped in the hoster database (the
  instance key is the vault keyring of `main`, bound to the tenant's ID); no key file beside a tenant's database. A
  tenant's file copied into another tenant does not open; rotating the instance key rewraps the tenant keys at the next
  start without touching a tenant file; deleting a tenant removes its wrapped key; a wrong instance key or a missing
  wrapped key stops the start or the tenant. `main` keeps the instance key as in the single-tenant mode, so switching
  tenants on and off needs no key step. `docs/OPERATIONS.md` "Switching tenants on" and the key inventory.
- **Tenants: the hoster database and the store of a tenant chosen by host name** (T-170, [ADR-20](backlog/ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md)).
  Optional: with a `tenants` table (`hoster_db`, `directory`, `open_max`; a `[tenants]` table in the server's file) one
  instance serves many tenants, each found by the exact host name of a request from a peer in `trusted_proxies`, each
  with a SQLite database of its own, opened on demand with a bounded set of open ones (designed for 1,000 tenants); an
  unknown host gets 404 and opens no tenant file. `Tenants(config)` with `Tenants.app(factory)` (the ASGI application of
  all tenants, the application built once per tenant from its `auth`), `Tenants.open(tenant_id)` and `Tenants.close()`;
  the server builds the same from its file, with `/healthz` for any host. The existing database becomes the tenant
  `main` on the host of `base_url` — switching on keeps accounts, sessions, passkeys, TOTP, API keys and links;
  switching off works while `main` is the only tenant. Without `tenants` nothing changes: one database, no hoster
  database, the tenant modules are never imported. `docs/OPERATIONS.md` "Switching tenants on".
- **Upgrade test with a real release database** (T-195): `tests/test_upgrade_release.py` makes a database with the
  code of v0.30.0 (`git archive` of the tag) — an account, a TOTP secret in the vault, an API key — and opens it with
  this version: schema 29, the password verifies, the secret decrypts with the same `<db>.key`, the 0.30.x API key is
  refused as `pre_pepper`; with `[tenants]` the file is `main`; a file stamped 25 is refused and stays byte for byte
  untouched. A clone without the tag fails. `docs/OPERATIONS.md` "Updating" says how to try an update on a copy:
  `tinysesam backup` (not `cp`, WAL) and `<db>.key` along (T-196).
- **Acceptance: no tenant reaches another** (T-178, the done criterion of M-3). `tests/test_tenant_acceptance.py` tries
  every credential of one tenant — session, the five one-time links and the account API's sign-in link, API key (header
  and bearer), OAuth access and refresh token, authorization code and client, gate token, passkey, recovery code,
  password, consent and service pairing code — on every route of another (beta → acme, beta → main, main → acme, the
  hoster's session → acme), as a library and as the server from TOML: each answers as a forged credential of the same
  shape and opens nothing; the counter-probe signs in with each in its own tenant, also after the housekeeping. A
  single-tenant database keeps its credentials, answers and schema stamp across switching tenants on and off. Eleven
  guards each have a mutation that turns the matrix red. `docs/OPERATIONS.md` "Switching tenants on".

### Changed
- **Optional imports declared** (T-137): extra `client` for `ServiceClient.requests_auth()` (`requests>=2.33`, the first release without known advisories), extra
  `oauth-e2e` for the end-to-end tools (`websockets`, `uvicorn`); the unused-dependency check notes neither any more.
- **Lint rule set** (T-184): `[tool.ruff]` in `pyproject.toml` — ruff's classic rules (E4, E7, E9, F) named
  explicitly, line length 120, `tests/` may import after `sys.path` and keep one-line probes; the 45 findings are fixed
  (unused variables in the admin panel and the OIDC routes among them). Running it in CI is T-197.
- **Scorecard alerts triaged** (T-146): Go's `x/crypto` v0.59.0 in the Caddy build (GO-2026-5932); the other 14
  alerts are recorded with their reason in `.github/codeql/accepted.md`, which `tests/test_repo.py` now checks for
  Scorecard rows too.
- **Tests:** the API surface test counts a response header added to a forward scenario as an extension, a removed,
  renamed or changed one as a break (T-181); `test_quickstart` runs `acceptance.sh` with `ECHO=1`, so the forged
  `Remote-*` checks run against the real quickstart template (T-166).
- **Tests:** the gate Caddy suite takes a Caddy as ready only when its own process listens on the port and nobody else
  does — Caddy's SO_REUSEPORT lets a second listener share the port, and a TCP connect alone took it for the own Caddy;
  the T-84 token-mode assertions now carry who listens, the Caddy log tail and TinySesam's last log line; the proxy
  suite checks the port is free before a container starts (B-27, hardening — the cause of the one red is not proven).
- **A tenant trusts only its own host names** (T-192, ADR-20 point 10). Tenants other than `main` no longer inherit
  `main`'s `trusted_redirect_hosts`: a `next=`, an account-API target or a `welcome_url` reaches only the tenant's
  primary host and its aliases (the hoster adds an application host with `Tenants.set_tenant_hosts`, the same list its
  gate tokens are issued for). `forward_apps`, `oidc_clients` and `forward_frame_default` apply to a tenant only for
  its own hosts; an absolute `totp_path`, `reset_path` or top bar link on the host of `base_url` follows each tenant to
  its primary host, one on another host stops the start with tenants. `main` keeps its lists and also trusts its
  aliases. Without `[tenants]` nothing changes. `docs/OPERATIONS.md` "Switching tenants on".
- **CI: the Go tool module moved from `.github/audit/` to `audit/`** (shared kit 0.78.0). GitHub rejects Dependabot
  pull requests for non-Actions ecosystems below `/.github/` with a 400, so the `gomod` entry could not open any. The
  pip files (`requirements.txt`, `tools.in`) stay in `.github/audit/`; `go.mod`/`go.sum` and the Dependabot `gomod`
  entry (`/audit`) moved, with every reference in the workflows, scripts and docs.
- **Housekeeping (T-153, T-154, T-155).** `tests/test_shell_browser.py` runs on the shared `tests/_browser_stack.py`
  (server, viewport, clean-page check, screenshots and the forward-auth proxy, which now takes several application
  host names) instead of its own copies. The regex of `tests/test_english_code.py` is a cached function, no module
  global CodeQL misread as unused (alert 306). A name imported twice at module level — `security` in
  `tinysesam/router.py` and 27 more in the suites, ruff's F811 — is gone, and the hygiene test now refuses the next
  one.
- **Backlog: a milestone for tenants before the hardening.** New M-3 tenants ([ADR-20](backlog/ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md),
  one database per tenant, the gate as the source of the tenant list); M-4 trust, hardening and launch (was M-3), M-5
  1.0 (was M-4), M-7 after 1.0 (was M-5; M-6 is done and keeps its number). Every reference in the repository uses the
  new numbers, except the earlier renumbering note below.

### Fixed
- **A role removed and re-added between two permission checks** (B-22). Setting a role field of the configuration at
  runtime (`available_roles`, the group maps, `admin_delegates`, …) and `TinySesamConfig.validate()` now take a look
  at the roles at once: a role that left suspends its permission assignments even when it is back before the next
  check. Before, only a permission check noticed it (B-20's limit).
- **`api_keys_active` counted expired keys** (T-164): the account overview and the password-change result count only
  keys that still sign in; an expired key stays listed with its `expires_at`.
- **Ending a program on the action page rendered the full account page** (T-165): the page's script asks for JSON and
  gets `{"ok": true}` instead of following the redirect; the plain form still goes back to the account page.
- **Tenant mode: three guards** (B-24, B-25, B-26). `tinysesam keys reencrypt` rewrites the provider secret of a
  tenant's sign-in choice (setting `tenant_sign_in`, T-174) and `keys retire` / `keys list` count it — before, retiring
  the previous vault key after a rotation left `main`'s OIDC/LDAP secret undecryptable and `main` would not start. A
  tenant's `rate_limit_max` above the instance's no longer widens the shared per-address sign-in budget (the instance's
  value and window count; a lower one still applies), and the first address check of a fresh instance no longer
  counts in the tenant's own namespace. The quota `max_accounts` is counted in the INSERT itself: two creations at once
  can no longer exceed it.
- **`keys list` and `diagnose` no longer say the approval key comes at start** (B-23). It comes into being at the
  first approval confirmation; `keys list` and `keys rotate|retire` said "TinySesam creates it on its next start",
  which stays untrue forever on an instance without approvals. `diagnose` now reports the approval key with the right
  words.

## [0.32.0] — 2026-11-28

**Breaking since 0.31.0** — read "Upgrading from 0.31.x" before you update (the same list in `docs/OPERATIONS.md`,
"Updating"); whoever comes from 0.30.x works through "Upgrading from 0.30.x" (under 0.31.0) first.

Milestone M-2: TinySesam fits into an application in any of the four surfaces — shell on top, shell at the side, hybrid
(a TinySesam area beside the application) and headless — with local, IdP or mixed accounts, as a library and as a server
alike. New: application permissions (`Remote-Permissions`, `has_permission`), action pages with a way back to the
application (own and administration actions), headless reading of account, events, keys and admin data, the
application's frame and icon in the shell, normalised in all five gate clients; an acceptance matrix in CI proves every
example against local, IdP and mixed accounts. Who needs it: everyone who wants these features, and everyone still on
0.30.x — 0.31.0 and 0.32.0 are best taken in one step, so that API keys and links are issued anew only once. Behind a
proxy, update the forward-auth template **before** an application reads `Remote-Permissions` (point 3).

#### Upgrading from 0.31.x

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

### Added

- The example deployments Ex1 and Ex4 carry an optional identity provider (T-162): `deploy/ex1/tinysesam.toml` and
  `deploy/ex4/tinysesam.toml` hold an OpenID Connect block, switched off (`#oidc_…` lines), the client secret only as
  `env:EX1_OIDC_CLIENT_SECRET` / `env:EX4_OIDC_CLIENT_SECRET` (a commented line in each compose file passes it, no
  start without it), and the provider's group `staff` → `ex1-staff` resp. `docs` → `docs-reader`. Their READMEs
  ("With an identity provider") name the steps. Ex2's `--demo` adds a provider when `EX2_OIDC_ISSUER`,
  `EX2_OIDC_CLIENT_ID` and `EX2_OIDC_CLIENT_SECRET` are set (`provider_from_env`, group `readers` → `docs-reader`).
  The acceptance matrix builds its cells B5, A4 and X9 from exactly these settings instead of adding its own
  (`tests/_test_idp.py` `deploy_provider`); `tests/test_server_config.py` builds Ex1 and Ex4 from the switched-on
  block, `tests/test_example_ex2.py` checks the demo's variables.
- The acceptance matrix of milestone M-2 in CI (T-107, README "The acceptance matrix"): every example — Ex1 shell on
  top (Go), Ex2 at the side (Python library), Ex3 hybrid and Ex4 headless (Node) — with a local account, a provider's
  account and both in one installation, in a real browser. The provider is a real OpenID provider on a loopback port
  (`tests/_test_idp.py`: discovery, PKCE, client secret, RS256 ID token, key set, userinfo); the browser goes through
  its page and TinySesam's callback, nothing is stubbed in TinySesam any more (Ex3 stubbed it before). The browser job
  of `ci.yml` became a matrix `browser-suite` with one leg per suite side by side (pages, shell, hybrid, headless);
  `browser` is its aggregate and stays the required check; the legs install the extra `[oidc]`.
  `tests/test_ci_aggregate.py` checks that each of the twelve cells is named in both READMEs and confirmed by a suite
  that runs in the matrix.
- The PHP client's `Permissions::register()` has an HTTP test of its own (T-140, `tests/RegisterHttpTest.php`): a
  `PUT` with the key in `X-Api-Key` and the manifest as the body, any answer but `200` (and one that is no JSON object,
  and no answer at all) a `RegistrationFailed` without the key in its text, and the 5-second deadline against a server
  that never answers.
- The five gate clients normalise `events`, `programs.api_keys` and `admin` of `account.json` (T-161, spec §8a) — a
  list of `{at, event, by_admin}`, a list of `{name, kind, created_at, last_used, expires_at}` or `null`, and
  `{accounts}` (a safe href) or `null`; they used to drop them. New helper for the administration data (spec §8b):
  `parse_admin_accounts` (`ParseAdminAccounts`, `account::normalize_admin`/`normalize_admin_json`,
  `parseAdminAccounts`, `Account::parseAdminAccounts`) normalizes the answer of `/.tinysesam/admin/accounts.json` —
  every account with id, names, source, roles, lock state, TOTP, the application's permissions and the eight
  administration action pages (each a safe href or `null`), unknown members and actions dropped. Vectors: `signed-in`
  and `offered-less` now expect the members, new `events-keys-*` and `admin-*` vectors and the list `admin_accounts`
  in `spec/vectors/account.json` (from TinySesam's own `admin_overview`). See "Upgrading from 0.31.x", item 8.
- The five gate clients read the way back of an action page (T-158, spec §8c "Reading the way back"):
  `parse_action_return(address, state)` (`ParseActionReturn`, `account::parse_action_return`, `parseActionReturn`,
  `Account::parseActionReturn`) takes the address the person came back on and the `state` the application issued and
  gives the action and the result — one of the 21 action names of the register (the own ones, `session_end` and the
  eight `admin_*`) and `done`, `cancelled` or `unavailable` —, nothing for an ordinary visit, and refuses anything else
  (`invalid`: an unknown name, one of the three twice or missing, a broken escape; `state`: not the one issued,
  compared in constant time). Vectors: the list `action_returns` in `spec/vectors/account.json` (attack class
  `action-return`), from TinySesam's own way back. Example Ex4 reads its results with the JS parser, carried into the
  page as source; `tests/test_headless_browser.py` X4 shows an unknown action refused and an ordinary visit silent.
- The quickstart ships `deploy/quickstart/tinysesam.toml` (T-133, ADR-16): `docker-compose.yml` mounts it and sets
  `TINYSESAM_CONFIG`; the OIDC gateway's switches, the network and the database path live there, `.env` keeps the
  per-host values and overlays the file (the client secret as `env:`). The file gives the same configuration as the
  preset did, field by field (`tests/test_quickstart_config.py`); `tests/test_quickstart.py` starts the stack from it.
  See "Upgrading from 0.31.x" (WebDAV profile: `account_enabled = true`).
- Docs and example Ex1 set `<ts-shell layout="…">` (T-144): without the attribute the layout arrives with
  `topbar.json`, and a page in the side layout shifts sideways once (spec §8d now recommends it, README "The shell
  component").
- `deploy/forward-auth/acceptance.sh` sends a forged `Remote-Permissions` (T-141): without a session it opens nothing,
  and with `ECHO=1` it must never reach the application — on the share path and with a session. A proxy template
  without its strip line turns the script red (`tests/test_acceptance_script.py`, a stand-in proxy; the counter-check
  of `tests/test_gate_caddy.py` against Caddy).
- The panel's account page lists each role the account holds with where it comes from (T-135): **⇄ from IdP** with the
  source and the time of its last delivery, or **✋ assigned by hand** — both for a role held by hand before a source
  delivered it (`/api/users` carries `role_sources`; `Store.idp_role_deliveries`). Browser test in
  `tests/test_browser.py` (group import, 1280 and 390 px, light and dark, strict CSP).
- `/auth/account.json?app=<id>` and `account_overview(user, app=<id>)` (T-142, ADR-17 addendum): the signed-in
  person's own permissions for one application of `apps` on TinySesam's origin — never another account's; an unknown
  id gives `null`; on an application's host the host decides and the parameter is ignored.
- **Headless reading** (T-106, spec §8a, new §8b). `account.json` carries the account's own events (`events`: `at`,
  `event`, `by_admin` — never an address), its API keys by name (`programs.api_keys`: name, kind, times — never the
  prefix) and, for a person who administers accounts inside the application's area, `admin.accounts` (the path of the
  administration data). Every refusal names itself in `error` (`signed_out`, `cross_site`, `not_found`,
  `rate_limited`; the old members stay), and a request a browser marks as another site's (`Sec-Fetch-Site:
  cross-site`/`same-site`) gets `403` before anything else (Fetch Metadata). New: the **administration data**
  `GET /.tinysesam/admin/accounts.json` on an application's host (with the panel on) and `auth.admin_overview(user,
  app_host)` (tier B) — the accounts an administrator or a delegate of the application's area (`admin_delegates[role]
  .apps`) may administer, with id, names, source, roles, lock state, TOTP, the application's permissions and the
  addresses of the administration action pages offered now. Hardening, configuration, the admin flag and the role
  catalog stay instance-wide in the panel. The five clients do not normalise the new members yet (they drop them).
  Example Ex4 draws its administration section from it — its own `/admin/accounts.json` and its permission
  `docs.admin` are gone; the role `docs-admin` is now a delegate of the area — and shows the own events and keys;
  `tests/test_headless_browser.py` X8 (a delegate, and neither panel nor full account page opened), new suite
  `tests/test_headless_reading.py`.
- `frame.icon` in `topbar.json` (T-151, spec §8d): the application's icon (`apps[id].icon`) in its app frame — a path
  as an absolute address on TinySesam's origin, a `data:image/…` address as it is, `null` without one. The shell
  component draws it before the application's name on the application's host (`tests/test_shell_browser.py` B4, Ex1);
  the five gate clients normalise it (an href of §8 or a `data:image/` address of png, gif, jpeg, webp or svg+xml,
  else `null`). Vectors `frame-icon-*`.
- The five gate clients normalise the top bar's `frame` (T-143, spec §8d): `layout` (`side` exactly, else `top`),
  `name` (text), `home` (a safe href) and `links` (the safe `{title, href}` entries) — the way back and the links only
  signed in; a missing or malformed `frame` reads as the bar on top. Vectors: every top-bar vector expects `frame`, new
  `frame-*` vectors from an application's host with an app frame.
- The five gate clients normalise `actions` and the session handle (T-148, spec §8a/§8c). The account overview of
  Python, Go, Rust, JavaScript and PHP carries `actions` (the twelve own action pages, each a safe href or `null`) and
  every session's `handle` (text) and `end` (the action page that ends exactly that session); they used to drop them.
  New call `action_url(href, return_to, state)` (`ActionURL`, `account::action_url`, `actionUrl`,
  `Account::actionUrl`) builds the address of an action page with the way back — on a session's `end` it ends that one
  session by its handle; an unsafe href or one with a fragment, a `return_to` that is no absolute printable-ASCII
  `http(s)` URL and a `state` outside the rule are refused. Vectors: `signed-in` now expects the members, new
  `actions-*` vectors and the list `action_urls` in `spec/vectors/account.json` (attack class `action-request`).
- The frame travels in the token of the address change, the e-mail confirmation and the invitation too (T-152; since
  T-104 sign-in and reset links). `request_email_change(…, app=)`, `send_verify_email(…, app=)` and
  `create_invite(…, app=)` (the panel's JSON `app`) store the frame's host as `frame`; the account page sends the
  frame of its action page, registration that of its page. The confirmation pages stand in that frame, an invitation
  leads to the framed registration; an unknown frame is dropped. New optional arguments, no break.
- Administration actions on action pages, surface "headless" (T-147, scope `admin`, class `each`; with the admin panel
  on). `/auth/act/<name>?target=<account id>&app=<id>&return=<url>&state=<opaque>` for `admin_lock`, `admin_unlock`,
  `admin_roles`, `admin_totp_reset`, `admin_key_revoke`, `admin_program_revoke` (program, service or app password),
  `admin_session_end` (one session by its handle) and `admin_signin_link` (instead of setting a password; the link is
  shown on the page only). The page names the account, asks what it needs and a confirmation of that one action —
  password, TOTP code or PIN, an open window is not enough —, then runs the panel's code (`PanelActions`) with the
  person's rights at that moment (administrator under the owner model; a delegate for lock, unlock, roles and sign-in
  link in scope). A ticket per page (one use, ten minutes) binds the confirmation to person, action and account. Audit
  `admin_action` / `admin_action_denied`. `PanelActions.reset_totp` takes `confirmed=True` from such a page. Example
  Ex4 has an administration section for holders of `docs.admin` (its own list of the accounts it has seen) that drives
  every one of them; `tests/test_admin_actions.py`, `tests/test_headless_browser.py` (X6). Not yet: a passkey or
  provider as the confirmation of an action.
- Action pages, surface "headless" (T-105, part 1). `/auth/act/<name>?app=<id>&return=<url>&state=<opaque>` is one
  action of the own account — `username`, `email`, `password`, `pin`, `totp`, `recovery_codes`, `passkeys`,
  `api_keys`, `app_passwords`, `sessions`, `programs`, `services` — on TinySesam's origin, in the application's frame
  with its name and icon, never framed itself (`frame-ancestors 'none'`, `X-Frame-Options: DENY`). The page is the
  account page's section for that action with the same script and routes behind it (template `action`); a GET changes
  nothing; actions that create new access ask the step-up as they open; signed out, the sign-in page leads back. The
  way back goes to `return` with `ts_action`, `ts_result` (`done`, `cancelled`, `unavailable` — a hint, not a proof)
  and `state`; a `return` that `link_next_ok` refuses or that leaves the frame's host is replaced in silence by the
  frame's home. `account_overview` and `account.json` gain the member `actions` (each own action → its page, or `null`
  where not offered). One register of the actions (`_actions.ACTIONS`) with scope and step-up class (`window`/`each`)
  for the administration to share. Spec §8c. `tests/test_action_pages.py`.
- Example Ex4, surface "headless" (T-105, part 3, the acceptance): `deploy/ex4` and `clients/js/examples/ex4` — a
  Node application behind the server whose settings page is a single-page app (`app.js`). It reads
  `/.tinysesam/account.json` in the browser and changes nothing itself: every change is a link from `actions` (or
  `sessions.items[].end`) with `return` and a `state` it issued and checks on the way back. Strict CSP with
  `form-action 'none'`. `tests/test_headless_browser.py` runs the stack in Chrome at 375 and 1280 px, light and dark —
  password, API key, one session and a connected program over their action pages and back, a forged `state` ignored,
  and no secret in any request the application received, on its page or in its storage. CI runs it in the browser job.
- The session handle (T-105, schema 29): every session carries an opaque random reference (table
  `session_handle`, given by a trigger, kept through a token rotation), worthless for signing in. `account_overview` and
  `account.json` name it per session (`sessions.items[].handle`) with `end`, the action page `session_end` that ends
  exactly that session (`null` for the request's own). `POST /auth/sessions/end` (tier B) ends one own other session
  with a fresh confirmation, audited as `session_end`; the account page lists an "end" button per other session.
  `docs/OPERATIONS.md` ("Updating"): a schema-28 version opens the file with the newer-version warning and needs no SQL.
- Revoking a connected program on the account page is sent by the page's script, and the page reloads (T-105): it
  stays in its app frame (until now the answer led to the unframed account page), and an action page marks its way
  back as done.
- The TinySesam area of an application, surface "hybrid" (T-104, part 1). `/auth/area?app=<id>` shows the tiles of
  the own account — account, security, sessions, programs, approvals where offered, the admin panel for an
  administrator or an area administrator of this application — in the application's frame (name, icon, links of
  `forward_apps[host]` for a host of `apps[id].hosts`) with a way back to the frame's `home` (for an application
  without hosts: a `next` that `safe_next` accepts). Signed out it goes through the framed sign-in page and back; an
  unknown id shows the tiles without a frame. `?app=<id>` now frames every TinySesam page like `?app=<host>`. The
  page is the template `area` (`auth.set_template`), a strict-CSP page like the others. `apps[id].icon` (ADR-19) gets
  its reader: a path on TinySesam's own origin or a `data:image/…` address of at most 64 KiB (anything else is a
  `ConfigError`), shown above "Sign in to <application>" on the gate's sign-in page, beside the name in the frame and
  on the area. `tests/test_app_area.py`.
- The library slot `page_layout` (T-104, part 2, tier B): `fn(request, page) -> {"head", "header", "footer"}` puts the
  application's own layout around every built-in page — the area included. Every `<script>`/`<style>` in it gets the
  page's nonce, the CSP stays strict; with a `header` TinySesam draws no bar of its own, `brand_header`/`brand_footer`
  give way to the parts it returns; a failing function is logged and the page keeps TinySesam's layout. Library only.
- Mail links carry the app frame (T-104, part 2): a sign-in link (`send_login_link(…, app=)`) or a reset link
  (`send_password_reset(…, app=)`) asked for in an application's frame stores its host in the token (`frame`), and the
  page the mail opens stands in that frame. The framed sign-in page keeps the frame on its links to both.
  `tests/test_page_layout.py`.
- Example Ex3 is the surface "hybrid" (T-104, part 3; Node, server, mixed accounts): `clients/js/examples/ex3` draws
  its own navigation — Documents, About and one link "Account" to `/auth/area?app=docs` — and reads the identity and
  `Remote-Permissions` from the proxy through the JS gate client; `deploy/ex3` (configuration, compose file, README)
  puts it behind the server with local accounts beside the identity provider's (T-102's group import kept), the
  application's icon and frame. `tests/test_example_ex3.py` runs T-102's story against the server built from that
  file; `tests/test_hybrid_browser.py` (CI job `browser`, which now installs Node) drives the whole stack in Chrome at
  375 and 1280 px, light and dark. T-104 is done. `tests/test_english_code.py` reads a `de = "…"` value in a TOML file
  as the German half of the interface, like a value under a `"de"` key in Python (self-probe both ways).
- Shell on top and at the side, one component (T-103, part 1). `shell_layout` (`"top"` | `"side"`, tier B) draws the
  bar of the built-in pages — the account page and the admin panel included — as a 248 px side bar on the left (below
  900 px it folds back into the top bar, the links into the menu); `auth.topbar(request, layout=…)` chooses per page,
  `apps[id].layout` for an application's `hosts` (it needs `hosts`: a layout nothing reads is a `ConfigError`), and
  TinySesam's pages in that application's frame follow it. The shell component `<ts-shell layout="top|side"
  current="/docs">` (`/.tinysesam/shell.js` on the application's host, `/auth/shell.js` in the library; `shell.css`
  beside it) restores light/dark before the first paint, adds the tokens with the script's nonce and draws the bar of
  `topbar.py` from `topbar.json` in its shadow DOM — no client code, a strict CSP needs only the nonce on the
  `<script>`. `topbar.json` gains the part `frame` (`layout`, and on a host with an app frame its `name`, `home` and
  the links the person may see; spec §8d, `spec/vectors/topbar.json` regenerated, every client ignores it), and a
  link may be limited to the holders of one permission (`{"permission": "docs.delete", "app": "docs"}`, besides
  `admin` and `role`). Example Ex2 is the surface "shell at the side" (Python, library): its pages carry a strict
  CSP, *Editing guide* follows a role, *Trash* a permission. `tests/test_shell.py` checks configuration, data, pages and
  assets; `tests/test_shell_browser.py` (CI job `browser`) drives Ex2 at 375 and 1280 px, light and dark, and proves
  that the component draws exactly the markup of `auth.topbar()`. The proxy templates already pass `/.tinysesam/*`
  through; their comments and the gate-Caddy suite name the two files.
- Example Ex1 is the surface "shell on top" (T-103, part 2; Go, server): every page of `clients/go/examples/ex1` loads
  the shell component from its own host under a strict CSP with a fresh nonce; `deploy/ex1/tinysesam.toml` gives the
  frame (*Members* for holders of `ex1.members.read`, *Staff* for the role `ex1-staff`, a new Go page that checks the
  role itself) and `apps.ex1.layout = "top"`. `tests/test_shell_browser.py` part B runs the whole stack — the server
  from that file, the Go program, a forward-auth proxy doing what the Caddy template does — in Chrome at 375 and
  1280 px, light and dark; the CI jobs `browser` and `repeat` install Go for it (without Go the suite is red, never
  skipped).
- The permission matrix of the panel in a real browser (T-103, part 3; T-100 had checked it by screenshot):
  `tests/test_shell_browser.py` part C — an ordinary permission is assigned at once, a dangerous one sends an
  administrator signed in long ago over the reauth page and back first; an area administrator sees only the
  application of the own area and only the roles it manages, and the server refuses one outside. T-103 is done.
- Permissions in the Rust and PHP gate clients (T-101 part 4): `has_permission` / `hasPermission`, the
  `Remote-Permissions` slot and `ts_perms`, `account` normalization with `permissions`, `register_request` /
  `register_permissions` (Rust, sending with the feature `jwks`) and `Permissions::request` / `Permissions::register`
  (PHP), against `spec/vectors/permissions.json` — the vectors are green in all five clients.
- Permissions in the Go and JS gate clients and example Ex1 (T-101 part 3): `Identity.Permissions` /
  `HasPermission` (`identity.permissions` / `hasPermission`), the `Remote-Permissions` header slot and the `ts_perms`
  claim with the rules of §2.2/§4.4, `ParseAccount`/`parseAccount` with `permissions`, `RegisterPermissions` /
  `RegisterRequest` (`registerPermissions` / `registerRequest`), all against `spec/vectors/permissions.json`. Ex1
  registers its manifest at start with the service account's key (`apps.ex1.hosts`, `permission_scopes`) and guards
  its member pages by `ex1.members.read` and `ex1.members.invite` instead of a role (`main_test.go`,
  `tests/test_example_ex1.py`).
- Permissions in the gate client specification and the Python client (T-101 part 2): spec §3.4 (the identity's
  `permissions` from `Remote-Permissions` / `ts_perms`, `has_permission`, `register_permissions`), §8a (`permissions`
  in `account.json`), §2.1/§2.2 (the proxy strips the header; the same reading rules), new vectors
  `spec/vectors/permissions.json` (`headers`, `tokens`, `register`) and attack classes `permissions-parsing`,
  `permissions-header`, `register-manifest`. `tinysesam.gate_client`: `Identity.permissions`,
  `Identity.has_permission`, `register_permissions`, `register_request` / `PermissionRequest`, `RegistrationFailed`;
  `parse_account` normalizes `permissions`.
- Permissions at the server (T-101 server core, ADR-17 stage S5): `apps[id].hosts` names the hosts an application is
  served on (each host in at most one application); forward auth sends the account's permissions for that
  application as `Remote-Permissions` and the gate token carries them as `ts_perms` (a change counts at the next
  request, at the proxy path after the gate token's TTL); `/.tinysesam/account.json` on the application's host names
  them (`permissions: {app, names}`). The permission API for applications: `PUT /auth/api/apps/{id}/permissions`
  registers the manifest (grants nothing) and `GET /auth/api/users/{id}/permissions?app=` reads an account's
  permissions — with an automation key of the application's service account and `apps[id].permission_scopes`
  (`permissions:register`, `permissions:read`). A host of `forward_apps` without its own name takes the application's.
  All proxy templates strip and set `Remote-Permissions` (`tests/test_remote_auth.py` holds them to every default
  header). `tests/test_permissions_server.py`.
- Example Ex3 (T-102 acceptance): `examples/ex3/app.py`, the documents application with sign-in through an OIDC
  provider and its `team-*` groups imported as roles. `tests/test_example_ex3.py` runs it through the real routes: the
  group arrives and is listed as from the IdP, the administrator assigns `docs.read` in the matrix, the provider
  withdraws the group and the permission is gone after the session's re-check.
- The admin panel shows the group import (T-102): on *Accounts → Roles* an imported role carries "⇄ from IdP" (symbol
  and word) with its source, its last delivery and its display name (`idp_group_labels`); a card "Group import" lists
  skipped groups with their reason, a sign-in without the group claim and a list over the limit. The permission matrix
  marks an imported role's column. `GET <admin>/api/roles` carries `source: "idp"`, `idp_source`, `last_seen_at`,
  `label` and `import`; `GET <admin>/api/permissions` carries `idp_roles`. Browser test `idp_import_panel`.
- Importing IdP groups as roles at sign-in (T-102, ADR-18 stage 1): `oidc_group_import`, `saml_group_import`,
  `ldap_group_import` with `*_group_import_filter` (exact names or a prefix `team-*`; without a filter at most 100
  groups per sign-in, above that a security-log warning and no import) and `idp_group_labels` (display names, e.g. for
  Entra object ids). A delivered group becomes a role of the same raw name (LDAP: the DN's first value) and a catalog
  row with its source and last sign-in (`role_catalog()` and `Store.catalog_roles()` carry `source` and
  `last_seen_at`). Each sign-in — and each OIDC re-check — replaces what the source delivered last; roles assigned by
  hand and roles of other sources stay. A group colliding with a role of the configuration, a local catalog role, a
  hand-typed role, another case or a role level entry is skipped and logged. A missing OIDC claim withdraws nothing;
  SAML and LDAP read an absent group attribute as "no groups". The start names imported roles no sign-in delivered for
  90 days. Audit `idp_roles_synced`. Schema 28 (additive: `idp_role`, `idp_role_membership`). Suites
  `tests/test_group_import.py` and `tests/test_group_import_saml.py`.
- Example Ex2 (T-100 acceptance): `examples/ex2/app.py`, a Python application with TinySesam as a library —
  `docs.read` / `docs.delete`, the roles assigned locally in the panel, the delete button only with the permission, the
  route checks again. `tests/test_example_ex2.py` runs it through the real panel routes (assign, withdraw, roles).
- The admin panel's permission matrix (T-100): *Accounts → Permissions* — per application, permissions down and roles
  across, a tick assigns (`GET <admin>/api/permissions`, `POST <admin>/api/permissions/assign`,
  `POST <admin>/api/permissions/delete`). A `danger` permission shows ⚠ and the word and needs a fresh confirmation for
  everyone (also with `admin_require_mfa=False`); an orphaned one shows ⊘ and the word with its suspended roles, offers
  no tick, and an administrator deletes it. Area administrators: `admin_delegates[role]["apps"]` (application ids) with
  the new action `permissions` — they see and assign only in their applications and to the roles they manage, never
  delete. Every change is audited with the actor. Suite `tests/test_admin_permissions.py`.
- Permissions, library side (T-100, ADR-17; schema 27, additive): an application declares what it can do —
  `apps[id].permissions` in the configuration or `register_permissions(app, [...])` (name rule, at most 200, labels in
  en/de, `danger`, `suggested_roles`) — and declaring grants nothing. The operator assigns: `grant_permission`,
  `revoke_permission` (roles of the configuration or the catalog). `has_permission(user, perm, app=…)`,
  `permissions_of`, `require_permission(perm, app=…)`: the union over the account's roles for that application only;
  an API key's scope narrows the roles first; the admin flag grants nothing unless `admin_implies_permissions` (new,
  default false). A permission that leaves its manifest is orphaned — grants nothing, shown by `app_permissions` with
  its suspended roles, never silently re-granted when it comes back, deleted by `delete_permission`. A role holding
  permissions counts as in use (`role_usage(...)["permissions"]`). An `apps` entry that only declares permissions
  needs no `account`. Tables in `docs/OPERATIONS.md` ("Permissions: tables"); suite `tests/test_permissions.py`;
  `tests/test_schema_baseline.py` checks the step 26 → 27 on a database of the state before.
- A recipe for an own server image with SAML (T-134): `deploy/saml-server/Dockerfile` (`python:3.15-slim`, a venv with
  `tinysesam[gateway,saml]` whose `xmlsec` and `lxml` wheels bring libxmlsec1 and libxml2, uid 1000 and `/data` as in
  the published image; refuses to build without a pinned version), described in `docs/OPERATIONS.md` ("A server image
  with SAML"). The published image stays without SAML; the operator owns updates and scanning of this one.
  `tests/test_saml_image.py` builds the recipe from the checkout in a throwaway container (label
  `tinysesam.test=saml-image`) and signs in through the SAML test identity provider; required in the CI job
  `gate-caddy` (`TINYSESAM_SAML_IMAGE=1`), skipped with the reason elsewhere.
- Linking SAML and LDAP identities, and unlinking, by the person (T-99, ADR-18) — the rules of the OIDC link. The
  account page offers "Link with <provider>" for SAML (`POST /auth/saml/link`: `ForceAuthn`, an `AuthnInstant` from
  after the request, only the starting session, `saml_allowed_groups`; a link flow never signs in or creates an
  account) and "Link directory account" for LDAP (`POST /auth/ldap/link`: a bind with the directory password, booked
  like a sign-in under the typed name, never the name of another local account, only an entry with a stable
  identifier). Linked providers are listed with "Unlink" (`POST /auth/identities/unlink`, OIDC, SAML and LDAP; CSRF, a
  fresh confirmation, never the last way in — the page shows the reason instead of the button). A released SAML or
  LDAP identity is never bound back by the name (`unlinked_by_holder`). Audit `<source>_linked`, `<source>_link_refused`,
  `<source>_unlinked`, `<source>_unlink_refused`. Suites `tests/test_identity_link.py`, `tests/test_saml_link.py`.
- Approvals confirmed through the SAML provider (T-99): an account bound to a SAML identity gets "Confirm with
  <provider>" on the approval page (`/auth/saml/login?approval=<id>`, always `ForceAuthn`); an `AuthnInstant` from
  after the request leaves a one-time grant for THAT approval and that account (`stepup_amr` `["saml"]`), a stale one
  sends the person back to the page with the reason (`?stepup=stale-saml`, audit `saml_reauth_stale`). Acceptance
  suite `tests/test_origin_equal.py`: the same scenario (role, admin action, approval) once with a local, an OIDC and a
  SAML account gives the same result; the suites' SAML test identity provider lives in `tests/_saml_idp.py`.
- Example Ex1 (T-97): a Go application behind the TinySesam server with local accounts — `clients/go/examples/ex1`
  (identity from the `Remote-*` headers, members through the account API with the service account's key) and the
  stack `deploy/ex1` (`tinysesam.toml` by `TINYSESAM_CONFIG`, Caddy with forward auth, both built from the checkout).
  `tests/test_example_ex1.py` builds the server from that file and makes the program's calls.
- Linking a local account with an OIDC identity, and pre-created OIDC accounts (T-99, ADR-18) — never by an address
  alone. The account page offers "Link with <provider>" (`POST /auth/oidc/link`, CSRF): a fresh confirmation here, an
  active sign-in at the provider (`auth_time` after the request), bound only in the session that started it and only for
  an identity of nobody else (audit `oidc_linked`, `oidc_link_refused`). `tinysesam oidc-link` pre-registers an
  account's identity by `sub`. Opt-in `oidc_bind_precreated` binds a first sign-in by the explicitly verified address to
  an account the operator created and nobody ever used (audit `oidc_bound_precreated`).
- SAML re-authentication (T-70, part of T-99; ASVS 5.0 6.8.4, SAML 2.0 Core §3.4.1, §2.7.2): `saml_reauth_check`
  (default on). The confirmation page offers "Confirm with <provider>" to an account bound to a SAML identity
  (`/auth/saml/login?reauth=1`, `ForceAuthn="true"`), which confirms only with an `AuthnInstant` from after the
  request (60 s tolerance; otherwise a 401 page and audit `saml_reauth_stale`); any other SAML round on a full session
  no longer refreshes it (`stepup_not_counted reason=no_fresh_authn_instant`), and a new session counts as confirmed
  from the `AuthnInstant`. The `AuthnInstant` is read from the one assertion python3-saml checked. A pure SAML account
  is now sent to the confirmation page instead of being told to sign in again. A SAML client set by hand gets
  `force_authn` only on the provider button.
- LDAP step-up by a fresh bind (T-99): an LDAP account without a local password is offered its directory password on
  the confirmation page (`stepup_options` names `password`), and `confirm_password` checks it with a bind through
  `_check_ldap` that must lead to this account — the group gate applies, an entry that leads to another account is
  refused (audit `ldap_reauth_other_account`). Counted in the `reauth` bucket; a directory outage is a 503 without a
  failed attempt (audit `ldap_unavailable`). Up to now such an account had nothing to confirm with and new access asked
  for a new sign-in.
- The origin of an account is visible (T-99, ADR-18): `source` — a list of `local`, `oidc`, `saml`, `ldap`, two or more
  for a mixed account — in the admin panel (the account's profile; every row of `<admin>/api/users`), in the account
  API's view of an account and in `account.json` (`account.source`, spec §8a). `local` means a password, passkey or PIN
  of its own, or no identity provider; a provider counts when the account is bound to one of its identities, or when it
  created the name and no binding exists yet. No decision reads it. The gate clients in Go, Rust, JS/TS, PHP and Python
  keep it (a list of texts, other entries dropped, `null` when it is no list); `spec/vectors/account.json` has two new
  vectors.
- The server is configured by a TOML file (T-97, ADR-16): `TINYSESAM_CONFIG` names a file whose keys are the fields of
  `TinySesamConfig` — the gateway becomes the full TinySesam (local accounts, admin panel, account page, `apps`, SAML,
  LDAP) instead of the OIDC-only preset. Secret fields take only `"env:NAME"` or `<field>_file`, a literal ends the
  start; a key that is no field ends the start with the nearest field named; the gateway's environment variables
  overlay the file when they are set (an empty one changes nothing). Without `TINYSESAM_CONFIG` a gateway runs exactly
  as before.
- The panel opens and closes the setup window of an account (T-130, `grant_mfa_enrollment` / `revoke_mfa_enrollment`):
  `POST <admin>/api/users/{uid}/mfa-enrollment` (1–1440 minutes, default 60; a fresh confirmation, owner model) and
  `…/delete`; the account page shows "Allow setup for 1 hour" for an account without TOTP, and until when it is open.
  Both functions now have a server route (parity).
- Library–server parity (T-97, ADR-16): every tier A/B function of the Python surface names in `tests/api_surface.json`
  the route the server serves for it, or `library: <reason>`. `tests/test_api_surface.py` builds the server from a
  configuration file with every feature on and is red when a named route is not served, a name has neither, or a new
  area of the surface is undecided. The two gaps it found, the MFA enrollment window, are closed (T-130).
- An operator resets a lost authenticator app (T-98): the admin panel's account page shows "Authenticator app (TOTP)"
  with a "Reset" button (`GET`/`POST <admin>/api/users/{uid}/totp[/reset]`, administrators only, owner model, a fresh
  confirmation), and `tinysesam reset-totp --db <file> <user>` does the same without a running service. The TOTP goes
  with its recovery codes, the TOTP share of the lockout ends (the password share stays), the audit log says who
  (`totp_reset_by_admin` with the actor, `totp_disable` under the holder, `totp_reset_cli`), and the panel's reset tells
  the holder (`totp_disabled`). The `recovery_codes_enabled=False` warning now fires only when the panel is off too, and
  names the CLI.

### Changed

- A confirmed address change asked for in an application's frame (an action page, the framed account page; T-152)
  leads back to the frame's home instead of TinySesam's account page (T-106): a headless application never shows that
  page. Without a frame nothing changes.
- Example Ex3 is no longer a Python application (`examples/ex3/app.py` removed): M-2 asks each example to use only its
  client; the IdP role sync story now runs against the server (T-104).
- CI: CodeQL runs in the sprint lane (T-139). A pull request into `sprint/<name>` runs the Python and JavaScript
  analysis (job `sprint` of `codeql.yml`, read permission only) without uploading it, and `scripts/_codeql_sprint.py`
  compares its SARIF with `main`'s newest analysis of the same category and the one at the merge base, fetched through
  the code-scanning API: a finding is the same when rule, file and CodeQL's line hash agree, counted as a multiset. A
  finding the sprint adds is red with an annotation; one already on `main`, open or dismissed, is not; no analysis to
  compare with is red too. The other CodeQL jobs skip in the sprint lane, Go and Rust stay with the closing pull
  request. Three sprints in a row the closing pull request was red on CodeQL in its first run.
- Example Ex4 turns on every own action page (T-149): PIN, passkeys, app passwords for its host and services join
  password, TOTP, API keys, sessions and programs; the address change appears once a mailer is configured.
  `tests/test_headless_browser.py` (X7) drives user name, address (the mail's link confirms it), PIN, authenticator
  app (set up from the action page and back to it), recovery codes, an app password, a service's pairing code and a
  passkey (virtual authenticator) from the settings page and back with `done`; X5 now also proves that the TOTP
  secret, the codes, the app password, the pairing code and the links never reach the application.
- CI: the sprint lane runs a gate client's jobs when a sprint pull request changes that client, the specification
  `spec/` or the client's workflow (T-150). The job `classify` asks the new `scripts/_client_scope.sh` with the
  workflow's name and answers `nur_text=ja` only when it says no; the scope steps of the client jobs ask the same
  script, so the pattern lives once. The fast checks (the repository's extra of the pre-push hook, also in the sprint lane) run the
  Python client's vector and HTTP suites on a change of `spec/`, its generators or `tinysesam/gate_client.py`. The
  closing pull request of sprint S7 was red at the clients' HTTP tests because every client job had skipped. The extra picks a
  Python that imports FastAPI (a linked worktree has no `.venv` of its own).
- CI: the browser job installs the extra `[passkey]` — example Ex4 offers passkeys since T-149, and without the extra
  its server does not start (`MissingExtra` when the router is built); `tests/test_headless_browser.py` now skips with
  that reason instead of failing deep inside. The browser job has its own classifier `classify-browser`: in the sprint
  lane it runs when a pull request touches the library, an example, its deployment or a browser suite
  (`scripts/_client_scope.sh browser`). The closing pull request of S8 was red on both; `tests/test_ci_aggregate.py`
  holds the scope and the extra.
  `tests/test_codeql_sprint.py` checks the comparison, the choice of analyses and the workflow.
- `topbar.json` on an application's host with an app frame (T-103): `account.href` and `approvals.href` carry
  `app=<host>`, so TinySesam's pages open in the application's frame — as `account.json` already did.
- Hygiene test: no call with a side effect inside an `assert` (T-138). `tests/test_repo.py` mirrors CodeQL's
  `py/side-effect-in-assert` (the names `print`, `write`, `append`, `pop`, `remove`, `discard`, `delete`, `close`,
  `open`, `exit`, the `subprocess` calls, `yield`) over every tracked Python file, with a self-probe. The sprint lane
  runs no CodeQL, and the finding twice showed first in a sprint's closing pull request; the hygiene test runs in the
  sprint lane and in the pre-push hook, in under a second.
- CI: a pull request into `sprint/<name>` runs only the fast checks in every workflow, not just in
  `scripts/check.sh` (T-131). Each workflow with heavy jobs (`tests`, the four clients, `audit`, `release`) has a job
  `classify` that asks the shared kit's `scripts/_nur_text.sh`; on `nur_text=ja` the heavy jobs skip, everything after
  them with them, and the aggregate checks (`suite-ok`, `client-*-ok`) count a skipped job green only with that answer.
  A pull request of text only skips them too; a pull request into `main` with code, the closing pull request of a
  sprint, tags and schedules run everything. `tests/test_ci_aggregate.py` runs the classifier against a merge commit
  and the aggregate's script against the results it must turn green or red.
- One upgrade list per release series (T-132): the breaks since 0.31.0 go into "Upgrading from 0.31.x" (in
  `[Unreleased]` and in `docs/OPERATIONS.md`, "Updating"), no longer into the list from 0.30.x, which keeps the breaks
  of 0.31.0. Whoever comes from 0.30.x works through both lists. The hygiene test checks each series (vX.Y.0 up to the
  next series, the latest up to `HEAD`) against its own list between the markers `upgrade-list X.Y.x`; a series with a
  breaking commit and no list, or a list in one of the two files only, is red.
- Shared test kit 0.75.0 (from 0.73.0): the Dependabot auto-merge waits the cooldown for a docker pull request whose
  image names a registry host without a publication date (gcr.io and others, where Dependabot skips its own
  cooldown) — it merges only when the newest commit is at least the ecosystem's `default-days` old (else 3) and marks
  the wait with the label `waiting-period` (kit 0.74); the rebuild check may read pull requests (kit 0.75). The
  hygiene test allows exactly the whole label line in `ausfuehren`, never the issues API wholesale.
- Shared test kit 0.76.0: in a worktree without its own `.venv`, the pre-push hook borrowed the main checkout's
  environment and its tests imported the main checkout's package instead of the worktree's code (a false red or a
  false green). The hook now puts the tree on `PYTHONPATH` and stops loudly when an own package is not imported from
  the tree.
- Shared test kit 0.73.0 (from 0.69.0): the new check for unused dependencies (`scripts/_abhaengigkeiten.py`) runs in
  the `audit` workflow — deptry over `pyproject.toml` and `deploy/gateway/requirements.in`, `go mod tidy -diff` over
  every `go.mod`, cargo-machete over `clients/rust` — and is red at once (no `warn_until`): its findings are fixed here.
  `starlette` is declared (imported directly, so far only pulled in by FastAPI; floor 1.3.1 in the measured-floor
  table, the gateway lock list regenerated), `.github/audit/go.sum` is tidy, and the gateway's lock-list input names
  TinySesam's own dependencies on purpose (allow list with reasons in `.github/abhaengigkeiten.json`). The release
  automation writes the downloaded grype owner-only (0o700, kit 0.71), so the CodeQL acceptance of alert 447 is gone;
  the text lane no longer counts an ignore file or a mention behind another folder as a reader (kit 0.70, 0.72).
- Shared test kit 0.69.0 (from 0.63.0): fast-forward auto-merge, the sprint lane (a pull request into `sprint/<name>`
  runs only the fast checks, the full suite runs once in the closing pull request), and the Dependabot auto-merge holds
  a pin pull request of a breaking release as a draft. The hygiene test allows the hold — exactly the whole line
  `gh pr ready "$PR" --repo "$REPO" --undo` in `ausfuehren` (without `--undo` it would release a held pull request) —
  and in `entscheiden` the read-only app token for the source repo, no other action.
- A breaking commit since the latest release tag needs a line in `[Unreleased]` with one of the marks the fleet's
  auto-merge reads (`breaking`, `Upgrading from`, `Upgrade-Hinweis`; read from the generated workflow), otherwise the
  hygiene test is red: the pin pull request of such a release is then held as a draft by the shared test kit 0.69
  instead of being merged unseen (T-129).
- The hygiene test no longer carries branches for test kits before 0.65: the release automation's halt must be the
  0.65+ shape (green with a notice), and every whole-line permission of the auto-merge must be met (T-128).
- CodeQL notes fixed in code (unused imports, a module imported both ways); four `py/overly-permissive-file` findings
  that resurfaced at moved lines — the 0640 security log and three negative tests — are dismissed with their reason
  and recorded in `.github/codeql/accepted.md`.

### Fixed

- The start warning of a missing extra says what really follows (T-160): with `passkey_enabled` and without the extra
  `[passkey]` it said "sign-in via this method will fail", and `docs/OPERATIONS.md` "the start itself remains
  possible" — but building the router stops with `MissingExtra` (intended, the server does not start). The passkey
  warning now says so, the services warning (`oauth_service_clients` without `[services]`) names its `server_error`;
  OIDC, SAML and LDAP keep theirs (the router builds, a client can be set). OPERATIONS has a row each for `[passkey]`
  and `[services]`. `tests/test_core_install.py` holds every switch's warning against what the router build does.
- A role removed and re-added at runtime (without a start in between) no longer keeps its permission assignments
  (B-20, rest of B-19): the role set is remembered, and a role that left it has its assignments suspended at once —
  audited `permissions_suspended reason=role_removed` and named in the security log —, not only at the next start.
  An administrator assigns again to give them back.
- The shell component's logo (B-21): a `brand_icon` given as a path loaded from the application's host — where it is
  no file — instead of from TinySesam's. `shell.js` now carries it as an address on the origin of `base_url`; a
  `data:image/…` logo is unchanged. Example Ex1's pages name TinySesam's origin in their `img-src` (spec §8d says so for
  every page). `tests/test_shell.py`; `tests/test_shell_browser.py` part B3 loads Ex1 on a host without a frame with a
  relative `brand_icon` — no broken request.
- A role removed from the configuration no longer keeps its permissions (B-19). It grants nothing from then on, also
  on an account that still carries it; the next start suspends its assignments (`active` = 0, audit
  `permissions_suspended reason=role_removed`) and names them in a security-log warning at every start until an
  administrator withdraws them. The panel's matrix shows such a role in a column of its own, marked "⊘ Role removed —
  grants nothing", with "Withdraw" (`GET <admin>/api/permissions` carries `removed_roles`, for administrators). A role
  created again under the same name, in the configuration or the catalog, holds nothing until an administrator
  assigns anew. No schema change.
- Unlinking an OIDC identity on the account page now drops the re-check rows (`oidc_session`) of every session of the
  account in the same transaction (B-18). Before, the running sessions kept exchanging the refresh token of the
  released identity until they ended — and a no from the provider still ended them and counted against the account.
  The sessions stay valid through the way in that is left; the audit line reads `oidc_unlinked by=holder
  rechecks_dropped=<n>`, and the security log names the dropped rows.
- An OIDC sign-in without the group claim (the scope `groups` not asked, a provider that leaves it out) no longer
  withdraws the mapped roles and the provider's admin flag: a missing claim is not an empty list (T-99). Only a claim
  that is there synchronises, an empty one included; a missing one leaves the roles and writes a warning to the
  security log. The periodic re-check already followed this rule; `allowed_groups` still refuses such a sign-in.
- CI: a text-only pull request into main (and every sprint pull request) no longer stays blocked by the required
  check `provenance / rebuild` that never reported. Since the sprint and text lane (T-131) `build` and `checksums`
  skip there, and a skipped call of the reusable `build-provenance.yml` reports only the caller. The call now runs in
  the lane, hands on `skip` (never for a tag) and `rebuild` skips by its own condition, so its check reports
  "skipped". `tests/test_ci_aggregate.py` demands that form for every reusable call in a required workflow.

## [0.31.0] — 2026-11-26

**A breaking release: read "Upgrading from 0.30.x" under "Removed" before you update.** It is the one deliberate
break before 1.0 (milestone M-1): it starts from a single schema baseline (no migrations, a database below 26 is
refused), keys API keys, one-time links, QR secrets, recovery codes and the gateway code exchange with the pepper (so
API keys are issued anew and open links end), removes the 38 tier-C aliases and splits the core into building blocks
of which only the switched-on ones load. `tinysesam diagnose` lists every update blocker with its command. Who needs
it: everyone, but update through 0.30.0 first and retire `derived-v1` keys there.

### Security

- API keys, one-time tokens (sign-in, invitation, confirmation and reset links, the service and consent pairing codes,
  the QR sign-in codes) and the QR device secret are stored as an HMAC with the pepper keyring (`Store.token_digest`,
  label per kind), like the session handles of T-71 (T-72). Until now they were a plain sha256: write access to the
  database file alone minted a working automation key or sign-in link of any account. A pepper rotation keeps them
  valid (an API key moves to the active pepper on its next use); `tinysesam keys retire --purpose oauth-pepper` refuses
  while an open link or an API key not used since the rotation still needs the old pepper (`--force` cuts them). A
  structure check pins that every store call writing or looking up such a digest gets the keyed one. Existing keys and
  links stop working once (see "Removed").
- Recovery codes are stored as an HMAC with the pepper keyring too (`Store.token_digest`, kind `recovery`) instead of
  the plain sha256 of the normalised code (@344f94, a follow-up of T-72). Whoever could write the database file put the
  digest of a code of their own choosing next to an account and held its second factor. A pepper rotation keeps unused
  codes valid; `tinysesam keys retire --purpose oauth-pepper` refuses while an unused code from before the rotation
  still needs the old pepper (`--force` cuts them; the people generate new ones). Existing codes stop working once (see
  "Removed").
- The code exchange of the central gateway (`gate_link_enabled`, T-26) stores the one-time code (`gatecode:` flow key)
  and the browser binding as an HMAC with the pepper keyring (kinds `gatecode`, `gatebinding`) instead of their plain
  sha256 (@51b7a1). The session handles stand in the database file; whoever could write it put a `gatecode:` row for a
  chosen code and binding next to a handle and redeemed it at the app host — a connection into that session. An
  exchange begun before a pepper rotation still ends (every pepper of the keyring is tried). An exchange running at the
  update (at most ten minutes) fails once; the person starts it again by reloading the application.
- The distroless runtime base is bumped to the digest that carries `libc6` 2.41-12+deb13u5, and the two Grype rules for
  the glibc findings (CVE-2026-19499, CVE-2026-5435) are removed; `.grype.yaml` is empty again (T-118).
- Gate template: `Authorization` is never a token source for caddy-jwt any more — the option
  `disable_authorization_fallback` (caddy-jwt 1.5.0, ggicci/caddy-jwt#90) replaces the detour of 0.26.1, which sent
  every request with `Authorization` or without a gate cookie around jwtauth. caddy-jwt 1.5.0 also logs no token text
  (`token_string`) at all. `tests/test_gate_caddy.py` proves that not even a valid gate token in `Authorization: Bearer`
  passes Caddy, and that the log holds no piece of a key, app password or token (T-119).

### Changed

- **Backlog milestones renumbered so that the number is the order:** M-1 clean baseline and modules (was M-5), M-2
  shell and headless (was M-4), M-3 trust, hardening and launch (was M-6), M-4 1.0 (was M-1), M-5 after 1.0 (was
  M-2), M-6 gate in front of third-party apps, done (was M-3). Every reference in the repository, including older
  entries of this changelog, now uses the new numbers; the milestones themselves are unchanged.
- **Gate template back on `jwk_url`, caddy-jwt 1.5.0** (T-119). The image `tinysesam-caddy-gate` carries caddy-jwt
  1.5.0, which no longer hangs every request with a gate token after one failed first fetch of the key set
  (ggicci/caddy-jwt#117; measured: key set answering 404 at the first token — 1.4.0 times out, 1.5.0 answers at once and
  fetches again with the next token). `deploy/forward-auth/Caddyfile.gate` fetches `/auth/gate/jwks.json` again
  instead of the fixed `sign_key {$TS_GATE_PUBKEY}`, so a gate rotation needs nothing at the proxy: the first tokens of
  the new key take the way back once and make Caddy fetch the set. **[operators only] Who copied the template:** with
  caddy-jwt 1.5.0 or later (this release's image), replace `sign_key {$TS_GATE_PUBKEY}` by
  `jwk_url http://{$TS_AUTH_UPSTREAM:127.0.0.1:8000}/auth/gate/jwks.json`, add `disable_authorization_fallback` in
  the `jwtauth` block and delete the four lines `@no_gate_cookie`, `@has_authorization` and their two `error … 401`;
  `TS_GATE_PUBKEY` is no longer read. Nothing has to change at once: the old template keeps working with 1.5.0. Never
  `jwk_url` with caddy-jwt 1.4.0.
- Internal: the store is split into parts (T-112, part 1). `tinysesam/store.py` (4,835 lines) keeps the core —
  connection, schema stamp, flow state, settings, backup — and an index of the other 275 methods, which moved verbatim
  into 13 modules `tinysesam/_store_<part>.py` (users, factors, keys, federation, gate, sessions, throttle, tokens,
  audit, approvals, API keys, OAuth, roles); the schema text is in `_store_schema.py` (`store.SCHEMA` stays). A part is
  imported on the first use of one of its methods, on a store or on the class — an installation without OAuth never
  loads its queries. No behaviour change; `Store`'s methods keep their names and signatures.
  `tests/test_store_parts.py` pins index, lazy loading and the size limits (`store.py` below 1,500 lines, a part below
  2,000).
- Internal: `config_check.py` (3,882 lines) is split by feature (T-112, part 2): the role and delegation rules
  (`_config_check_roles.py`), the application rules — forward-auth apps, gate, approvals, provisioning
  (`_config_check_apps.py`) — and the German findings table (`_config_check_de.py`). `config_check` re-exports every
  name; no rule changed. The checks that read the rules by file (templates in `tests/test_config_gate.py`, number reads
  in `tests/test_security_findings.py`, the German data table in `tests/test_english_code.py`) read the parts too.
- Internal: the forward-auth routes (`/auth/forward`, the gate and the app-host code exchange) are a building block of
  their own, `tinysesam/_routes_forward.py` (T-112, part 3): `build_router` imports and registers it only with
  `forward_auth_enabled`; `router.py` 2,379 → 1,868 lines. No path, parameter or header changed: the HTTP-contract
  measurement (`tests/_contract.py`) reads the routes and the proxy inputs from the new module, and a listed input
  reader that moves is found in whichever module holds it.
- Internal: `TinySesam` is a thin class over building blocks (T-112, part 4). `manager.py` (9,661 lines) keeps the
  constructor, the class attributes, the static, class and property members and the raising helpers; the other 374
  methods moved verbatim into 15 modules `tinysesam/_manager_<part>.py` (users, API keys, mail, LDAP, SAML, factors,
  cookies, sign-in links, QR, account, sign-in, hardening, forward auth, FastAPI, resource secrets). A building block
  is imported on the first use of one of its methods; `dir(TinySesam)` lists every method, so introspection, the API
  surface and `API.md` see the whole class unchanged. The feature registry `tinysesam/_features.py` names each
  feature's switch, building blocks and routes; `TinySesam` imports the blocks of the features that are on, the
  others never load. qrcode (and Pillow) is imported only when an enrollment QR is drawn, no longer with `totp`.
  Names, signatures and behaviour are unchanged.
- Internal: the guards of the building blocks (T-112, part 5). `tests/test_store_parts.py` now also pins TinySesam's
  index, that a feature which is off loads nothing (with every feature of the registry off, none of its building
  blocks is imported and none of its routes exists after start, a page and a sign-in attempt; switched on, forward
  auth, QR sign-in, resource locks and magic links load theirs — the counter-probe), and the size limits for the whole
  package: no module in `tinysesam/` reaches 2,000 lines, `manager.py` and `store.py` stay below 1,500.
  `CONTRIBUTING.md` (and its German version) gets a module map; `AGENTS.md` names the limits.
- Pre-push: a change in `deploy/forward-auth/` runs the gate-Caddy suite in the fast gate (the repo extra in `.githooks/`).
  The suite builds the Caddy with caddy-jwt itself when Docker is there and keeps it by content (cache under
  `tinysesam/gate-caddy/` in the user cache directory, old builds removed); without Docker the skip names the missing tool instead of
  turning the push red (T-116). CI still passes `TINYSESAM_GATE_CADDY`.
- Release: the attestations of the tag jobs (provenance and SBOM of both images, of wheel and sdist) are tried up to
  three times with a pause, as the dress rehearsal does since 0.29.1; the last attempt is strict. A Sigstore 404 at a tag
  no longer needs a rerun of the release run. `tests/test_repo.py` pins the shape for every attestation of both
  workflows (T-125).
- CI: one aggregate job per workflow (`suite-ok`, `client-go-ok`, `client-js-ok`, `client-php-ok`, `client-rust-ok`)
  that is red unless every job it needs succeeded; the branch protection can name these instead of matrix legs such as
  `full (3.14)` or `test (php 8.4)`, so a matrix change no longer blocks every merge (T-115).
- Hygiene test ready for the shared test kit 0.65–0.67: the release automation's refusal of a minor under `[Unreleased]`
  is green with a notice ("Release automation skipped") from kit 0.65 on, and the probe now also proves that nothing
  was prepared (no commit, no branch); the Dependabot auto-merge's fast-forward (kit 0.67) may move the base with
  `PATCH git/refs/heads/<base>` (`force=false`) in `ausfuehren` and delete the head branch in `aufraeumen` — each
  exactly that one command line in exactly that job, never `gh api` wholesale; its `pull_request` trigger may carry
  only `ready_for_review`, with the own-repo check in `entscheiden`.
- The proxy test image runs nginx on the stable line (1.30.x) instead of mainline (1.31.x); Dependabot ignores the
  mainline minors, and `tests/test_proxies.py` fails on an odd minor, also without Docker (T-114).

### Added

- One upgrade list for the breaking release, "Upgrading from 0.30.x" (T-126): the same text under "Removed" here and
  in `docs/OPERATIONS.md` ("Updating"), every point with what to do, the blocking ones marked. `tinysesam diagnose`
  lists the update blockers of a database without starting (`Update blockers: …`): a schema below the baseline, secrets
  in a format before 0.26, vault ciphertext missing in `key_material`, and each key with the note `derived-v1` with its
  exact `tinysesam keys retire --db <db> --purpose … --kid …` command — the same refusals the start makes one at a
  time. An API key of 0.30.x (its plain sha256, T-72) is still refused, but the audit (`apikey_denied … reason=pre_pepper`)
  and the security log now name the key and its owner instead of `reason=unknown`. `tests/test_schema_baseline.py`
  runs the update of a 0.30.0 database with a `derived-v1` gate key and an old API key end to end. The hygiene test
  compares the breaking commits since v0.30.0 (`type!:` or a `BREAKING CHANGE:` footer) with the list: each must be
  named by its backlog id (or short hash); CI checks out with the full history for it.
- Documentation of the grid (T-96): README and `i18n/README.de.md` get the section "Surfaces, origins, deployment" (four surfaces,
  three account origins, library and server, the ownership, equivalence and parity rules, and the owner of every cell);
  `SECURITY.md` and its German version state that the library is one trust boundary and server plus application are two.
- Rust and PHP clients can fetch the top bar for a server-side render, like Go, JS/TS and Python: `topbar::TopBarFetcher`
  (Rust, feature `jwks`) and `Topbar::fetch` (PHP). Only TinySesam's cookies are forwarded; 5 seconds, 64 KiB, no
  redirects; anything but a `200` is the signed-out value. The browser way stays the recommendation (T-113).

### Fixed

- `tinysesam diagnose` said of a database below schema 26 that "the next start migrates it"; since the schema baseline
  (T-111) the start refuses it. It now says so and lists the way out (T-126).
- The warning "X-Forwarded-For from … is ignored: the peer is not in trusted_proxies" could name a client's address: a
  server in front of TinySesam that had already applied the header (uvicorn's default `proxy_headers=True`) hands the
  client on as the peer in the notation of the header (`2001:DB8::7`), and the check that recognises this case compared
  it raw with the canonical entries. Now both sides are canonical, and the warning says what it is — the server
  evaluated the header first, start it with `--no-proxy-headers` (T-119).
- The SQL check of `tests/test_english_code.py` no longer goes blind after an apostrophe in a `--` comment of the
  schema (B-16): literals and comments are blanked in one left-to-right scan, so `the requester's channel` does not
  open a literal that hides every table and column up to the next apostrophe, and a `--` inside a literal does not open
  a comment. Self-probes for both cases.

### Removed

**Breaking — the one deliberate break before 1.0** (milestone M-1, collected for one release). **0.30.0 is the last release with
database migrations**; this version starts from the schema baseline (T-111). Update path for every installation:
`docs/OPERATIONS.md`, "Updating". Each point says who has to act: **[end users notice]** — people signing in see
something; **[operators only]** — the operator or the developer of the embedding app acts, nobody else notices.

#### Upgrading from 0.30.x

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

#### Every break in detail

- **[operators only] Two-step update.** A database below schema 26 (or without a stamp, before 0.18) is refused at
  start with `ConfigError` naming 0.30.0 — nothing is written, not even the journal mode. Way: back up, update to
  0.30.0, start it once with write access, then this version. Going back from this version to 0.30.0 needs no SQL
  (same schema 26). The command line refuses the same with exit code 1 instead of a traceback.
- **[operators only] Secrets in a format before 0.26 stop the start.** A `v1:` value or a plain-text TOTP secret is no
  longer rewritten at start (the message names the count); re-encrypt with 0.30.0 (its start, or its `tinysesam keys
  reencrypt`). `tinysesam keys list` shows the count; `keys retire --purpose vault` refuses while one is there.
  `tinysesam keys reencrypt --to v1` (the way back to 0.25.x) is gone.
- **[operators only] A key derived from the vault key stops the start.** 0.26–0.30 kept the gate key and OAuth pepper
  of 0.25.x (derived from the vault key by HKDF) as a previous key with the note `derived-v1`; nothing derives it any
  more, and whoever holds the vault key could compute it. Check with `tinysesam keys list` (a line `note: derived-v1`);
  the start names each such key and the command that removes it: `tinysesam keys retire --db <file> --purpose gate
  --kid <kid>`, for the pepper `--purpose oauth-pepper --kid <kid> --force`. A keyring file or `*_PREVIOUS` variable:
  remove the key there.
- **[end users notice] Programs connected with OAuth tokens of 0.25.x** (digested with the derived pepper and never
  refreshed since) connect again once the pepper is retired with `--force`. OAuth access and refresh tokens issued by
  0.26 or later are not affected.
- **[end users notice] Existing API keys stop working once** (T-72): they are stored as an HMAC with the pepper now,
  and the plain sha256 of before is not carried over (decision 2026-11-24, no migration). Create them anew
  (`/auth/apikeys`, the panel, `auth.create_api_key`) — services and scripts with an automation key included, also the
  service account key of an application with the account API or approvals (until it has a new one, its calls and the
  pickup of confirmations get 401). [operators only] Check before the update which keys are in use (panel, `list_api_keys`).
- **[end users notice] Open one-time links stop working once** (T-72): sign-in links (also the ones the account API
  issued — creation, `signin-link`, access reset — and the panel's), invitations, address confirmations, reset links
  and open QR sign-in requests. The person asks for a new link; an application issues a new one. **[operators only]**
  Open service pairing codes (OAuth services, ADR-13) and consent pairing codes (ADR-14) end too —
  issue new ones. Not affected: sessions (keyed since T-71), app passwords (T-66), OAuth access and refresh tokens and
  authorization codes (keyed with the pepper since ADR-11), passkeys, TOTP, and open approval requests (the `approval`
  row has no token digest; an application needs a working key to pick its confirmation up).
- **[end users notice] Existing recovery codes stop working once** (@344f94): they are stored as an HMAC with the pepper
  now, and the plain sha256 of before is not carried over (no migration, like T-72). TOTP itself keeps working;
  whoever wants recovery codes generates new ones on the account page (`/auth/account`, `generate_recovery_codes`).
  [operators only] Tell the people with TOTP before the update; a person whose authenticator is gone AND who relied on
  an old code needs the admin path instead (the panel's access reset).
- **[end users notice] A gateway code exchange running at the update fails once** (@51b7a1, `gate_link_enabled`): its
  code and binding were stored as a plain sha256 (at most ten minutes old). The person reloads the application, which
  starts a new exchange; existing app-host links are not affected.
- **[operators only] Tier C is gone.** The 38 warning aliases of 0.22.0 (`tinysesam/_deprecated.py`) are removed:
  `check_ldap`, `check_password`, `check_pin`, `check_resource`, `check_saml`, `complete_mfa`, `consume_admin_claim`,
  `factor_entry`, `forward_login_url`, `forward_response_headers`, `forwarded_url`, `is_locked`,
  `is_password_change_locked`, `is_pin_locked`, `is_reauth_locked`, `is_resource_locked`, `is_secure`,
  `is_totp_setup_locked`, `login_redirect_after`, `maybe_promote_admin`, `mfa_pending`, `next_login_step`,
  `purge_demo`, `rate_ok`, `record_login`, `sec`, `seed_demo`, `send_signup_notice`, `session_from_request`,
  `unlock_resource`, `verify_csrf`, `verify_recovery_code`, `verify_totp`, `verify_user_password`, `verify_user_pin`
  and the constants `DEMO_USERS`, `IDENTIFYING`, `RECOVERY_BYTES`. Each warned with its replacement since 0.22.0 (the
  table was in `API.md`, section C): `login_password`/`login_pin`/`login_totp` for the checkers, `confirm_*` for the
  step-up, `complete_totp`, `require_csrf`, `current_user`/`session_user`, `all_security()`, `demo_mode`,
  `admin_identifiers`/`ensure_admin`. A subclass or test fake on an old name no longer warns; it is a plain attribute.
  `tests/api_surface.json` changed in tier C only; tiers A and B are unchanged.
- **[operators only] Rows of versions before the English names are no longer translated.** The panel's audit list,
  `tinysesam audit`, the account page's "Recent activity", the lockout notice throttle and the anonymisation of a
  deleted account read the English names only (`tinysesam/_vocabulary.py` is gone). Rows written in German by 0.24.x
  or older AFTER the migration to schema 15 (a rollback without restore) show their old names, and an API key that
  0.21.x wrote with the kind `automat`/`mensch` counts as an automation key. 0.30.0 itself rewrote every older row.
- **[operators only] Internal module names** (no tier, listed for embedders who reached into them): `gate.derive_key_name`,
  `oauth.derive_pepper`, `keys.DERIVED_V1`, the `legacy` parameter of `keys.load_stored` and `Store.key_ring_create`,
  `vault.PREFIX` (`v1:`), `vault.load_key` (use `keys.load_vault`), `Vault.encrypt_v1`, the `legacy` parameter of
  `Vault.decrypt`, `Store.reencrypt(only_v1=, to_v1=)`, `Store.KEY_KINDS_OLD`, `Store.RENAMED_*`,
  `Store.pepper_session_handles`, `Store.has_sessions`, `Store.oauth_has_grants`; `store.read_payload(text)` takes the
  text only; `Store.extract_secrets()` returns nothing. `tests/run_all.py` no longer sets a `PYTHONWARNINGS` filter.

- The migration chain of `Store` (`_migrate`, `_english_names`, `_values_english`, `_vocabulary_english`, the
  one-time back-fills of schema 10/11 and the panel-lock catch-up of older writers) and `tinysesam/_vocabulary.py`
  (T-111). A new database is created in one transaction with `SCHEMA`, `Store.INDEXES` and the triggers — an abort
  leaves no half schema. What stays at every start: the triggers are compared and replaced when their definition
  differs, the counting buckets of rows another writer left without one are filled in, and the oldest hand-set admin
  becomes owner when there are admins but no owner (own code that creates admins with `create_user(is_admin=True)`).
- The session-handle rewrite of T-71 (`Store.pepper_session_handles`): a planted plain-sha256 session row no longer
  becomes valid when the marker `session_handles` is deleted and the service restarts (T-111).
- The tests that only proved migrations from old files (`tests/test_db_names_migration.py`,
  `tests/test_vocabulary_migration.py`, the fixtures `schema14_audit.sql`/`schema15_names.sql`, the upgrade blocks of
  eleven other suites); what still matters is checked against a fresh database.

### Added

- `tests/test_schema_baseline.py`: a fresh database equals the schema 0.30.0 creates (`tests/fixtures/
  schema_baseline.json`, generated from the tag), creation is atomic, a database below the baseline is refused
  untouched, old-format secrets and `derived-v1` keys stop the start and `keys retire` clears the latter.
  `Store.BASELINE_SCHEMA`, `Store.LAST_MIGRATING_RELEASE`.
- CI compares the schema baseline with the tag itself, not only with the checked-in file (T-127): the jobs that run the
  suites (`full`, `minimal`, `browser`, `repeat`, the nightly prerelease leg, the release check) check out the whole
  history with its tags (`fetch-depth: 0`; the upgrade list check of T-126 needs it too), and
  `tests/test_schema_baseline.py` regenerates the fixture from the tag and compares. A fixture edited by hand — even
  together with the schema in the code — turns red; a clone without the tag fails the suite with the fetch command
  instead of skipping the comparison.

## [0.30.0] — 2026-11-24

**The last release with database migrations.** The next release starts from a single schema baseline, drops old
migrations and transition paths, and will break parts of the public API once, on purpose, before 1.0 (see the
roadmap milestone M-1). Every installation should move to 0.30.0 first, let it migrate, and re-encrypt stored secrets
in the current format (`tinysesam keys reencrypt`) before taking the next release. Who needs this release besides
that: operators who invite people by one-time link (shorter first sign-in, optional recovery codes, a hint for the
authenticator app, a welcome target after setup) and anyone connecting MCP clients for laypeople (pairing code as
consent given in advance, ADR-14, switch off by default). Schema 25 → 26 (additive; migration runs at start, rollback
in `docs/OPERATIONS.md`) — back up the database before upgrading.

### Added

- A shorter first sign-in by one-time link (T-94). `recovery_codes_enabled` (default `True`): `False` drops the code
  page of the TOTP setup and every code action; no code is issued or accepted, codes an account holds stay untouched
  for the way back, and `config_check` warns when no application may reset an access (`users:reset`).
  `totp_app_hint` (`{lang: text}`) shows which authenticator app to install above the QR code. The account API takes
  an optional `next` on `POST /auth/api/users` and `…/{id}/signin-link`, with `apps[…].provisioning.welcome_url` as the
  application's default: the link leads there once the setup is complete. Only a path or an address on the host of
  `base_url` or in `trusted_redirect_hosts` (`config_check.link_next_ok`); anything else is `400 next_invalid` before
  anything is written. Stored with the token, never in the link; the audit names only the host. No schema change.

- A pairing code for people's programs: the consent given in advance (T-95, ADR-14). With
  `oauth_pairing_consent_enabled` (default off) the account fetches a one-time code in its own fresh browser session —
  account page *Connect a program*, or `POST /auth/oauth/pairing` from the application in the browser — and a setup
  script redeems it without a session (`POST /auth/oauth/pairing/redeem`) right before `claude mcp login`. Exactly one
  following authorization of that account then skips the consent page: opened by the person's browser itself
  (`Sec-Fetch-Site: none`, measured in Chrome 158 and Firefox 160), loopback redirect, matching resource, within
  `oauth_pairing_consent_minutes` (15, 1–60); anything else shows the page and spends nothing. 80-bit code, stored as
  a digest, never logged, atomic, 20 redemptions per address and hour. The browser returns to the program through a
  short page (meta refresh), so a sign-in form on the way cannot stop it by its `form-action`. *Connected programs*, the panel, the audit log
  (`via=pairing`, `fetch_site=`) and `oauth_device_connected` (`via`) name the way. Schema 26 (additive:
  `consent_via` on `oauth_code` and `oauth_grant`); rollback in `docs/OPERATIONS.md`.

### Changed

- The OAuth consent page is written for laypeople (ADR-14): one sentence with the application's name (in its app
  frame, T-91), one large *Allow*, program, `client_id`, redirect host, permissions and duration folded into
  *Details*.
- `create_signin_link(next=…)` checks the target when the link is issued and raises `ValueError` for one outside the
  redirect circle; before, the door dropped it in silence and the person landed on `login_redirect` (T-94).

## [0.29.1] — 2026-11-23

Who needs this release: users of the Go gate client, who can now pin `clients/go@vX.Y.Z` instead of a pseudo-version;
operators of the account API (panel hint for accounts no application can take over); everyone running a gate client
with a key set URL — it now refuses the approval key set. Proxy templates and the docs explain why the top bar and the
account overview are best fetched in the browser. No schema change, no configuration change.

### Added

- Panel hint (T-90): on the account page of an unmanaged account that no application with the account API could take
  over (no role, or roles outside every allowlist), a note says so — computed by the rule of "Take over for …"
  (`provisioning.no_app_can_adopt` over `adopt_refusal`), shown to administrators only, nothing is blocked.
- `--config module:attr` (`accounts`, `roles`, `diagnose`) is documented to take a `TinySesam` object as well as a
  `TinySesamConfig` (it already did); a wrong type now names the type in the error. Pinned by `tests/test_diagnose.py`.

- The Go gate client is published as a Go module: every release tags `clients/go/vX.Y.Z` on the commit of `vX.Y.Z`
  (`go get github.com/Ollornog/TinySesam/clients/go@v0.29.0` — `v0.29.0` was tagged by hand). `release.yml` sets the tag
  itself as its last step, after the GitHub release, PyPI, both images and their attestations (jobs `go-module-plan`,
  `go-module-tag`, `go-module-verify`, logic in `scripts/_go_module_tag.py`): idempotent, never moved, none for a
  pre-release; a proxy.golang.org probe afterwards only warns. `scripts/_release.py --check` checks the module path and
  bumps the `go get` line of `clients/go/README.md`.

### Changed

- Every gate client refuses the approval key set as its key set URL (T-93, spec/approval-token.md §3): a JWKS URL
  ending in `/approvals/jwks.json` stops the start — Go `New`, Rust `JwksVerifier::from_url` (new), JS/TS
  `createGate`, PHP `Gate::tokenMode`, Python `GateClient`. The counterpart of the approval helpers refusing
  `/gate/jwks.json` (#328).
- Documentation, the `kid` rule for key sets (T-93): an entry whose `kid` is not the one derived from its key is
  skipped, and a set without a usable entry gives `key_unavailable` — in spec §4.3, every client README and the README.
- Documentation, server-side top bar and account overview vs. the proxy duty (T-93): the proxy templates strip the
  session cookie the server-side helpers need. The browser way (`/.tinysesam/topbar.json`, `/.tinysesam/account.json`) is now the
  recommended one; `deploy/forward-auth/Caddyfile.gate` carries a commented variant that lets through only the session
  and the connection cookie for an application trusted with the session (measured in `tests/test_gate_caddy.py`).
  Spec `gate-client.md` §2.1, §8, §8a.

## [0.29.0] — 2026-11-23

Check before upgrading: a configuration that names a role with a comma, a control character or surrounding spaces is
now refused at construction (T-85), and an account still holding such a role is refused at the forward check — run
`config_check` first. Who needs this release: administrators who want to add roles in the panel without editing the
configuration (role catalog), and applications in Go, Rust, JS/TS, PHP or Python that verify approval confirmations
or show TinySesam's account overview (gate client helpers). Schema 24 → 25 (additive; migration runs at start,
rollback in `docs/OPERATIONS.md`) — back up the database before upgrading.

### Added

- Role catalog (T-92, schema 25): administrators add roles in the panel (*Accounts → Roles*), with
  `auth.create_role(name)` or `tinysesam roles create`, and the panel offers them next to `available_roles` — as
  checkboxes and as role level entries ("add entry" creates every level role at once). It grants nothing; the
  configuration stays the truth (a role it names, `admin` and `__admin__` cannot be added). A role is deleted only when
  no account, key or service scope, open invitation or pairing code and no pending approval uses it — checked and
  deleted in one transaction, nothing cascades. The account count links to the account list filtered by exactly that
  role. New: `TinySesam.create_role`, `delete_role`, `known_roles`, `role_catalog`, `role_usage`, `RoleError` (tier B),
  routes `<admin>/api/roles…`, audit events `role_created`, `role_deleted`, `role_delete_refused`. Rollback:
  `docs/OPERATIONS.md`.

- Approval helpers in every gate client (T-89 stage B part 2, `spec/approval-token.md`): Go
  `NewApprovalVerifier(…).Verify(ctx, token, ApprovalExpect, JTIStore)`, Rust `approval::ApprovalVerifier` (and
  `ApprovalJwksVerifier` with the feature `jwks`; `check_at` + `Checked::accept` for an async store), JS/TS
  `createApprovalVerifier(…).verify(token, expect, store)`, PHP `ApprovalVerifier::create(…)->verify(…)`. Each checks
  against the APPROVAL key set (fixed, or fetched from `/auth/approvals/jwks.json` under the rules of spec §5 — a
  `…/gate/jwks.json` stops the start), `typ`, `aud` as ONE application id, exactly one `authorization_details` entry,
  the RFC 8785 digest, the stored type, fields (name, JSON type and value), account and `state`, a lifetime of at most
  300 s and a leeway of at most 30 s, and writes the `jti` into the application's store last (an interface or callback;
  a failing store refuses). Every client runs every vector of `spec/vectors/approval.json`; the "runner follows" entry
  of the vector guards is gone. Python: `tinysesam.approval_token.JWKSKeys` fetches the approval key set for `verify`.
- Account overview helpers (T-91, spec §8a): `FetchAccount`/`ParseAccount` (Go), `account::normalize` and
  `AccountFetcher` (Rust, the fetch with `jwks`), `parseAccount`/`fetchAccount` (JS/TS), `Account::parse`/`::fetch`
  (PHP), `tinysesam.gate_client.parse_account`/`fetch_account` — only TinySesam's cookies, 5 s, 64 KiB; anything but a
  `200` with `signed_in: true` is signed out, a member of the wrong type `null`, an unsafe link `null`. The normalized
  result is fixed in §8a; `spec/vectors/account.json` is generated from the real `account_overview`.
- The top bar's `approvals` member is normalized in all five clients (spec §8): `{pending, href}` when `pending` is an
  integer of at least 0 and `href` a safe link, otherwise `null`. Before the change a new vector showed that every
  client tolerated the member unchanged.
- `examples/approvals/app.py`: an application that asks, sends the browser to TinySesam, comes back, picks the
  confirmation up, checks it, writes the `jti` with one `INSERT` and runs its own rule again; `--demo` starts a real
  TinySesam and the app on loopback. `tests/test_example_approvals.py` drives it against TinySesam's approval page.

### Security

- Role names without comma and control characters (T-85). `Remote-Groups` and the claim `ts_groups` join the roles with
  `,` and have no escape, gate clients trim the spaces around an entry, and the header cleaning stripped C0/DEL: a role
  `staff,admin`, `ad\x01min` or ` admin` reached the application as `admin`. One rule now, `role_invalid` (a comma,
  C0/DEL, surrounding spaces, empty): `config_check` refuses it in `available_roles`, `signup_default_roles`, every group
  map (also per OIDC client), `admin_delegates` (role, `roles`, `manages`) and the role of a top bar or menu link (the
  provisioning fields and `role_levels` keep their findings, now on the same rule); `create_user`, `set_roles` and
  `create_invite` raise `ConfigError` with `field="roles"` before writing; the admin panel answers `400`; a group map
  changed at runtime skips such a target with a security line. An account that still holds such a role (older data, a
  raw write) is refused at the forward check (`403`, so no gate token either) instead of being passed on changed, and
  the start names the roles once. Nothing is rewritten.

### Changed

- The role level warnings "ladder without entry" and "entry missing a level role" moved from `config_check` to the
  start, where the role catalog is known (`config_check.ladder_coverage`); `validate()` no longer reports them.
- The start warning about roles on accounts without a list of known roles now counts the role catalog too.

### Changed — test kit 0.62

- Test kit 0.62.0 (repokit): test scripts without a `__main__` guard run in the pre-push hook, and `nightly-repeat.yml` now comes
  from the template with English names and no zizmor finding. The two interim measures of 0.59.1 are gone: the
  `self-repository` ignore in `.github/zizmor.yml` and `nightly-repeat.yml` in the English-test exception list.

## [0.28.0] — 2026-11-23

Who needs this release: applications that manage their own accounts (account API with deletion, adopt/release, an
access reset confirmed by a team admin), that want a person to confirm a dangerous action (approvals, stages A and B),
or that bring their own UI and want TinySesam's pages framed as theirs (app frame, account overview). Nothing changes
without the new configuration blocks. Schema 21 → 24 (additive; migration runs at start, rollback in
`docs/OPERATIONS.md`) — back up the database before upgrading.

### Added — approvals for application actions

- Approvals, stage B (T-89, draft "approvals" §3–§6, §11 B): an application in `apps` with an `approvals` block asks
  for one of ITS OWN action types — `POST /auth/api/approvals` with its service account's automation key, `{"type",
  "subject", "fields"}` — and after the person confirmed with a step-up picks up ONE signed confirmation:
  `GET /auth/api/approvals/{id}` answers `{"state": "consumed", "confirmation": "<JWS>"}` exactly once (the
  `approved` → `consumed` transition of the access reset, generalized). TinySesam carries nothing out.
- Types only from the operator: `apps[…].approvals.types` (or `types_file`, a JSON file), each with a field schema
  (`string` with `max` ≤ 500 and an optional `pattern`, `integer` with `min`/`max`, `boolean`), a fixed title and
  summary per language (`en` required) and `irreversible`; names begin with the application's id
  (`example.collection.delete_permanently`). `types_from` lets a second channel ask for another entry's types under its
  own id. `config_check` refuses a placeholder that is no field, a text without `en`, a bad type or field name, a
  broken pattern, a return address that is not exact, the reserved id `tinysesam`, and `approvals` without
  `approvals_enabled` (findings in English and German).
- Requests: a foreign prefix → `403 forbidden_type`; an unregistered type → `400 invalid_type`; an unknown, missing or
  wrongly typed field, a value too long, off-pattern or with a control, C1 or bidi character → `400 invalid_request`;
  `subject` an active person → else `400 invalid_subject`; every request counts against the new
  `approval_app_requests_per_hour` (120).
- The page shows the application's name and the operator's text with every value escaped in its own `<bdi>`, the raw
  field table, the match code and the ⚠ for an irreversible type; the step-up per approval is that of stage A.
- The confirmation (`tinysesam.approval_token`): Ed25519 with a key of its own (purpose `approval`,
  `TINYSESAM_APPROVAL_KEY`, `approval_key_file`, else the database; `tinysesam keys rotate|retire --purpose approval`),
  never the gate key; `typ: tinysesam-approval+jwt`, `aud` = the application's id (one string), `sub`, `jti` = the
  approval id, `auth_time`, `amr`, `act`, exactly one `authorization_details` entry (RFC 9396) with
  `ts_payload_sha256` over its RFC 8785 form, at most 300 s (`approval_token_ttl_sec`, default 120). Signed at the
  pickup, so it is never stored, never in the audit (`approval_issued` names id, type, application, hash), a log or a
  URL. Keys at `/auth/approvals/jwks.json` (`TinySesam.approval_jwks()`). Not picked up within `approval_pickup_sec`
  (300 s) it expires.
- Browser entry (§5, like RFC 9126): with `return_url` (exactly one of `apps[…].approvals.return_urls`) and `state`
  the page sends the browser back to `return_url?approval=<id>&state=<state>` (`&result=rejected|expired`), never with
  the confirmation; `state` comes back in it as `nonce`. The page adds exactly that origin to its `form-action`.
- `spec/approval-token.md` (version 1) with `spec/vectors/approval.json` (47 vectors, 22 attack classes), generated by
  `scripts/_approval_vectors.py` from the real issuing path; `tinysesam.approval_token.verify` is the Python reference
  (checking order, error classes `approval_type`, `approval_fields`, `subject`, `nonce`, `replay`), and every attack
  vector carries one defect (measured). The gate clients' vector guards know the new file; their approval helpers
  follow.
- Schema 24: `approval.nonce` (additive; rollback in `docs/OPERATIONS.md`).

### Added — app frame on TinySesam's pages and the own account as data

- Two ways to use TinySesam, as documentation without a switch (T-91): "TinySesam provides the pages" and "the app
  provides the UI" — a table of what each side draws and three recipes in README (*Two ways to use TinySesam*),
  `i18n/README.de.md`, `SECURITY.md`/`i18n/SECURITY.de.md` and the skill (recipe 5a). The recipe "behind the gateway"
  covers TinySesam as a library in a wrapper of its own in front of an application in another language.
- App frame: `forward_apps[host]` takes `home` (a path or https on exactly this host) and `links` (the shape of
  `topbar_links`, targets on this host, visibility rules included). Whoever comes from that host (`?app=<host>`, the
  host of an absolute `next`/`return_url`, `app=<host>` inside a relative `next`) sees sign-in, step-up, account,
  approval and error pages with "‹ name" back to `home`, "via <gate_brand>" on a desktop, the application's links in
  the bar or the phone menu, and an account menu with *Security*, *Approvals (n)*, the admin panel for operators only,
  light/dark/system and sign-out — without `topbar_links`/`topbar_menu_links`. Pages without an account show the name
  only. Every target comes from the configuration; an unknown host answers byte-equal to the page without it.
  `forward_frame_default` names the frame when no request does. The account page's sections have the anchors
  `#sessions`, `#totp`, `#passkeys`, `#devices`, `#app-passwords`, `#services`, and `app=` travels through account →
  TOTP setup → step-up → back. Read by the library with or without forward auth.
- `auth.account_overview(user, *, base, app_host, request)` (tier B), `GET /auth/account.json` and
  `GET /.tinysesam/account.json` (tier A, through every proxy template like `topbar.json`): the account page's state as
  data — password, TOTP with the recovery codes left, passkeys, PIN, sessions (when, last seen, a coarse
  "browser · system", `current`), OAuth programs, services, app passwords, the number of API keys, approvals, links to
  the account page and its anchors. `null` = not offered, `[]` = offered and empty; never an address, a hash, a secret,
  a key prefix or another object's id. Only for a full browser session (401 for an API key, an OAuth token, an app
  password, a half session, a locked account), no parameter chooses an account, `no-store` + `Vary: Cookie`, no CORS,
  60 reads per account and minute (429 with `Retry-After`, a `failed verification` line), GET only. The account page
  and `/auth/sessions` read the same function. The format is specified in `spec/gate-client.md` §8a for a later
  `FetchAccount` in the gate clients.
- `config_check`: a frame without a name, `home`/`links` off the host, `forward_frame_default` without a frame →
  error; more than 8 frame links, a frame with `topbar_enabled=False`, and a delegate role whose roles overlap an
  `apps[id].provisioning.roles` allowlist (panel and application would manage the same accounts) → warning. A
  `forward_apps` entry with a frame no longer warns without forward auth.

### Added — account deletion with a grace period, adopt and release

- Account API, stage B (T-90, draft "account API" §5.6, §9): `DELETE /auth/api/users/{id}` (scope `users:delete`).
  An account that never signed in goes for good at once (`204`, through `delete_user`, audit anonymised); any other is
  locked with the application's mark (`disabled=3`, the effect of every lock) and gets `delete_after` = now +
  `provisioning.delete_grace_days` (default 7, 0 = at once, at most 30) — `202 {"state": "deleting", "delete_after"}`,
  the name stays taken. `POST /auth/api/users/{id}/restore` takes it back within the period, afterwards `404`. During
  the period every other write answers `409 account_deleting`; the whole-account rule (`409 account_shared`) applies.
- The cleanup (`TinySesam.gc()`, `tinysesam gc`) deletes accounts past their deadline through the one deletion path
  (result key `provisioning_deleted`, audit `user_delete reason=delete_after`); an account that is no longer the
  application's at the deadline is kept and its mark removed (`provision_delete_cancelled`).
- Limits `delete_per_hour` (20) and `delete_per_day` (100): `429 limit` with `Retry-After`, a security-log warning,
  audit `provision_throttled window=hour|day`. `GET /auth/api/provisioning` names `delete_grace_days`, and `remaining`
  counts the daily limit.
- The operator hands existing accounts to an application or takes them back — CLI `tinysesam accounts
  adopt|release|restore|list` (adopt only with `--with-role` or `--user`, `--dry-run`, the configuration via
  `--config`) and the admin panel ("Take over for …", "Release" — administrators, with a step-up; "Cancel deletion").
  Taking over follows one rule (`provisioning.adopt_refusal`): every role in the allowlist, at least one, never an
  administrator, owner, service account or delegate. Audit `account_adopted`, `account_released`, `provision_restore`.
- Panel: the type column marks an application's account ("App: Example"), the list filters by application, the
  account page says "Managed by …" (also "(not configured)") and shows the end of a pending deletion. A delegate sees
  an application's account only in scope. Texts in English and German.
- The start log names an application that holds accounts but is not configured, with their number.
- A sign-in link the application obtained (creation, `signin-link`, access reset) signs nobody in once the account is
  no longer wholly the application's — a role outside the allowlist (an approver role from the operator or a
  delegate), administrator, delegate, released — or someone signed in after it was issued; checked at the door
  (`/auth/magic/…`), audit `magic_app_link_refused`. Before, an application still holding the creation link of an
  account the operator then made an approver could sign in as that approver.
- Unlocking an account by the operator ends a pending deletion by the application. No schema change.

### Added — an application's team admin resets the access of one of its accounts

- Approval type `tinysesam.account.reset_access` (T-90, draft "account API" §13): the application's service account
  asks with `POST /auth/api/approvals` (`{"type", "subject", "fields": {"account"}}`, scope `users:reset`), `subject`
  — its team admin — confirms in the browser with a step-up of that approval. Only a person holding
  `apps[…].provisioning.approver_role` at the moment of confirming carries it out (an administrator without it does
  not); target and right are checked at the request and again at the confirmation (`not_found`, `account_shared`,
  `account_disabled`, `forbidden` for the approver's own account).
- The effect: password, PIN, TOTP with its recovery codes and passkeys deleted in one transaction, sessions ended, API
  keys, app passwords, services and connected programs revoked (reason `access_reset`), open links discarded;
  `first_login_at` stays. The application picks up the new one-time link exactly once — the first
  `GET /auth/api/approvals/{id}` after the confirmation moves the row `approved` → `consumed` and carries
  `output: {"signin_url", "expires_at", "qr"}`; never in the audit, a log or a URL. A setup window opens for the
  link's lifetime plus an hour.
- `config_check`: `approver_role` in the allowlist of any application → error (a leaked key could confirm through a
  straw account); grantable by a delegate → warning; `users:reset` needs `approver_role`, `approvals_enabled`,
  `magiclink_enabled`, `base_url` (and a `login_chain` with `magiclink_first_login_only`).
- Audit `account_access_reset` (application, approver, counts, approval id); security event `access_reset`, mailed
  with `notify_new_access`; `GET /auth/api/provisioning` names `approver_role`. The approval page says in words what
  happens ("Reset the access of … for Example: …") with its own ⚠ warning and the sign-in methods the account has now.

### Added — account API for applications

- `apps` (empty by default; without it nothing changes): a register of applications, each with its service account
  (`account`), a `name` and a `provisioning` block — allowlist `roles`, `scopes` (`users:read`, `users:invite`,
  `users:update`, `users:disable`), `link_ttl_min`, `max_accounts` and hourly `limits` (T-90, stage A).
- `/auth/api/users`: the application creates persons with allowlist roles and gets a one-time sign-in link (only in
  that answer, only until the first sign-in — `POST …/{id}/signin-link` issues a new one before that and discards the
  old), reads one account or a page of its accounts (`limit`, `after`, `role`, `state`), changes `display_name` and the
  roles of its allowlist (`PATCH`, other roles stay — one transaction), locks and unlocks with its own mark
  (`disabled=3`; it never lifts or downgrades a lock of the operator). `GET /auth/api/provisioning` tells the key what it
  may do and how much of the limits is left.
- Only an automation key of the configured service account (`is_service`) counts, resolved without `current_user()`; an
  account the application did not create, an administrator, owner, service account or delegate answers 404 before any
  field is read; whole-account actions on an account with roles outside the allowlist answer `409 account_shared`
  (`config_check.may_manage`, now shared with the panel's delegates). No password, passkey, TOTP or address change; a
  name or address from `admin_identifiers` answers like a taken one.
- Writes carry `TinySesam-On-Behalf-Of` (the person the application claims to act for, or `-`); the audit keeps the
  panel's event names with `app=… actor_claimed=…` beside the service account. Limits per application and hour in the
  database (shared by workers) answer `429` with `Retry-After`.
- `config_check`: allowlist never `admin`, a delegate role or a group-mapped role, only listed roles; one service
  account per application; `users:invite` needs `magiclink_enabled` and `base_url`; API keys on; `admin_path='/auth'`
  refused (`/auth/api/` is reserved for the machine APIs); a role without the `<app>-` prefix warns. The start writes a
  security-log line when an application's service account is missing or is a person — the API stays shut for it.
- `users.last_login_at` is written on every complete sign-in (`first_login_at` only the first time).
- The admin panel names the application's lock ("disabled (by the application)").
- Schema 23: `users.managed_by` (indexed), `users.last_login_at`, `users.delete_after` and the lock value 3 (additive,
  fail-closed for older versions; rollback note in `docs/OPERATIONS.md`).

### Added — approvals (TinySesam actions)

- `approvals_enabled` (off by default; without it nothing changes): an API key of an account can ask for one of three
  actions it may not do on its own — `tinysesam.account.set_roles` (add and remove roles, never the admin flag),
  `tinysesam.apikey.revoke`, `tinysesam.account.disable` — with `POST /auth/api/approvals`, and reads the outcome with
  `GET /auth/api/approvals/{id}` (`?wait=` up to 25 s) or withdraws it with `DELETE`. The answer carries a link and a
  six-digit match code (T-89, stage A).
- The person decides on `/auth/approvals/{id}` in a browser session of the same account — never with a token (403) —
  with a step-up of THAT approval: password, PIN or TOTP as `stepup_methods` allows, a passkey whose challenge is bound
  to the approval's id and payload hash, or a fresh sign-in at the provider (`max_age=0`, `auth_time` after the
  request). TinySesam executes with the admin panel's code (`admin.PanelActions`, shared with the panel routes) and the
  rights the session has at that moment (E4): a delegate whose delegation ended in between gets `result=forbidden`.
- One atomic transition per state change, a GET never decides, the page shows TinySesam's own texts filled from the
  payload and the database (escaped, bidi-isolated; a target the viewer may not manage is named by id only) and is never
  framed (`frame-ancestors 'none'`, `X-Frame-Options: DENY`, also with `csp="off"`).
- Account menu entry **Approvals (n)** with number and word, `/auth/approvals` lists the open ones, `topbar_data()`
  and `/auth/topbar.json` carry `"approvals": {"pending": n, "href": …}` (spec §8: an optional member; clients
  normalize it in stage B).
- Limits `approval_open_per_account`, `approval_open_per_token`, `approval_requests_per_hour`,
  `approval_reject_limit` (`429`), deadline `approval_pending_sec`; audit events `approval_*` without field values;
  security event `approval_approved`; `gc()` expires and deletes (`approvals_expired`, `approvals_deleted`).
- Schema 22: table `approval` (additive; rollback note in `docs/OPERATIONS.md`).

### Changed — local gate (`scripts/check.sh`) finds what the CI finds

- Go gate client: `gofmt -l` (must list nothing), `go vet`, `staticcheck` and `govulncheck` (built from the tools pinned
  in `.github/audit/go.mod`) and `go test -race`, the flags of `client-go.yml` (the fuzz run and the second Go release
  stay in the CI). `--fast` keeps format, vet and the plain tests.
- Rust gate client: `cargo fmt --check`, `cargo clippy --locked --all-features --all-targets -- -D warnings` and
  `cargo test --locked` without features, besides the run with all features (`client-rust.yml`; `cargo doc` and
  `cargo audit` stay in the CI).
- A step that cannot run (no toolchain, `--fast`, no network) now prints `skip <name> (<reason>)` — the shape
  `ci-local` counts as a gap. The old `! … not tested here` lines were never counted, so these gaps passed unnoticed.
- Rust build directories (about 1 GB per checkout) record their checkout in `.checkout`; the next run removes the
  directories whose checkout is gone and only reports older ones without the record.

### Changed — test kit 0.59

- Test kit 0.59.1 (repokit): fast pre-push (hygiene, format/lint, tests of the changed files; `PREPUSH_VOLL=1` for the full
  run) and the nightly repeat run (`nightly-repeat.yml`, `ci.yml` is callable). Repeatability is checked there instead
  of by running `scripts/check.sh` twice before every push.
- The Caddy probe step in `release.yml` no longer pipes `caddy list-modules` into `grep -q` under `pipefail` (red by chance
  on a broken pipe).

### Changed — test kit 0.55.0

- Test kit 0.55.0 (repokit): the release automation checks the categories under `[Unreleased]` itself (see below).

### Fixed — release automation cut a patch release with new features

- After a Dependabot merge that changes the image, the release automation took the whole `[Unreleased]` section into a
  PATCH release: 0.27.1 (and 0.26.3 before it) published new API as a patch. The release automation of the test kit
  (0.55.0, `_release_automatik.py vorbereiten`) now refuses unless `[Unreleased]` holds only `Fixed`, `Security` or
  `Dependencies`: the job fails with a message in the log and the job summary, no release PR is opened, nothing changes.
  A minor release stays a human's decision. (The interim guard in `scripts/_release.py --automation` is gone; a test
  runs the kit step against the repo's real `release-automatik.json` and fails if the check is loosened.)
- Closing the CHANGELOG (`scripts/_release.py`) now leaves an empty `## [Unreleased]` above the new section. Before,
  no open section existed until someone wrote one, and the next entry went into the section just published (#317).

## [0.27.1] — 2026-11-22

### Changed

Patch release cut by the release automation after Dependabot merges:

- chore(deps): bump the all group in /deploy/gateway with 2 updates (#315)

### Added — gate client in PHP (T-83)

- `clients/php/`: package `tinysesam/gate` 0.1.0 (namespace `TinySesam\Gate`, not published on Packagist), following
  spec v2 of `spec/gate-client.md`: header mode (`Gate::headerMode`, trusted proxies, renamed headers) and token mode
  (`Gate::tokenMode` with fixed gate keys or a key set URL), the identity with `accountKind` (`Remote-Kind`/`ts_kind`
  required, `service` with a session refused), guards for signed in, role, session and account kind (`Decision`,
  `Requirement`), a PSR-15 `GateMiddleware` and `RequireMiddleware`, `GateRequest::fromGlobals($_SERVER)` for PHP-FPM
  and mod_php, the top bar helper of §8 (unknown members ignored).
- PHP 8.4 or newer. Runtime: ext-sodium (`sodium_crypto_sign_verify_detached`), ext-json, ext-pcre and four PSR
  interface packages; the key set fetch uses ext-curl (one 5-second deadline over the whole transfer, 64 KiB, no
  redirects). `json_decode` runs behind a scan that refuses repeated member names; objects stay `\stdClass`, so `{}`
  and `[]` and integers versus `1.0` stay apart.
- The key set cache lives in a `Store`: `MemoryStore` for long-running workers, `FileStore` (state file plus `flock`)
  for PHP-FPM, mod_php and CGI, where nothing survives a request — one process fetches, the others wait for its result
  at most one deadline.
- Measured and documented: under PHP's classic SAPIs a repeated header field arrives joined and `Remote-User`/
  `Remote_User` are one variable; PHP's built-in server also cuts a header value at a NUL byte. The proxy's duty 1
  (spec §2.1) covers all three; the test suite pins them.
- CI: `.github/workflows/client-php.yml` on `ubuntu-latest` (actions pinned by SHA, `permissions: contents: read`, no
  path filter): `test` on PHP 8.4 and 8.5 (setup-php) and `image` on 8.6 inside `clients/php/ci/Dockerfile`, every job
  running `clients/php/ci.sh` (Composer validate and audit, PHP_CodeSniffer, PHPStan, PHPUnit, the installed package).
  `scripts/check.sh` runs the same script — natively, or through `clients/php/ci/in-docker.sh` without a local PHP; with
  neither it fails instead of skipping (inside ci-local's offline container it prints a `skip` line ci-local counts).
  Dependabot `composer` for `/clients/php` and `docker` for `/clients/php/ci`; the auto-merge counts `client-php.yml`
  among its mandatory workflows and accepts `composer`.

### Added — accounts page and role levels in the admin panel (T-87)

- The users tab lists accounts slimly — name, type, roles as chips, status — with a search field; there is no button
  bar per row any more. A click opens the account's own page (`#user/<id>`, back and forward work) with the sections
  *Profile* (rename), *Access* (roles, admin), *Sign-in* (password, passkeys, API keys and service pairing, sign-in
  link) and *Danger zone* (lock or unlock, owner, delete), each action with a sentence on what it does.
- `role_levels`: ladders of role templates with `{1}` (`coll:{1}-read` < `coll:{1}`). The panel offers one choice per
  entry ("— / read / write") and stores the full set of the chosen level. A display aid only: `Remote-Groups`, the
  gate token, key scopes and `has_role` carry exactly the stored roles. An account holding only part of a level is
  shown as incomplete and keeps its roles until an administrator picks a level. A level whose roles are not all in
  `available_roles` is struck through with the reason; a delegated admin sees only the levels within their scope.
  Checked at construction (shape, at least two levels, unique templates, no comma, no overlapping ladders).
- The roles outside a ladder are grouped by prefix (`app:`, `ops:` …) with a filter once there are many; the
  new-account form uses the same picker instead of the free-text field (which stays when `available_roles` is empty).

### Fixed — `scripts/check.sh` ran another working tree's Rust test binaries

- The Rust gate client was built in one shared directory in the cache directory. Cargo keys a workspace member's build by
  the modification times of its sources, not by its path, so a checkout with older files reused the test binaries
  another checkout had built later — with that tree's `CARGO_MANIFEST_DIR` baked in: red with "No such file" once the
  other tree was gone, or green against code that is not in this tree. The build directory is now one per checkout
  (a hash of its path); `tests/test_repo.py` pins it (mutation: the key removed → red).

### Fixed — `tests/test_prebooking_pending.py` red on a loaded machine

- Section (a) assumed that all fifteen parallel sign-ins reach the hanging directory within its 1.5 s of wall clock.
  On a slow node a sign-in reached it later, met the outage marker the first timeout had armed, and rightly never asked
  — the test waited 20 s for an attempt the product does not make (ci-local: "15 attempts in the hanging directory";
  reproduced by delaying the colleagues' pre-booking 2 s: 5 asked, marker armed). The hanging directory now holds its
  questions until the test opens a gate, and the test waits on events (each question, each taken waiting slot) instead
  of polling against a deadline; the same in sections (d), (e), (h) and (i). No product change: under load fewer
  sign-ins reach a hanging directory, and none counts as a failed attempt.

### Fixed — saving roles in the panel dropped roles outside `available_roles`

- The roles editor sent only the ticked roles of `available_roles`, so saving an account silently removed every role
  it held that was not listed there (a legacy role, one set through the API). Such roles now stay ticked under
  "Not in the configuration" and are kept unless an administrator unticks them (`tests/test_role_levels.py`,
  `tests/test_browser.py`).

### Fixed — the dress rehearsal tries each attestation up to three times (Sigstore tlog 404)

- `release.yml`, job `rehearsal-attest`: the required check went red three times on 2026-11-22 with
  `InternalError: error fetching tlog entry - (404) Not Found`. Cause outside the repo: Sigstore's client retries a
  timed-out transparency-log write, gets "409 entry exists" for its own first write, fetches that entry and the log
  answers 404; sigstore-js does not retry a 404 (up to `@sigstore/sign` 5.1.0) and `actions/attest-build-provenance` /
  `actions/attest` v4.2.2 — the newest releases — offer no retry input. Provenance and SBOM attestation now run up to
  three attempts each: attempts 1 and 2 with `continue-on-error`, a pause of 20 s and 60 s only after a failure,
  attempt 3 without — three failures keep the job red, and the verify step (`gh attestation verify`, signer pinned)
  runs unconditionally afterwards. The tag jobs are unchanged. `tests/test_repo.py` pins the shape (soft attempt only
  with exactly one later attempt of the same action and inputs, the chain ends hard, pauses only `sleep` after a
  failure, verify last and unconditional, no `continue-on-error` in any other job of `release.yml`); 9 mutations, each
  red. `sleep` joins the commands allowed in a job with an identity. A comment in `release.yml` no longer names the
  Python audit tool by name: the kit's audit-gate check reads comments as calls (false positive, fix pending in the
  kit; revert after the kit sync).

### Fixed — suites that read the clock instead of an event (red under load)

- `tests/test_close.py`: the job in the shutdown race wrote 400 rows; under load (two CPUs, a dozen suites) that took
  longer than `close()`'s 10 s deadline, and `close()` correctly kept the database open (`False`) — the test read that
  as a failure (12 of 12 runs red under `taskset -c 0,1`). The job now writes until `close()` has begun to wait and
  then ends: 0 of 12 red under the same load. No product gap: past its deadline `close()` leaves the database open and
  the job finishes.
- `tests/test_browser.py`: after the demo sign-in it waited a fixed 2 s and then read the page ("not signed in: ''"
  when the answer came later); it now waits for the signed-in page (`until`, up to 20 s). With 4 s network latency
  injected before the sign-in: the old version 3 of 3 red, the new one 0 of 3.
- The JS/TS client's check of the built package (`clients/js/test/dist-smoke.mjs`) is a file now, run by the CI
  workflow `client-js` and by `scripts/check.sh` (built into a throwaway directory). It stood inline in the workflow,
  check.sh never ran it, and a request without `Remote-Kind` reached the CI first. A build of the v1 client fails it.
- `tests/test_magic.py` (R4-05): it waited a fixed 0.2 s for the mail worker to start the first send; once in a local
  gate run the worker had not started yet. It now waits for an event set by the first send (up to 20 s). With a mail
  worker that starts 0.5 s late: the old version 3 of 3 red, the new one 0 of 3.

### Security — the image scan shows the findings of both images in every run

- `release.yml`, job `image-probe`: the Caddy image (`tinysesam-caddy-gate`) is now built and scanned also when a step
  about the gateway image is red (`if: ${{ !cancelled() }}`; the scan needs its own build). Until now a red gateway
  scan skipped both Caddy steps, and the report step said only `no report from ['(empty)']` — the Caddy findings stayed
  unseen until the gateway was fixed. The job stays red through the failed step itself. `tests/test_security_doc.py`
  guards it (mutation: either condition removed → red).
- **Exception until 2026-11-28 (PO decision):** the gateway image carries `libc6 2.41-12+deb13u4` with CVE-2026-19499
  and CVE-2026-5435 (high; fixed in Debian's `2.41-12+deb13u5`). Neither base has a rebuilt image yet:
  `python:3.15-slim` and `gcr.io/distroless/base-debian13:nonroot` still point to the pinned digests (checked against
  the registry on 2026-11-22), both with `deb13u4`. `.grype.yaml` excepts exactly these two CVEs for the deb package
  `libc6` in that version; from 2026-11-29 the check before the scan is red again, and once Dependabot bumps a rebuilt
  base the rules match nothing and the check after the scans is red until they are removed. Python 3.15.2 carries
  medium findings only (fix in 3.16), below the gate. Measured locally with Grype against both built images: no fixable
  high finding left, both rules matched.
- `tests/test_security_doc.py` now drives the deadline through the command the CI runs (`--today`): green on the last
  valid day of every shipped rule, red the day after (mutation: the expiry check removed → red).

### Added — `Remote-Kind` (user | service): what the account is

- **Who needs it:** an application behind the gate that must tell a person from a service account. `Remote-Auth`
  says how a request came in (`session`, `oauth`, `apikey`, `app-password`); the new `Remote-Kind` says what the account
  is — `service` when `users.is_service` is set, otherwise `user`. A paired service acting as a person is `oauth` +
  `user`, a service account's API key `apikey` + `service`.
- `/auth/forward` sends it on every 200 (never on 401/403); every gate token carries the claim `ts_kind`. A value of
  `is_service` that is neither 0 nor 1 (or a missing field) is refused with 403 `api.kind_invalid` and a security log
  line — never guessed as `user`. A service account never gets a gate token (it has no session; the bolt in
  `_gate_cookie` keeps that so).
- **Behaviour change — a mandatory slot:** `forward_headers` is the complete list, except for the slots in
  `TinySesam.FORWARD_HEADERS_MANDATORY` (`kind`). A mapping without `kind` still sends `Remote-Kind` (and `ts_kind`);
  `{"kind": "X-Account-Kind"}` renames it; `{"kind": []}` or an empty name is a `ConfigError`.
- Every proxy template strips a client's `Remote-Kind` on every path (share paths included) and sets it only from
  TinySesam's answer: the Caddyfiles (`request_header -Remote-Kind`, `header_up -Remote-Kind`, `@ts_kind` on the way
  back), `Caddyfile.gate` (`ts_kind` in `meta_claims`, `header_up Remote-Kind {http.auth.user.ts_kind}` on the fast
  path), nginx, nginx/FastCGI (`fastcgi_param HTTP_REMOTE_KIND`, emptied in the open part) and Traefik
  (`authResponseHeaders` of both middlewares). Measured through the real proxies with a forged `Remote-Kind`
  (`tests/test_gate_caddy.py`, `tests/test_proxies.py`). Measured too: a gate token without `ts_kind` (issued before the
  update) still takes caddy-jwt's fast path, and the application gets `Remote-Kind` with an **empty** value — never
  placeholder text; the proxy does not fall back to `/auth/forward` for it (`docs/OPERATIONS.md`).
- `deploy/forward-auth/acceptance.sh`: a self-sent `Remote-Kind: service` opens nothing; with `ECHO=1` (an application
  that reflects its request headers, like the quickstart's whoami) it also checks that a forged `Remote-Kind` never
  arrives, with a session and on the share path.

### Changed — gate client specification version 2 (vectors format 2)

- `spec/gate-client.md` v2: the identity gets `account_kind` (`user` | `service`; the field is not `kind`, which says
  `session`/`token` since v1). Header mode §2.2 rules 6–8: `Remote-Kind` missing or empty, not exactly `user`/`service`,
  or `service` with `Remote-Auth: session` → `header`; without `Remote-User` it stays `unauthenticated`. Token mode
  §4.4 step 9: `ts_kind` mandatory and exact, never `service` with `ts_auth: session` → `claims`. §8: `menu_links`. New
  attack class `remote-kind`; every file says `"format": 2`; the header vectors about other defects carry
  `Remote-Kind: user`, so each still has one defect (the one-defect guard of #304 holds: `attack-claim-kind-type` joins
  the listed inherent ones — a kind of the wrong type has no value a repair could assume).
- **All four clients on v2**, failing closed: Go (`AccountKind`, `Identity.AccountKind`, `IsService()`,
  `RequireAccountKind`, `HeaderNames.Kind`, the fuzz target with the seventh header), Rust (`AccountKind`
  `#[non_exhaustive]`, `Identity::account_kind`, `is_service()`, `Requirement::AccountKind`, `HeaderNames::kind`,
  `REMOTE_HEADERS` now seven), JS/TS (`AccountKind`, `identity.accountKind`, `isService()`, `{ accountKind }` as a
  requirement, `headerNames.kind`; the `Identity` constructor refuses an invalid kind) and Python
  (`Identity.account_kind`, `is_service()`, `require_account_kind`, `guard_status(account_kind=…)`). Each checks the
  vector format 2 and parses `menu_links` of the top bar.
- **Breaks v2 clients against an older TinySesam or older proxy templates — on purpose.** Clients after v1 keep
  working against this release (they read six headers and ignore unknown claims). The clients are not published, so
  there is no transition rule and no switch that takes a missing kind as `user`. **Upgrade order:** TinySesam and the
  proxy templates first, wait `gate_token_ttl_sec`, then the applications on v2 clients (`SECURITY.md`,
  `docs/OPERATIONS.md`).

### Added — `topbar_menu_links` and `brand_icon_title`

- `topbar_menu_links`: links in the account menu of the top bar, after "Signed in as …" and before "Account", with a
  separator of their own; the same shape, targets and visibility rules as `topbar_links` — one check in
  `config_check`, one filter (`topbar.visible_links(auth, viewer, field)`). Without a signed-in account there are none.
  `topbar_data`, `/auth/topbar.json` and `/.tinysesam/topbar.json` answer them as `menu_links` (always present, `[]`
  signed out or for a locked account). More than 10 entries warn. Gateway: `TINYSESAM_TOPBAR_MENU_LINKS`. Redacted by
  `tinysesam diagnose`.
- `brand_icon_title`: a tooltip (`title`) on the logo image of `brand_icon`, escaped (`'` included — the attribute is
  single-quoted), at most 200 characters, no control characters (`ConfigError`); empty keeps the `<img>` byte for byte
  as before; with the built-in mark or `"none"` it has no effect and warns. Gateway: `TINYSESAM_BRAND_ICON_TITLE`.
- `topbar_links` titles with a control character are a `ConfigError` now too (the shared check).
- Tests: `tests/test_remote_kind.py`, `tests/test_topbar_menu.py`, the browser test (menu order at 390 and 1280 px),
  Remote-Kind in `tests/test_gate_caddy.py`, `tests/test_proxies.py`, `tests/test_remote_auth.py` (text guards with
  self-probes), `tests/test_gate_vectors.py` (four new relaxations: missing as `user`, case folding, any value, no
  consistency rule). Mutation proof, each restored from a saved copy: server 9/9 red (kind always `user`, kind from the
  way in, mandatory slot dropped, default name sent besides a rename, `{"kind": []}` allowed, `bool()` instead of the
  exact check, `ts_kind` only with the slot, gate bolt removed, a generator rule changed); top bar and logo 10/10 red;
  per client the five targets (missing as `user`, case folded, duplicate allowed, consistency rule dropped, `ts_kind`
  unchecked) — Go 5/5, JS 5/5, Rust and Python 4/5 alone and red together with the second guard (`ts_kind` is checked in
  the claims step and again when the identity is built); templates through the real proxies 7/9 red — the two green ones
  are the second strip layers of Caddy (top-level `request_header -Remote-Kind` and the share path's `header_up`), red
  together (share path) and caught by the text guard where the top-level strip is concerned.

### Added — the gate client for Python (T-86)

- **Who needs it:** a Flask, Django, Starlette or any other WSGI/ASGI application behind TinySesam's gate that is not
  built with TinySesam's FastAPI module. `tinysesam.gate_client` reads who the request is and whether they may do
  something; it never signs anyone in or issues a token. Importing it pulls in neither FastAPI nor the rest of
  TinySesam (the package's `__init__` now imports `TinySesam` on first use) — only the standard library and
  `cryptography`.
- `GateClient(mode="header" | "token", …)`: header mode reads the `Remote-*` headers strictly (repeats, invalid UTF-8,
  control characters and a malformed `Remote-Id` refused, never cleaned; optional `trusted_proxies`, renamable
  `header_names`); token mode verifies the gate token in the order of spec §4.4 with fixed keys (`tinysesam gate-key`)
  or a JWKS URL fetched with `urllib` under the §5 rules (5 s deadline, 64 KiB, `max-age` clamped to 60–3600 s, one
  attempt per 10 s, the last good set kept for an hour, a running fetch shared, same-host redirects only).
  `identify()`, `verify()`; `Identity` (frozen, `has_role`, `is_session`); one exception per error class under
  `GateError` (`TokenError` for the token classes); configuration errors raise `ConfigError` at construction.
- `WSGIMiddleware`, `ASGIMiddleware` (with `jwks_url` the check runs in a worker thread), `current_identity()`, the
  guards `require_auth`, `require_role`, `require_session` for WSGI/ASGI apps and `guard_status` for view decorators;
  401/403 with `no-store` and no reason; refusals logged on `tinysesam.gate_client` with class and `kid` only.
  `parse_topbar`, `fetch_topbar`, `Topbar`, `TopbarLink` (spec §8). Examples for Flask and Django in
  `examples/gate_client/`. Tier B, documented in the README ("Gate client for Flask, Django and other Python apps").
- Tests: `tests/test_gate_vectors.py` now runs every vector against this module through its public `GateClient` (the
  reference client `tests/_gate_reference.py` is gone — one Python implementation); the relaxation self-probes moved to
  `tests/_gate_relax.py`, which switches off one check function of the client at a time, and the suite requires a
  relaxation for every check function. `tests/test_gate_client.py`: a JWKS server that accepts and never answers (the
  request returns after the 5 s deadline), a body that drips in, 64 KiB + 1 and exactly 64 KiB, 32 concurrent requests
  sharing one fetch, redirects, the middleware and guards for WSGI, ASGI and Starlette, failing closed, logs without
  credential material, the configuration errors, the import without FastAPI, a seeded property test over 3000 mutated
  tokens, and the two examples (driven when Flask or Django is installed). Mutation proof: 83 hand mutations, one per
  checking step, 79 red; the four green ones are guarded twice.

### Fixed — one defect per gate client vector

- `spec/vectors/token.json`: `attack-payload-invalid-utf8` also repeated `ts_name`, so a client without a UTF-8 check
  still answered `malformed` through its duplicate check; the invalid bytes now sit in an unknown claim. `attack-jku` and
  `attack-x5u` were signed with the attacker's key under its own `kid`, so a client that ignores unknown header members
  still refused them as `kid`; they are now otherwise valid tokens of the active key. Same ids and expected classes.
- `spec/vectors/jwks.json`, scenario `invalid-kid-no-fetch`: a `kid` in upper case or with 15 or 17 hex digits never
  triggers a key set fetch — with an empty, a fresh and a stale cache —, while a well-formed unknown `kid` does, at
  most every 10 s. With fixed keys both answer `kid`, so only the fetch tells a client that checks the form loosely
  (case-insensitive, by length) from one that checks it exactly; the token vectors could not.
- `client-go` CI: the fuzz step runs each target 300000 times (`-fuzztime=300000x`) instead of 15 s. With a duration,
  Go's fuzz coordinator can report its own deadline as `context deadline exceeded` without a failing input
  (golang/go#75804, fixed in Go 1.26.12 and 1.27.5) — it turned this pull request red once on `oldstable`. A real
  failing input still fails the step (a planted crash in `FuzzVerify` goes red within the count).
- Two gaps found by hand mutations of the Python gate client (T-86): a new token vector `attack-claim-sub-empty` (an
  empty `sub` is `claims`; no vector had one), and `skip-x-short` now carries a `kid` computed over its 31 bytes, so
  only the length check refuses it (before, the `kid` mismatch did too).
- `tests/test_gate_vectors.py` guards the rule for every token and header attack vector: switching off exactly one check
  of the reference (or adding the missing key, or configuring the issuer or audience the token names) must make it
  accepted; the vectors whose defect cannot occur alone are listed with a reason, and the list is measured both ways.
  Key-set entries that must be skipped differ from a usable entry in exactly one member. The reference gained the
  relaxations this needs (`lenient_utf8`, `allow_bom`, `allow_nan`, `skip_signature`, `no_ts_id_check`,
  `header_lenient_utf8`, `header_any_id`), each measured by the self-probes.

### Added — the gate client in JavaScript and TypeScript (T-82)

- `clients/js/`, package `@tinysesam/gate` 0.1.0 (TypeScript, ESM, `"private": true`), following
  `spec/gate-client.md`: header mode (`mode: 'header'` as the explicit opt-in, optional trusted proxy list, renamed
  headers) and token mode with fixed keys or a key set URL (5 s deadline through `AbortSignal.timeout`, 64 KiB read
  limit, freshness 60–3600 s, one attempt per 10 s, the last good set for up to 3600 s, a running fetch shared by
  concurrent requests, no redirects, a monotonic cache clock). The checking order and the error classes of spec
  §4.4/§4.5 as a typed `GateError` (`code`, `kid`); `alg` is a constant, never taken from the token. **No runtime
  dependency:** WebCrypto `Ed25519`, `fetch`, `TextDecoder` and `JSON.parse` behind a scan that refuses repeated member
  names and lone surrogates and keeps the source text of integers; the core loads no Node module, so it runs on Node,
  Deno, Bun and edge runtimes, and `createGate` refuses to start where WebCrypto `Ed25519` is missing. A Node/Express
  adapter (`@tinysesam/gate/node`: middleware over the raw field lines, `requireAuth`, `requireRole`,
  `requireSession`), a Fetch adapter for Hono and edge handlers (`identifyRequest`, `guardResponse`, `withGate`), the
  top bar helper of spec §8, two examples. A setting of the other mode or an unknown setting stops the start too. Header
  mode is the default: token mode passes every vector but cannot get the token with today's proxy template (T-84). Not
  published to npm; used from the repository (pnpm Git dependency with a path, or a vendored copy).
- Tests (`node --test`, TypeScript run directly): every vector of `spec/vectors/*.json`, read from the repository
  (token 115, headers 33 — also through `Gate.identify` and through a real Node HTTP server with the middleware —, key
  sets 19, cache scenarios 10 with 48 steps, top bar 6, the test keys; rebased onto the one-defect vectors of #304);
  against a real HTTP server a JWKS endpoint that never answers (the request returns after the 5 s deadline, the next
  one at once), one that stalls the body, a body above 64 KiB
  (exactly 64 KiB as its counterpart), 32 concurrent requests sharing one fetch, no redirects; tokens signed with test
  key A that carry exactly one defect each (invalid UTF-8, BOM, repeated claim — also spelled with an escape —, `NaN`,
  lone surrogate, `1.0` or `1e3` as a time, a control character); fast-check properties (no input throws past the API,
  a changed or inserted character never verifies, the group and control-character rules). 104 hand mutations, one
  per rule, each restored from a saved copy with a hash check: 97 red, 7 equivalent because a second guard holds the
  same rule (the base64url alphabet behind the canonical check, the byte order mark as bytes and as a character, an
  empty segment failing as empty JSON with the same class, the key length in the JWK and in the import, a key set
  that is no object failing on its missing `keys`, a second fetch in one request stopped by the rate limit, the two
  deadlines of a fetch). The first run left ten mutations green; each got a test (see T-82). The core also ran
  unchanged on Deno 2.9 and Bun 1.4 (a local smoke test, not in CI).
- CI: `.github/workflows/client-js.yml` on `ubuntu-latest` (Biome, `tsc` strict, the tests on the current and the
  previous Node LTS release, the build and a smoke test of `dist/`, `npm audit`, `npm audit signatures`; nightly for new
  advisories; no path filter — a pull request that touches neither the client nor the specification ends early and
  green). Dependabot `npm` for `/clients/js`; the auto-merge counts `client-js.yml` among its mandatory workflows and
  accepts `npm` updates. `scripts/check.sh` runs the client in the full gate when Node can run TypeScript directly
  (22.18+) and the npm registry answers, and says why it skipped otherwise or with `--fast` (the first push went red in
  the offline container of the pre-push hook: `npm ci` got `EAI_AGAIN`; the probe was proven by mutation).
  `.ci-allow-dirty` names `clients/js/node_modules/` for the residue check (the kit's list of setup folders knows
  `node_modules/` only at the root; the CI job `repeat` went red on it).

### Added — CodeQL for the JS/TS and the Rust gate client

- `.github/workflows/codeql.yml` analyses `javascript-typescript` (limited to `clients/js`) and `rust` (limited to
  `clients/rust`) without a build, each in the pattern of the Go analysis: a job without write permission writes SARIF,
  a separate job with `security-events: write` uploads it and runs no code.

### Added — the gate client in Rust (T-81)

- `clients/rust/`, crate `tinysesam-gate` 0.1.0 (edition 2024, `#![forbid(unsafe_code)]`), following
  `spec/gate-client.md`: header mode (`HeaderMode::trust_proxy()`, optional trusted peer list, renamed headers) and
  token mode with fixed keys (`TokenVerifier`) or — behind the feature `jwks` — a fetched key set (`JwksVerifier`,
  `RemoteKeys`: 5 s deadline, 64 KiB body limit, freshness 60–3600 s, one attempt per 10 s, the last good set for up
  to 3600 s, a running fetch shared by concurrent requests, no redirects, a monotonic cache clock). Framework-neutral
  through the `http` crate; guards `authorize` with `SignedIn`, `Role`, `Session` (401/403); the top bar helper of
  spec §8; an axum example. Ed25519 from `ed25519-dalek` 3 (`verify_strict`), JSON from `serde_json` with a visitor
  that refuses repeated member names, base64url from `base64`; the structural checks of spec §4.4 are the crate's own.
  Header mode is the default: token mode passes every vector but cannot get the token with today's proxy template
  (T-84). Not published to the Rust crate registry; used as a git dependency.
- Tests: every vector of `spec/vectors/*.json`, read from the repository (token 114, headers 33 — also through
  `http::HeaderMap` —, key sets 19, cache scenarios 10 through the synchronous cache and once more through the async
  client, top bar 6, the test keys); a server that never answers (one deadline, then fail closed), a body above 64 KiB
  (exactly 64 KiB as its counterpart), 32 concurrent requests sharing one fetch, no redirects; property tests (no
  panic on any input, a changed character never verifies, the group and control-character rules); the README's Rust
  examples compile as doctests; tokens signed with test key A carry exactly one payload defect each (invalid UTF-8,
  BOM, repeated claim, `NaN`, lone surrogate) — the vector `attack-payload-invalid-utf8` also repeats a claim, so it
  alone does not prove the UTF-8 check. 65 hand mutations, one per rule: 63 red, two equivalent (`clients/rust/README.md`).
  Found on the way: the vectors cannot tell an upper-case or wrong-length `kid` from an unknown one with fixed keys —
  the crate pins the format check with a unit test (noted in T-81).
- CI: `.github/workflows/client-rust.yml` on `ubuntu-latest` (format, clippy `-D warnings`, tests without and with all
  features, rustdoc, `cargo audit --deny warnings`; nightly for new advisories; no path filter — a pull request that
  touches neither the client nor the specification ends early and green). Dependabot `cargo` for `/clients/rust`; the
  auto-merge counts `client-rust.yml` among its mandatory workflows and accepts `cargo` updates. `scripts/check.sh` runs
  the client in the full gate when a working cargo is installed (build directory outside the tree); with `--fast`, or
  with a cargo that cannot run (a GitHub runner has rustup without a default toolchain — the first CI run of this PR
  went red on exactly that), it says why it skipped.

### Added — gate client in Go (T-80)

- `clients/go/` (module `github.com/Ollornog/TinySesam/clients/go`, package `tinysesam`, Go 1.26+): the gate client
  of `spec/gate-client.md` for `net/http`, standard library only. **Header mode** reads the `Remote-*` headers (strict
  UTF-8, controls refused, repeated fields refused, optional trusted proxy addresses, renamable names); **token mode**
  verifies the gate token itself with fixed keys (`tinysesam gate-key`) or a JWKS URL (5 s deadline, 64 KiB, cache
  with `max-age` clamped to 60–3600 s, one fetch per 10 s, the previous set kept on failure, a running fetch shared).
  `Gate.Middleware` stores the `Identity` in the context; `RequireAuth`, `RequireRole` and `RequireSession` answer
  401/403 without a reason; errors are typed per class of the specification. Optional `ParseTopbar`/`FetchTopbar`.
  Header mode is the default; token mode waits for a delivery path to the application (T-84). Not published to the Go
  module proxy and not tagged yet; use it by commit (pseudo-version).
- Tests: every vector of `spec/vectors/` read from the repository (114 token, 33 header, 19 key set, 10 cache
  scenarios, 6 top bar), a JWKS server that never answers, a body above 64 KiB, concurrent requests sharing one fetch,
  five fuzz targets. Mutation proof: 57 hand mutations, one per checking step, 54 red; the three green ones are guarded
  twice.
- CI: `.github/workflows/client-go.yml` (gofmt, `go vet`, staticcheck, govulncheck, `go test -race`, a fuzz run, on the
  current and the previous Go release; no path filter, it ends early when a pull request does not touch the client or
  the spec), a required workflow of the Dependabot auto-merge; CodeQL analyses Go too; `scripts/check.sh` runs the Go
  tests when a Go toolchain is present. Dependabot `gomod` for `/clients/go` and `/.github/audit` (the CI tools,
  pinned in `.github/audit/go.mod`, out of the library's `go.mod`).

### Added — `tinysesam diagnose` and a bug form instead of telemetry (T-79)

- `python -m tinysesam diagnose [--config module:attr] [--db F] [--log F] [--lines N] [--no-link]` and, in the gateway
  image, `python -m tinysesam.gateway diagnose`: a Markdown report the operator reads, checks and sends themselves —
  version, Python, operating system family, mode, installed extras; the shape of the configuration (fields that
  differ from the default; switches and numbers shown, a choice only when it is a known value, everything else a
  placeholder like `<host-1>`, secrets only `<set>`); `config_check` errors and warnings, proxy headers and uvicorn,
  the clock, the database schema, whether the vault key lies beside the database, gate token and JWKS; the latest
  warnings and errors of the security log, redacted. At the end a prefilled, URL-encoded link to the bug form; a
  report too long for it leaves sections out and names them. No network request, no write (the database is opened
  read-only, no key is created), no `TinySesam` instance. TinySesam keeps sending nothing on its own — no telemetry,
  not even as an opt-in.
- `.github/ISSUE_TEMPLATE/bug.yml` with the same sections as the report, and `config.yml` pointing vulnerabilities to
  private reporting (`SECURITY.md`). README (en/de) "Reporting a bug", CONTRIBUTING.
- API: the command is surface like the other CLI commands; the implementation (`tinysesam/_diagnose.py`) is internal
  and exports no public name.
- `tests/test_diagnose.py`: every configuration field is classified (shown, redacted, secret, known choices) — a new
  field without a class turns it red; canary values in every string, list and mapping field, in the gateway's
  environment and in security log lines never appear in the report or the link (raw or decoded) — the first run caught
  a configured header key `user` that hid a `user=` in a log line; with every socket call forbidden both entry points
  run through; the database directory stays byte-for-byte the same; a gateway without its environment still gets
  its report, naming the cause. Mutation probes: redaction off → the canary
  checks red; the `key=value` redaction of log lines removed → the log canary red; one field removed from the
  classification → the guard red; catching only `Exception` around the gateway's configuration → the
  missing-environment check red. CodeQL findings of the first push (implicit string concatenation, empty `except`,
  `BaseException`) fixed in code.

### Fixed — an unused variable in the `oidc_clients` check; a browser test flake (B-14)

- `config_check`: a host name computed and never read in the `oidc_clients` loop is gone (CodeQL). No behaviour change.
- `tests/test_browser.py`: the fake autofill of section 8 stayed registered for every later document and, under
  load, overwrote the password on the reauth page of the step-up section ("field held 'wrongOldPasswort' at the
  click"). It is removed after its step; forced (the script keeps writing there) the old test is red, the new green.

### Changed — docs: the groups of a token request are incomplete on purpose

- README (`Remote-Auth`, delegated administration): whenever `Remote-Auth` is not `session`, `Remote-Groups` lacks
  `admin` and every delegate role. An app that keeps profiles from `Remote-Groups` updates them only from a `session`
  request and never downgrades them on a token request; an empty `Remote-Auth` counts as a token. A tester's app
  flipped accounts between admin and not with every API call.

### Added — gate client specification with language-neutral test and attack vectors (T-28)

- `spec/gate-client.md`: the normative contract for gate clients in other languages — header mode with the duties of
  the proxy, token mode (token format, a fixed checking order with error classes, clock leeway 0 by default and 60 s
  at most, 4096 bytes at most), the groups format of `Remote-Groups`/`ts_groups` (no escapes), `Remote-Auth` (empty
  counts as a token), JWKS rules that can never hang (5 s deadline, bounded cache, one attempt per 10 s), failing
  closed, what a client must never do, and the optional top bar helper.
- `spec/vectors/*.json`, generated by `scripts/_gate_vectors.py` from TinySesam's own issuing path with fixed test keys:
  182 vectors in 40 attack classes (`alg: none`, HS256 with the public key, `crit`, embedded keys, manipulated `kid`,
  duplicate members, base64url tricks, JWS JSON, oversize, control characters, homoglyphs, key-set entries, cache
  behaviour, unsafe top bar links).
- `tests/test_gate_vectors.py` with a reference client in `tests/_gate_reference.py`: the vectors are current, complete
  and passed; `gate.check` agrees where it checks the same; every relaxation of the reference fails a vector.
- `clients/README.md`: conventions for the coming clients (`clients/<go|rust|js|php>/`, Python in the package),
  libraries, CI and Dependabot;
  no client is published to a registry without a decision of the product owner.
- Backlog: T-28 done; T-80 to T-83 (clients in Go, Rust, JS/TS, PHP), T-86 (a Python gate client as
  `tinysesam.gate_client`, WSGI/ASGI, without FastAPI), T-84 (token mode: deliver the token to the
  application), T-85 (role names without comma and control characters).

## [0.27.0] — 2026-11-21

Who needs this release: installations that want team leads to manage their own team in the admin panel (delegated
admins with an optional hierarchy, `admin_delegates`), and applications that use TinySesam as a library but render
their interface elsewhere (`auth.topbar_data`). Nothing changes for an installation that sets neither; no schema
change.

### Added — recipe "link your app's admin from TinySesam and back"; `auth.topbar_data`

- `auth.topbar_data(account, base=None)` (tier B): the top bar as data for an account — the same answer as
  `/auth/topbar.json` — for applications that use TinySesam as a library but draw their interface elsewhere. A locked
  or unknown account gets no menu; TinySesam's paths are absolute on `base_url`.
- README recipe and `examples/app_admin.py`: a top bar link to the application's administration for administrators (or
  one role), a link back to the panel, the bar data for a frontend not drawn in Python (an internal app on 127.0.0.1
  for the account behind `Remote-Id`, or `/.tinysesam/topbar.json` in the browser). Extra panel tabs (T-77) are
  rejected in favour of it.
- Docs: `caddy reload` under systemd resolves `{$TS_GATE_PUBKEY}` in the calling process — `EnvironmentFile=` at unit
  level and `CREDENTIALS_DIRECTORY` in `ExecReload=` (README, gate template). Testing a commit between releases needs
  `pip install --force-reinstall --no-deps …@<sha>` (README, CONTRIBUTING).
- Backlog: T-28 rewritten (gate client specification with language-neutral test vectors plus a Go client), T-79
  (diagnostics report and bug form instead of telemetry).

### Changed — docs: testing a commit between releases installs the dependencies too

- README and CONTRIBUTING showed `pip install --force-reinstall --no-deps "tinysesam[…] @ git+…@<sha>"`; a tester who
  switched to `[all]` that way was left with missing packages. The recipe now reinstalls with the dependencies, safe
  when extras or dependencies change; `--no-deps` stays as the quick variant when nothing about them changes.

### Added — delegated admins: team leads manage their team in the panel (T-74)

- `admin_delegates={"team-a-admin": {"roles": ["A", "A-read"]}}`: holders of a delegate role create accounts and
  invitations, issue sign-in links, lock and unlock, and set or remove the managed roles — only on accounts whose
  roles all lie within them (no admin, owner or service account, never their own). The rest of the panel stays with
  administrators; `require_admin` and own admin routes do not change.
- A hierarchy: `"manages": ["team-a-admin", "team-b-admin"]` puts delegate roles below another — it appoints and
  removes them and manages their roles too. Never sideways or upwards, never the own delegate role or one above it.
  `"can": [...]` narrows one delegate role to a part of the actions (`create`, `invite`, `disable`, `roles`,
  `signin_link`).
- Every limit is enforced on the server, route by route: a route of the panel is admin-only unless it asks for the
  delegate scope (`tests/test_delegates.py` walks every route). The panel shows a delegate one tab, their accounts,
  their roles and their buttons; the top bar, `GET /auth/topbar.json`, `auth.topbar_data` and the account page
  offer them the panel.
- Only a browser session counts: an automation API key, an OAuth token and an app password neither open the panel nor
  carry a delegate role — also not in `Remote-Groups` (like the admin flag). Step-up as for administrators; creating,
  inviting and sign-in links always from a fresh confirmation. The audit log names the acting account, the panel's
  lines also `as=<delegate role>`.
- `config_check` refuses unknown roles, a delegate role inside a `roles` list, a `manages` target that is no delegate
  role, a cycle, an unknown `can` value and a delegate role called `admin`; it warns when the panel is not mounted.
- No schema change. `SECURITY.md` says what a delegate can take over.

## [0.26.3] — 2026-11-21

### Changed

Patch release cut by the release automation after Dependabot merges:

- chore(deps): bump fastapi in /deploy/gateway in the all group (#295)
- ci: bump nginx from 1.30.7-alpine to 1.31.8-alpine in /tests/proxies (#294)

### Security — the proxy templates passed a client's target headers on; Traefik needs `aliasHeadersStrategy`

- Measured with the real proxies (T-78): every template passed an `X-Original-URL`/`-URI` the browser made up on to the
  application, nginx (`nginx.conf`, `nginx-path.conf`) also its `X-Forwarded-Host`. An application that builds
  addresses or decides from them (password-reset links, a rewrite module) followed the browser. The Caddy templates
  now strip both at the site, nginx sets `X-Forwarded-Host`/`-Proto`/`-For` itself and empties `X-Original-*`, Traefik
  strips them in the new middleware `tinysesam-strip-client` (first in the chain). **Using a template: take over these
  lines.**
- Traefik: a header whose name aliases another (`Remote_User`, `Remote.User`) gets past `authResponseHeaders`, and a
  CGI/WSGI/PHP backend reads it as `HTTP_REMOTE_USER` — next to or instead of TinySesam's value. Only the static
  configuration can close it: **set `aliasHeadersStrategy: delete`** on the entry point (or `global`); the header of
  `deploy/forward-auth/traefik.yml` says how. nginx drops such headers by default.

### Added — nginx and Traefik measured through the real proxies; `/.tinysesam/*` in their templates (T-78)

- `tests/test_proxies.py` runs `nginx.conf`, `nginx-path.conf` (PHP over FastCGI) and `traefik.yml` word for word in the
  official images (digest-pinned in `tests/proxies/Dockerfile`), required in the CI job `gate-caddy`. Anonymous, a
  session, an API key, forged `Remote-*` (also where TinySesam sends no value), forged target headers, credentials in
  the proxy log. Caddy stays the recommended proxy; with nginx and Traefik every request goes through `/auth/forward`.
- nginx and Traefik pass `/.tinysesam/*` to TinySesam like the Caddy templates: the sign-out at the application
  (T-22) and the top bar JSON (T-76) work there too.

### Security — `nginx-path.conf` let a client's own `Remote-Id` through to PHP

- The template for one host with protected paths (static files + PHP-FPM) set `Remote-Id` neither behind the gate nor
  emptied it in the open part. FastCGI hands every request header to PHP as `HTTP_*`, so a `Remote-Id: 1` sent by the
  browser arrived as `$_SERVER['HTTP_REMOTE_ID']` — an application that keys users by `Remote-Id`, as the docs
  recommend, took the browser's value. **Using `deploy/forward-auth/nginx-path.conf`: take over the `$ts_id` lines and
  `fastcgi_param HTTP_REMOTE_ID` in both PHP locations** (and `HTTP_REMOTE_AUTH`, below). The other templates were not
  affected. `tests/test_remote_auth.py` now checks every template against `FORWARD_HEADERS_DEFAULT` — set behind the
  gate, emptied in the open part.

### Added — top bar: visibility per link, and the bar as JSON (T-76)

- `topbar_links` entries take an optional third element: `("Admin", "/admin", {"admin": True})` for accounts with the
  admin flag, `("Team", "/team", {"role": "teamadmin"})` for accounts with the role. Role links follow `has_role`, so
  with `admin_implies_roles` (default) an administrator sees them too. Pairs stay visible to everyone. Bar, phone menu
  and `auth.topbar(request)` filter alike; sign-in and error pages carry no link at all.
- `config_check` warns when a visibility role is not in `available_roles`; any other third element is a
  `ConfigError`.
- `GET /auth/topbar.json` returns what the bar shows the account of the request — links, display name, whether
  *Account* and *Admin panel* appear and where they lead — for applications that draw their own bar. `no-store`,
  `Vary: Cookie`, no CORS. Behind the gate the same answer comes from the application's own host,
  `GET /.tinysesam/topbar.json` (the templates strip TinySesam's cookies before the application, but pass
  `/.tinysesam/*` on with them).
- The gateway's `TINYSESAM_TOPBAR_LINKS` takes the visibility too: `["Admin", "/admin", {"admin": true}]`.

### Added — `Remote-Auth`: how the request signed in (T-75)

- `/auth/forward` answers `Remote-Auth: session | oauth | apikey | app-password`. An application can now tell why
  `Remote-Groups` differ between a browser session and a token: an OAuth token, an API key and an app password never
  carry `admin`.
- The gate token carries `ts_auth = "session"` as a signed claim (it is issued only for sessions), and
  `deploy/forward-auth/Caddyfile.gate` maps it like the other claims — the fast path says the same as the way back.
- `forward_headers` has the new slot `auth`: rename it (`{"auth": "X-Auth-Kind"}`) or leave it out like any other.
  A mapping of your own sends it only when you add `auth`.
- **Upgrading with templates of your own:** strip a client's `Remote-Auth` and set TinySesam's, as for the other
  `Remote-*` headers (Caddy `request_header -Remote-Auth` plus the `@ts_auth` line on the way back and `ts_auth` in
  `meta_claims`; nginx `auth_request_set` + `proxy_set_header`; Traefik `authResponseHeaders`). Without it an
  application that reads `Remote-Auth` sees whatever the browser sends. A gate token issued before the upgrade has no
  claim: the fast path sends an empty value until it expires.

### Fixed — tests: TOTP codes no longer flip at a step boundary (B-15)

- About forty places in the suites computed the previous TOTP code as `at(time.time() - 30)`; a 30-second boundary
  between computing and checking made it two steps old and refused (a next-step code expected to be refused passed).
  `tests/_totp_clock.py` derives every code from one moment with at least five seconds left in its step, and
  `tests/test_totp_clock.py` replays the race with a fake clock and keeps every suite on the helper. No product change.

## [0.26.2] — 2026-11-21

Who needs this release: everyone running the forward-auth gate template with `jwk_url` (recommended by the 0.26.0
upgrade notes — go back to `sign_key`), every ready-made gateway (expired flows piled up, uvicorn rewrote client
addresses), and every installation behind a proxy that followed the old "without `--proxy-headers`" advice.

### Security — the gate template takes a fixed key again: `jwk_url` can hang every request

- With caddy-jwt 1.4.0, `jwk_url` hangs when its first fetch fails — TinySesam not up yet when the first gate token
  arrives (a shared start), or a 404: the plugin registers the URL with `Cache.Register(context.Background(), …)` under
  its write lock, jwx/httprc waits for the first successful fetch without a deadline and retries only after its
  interval. Every later request with a gate token hung (measured in a rollout: 4 × 40 s, no second fetch, no fallback).
- `deploy/forward-auth/Caddyfile.gate` takes `sign_key {$TS_GATE_PUBKEY}` again (the value of `tinysesam gate-key`), and
  Caddy refuses to start without it. **This corrects the 0.26.0 upgrade notes, which recommended switching to
  `jwk_url`: stay on, or go back to, `sign_key`.** After `tinysesam keys rotate --purpose gate` the proxy needs the new
  value; until then tokens of the new key take the way back (slower, nobody is signed out).
- `tests/test_gate_caddy.py` starts Caddy while TinySesam refuses connections: a request with a gate token passes at
  once, and once TinySesam listens the way back works; with `jwk_url` back in the template the request hangs.

### Fixed — expired flows pile up; roles without a list

- A gateway held 159 285 rows in `flow`: every OIDC start writes `state`/`nonce` there (also for a scanner that follows
  the redirect and never returns), and only `auth.gc()` removed expired rows — called by a timer the image does not
  have. Writing a flow now also clears expired ones (at most every `Store.FLOW_GC_SEC`, 300 s), and the gateway runs
  `auth.gc()` at start and every hour (`gateway.GC_INTERVAL_SEC`): expired sessions, flows, one-time tokens, old
  sign-in attempts. A library installation keeps its timer (`deploy/systemd/tinysesam-gc.*`).
- Roles in use but `available_roles` empty: the admin panel then offers a free-text field instead of checkboxes, and a
  typo creates a role nothing checks. `config_check` warns when the group maps assign roles, and the start warns when
  accounts carry roles.

### Changed — backlog proposals T-74 to T-77

- Delegated admins (T-74), the sign-in kind in forward auth (`Remote-Auth`, T-75), visibility per top bar link (T-76),
  extra tabs in the admin panel (T-77) — proposals, the maintainer sets the priority.

### Added — gateway: services, top bar links, a pairing code from the command line

- `TINYSESAM_OAUTH_SERVICE_CLIENTS=1` switches on services with `client_credentials` and `private_key_jwt` (T-60) in
  the ready-made gateway, `TINYSESAM_TOPBAR_LINKS` (JSON list of `[title, target]` pairs) fills the top bar of its pages
  (T-64); the quickstart passes both on (`TS_OAUTH_SERVICE_CLIENTS`, `TS_TOPBAR_LINKS`). A broken value ends the start.
- `python -m tinysesam.gateway pair <account> [--create-service] [--resource URL] [--name] [--roles]` prints a one-time
  pairing code: the gateway has neither account page nor admin panel, so a service could not be paired at all. It runs
  with the service's environment (`docker exec … python -m tinysesam.gateway pair …`) through the same building block
  as the panel (`create_service_pairing`: resources, role scope, audit).

### Fixed — uvicorn proxy headers, ports are not hosts, invitation mail, directory accounts

- **uvicorn applies proxy headers by default.** The docs said "start uvicorn without `--proxy-headers`", but uvicorn's
  default is `proxy_headers=True` (trusting `forwarded_allow_ips`): it rewrote the client address before TinySesam
  could judge `X-Forwarded-For` against `trusted_proxies`. The right switch is `--no-proxy-headers`
  (`proxy_headers=False`) — README, configuration reference and skill corrected; `python -m tinysesam.gateway` starts
  uvicorn that way itself. When an address arrives already rewritten (the peer stands in its own `X-Forwarded-For`),
  the security log says so and names the switch.
- **Ports are not hosts.** The warning "Forward auth without cookie_domain … each of these hosts demands its own
  sign-in" compared `trusted_redirect_hosts` raw with the host of `base_url`, so `auth.example.com:8443` counted as a
  foreign host — cookies do not separate by port (RFC 6265, 8.5). It now compares host names (IPv6 brackets included)
  and names only real foreign hosts. The runtime does the same: a `next=` to a protected host written with a port in
  `trusted_redirect_hosts` was silently dropped, and `config_check` compares `oidc_clients` hosts by name.
- The invitation mail names how long its link is valid (`invite_ttl_min`, 24 hours by default — "valid for 24 hours",
  "gilt 24 Stunden").
- An account whose password lives in the directory (LDAP, no local password) no longer sees "change password": the
  account page says where the password is managed, and `POST /auth/password` / `change_password` answer `directory`
  (409) before anything is counted. Before, every try was a "wrong password" that locked the form after five.
- A configuration warning said `oidc_allowed_groups leer` (German) instead of `empty`; the English-code guard now
  catches the word.

### Changed — docs: an own origin for the OAuth server, backlog T-73

- OAuth for MCP clients: TinySesam needs an origin of its own (host or port) next to the application — issuer and
  metadata (RFC 8414/9207), its own CSP, and routes that forward auth must not guard; cookies still do not separate by
  port.
- Backlog T-73 (proposal, no decision yet): tenants by hostname, each with its own sign-in choice.

## [0.26.1] — 2026-11-21

### Changed

Patch release cut by the release automation after Dependabot merges:

- chore(deps): bump the all group in /deploy/gateway with 2 updates (#284)

### Security — the gate template no longer logs credentials from `Authorization`

- caddy-jwt (v1.4.0, the plugin of `tinysesam-caddy-gate`) takes the `Authorization` header as a token candidate
  whatever `from_cookies` says, and logs a candidate that is no JWT at level error with a third of its beginning and
  end (`token_string`). With `deploy/forward-auth/Caddyfile.gate` half of an API key (`tsk_…`), OAuth token or app
  password of every API and MCP call stood in Caddy's log — against A-3 (credentials end at the proxy).
- The template now sends a request that carries `Authorization`, or no gate cookie at all, straight to the way back
  (`error … 401` → `handle_errors 401` → `/auth/forward`, unchanged); jwtauth only ever sees the gate cookie. A
  renamed `gate_cookie_name` must be renamed in the matcher too. Operators with a copy of the template: add the four
  lines in front of `jwtauth` (see the template). `tests/test_gate_caddy.py` measures it through a real Caddy: Bearer
  and Basic take the way back, and the log holds no piece of either.

### Security — session handles keyed with the pepper (T-71)

- A session row stored the plain sha256 of the cookie: whoever could write the database file inserted the sha256 of a
  token of their own choosing and held a session of any account, without any key. The handle is now an HMAC with the
  pepper keyring (`oauth-pepper`, ADR-12), which is never readable from the file alone; the same digest covers the
  app-host links and the area unlocks.
- **Nobody is signed out:** the first start rewrites the stored handles once (the HMAC runs over the old sha256) and
  logs how many. Going back to 0.26.0 signs everyone in again once (docs/OPERATIONS.md, "Session handles with the
  pepper: rollback").
- After `tinysesam keys rotate --purpose oauth-pepper` running sessions stay valid; `keys retire` now also refuses while
  a session from before the rotation runs (`--force`: those people sign in again).
- API keys and sign-in links still store a plain sha256 — next step T-72.

### Security — the sign-in throttle counts IPv6 per /64

- `rate_limit_max` counted per address: one subscriber with an IPv6 /64 had 2^64 buckets and walked past every limit.
  An IPv6 address now counts as its /64, and a /48 shares five times the limit (`security.RATE_NET48_FACTOR`), as the
  open OAuth registration does since 0.26.0. IPv4 stays per address. The OAuth token/revocation limit, the pairing
  limit and the QR polling limit count per /64 as well.
### Changed — SBOM attestations through `actions/attest`

- `actions/attest-sbom` is deprecated in favour of `actions/attest` (same inputs; attest-sbom 4.1.0 was itself a
  wrapper around `actions/attest` 4.1.0). Release and the isolated builder (`build-provenance.yml`) now call
  `actions/attest` 4.2.2, pinned by commit. Nothing changes for verifying: `gh attestation verify … --predicate-type
  https://spdx.dev/Document` as before.
- The dress rehearsal on every pull request now also **verifies** what it attested — provenance and SBOM of its probe
  file with the signer workflow pinned — so an update of the attest actions is checked against `gh attestation verify`
  before a tag depends on it. `tests/test_repo.py` keeps the builder's attest actions equal to the rehearsal's and
  refuses `attest-sbom`.

### Fixed — release helper, Dependabot, manual OAuth end-to-end tool

- `scripts/_release.py` now also moves the sdist name in the verification commands (`tinysesam-X.Y.Z.tar.gz`: the dot
  after the version stopped the pin match) and turns "from the release after X" / "ab dem Release nach X" into
  "since <new>" / "seit <new>"; both were done by hand for 0.26.0. A plain "since X" stays history.
- Dependabot ignores the own images in the compose files of `deploy/quickstart` and `deploy/forward-auth`: they move
  with the release. The quickstart job failed on `tinysesam-caddy-gate`, which the registry did not have before its
  first release, and after a release it would race the release pull request.
- `tools/oauth-e2e/e2e.py` finds Chrome through the shared `find_chrome()` (`CHROME` first) and reads it before the
  start, like the browser suites (B-13); `tests/test_chrome_choice.py` refuses a Chrome started by a fixed name.
### Fixed — browser tests: Chrome start on a cold CI runner (B-13)

- Cause of the rare "Chrome wrote no DevTools port (after 30s)": the browser suites looked up the runner image's
  preinstalled `google-chrome` before the Chrome that `setup-chrome` had just unpacked, and on a fresh runner its
  ~400 MB were still cold on the image disk. Chrome faulted them in page by page (main process in state `D`,
  `wchan=folio_wait_bit_common`, seen in #273). The D-Bus "Could not parse server address" lines are written in every
  start without a session bus and are not the cause.
- CI passes `CHROME` (setup-chrome's `chrome-path`) to the browser suites. `find_chrome()` in `tests/voraussetzung.py`
  honours it first and stops on a wrong path; `test_browser.py`, `test_csp_form_action.py` and `e2e_stage.py` share it.
- `prewarm_chrome()` reads Chrome's binary, its siblings and linked libraries once before the timed start and prints
  the time; the 30 s limit is unchanged. New `tests/test_chrome_choice.py`: `CHROME` goes first, and the read covers the
  executed binary; each guard turns red when mutated.

## [0.26.0] — 2026-11-21

**Everyone should take this release; read "upgrading from 0.25.x" first — it changes defaults and migrates the
database (schema 18 and 19).** It closes a forward-auth issue present since 0.10.0: a client-sent `X-Original-URL`
could pick the protected host, so access granted for one application could open another behind the same gateway.

### Changed — upgrading from 0.25.x: read this first

This release carries a large security sprint (two hardening rounds, key management, OAuth for MCP clients and
services, an attack round against the new surface). Most of it needs nothing from you; the points below change the
behaviour of existing installations. Details and ways back are in the sections further down.

**Do before or right after the update**

- **Back up the database first.** Schema 18 and 19 migrate on the first start, and every stored secret is rewritten
  as `v2:`. An older version cannot read `v2:` — the way back is `tinysesam keys reencrypt --to v1` with this version
  (docs/OPERATIONS.md, "Keys and the vault format: rollback").
- **The vault key must be right.** A wrong or incomplete key now stops the start even on an instance without TOTP or
  OIDC; a database with old secrets that cannot be rewritten (read-only) stops with a pointer to
  `tinysesam keys reencrypt`.
- **Gate with `sign_key` in Caddy:** the first start creates a random gate key. Give the proxy the new public key
  (`tinysesam gate-key --db …`) or switch to `jwk_url` (`/auth/gate/jwks.json`); until then every request takes the
  slower fallback through `/auth/forward`, nobody is signed out. Afterwards `tinysesam keys retire --purpose gate`.
- **Proxy templates:** copy the new lines into your own proxy configuration — they strip `Authorization`/`X-Api-Key`
  before the application and `X-Original-URL` before the auth request. Nothing breaks if you wait: the library closes
  the forward-auth target issue on its own; the template lines are the second layer.

**New defaults (each has a way back)**

- `admin_require_mfa=True`: the admin panel wants a fresh confirmation (15 min); routes that create access for an
  account (API key, sign-in link, password reset, invitation, new admin, admin rights) and `/auth/claim-admin` always
  do, and `/auth/claim-admin` no longer takes an API key.
- `admin_password_must_change=True`, `notify_new_access=True`, `qr_login_require_second_factor=True`.
- TOTP accepts the current and the previous step only (`totp_window="previous"`; old: `"previous_and_next"`). A
  step-up on a full session takes a TOTP code, not a recovery code.
- Mail sign-in links live 10 minutes (`magiclink_ttl_min`), invitations 24 h (`invite_ttl_min`, until now 15 min),
  issued sign-in links at most 24 h (`signin_link_max_ttl_min`).
- Behind an OIDC provider a silent round no longer makes a session fresh (`oidc_reauth_check`); a sign-in link or QR
  approval never counts as a step-up.
- Passkey registration requires user verification under `required`.
- Light and dark follow the system instead of always dark; a new top bar and favicon.
- `/healthz` no longer names the version (`TINYSESAM_HEALTH_VERSION=1`).

**Revocation is wider:** "end all sessions", password resets and `tinysesam passwd` also disconnect OAuth programs
(MCP clients), and `passwd` revokes API keys, app passwords and services (`--keep-sessions` keeps everything).

**Verifying the wheel:** provenance is now signed by `build-provenance.yml`; pin it with `--signer-workflow`.

### Security — sign-in hardening H4 (T-49, T-50, T-51, T-56, T-57, T-63)

- **OIDC: re-authentication is measured by the provider's `auth_time` (T-49, ASVS 6.8.4).** A round through the
  provider's running session is silent, yet until now it counted as a fresh confirmation: on a full session as a
  step-up, for a new session as "signed in now". New switch `oidc_reauth_check` (default on): the confirmation page
  offers **"Confirm with <provider>"** to an account linked to the provider, which asks for an active sign-in
  (`prompt=login`, `max_age=0`) and confirms only with an `auth_time` from after the request — otherwise the page
  says so (audit `oidc_reauth_stale`). Any other round on a full session (the approval for another application)
  no longer refreshes the confirmation (`stepup_not_counted reason=no_fresh_auth_time`), and a new session counts
  as confirmed from the provider's `auth_time` (`Store.backdate_confirmation`). A purely federated account whose
  sign-in is too old for new access is now sent to the confirmation page (`X-TinySesam-Reauth`) instead of being
  told to sign out; `login_fresh` measures its last sign-in on the session (`mfa_at`). Without `auth_time` a new
  session counts from TinySesam's own sign-in, as before (documented fallback in `SECURITY.md`).
- **TOTP: at most one step back, none ahead (T-57, RFC 6238 §5.2).** New `totp_window`, default `"previous"`:
  the current and the previous 30-second step. Up to now the next step counted as well (90 seconds in all);
  `"previous_and_next"` keeps that, `"current"` accepts only the running step (ASVS 6.5.5's 30 seconds). Every code
  still counts once. `tinysesam.totp.matching_step` takes the steps ahead as `ahead`.
- **Passkeys: user verification at registration, random user handle (T-56, WebAuthn L3 §7.1, §14.6.1).** With
  `passkey_user_verification="required"` (default) the registration now demands the UV flag like the sign-in did —
  a passkey that could never sign in is no longer stored. A refused registration answer is a `400`
  (`api.passkey_reg_failed`, audit `passkey_create_failed` with the exception type) instead of a `500`. New
  passkeys carry a 64-byte user handle (HMAC-SHA-512 over the account ID with a random instance salt, setting
  `webauthn_handle_salt`) instead of the sequential account ID, which told how many accounts an instance has;
  passkeys registered before keep working — TinySesam finds a passkey by its credential ID, never by the handle.
- **Link lifetimes (T-51, ASVS 6.5.5, NIST SP 800-63B-4 §4.2.2).** `magiclink_ttl_min` defaults to **10**
  minutes (was 15) — the mailed sign-in link, the reset link and invitations without an own validity. New
  `signin_link_max_ttl_min` bounds a sign-in link issued by an admin or app code, default **24 h** (was a fixed
  week; up to 10080 on purpose). A longer `ttl_min` gets a `400`/`ValueError` naming the bound
  (`api.signin_link_ttl`); `config_check` rejects a bound below `magiclink_ttl_min`.
- **Sign-in after failed attempts reaches the holder (T-63, ASVS 6.3.5).** A complete sign-in that ends a streak
  of at least three consecutive failed attempts (all names of the account, all methods) raises the event
  `signed_in_after_failures` (`failures`, `ip`), writes the audit event `login_after_failures` (account page,
  "Recent activity") and mails the holder under `notify_login_failures`. The count is read before the sign-in
  clears the streak.
- **Session lifetimes justified against NIST SP 800-63B-4 (T-50, ASVS 7.1.1/7.1.2).** `docs/OPERATIONS.md` has a
  new section: the defaults meet AAL1; for AAL2 they deviate in three places, with the reasons and the settings
  that meet AAL2 to the letter; parallel sessions are unlimited on purpose and visible to holder and operator.

**Upgrade notes.** (1) TOTP codes from the *next* step are refused — an authenticator whose clock runs fast, or a
test that signs in with `pyotp.TOTP(s).at(time.time() + 30)`, needs `totp_window="previous_and_next"`. (2) Mailed
links expire after 10 minutes — set `magiclink_ttl_min=15` to keep the old value. (3) An issued sign-in link longer
than 24 h is refused — set `signin_link_max_ttl_min=10080` to keep a week. (4) Behind an OIDC provider, a silent
provider round no longer makes a session fresh: people confirm with their own factor or with "Confirm with
<provider>". A provider that ignores `prompt=login` or sends no `auth_time` cannot confirm that way —
`oidc_reauth_check=False` restores the old behaviour. (5) An authenticator that does not verify the user can no
longer register under `passkey_user_verification="required"` (it could not sign in before either).

### Security — follow-ups to attack round B and H4 (before 0.26.0)

- **Invitations live 24 hours again by default: new `invite_ttl_min`.** An invitation without an own `ttl_min`
  took `magiclink_ttl_min`, and with that lowered to 10 minutes (T-51) most invitations would have expired before
  the invitee opened the mail — nobody asked for an invitation, unlike a sign-in or reset link. `invite_ttl_min`
  (default `1440`, range 1–10080) is bounded by `signin_link_max_ttl_min` like an issued sign-in link: `config_check`
  refuses a larger value with `allow_signup`, and `create_invite` (panel and API: `ttl_min` stays the override)
  refuses a `ttl_min` outside 1…`signin_link_max_ttl_min` or not an integer with `ValueError` — in the panel a `400`
  instead of a `500` or a silently accepted week. **The reset link stays at 10 minutes** on purpose: the person
  asked for it a moment ago, it replaces the password (whoever holds it owns the account), and the OWASP Forgot
  Password Cheat Sheet asks for a short-lived token — ASVS 5.0 6.5.5 names 10 minutes.
- **A recovery code is no step-up (`login_totp`).** On a full session `POST /auth/totp` (and `login_totp`) took a
  one-time recovery code and made the session fresh, while the confirmation page (`confirm_totp`) never did: a code
  from the drawer next to a stolen, stale session cookie opened `_require_fresh`. Now both agree — on a full session
  only a TOTP code confirms; a recovery code is refused like a wrong code (`401`, counted) and is not used up. On the
  half session after the first factor it stays the way in when the authenticator is gone. Only if
  `stepup_options()` named recovery codes would they count (it does not today).
- **Admin panel: new accounts with a password or admin rights, and making an account admin, want a fresh
  confirmation even with `admin_require_mfa=False`.** `POST <admin>/api/users` with `password` or `is_admin`, and
  `POST <admin>/api/users/{id}/roles` that turns `is_admin` on, call `_require_fresh` (B-12), like the password
  reset and the invitation already did: from a stale admin session an account of the attacker's own kept the panel
  after the session ended. An account without a password (SSO, passkey, service), a change of roles only and taking
  the flag away stay as they were. The freshness guard in `tests/test_h2_hardening.py` lists both routes.
- **`/auth/claim-admin` only from a fresh interactive session.** The route took the account from `current_user()`,
  which falls back to an API key: a machine key — a service account's, too — plus the one-time token made that
  account admin and owner. A service account cannot sign in and its keys never carry the flag (R6-5), so the instance
  had an admin nobody could be and the first-admin path was closed for good. Now an API key gets `403`
  (`api.needs_session`), a stale session goes through the confirmation page and back (path and query), and an
  account with nothing to confirm with must have signed in within `stepup_max_age_sec` (`403 api.stepup_relogin`).
  Right after the sign-in the route asks for nothing more. Listed in the freshness guard as well.
- **SAML still counts a silent provider round as fresh** (no `ForceAuthn`, `AuthnInstant` not read) — the same gap
  T-49 closed for OIDC. Not small enough for this change; backlog **T-70** with the proposal (`saml_reauth_check`,
  analogous to `oidc_reauth_check`). `SECURITY.md` says so.

**Upgrade notes (follow-ups).** (1) Invitations without an own `ttl_min` live 24 h (`invite_ttl_min`; up to 0.25.x
`magiclink_ttl_min`, i.e. 15 minutes) — set `invite_ttl_min=15` to keep the old value; with `allow_signup` a
`signin_link_max_ttl_min` below `invite_ttl_min` is a configuration error. (2) `create_invite(…, ttl_min=…)` and
`POST <admin>/api/invite` refuse a `ttl_min` above `signin_link_max_ttl_min` (default 24 h; up to 0.25.x unbounded)
or one that is not an integer (`"60"` included) — raise `signin_link_max_ttl_min` (up to 10080) for longer
invitations. (3) A step-up through `/auth/totp` or `login_totp` on a full session no longer accepts a recovery code
— own pages or tests that confirmed that way use a TOTP code. (4) With `admin_require_mfa=False`, creating an account
with a password or admin rights and granting admin rights in the panel ask for a fresh confirmation (`403` with
`X-TinySesam-Reauth`; the panel leads to the confirmation page). (5) `/auth/claim-admin` no longer accepts an API
key, and an old session confirms first.
### Fixed — admin panel: a late key list no longer overwrites a sign-in link shown once

- After **Create key** the panel refreshed the account's key list without waiting for it. When that reply came back
  after a sign-in link issued in the meantime (a loaded server), the list replaced the link card, and the link —
  shown only once — was gone. Every view of an account's detail row (keys, passkeys, sign-in link) now claims the
  row before it asks the server and writes only while its claim is the newest. The browser test holds the
  refresh back until the link is on screen and checks that the link stays.
- Browser test: `answer()` treats a page that navigated away as a closed dialog (a 403 that leads to the reauth
  page used to make it run out under load, 4 of 40 runs), and a wait that runs out names the error its condition
  threw.

### Added — orderly shutdown, response hardening for L3, isolated builder with SBOM (T-67, T-52, T-55)

- **`TinySesam.close()` and `auth.lifespan` (T-67, from B-13).** The background outboxes (mails, notices, the OIDC
  re-check) write to the store's one `sqlite3` connection from worker threads; closing it under a running job crashed
  the process with a segmentation fault (`auth.store.db.close()`, measured in `tests/test_close.py`). `close(timeout=10)`
  refuses new background jobs (logged, never raised — a request in flight still gets its answer), waits for the queued
  ones within the deadline, then closes the database under the store lock (`Store.close()`). Idempotent; `False`
  when a job was still running at the deadline — the database then stays open. `FastAPI(lifespan=auth.lifespan)`
  calls it at shutdown (in a worker thread, so the event loop keeps serving the background tasks it waits for);
  `with TinySesam(cfg) as auth:` in scripts. The gateway uses the lifespan. The suites call `close()` instead of
  closing the connection by hand; the drain in `tests/_starter.py` stays as a safety net.
- **`Cross-Origin-Opener-Policy: same-origin` (T-52, ASVS 3.4.8)** on every HTML response while `csp='strict'`, like
  `X-Frame-Options`: another origin that opened the sign-in in a window, or was opened by it, gets no handle on it.
  No built-in flow uses a popup (OIDC, SAML and the gate redirect in the same tab; WebAuthn does not need the opener).
  An own policy or `csp='off'` leaves it to the proxy or the app.
- **CSP reports to TinySesam itself: `csp_report` (T-52, ASVS 3.4.7), off by default.** With `csp='strict'` the policy
  gains `report-uri`/`report-to` for `<prefix>/auth/csp-report`, pages carry `Reporting-Endpoints`, and the endpoint
  writes one `CSP violation directive=… page=… blocked=… disposition=… ip=…` line per report to the
  `tinysesam.security` log — the page path without its query (sign-in and reset links carry tokens there), only the
  origin or keyword of the blocked resource, every field filtered so a report cannot forge a line. At most 10 reports
  a minute per IP (429), 60 log lines a minute in total, 8 KiB per body (413), JSON report types only (415). Nothing
  goes to a third party; the policy is not loosened. With an own policy the switch does nothing.
- **`Clear-Site-Data: "cache"` on every sign-out (T-52, ASVS 14.3.1)**, from `auth.logout()` and so from every route
  that uses it: the browser drops cached pages of the origin that a shared computer could show again. Deliberately
  not `"storage"` (it would wipe the app's own data and the light/dark choice; TinySesam keeps nothing there) and not
  `"cookies"` (it would sign out every app under the registrable domain).
- **Isolated builder for wheel and sdist: SLSA Build L3 and an SBOM (T-55).** The reusable workflow
  `.github/workflows/build-provenance.yml` rebuilds the commit independently, checks its bytes against the checksums of
  the shipped build (the build is bit-reproducible, B4-8), generates an SPDX SBOM with Syft (the same tool and format
  as for the images) and — only for a tag — attests provenance and SBOM in a job that runs no code of the repo. The
  certificate names that workflow as the signer: verify with `gh attestation verify <file> --owner Ollornog
  --signer-workflow Ollornog/TinySesam/.github/workflows/build-provenance.yml`. The SBOM is also attached to the
  GitHub release (`tinysesam-sbom.spdx.json`). On every pull request it runs as part of the dry run, without attesting.

### Changed

- **Gateway: `/healthz` no longer names the version (T-52, ASVS 13.4.6).** Answer `{"status": "ok"}` /
  `{"status": "degraded"}`; `TINYSESAM_HEALTH_VERSION=1` brings the version back for monitoring that reads it. The
  image probe reads the version from the package inside the image instead.
- **Release: wheel and sdist are attested by `build-provenance.yml`, no longer by `release.yml`.** A verification
  that pinned the old signer (`--signer-workflow …/release.yml`) has to name the new one from the next release on;
  the image attestations are unchanged.

### Security — attack round B (2026-11-21): forward-auth target, TOTP setup, step-up, redirects

- **Forward auth: a client-supplied `X-Original-URL` no longer chooses the application (high).** `/auth/forward`
  preferred an absolute `X-Original-URL` to `X-Forwarded-Host`. Caddy and Traefik pass that header from the browser
  through unchanged, so a credential limited to one application worked at another: an app password bound to
  `dav.example.com` opened `web.example.com` (measured with Caddy 2.11.7 and the quickstart template), and the same
  lever moved the OAuth audience (T-36), the approval per application (T-14), "signed out of this application
  only" (T-22) and the gate token's audience. Now `X-Forwarded-Host`/`-Proto`/`-Uri` win; `X-Original-URL` counts
  only where no `X-Forwarded-Host` is present (an nginx configuration that sets nothing else). Where both are present
  and name different targets (host with port, scheme, path), the request is refused: `401`, `X-TinySesam-Reason:
  forwarded-conflict`, the sign-in address for the `X-Forwarded-*` target, a security-log line and the audit event
  `forward_denied reason=forwarded_conflict`. `trusted_proxies` cannot tell the two apart — the peer of
  `/auth/forward` is always the proxy — so the rule does not depend on it.
- **Proxy templates name the target themselves.** All Caddy templates (`deploy/forward-auth/Caddyfile`,
  `Caddyfile.gate`, `deploy/quickstart`, `deploy/home-network`, the README recipe) remove `X-Original-URL` and
  `X-Original-URI` before the sub-request (Caddy sets `X-Forwarded-For/-Proto/-Host` itself, the templates set
  `-Method`/`-Uri`). Traefik: `trustForwardHeader: false` and an `authRequestHeaders` list (`Accept`,
  `Authorization`, `Cookie`, `Sec-Fetch-*`, `User-Agent`, `X-Api-Key`). The nginx templates already set all four
  headers from the same request. Measured through a real Caddy in `tests/test_gate_caddy.py`; a static check over
  every template in `tests/test_forward_original_url.py`.
- **Mandatory TOTP setup in a chain only for a step the account cannot cover (medium).** With alternatives,
  `login_chain=["password", "totp|pin"]`, the half session after the password could set up a TOTP although the
  account had a PIN for that step; the confirmation code completed the chain without the PIN, and whoever knew only
  the password (or held only the mailbox) kept an own second factor with recovery codes. `totp_enrollment_user` now
  allows the setup only when a step of the chain stays uncovered by the factors the account has and TOTP is an
  option for it — the rule of the setup pass (`_setup_missing`). A setup window opened by the operator
  (`grant_mfa_enrollment`) still lifts it. Refusals are audited as `mfa_enrollment_denied`.
- **A sign-in link is no step-up (medium).** Redeemed in a browser with a full but stale session (a stolen cookie),
  a mailed or admin-issued sign-in link, or a cross-device (QR) approval, made the session fresh, and `_require_fresh`
  then let a new passkey, API key, app password or service pairing through. On a full session only a factor that the
  step-up accepts refreshes it: what `stepup_options()` offers the account (so `stepup_methods` now binds the sign-in
  pages too — a password typed into the sign-in form no longer gets round `stepup_methods=["totp"]`, nor a TOTP code
  round `["pin"]`), plus passkey, OIDC and SAML, which sign the account in on their own. Anything else leaves the
  session full but not fresh (audit event `stepup_not_counted`).
- **`safe_next` reads a target like a browser (low).** A backslash or an ASCII control character anywhere (tab, CR,
  LF included) and a user part in an absolute target (`https://x@app.example.com/`) now fall back to the default:
  `/\t/evil.example` (a browser drops the tab → `//evil.example`) and `https://evil.example\@app.example.com/`
  (`urlsplit` sees `app.example.com`, a browser `evil.example`) passed and reached pages that follow the target from
  a JSON answer with `location.href` (passkey sign-in, TOTP setup, setup pass, onboarding).
- **Admin routes that create access want a fresh confirmation even with `admin_require_mfa=False`:** password reset,
  API key for an account, sign-in link and invitation call `_require_fresh` themselves, like the service pairing
  already did (B-12). With the default `admin_require_mfa=True` nothing changes.

### Changed — attack round B (behaviour of existing installations)

- **Proxy configuration: update your copy of the template, but nothing breaks if you do not.** The library fix closes
  F1 on its own. A proxy that sets only `X-Forwarded-*` (Caddy, Traefik) or only `X-Original-URL` (old nginx
  configurations) keeps working; the templates' new lines are a second layer. A request that carries both headers
  with different targets gets the sign-in page instead of the application — only a client that forges one of them,
  or a proxy chain that rewrites the host between the two (then let the inner proxy set both).
- **Traefik with the new template:** only the listed headers reach `/auth/forward`. A renamed API-key header or an
  own header your setup relies on there must be added to `authRequestHeaders`.
- **Step-up on full sessions:** with `stepup_methods` set, the sign-in pages no longer refresh a session with a
  factor outside that list; the reauth page (`/auth/reauth`, `confirm_*`) behaves as before. A sign-in link or QR
  approval in a browser that is already signed in leaves the session as it is (no new cookie).
- **`admin_require_mfa=False`:** password reset, API key, sign-in link and invitation in the panel answer `403`
  (step-up) to a session whose last confirmation is older than `stepup_max_age_sec`.
- **`safe_next`:** targets with a backslash, a control character or a user part go to `login_redirect` instead.
- **Apps behind forward auth:** `Remote-Groups: admin` is sent for any valid session, however old —
  `admin_require_mfa` covers the admin panel, not the applications. Sensitive admin actions of an application should
  not rest on that header alone (README, "Several apps, one TinySesam").

### Security — attack round A against OAuth, services, app passwords and keys (2026-11-21, T-69)

- **A-1 (medium) — the panic button disconnects OAuth devices too.** "End all sessions", the password reset (self-service
  and by an administrator) left a person's connected programs (OAuth grants: refresh tokens for up to 180 days, access
  tokens) alive; only a block ended them. `_keys_revoked` is now the one revocation point for every standing
  credential — API keys, app passwords, services and OAuth grants — and every path that revokes calls it. Each grant
  writes `oauth_revoked` to the audit log and `oauth_device_revoked` with the path's reason (`password_reset`,
  `admin_password_reset`, `sessions_revoked`, `account_disabled`) to `on_security_event`. The offline reset
  `tinysesam passwd` now revokes the same (it ended only the sessions); `--keep-sessions` keeps all of it, the audit
  line names the counts.
- **A-2 (medium) — only the current service key may rotate.** `POST /auth/oauth/service/keys` accepted an assertion of
  any key still in its one-hour overlap: with a copied old key a stranger rotated in a key of their own, and the
  service's rightful new key ran out instead. The overlap now counts at the token endpoint only; a rotation with an
  overlap key is refused (401, audit `oauth_service_key_rotate_refused`). Resending the already-current key stays a
  success with the replaced key's assertion, so a client that crashed after the server took its new key recovers
  (`tinysesam-client` needs no change). ADR-13 says so.
- **A-3 (medium) — the proxy templates drop `Authorization` and `X-Api-Key` before the application.** Every template
  in `deploy/` passed them on, contrary to SECURITY.md: an application's header log, debug page or error report got
  app passwords, OAuth access tokens and API keys (`tsk_…`, valid at every host and at TinySesam's API). Now Caddy
  (`forward-auth/Caddyfile`, `Caddyfile.gate`, `quickstart/Caddyfile`, `home-network/Caddyfile`: every application
  `reverse_proxy`, share path included), nginx (`nginx.conf`; `nginx-path.conf` for the protected PHP location —
  `HTTP_AUTHORIZATION`/`PHP_AUTH_*` stay empty) and Traefik (middleware `tinysesam-strip-credentials` after
  `tinysesam-auth`) remove both after forward auth has decided. An application that checks `Authorization` itself
  gets the lines removed deliberately (SECURITY.md, "Credentials at the application"); the quickstart's `webdav`
  profile does not need that. A test checks every proxy template under `deploy/`, new ones included; a real Caddy
  measures it (`tests/test_gate_caddy.py`).
- **A-4 (low) — open client registration per IPv6 /64, and a full cap gives way.** The limit counted per full address:
  one /64 filled the global cap of 1000 registrations without a grant, and nobody could connect a new MCP client for a
  day. Now 20 per hour per address (IPv6 as its /64) plus 100 per hour per IPv6 /48; at the cap the longest-unused
  registration older than ten minutes (an authorization request's lifetime) is removed instead of refusing, so a flow
  in progress never breaks. New helper `security.ip_bucket`.
- **A-5 (low) — the vault reads `v2:` only.** `Vault.decrypt` handed back any value without a prefix as plain text and
  read `v1:` without the binding to its row: whoever could write the database without the vault key planted a
  plain-text gate seed in `key_material` and had it published at `/auth/gate/jwks.json`. Now only the migration
  (`Store.reencrypt`: the start and `tinysesam keys reencrypt`) reads `v1:`/plain text; everything else raises
  `vault.LegacyValueError`. ADR-12 says honestly what the vault protects against (a reader of the database file, not a
  writer).
- **A-6 (low) — a code reused during its first exchange voids it.** A second exchange that landed between consuming
  the code and writing the grant found nothing to revoke, and the first exchange's grant lived on (RFC 9700 §4.2.4).
  The reuse now leaves a mark on the code that the grant's transaction reads: the first exchange then issues nothing
  (`invalid_grant`, audit `oauth_code_reuse … during_exchange=1`).

### Changed — upgrading with attack round A (behaviour of existing installations)

- **Proxy templates:** copy the new lines into your proxy configuration (Caddy two `header_up` lines per application
  `reverse_proxy`, nginx two `proxy_set_header`/`fastcgi_param` lines, Traefik the middleware in the router chain).
  Behind the gate nothing changes for an application that trusts `Remote-*`; one that reads `Authorization` itself
  must keep the header on purpose.
- **Start with old secrets:** a database whose `v1:`/plain-text secrets cannot be rewritten at startup (read-only)
  no longer starts — the message names `tinysesam keys reencrypt --db <file>`. A start that finds anything but
  ciphertext in `key_material` refuses (restore from a backup). Normal upgrades rewrite everything on the first start
  as before.
- **"End all sessions", password resets and `tinysesam passwd`** now also disconnect the account's OAuth programs (and
  `passwd` its API keys, app passwords and services): an MCP client signs in again afterwards.
- **Service key rotation** with a key in its overlap is refused; a client that rotates from its current key (the
  reference client always does) is not affected.
- **Open client registration** is counted per IPv6 /64 and /48; many clients behind one IPv6 prefix share 20/100
  registrations an hour.

### Added — OAuth for services: `client_credentials` + `private_key_jwt`, paired by a code (T-60, ADR-13)

- **A service without a person gets short-lived access tokens** from the OAuth server of T-36: `grant_type=
  client_credentials` with `private_key_jwt` (RFC 7523). The service holds its own key pair (Ed25519 or P-256);
  TinySesam stores only the public key. Forward auth takes the token like a person's: `Remote-*` with the service's
  account and roles, never the admin flag, checked on every request. New switch `oauth_service_clients` (off),
  fields `oauth_service_token_ttl_sec` (900), `oauth_service_key_days` (90), `oauth_pairing_minutes` (10); new extra
  `[services]` (`joserfc>=1.7.6`, the floor without a known advisory) — the core install does not change.
- **Pairing by a one-time code** from the admin panel (service accounts) or the account page section "Services" (a
  script acting as yourself; fresh confirmation), or `create_service_pairing`. Redeemed at `POST /auth/oauth/pair`
  with the public key and a proof of possession; single use, only a digest stored, 20 attempts per address and hour,
  every refusal in the audit log.
- **Assertion rules:** `aud` = the issuer as its only value (RFC 10070 — the token endpoint URL is refused), `exp` at
  most 5 min ahead, `jti` single use (replay store until `exp`), `typ` `client-authentication+jwt`/`JWT`/none,
  algorithms `Ed25519`, `ES256`, `EdDSA` bound to the stored key's type, never `none`/HMAC or a key from the header.
- **Key rotation without an outage** at `POST /auth/oauth/service/keys` (signed with the old key, proven with the
  new one); the old key stays valid for an hour at the token endpoint, never for a further rotation. Keys expire after
  `oauth_service_key_days`.
- **Revocation:** `revoke_service_client`, the account page and the panel (tab "Connected programs", with last token
  request, address and key expiry; `list_service_clients`). Locking the account, an admin password reset, a
  password reset and "end all sessions" revoke an account's services like its API keys. Events
  `oauth_service_paired` (also mailed with `notify_new_access`) and `oauth_service_revoked`.
- **Reference client `tinysesam-client`** (`tinysesam.client.ServiceClient`): `pair`, `token`, `request`, `rotate`,
  `info`; key file 0600 (`--key-file`, `TINYSESAM_CLIENT_KEY_FILE`, default `$XDG_CONFIG_HOME/tinysesam/client.json`), token
  cache, rotation by itself at half the key lifetime (the new key on disk before the server learns it), auth classes
  for `httpx` and `requests`. README recipe "A service calls a protected app".
- **Schema 21** (additive): `oauth_service_client`, `oauth_client_key`, `oauth_assertion`.
- Replaces the RFC 9421 per-request signatures of the T-32 draft (PR #242, never merged); its pairing code, client key
  pair and reference client were taken over. DPoP for service tokens is open (T-68).

### Changed — gateway image on a distroless base, without a shell (T-59)

- **The runtime stage of `ghcr.io/ollornog/tinysesam` is now `gcr.io/distroless/base-debian13`** (pinned by digest,
  Dependabot moves it) instead of `python:3.15-slim`. The interpreter (still Python 3.15) comes from the slim build
  stage, together with exactly the Debian libraries an import trace of the running gateway and of the operator commands
  loaded beyond the base (SQLite, mpdecimal, bzip2, xz, libgcc) — each with its dpkg record, so SBOM and scan still see
  every package. Measured on the same day with the same scanner: **114 → 41 packages** (Debian 88 → 15), **266 → 148 MB**,
  **Grype 236 → 67 findings** (high 81 → 15, medium 85 → 32, low 20 → 9, negligible 50 → 11), fixable high 1 → 0.
- **No shell, no package manager, no coreutils in the image.** Operator commands are unchanged
  (`docker exec <c> tinysesam backup|unlock|audit|keys …`, `docker compose run --entrypoint tinysesam …`); what used
  `sh` or `cat` inside the container needs `python` instead — `docs/OPERATIONS.md`, "The gateway image: no shell
  inside", has the table and a side-car for debugging. uid/gid 1000, `/data`, the `HEALTHCHECK`, the entrypoint and
  the security-log path stay as they were; existing volumes keep working.
- `ctypes`, `curses`, `readline`, `dbm` and `tkinter` are no longer in the image's Python (their libraries are not
  shipped; the gateway imports none of them). `uuid` uses its built-in fallback (libuuid would bring util-linux's
  findings).
- The build checks the result (`deploy/gateway/image_setup.py`): every native module loads, the default TLS context
  has CA certificates, no shell/package manager/pip on disk; `image-probe` checks that the running container cannot
  start `sh`. The extras are unchanged: the image already installs only `[gateway]`, and the trace imports 23 of its 25
  distributions — the other two (`joserfc` via authlib, `pycparser` via cffi) are declared requirements, removing
  them would break `pip check` and drop no finding.
- `.grype.yaml`: the zlib exception (CVE-2026-85091, python:3.15-slim) is gone — the distroless base carries the fixed
  zlib. New: after both image scans, `scripts/_grype_exceptions.py --report …` prints the findings and fails on an
  exception that matches nothing in either image, so an outdated rule goes instead of waiting for its date.
- `scripts/_image_probe.sh` removes the container's anonymous `/data` volume (local runs left one behind each time).
### Changed — CodeQL: accepted false positives are recorded in the repository

- `.github/codeql/accepted.md` lists every dismissed code-scanning alert (rule, location, reason, date); a repo check
  keeps the table complete. Rule: fix in code, dismiss only real false positives, never switch a rule off globally.

### Added — Caddy ready-made: image `tinysesam-caddy-gate` and a quickstart stack (T-62)

- **Every release publishes `ghcr.io/ollornog/tinysesam-caddy-gate:vX.Y.Z`** — Caddy with the caddy-jwt plugin (gate
  token, ADR-9), same version as the release, `linux/amd64` and `linux/arm64`, Grype-scanned on every pull request,
  provenance and SBOM attested like the gateway image (`gh attestation verify oci://…/tinysesam-caddy-gate:vX.Y.Z
  --owner Ollornog`). Nobody has to build Caddy any more; the gateway image stays without a proxy. Only a DNS-01 setup
  needs a build of its own: `--build-arg CADDY_EXTRA_MODULES=github.com/caddy-dns/<provider>`.
- **`deploy/quickstart/`: gateway, Caddy and an example application in one stack**, configured through one `.env`
  (`example.env`). TLS mode `TS_TLS`: `acme` (public domain), `dns` (DNS-01), `internal` (Caddy's CA with domain names),
  `ip` (bare IP address, see `docs/HOME-NETWORK.md`). HSTS only where there is a domain; identity headers from the
  browser stripped; OAuth for MCP clients included. README: "Gateway and Caddy in 5 minutes".
- **Gateway: `TINYSESAM_OAUTH_RESOURCES`** switches on the OAuth authorization server (T-36) — the gateway had no way to.
- Caddy and caddy-jwt are now Go dependencies in `deploy/forward-auth/caddy-gate/go.mod` (built without xcaddy, hashes in
  `go.sum`) — **Dependabot bumps both**; before, the plugin version was a build argument nobody watched. The image
  takes Alpine's security fixes at build time (`apk upgrade`): the official Caddy image carried fixable OpenSSL and
  zlib findings.

### Fixed — Caddy templates: a header missing from TinySesam's answer (T-58)

- When the forward-auth answer did not carry a `Remote-*` header (e.g. `forward_headers` reduced), the application
  received the literal text `{http.reverse_proxy.header.Remote-Email}` as its value. All Caddy templates now strip
  `Remote-*` first and set each header only when the answer carries it. `deploy/home-network/Caddyfile` also got the
  OAuth routes of T-36.

### Added — app passwords for WebDAV, CalDAV/CardDAV and Git at the gate (T-66)

- **App passwords:** clients without a browser speak only Basic auth. An account creates an app password on its
  account page (or `create_app_password`, the plain text once under `secret`) for chosen applications — shown once
  with a copy button, five groups of
  five characters (≈ 124 bits, no `0 o 1 l i`, case and hyphens ignored), stored only as an HMAC digest with the
  pepper keyring (ADR-12). New fields `app_password_default_days` (365) and `app_password_allow_unlimited` (False);
  an application takes them with `forward_apps[host]["app_passwords"] = True` (default off). Creation needs a fresh
  confirmation; the holder gets `app_password_created` (and, with a mailer, a notice).
- **`/auth/forward` accepts `Authorization: Basic`** at such an application — only with an app password of that
  account for that host, never with the account's own password, never with admin rights, without a gate token.
  A refusal, or a client without a browser and without credentials, gets `401` with `WWW-Authenticate: Basic
  realm="<app>", charset="UTF-8"` and `X-TinySesam-Reason: basic`; browsers keep the redirect to the sign-in page.
  The Caddy templates in `deploy/` (forward-auth, gate, quickstart, home network) pass it through with a new `@basic`
  branch (inert without app passwords); the quickstart stack gets an optional WebDAV server (`COMPOSE_PROFILES=webdav`)
  and `TS_FORWARD_APPS`. `oidc_gateway()` switches the account page on when an application takes app passwords.
- **Own bucket, fail2ban line:** a wrong app password is `failed login … method=app_password` and counts in a bucket of
  its own (`security.SIGN_IN_OWN_LOCK`, `OWN_BUCKET_METHODS`) — the browser sign-in and the streak stay untouched.
  A revoked or expired one is refused without counting. Audit `app_password_create`, `app_password_use`,
  `app_password_denied`, `app_password_revoke`, `app_passwords_revoked`.
- **Revoked with the API keys** on lock, password reset (administrator or "forgot") and "sign out everywhere"
  (events `app_password_revoked`, `app_passwords_revoked`). The own password change keeps them:
  `PasswordChangeResult.app_passwords_active`, and `app_passwords_active` in the answers of `POST /auth/password`,
  `/auth/password/set` and `/auth/sessions/revoke`.
- **Routes** `GET/POST /auth/app-passwords`, `POST /auth/app-passwords/{id}/revoke`; admin panel tab "App passwords"
  (`GET <admin>/api/app-passwords`, `POST <admin>/api/app-passwords/{id}/revoke`). Methods `create_app_password`,
  `list_app_passwords`, `revoke_app_password`, `app_password_hosts` (tier B).
- **Keys:** `tinysesam keys retire --purpose oauth-pepper` also refuses while an app password not used since the
  rotation needs the old pepper; a use moves it to the active one.
- Schema 20: table `app_password` (additive — an older version leaves it in place and refuses Basic auth).

### Fixed — test runner: a crashing suite is no longer silent; no segfault on closing the database (B-13)

- `tests/run_all.py` names how a red suite ended (`exit 1`, `killed by signal SIGSEGV`), runs every suite unbuffered
  with faulthandler, and shows stderr from the start of a crash report. Before, a suite killed by a signal showed only
  `FAIL <suite>` — its buffered output was lost with it.
- The cause of the CI flake in `test_values_english.py`: a notice job of the background outbox (since T-47) still used
  the store's connection while the suite closed it — a segmentation fault in `sqlite3`. In the test process
  (`tests/_starter.py`) closing a `sqlite3` connection now waits for the outbox. Production never closes the
  connection under a running job.
- Browser test: `answer()` waited for “no dialog at all” and ran out when the page opened the next dialog at once
  (recovery codes after the confirmation); it now waits for the dialog it answered.
- The browser test reports where Chrome stands when it writes no DevTools port (process state, `wchan`, load,
  profile) and lets Chrome log its INFO lines.
- `test_h2_hardening.py`: "the two-digit number is not part of the approval link" was checked as a substring of the
  link — the eight random characters of the short code contained such a number now and then. The check now reads the
  link: path `/auth/qr/approve`, the code as its only parameter.

### Security — key management (H3: T-48, T-53, T-54, ADR-12, from the security review of 2026-11-20)

- **One key per purpose, the gate key no longer derived from the vault key (T-48, ASVS 11.1.1/11.1.2/13.3.4).** Up to
  0.25.x the base key that encrypts the secrets at rest was, by HKDF, also the gate signing key and the OAuth pepper:
  whoever read `<db>.key` could mint a gate token for any account. Now `vault`, `gate` and `oauth-pepper` each have
  their own random material and a key ID. The gate key comes from `TINYSESAM_GATE_KEY` or the new field
  `gate_key_file`, otherwise it is kept in the new table `key_material`, encrypted with the vault key — the vault key
  alone gives no gate key. The pepper likewise (`TINYSESAM_OAUTH_PEPPER`, `oauth_pepper_file`, else `key_material`).
- **Rotation without loss:** every purpose is a keyring (active key + previous ones that still decrypt, verify or look
  up; `<NAME>_PREVIOUS` for the environment, further lines in a key file). New CLI `tinysesam keys list|rotate|
  reencrypt|retire`: `reencrypt` moves every stored secret onto the active vault key with progress (compare-and-swap
  per row), `retire` refuses while anything still needs a key (stored values, a gate token's lifetime, live OAuth
  tokens). A running service re-reads its vault key file when it meets an unknown key ID. TOTP, OIDC sessions, OAuth
  connections and gate tokens survive every rotation (`tests/test_keys.py`). Audit `key_rotated`, `key_retired`.
- **Ciphertexts bound to their row (T-54).** Vault format `v2:<kid>:…`; the AES-GCM associated data carries key ID,
  table, column and the row's lasting identity. A value copied into another account's row or another column no longer
  decrypts. `v1:` values are read with every key and rewritten at the start.
- **Gate token with an explicit type (T-53, RFC 8725 §3.11):** header `typ: tinysesam-gate+jwt` and `kid`;
  `gate.check` refuses any other type. caddy-jwt cannot check `typ` (measured with 1.4.0) — at the proxy the dedicated
  key and the host-shaped `aud` keep other JWTs out.
- **`/auth/gate/jwks.json`** (new route) and `TinySesam.gate_jwks()`: the active gate key and the previous ones for
  3600 s after a rotation, for caddy-jwt `jwk_url` — a rotation then needs nothing at the proxy. `tinysesam gate-key
  --jwks` prints the set. `deploy/forward-auth/Caddyfile.gate` now takes the set (`jwk_url` over `TS_AUTH_UPSTREAM`)
  instead of `sign_key {$TS_GATE_PUBKEY}`; measured with Caddy 2.11.9 + caddy-jwt 1.4.0 in `tests/test_gate_caddy.py`
  (after a rotation the first request or two take the way back, then the new key passes; the old key's tokens keep
  passing).
- **Configuration check:** a warning for a key file readable or writable by group or others, for a configured key file
  in the database's directory, and for the gate switched on while the vault key lies beside the database and the gate
  key in it. The start warns while the gate key derived from the vault key is still in the keyring. The warning
  "oauth_enabled without an own pepper" is gone — the pepper is no longer derived.
- The fingerprints of repeated wrong passwords use a per-process random key instead of one derived from the vault key.

### Changed — H3 (behaviour of existing installations)

- **Gate users with `sign_key` in Caddy must give the proxy the new key** after the update: the first start creates a
  random gate key (the derived one stays published for its tokens' lifetime). Either `TS_GATE_PUBKEY` =
  `tinysesam gate-key --db …`, or switch to `jwk_url`. Until then every request takes the fallback path through
  `/auth/forward` — slower, nobody is signed out — and whoever holds the vault key can still mint tokens the old
  `sign_key` accepts; afterwards `tinysesam keys retire --purpose gate`.
- `tinysesam gate-key` reads the gate key from the database (or `TINYSESAM_GATE_KEY`/`--gate-key-file`); before the
  first start of this version there is none, and it says so.
- Schema 19: the table `key_material`; every stored secret is rewritten as `v2:` on the first start. **An older version
  cannot read `v2:`** — the way back is `tinysesam keys reencrypt --to v1` with this version first (docs/OPERATIONS.md,
  "Keys and the vault format: rollback"). A wrong or incomplete vault key now also fails the start when only the keys in
  `key_material` are encrypted (before, an instance without TOTP and OIDC started with any key).
- `vault.Vault.encrypt/decrypt` take the context of the value (internal module; `vault.load_key` still returns the
  active key).

### Security — hardening, part 2 (H2, from the security review of 2026-11-20)

- **New access only from a fresh confirmation (B-12, ASVS 7.5.1, NIST SP 800-63B-4 §4.1.2.1).** With only a session
  cookie, registering a passkey, setting up TOTP, creating an API key (`POST /auth/apikeys`), approving a
  cross-device sign-in and allowing an OAuth program went through — a stolen cookie became a passkey that outlives
  sign-out and password change, a 90-day key with the account's roles, or a TOTP that locks the holder out. All of
  them now go through one bolt (`_require_fresh`): an interactive session (never an API key) whose last confirmation
  is younger than `stepup_max_age_sec` — or, for an account with nothing to confirm with (purely federated, passkey
  only), whose sign-in is. A fresh sign-in counts as fresh, so right after signing in nothing more is asked. Refusal:
  403 with `X-TinySesam-Reauth` (the account page, the panel and the TOTP, approval and consent pages go to the
  reauth page and come back), or `api.stepup_relogin`. **Not asked again:** the setup pass after a sign-in link
  (T-34) and the mandatory TOTP setup in a chain — their half session is fresh from the sign-in and can set up only
  what is offered. A guard in `tests/test_h2_hardening.py` pins that every route creating new access calls the bolt.
- **Cross-device sign-in hardened against consent phishing (T-44, RFC 10027 §6.1).** *Number matching:* the new
  device shows a two-digit number, the approving device has to type it — whoever was sent only the approval link
  does not see it; a wrong number voids the request at once (one guess). The approval page carries a warning ("only
  approve if YOU stand in front of the other device"), wants a fresh confirmation (B-12) and, by default, an account
  with a second factor (new switch `qr_login_require_second_factor`, see "Changed"). `/auth/qr/status` has its own
  throttle (120 polls per address and minute). The holder learns of the signed-in device (T-47).
- **Admin-set password is a start secret (T-46, ASVS 6.4.1).** A password the administrator sets in the panel (new
  account or reset) signs in only halfway: the half session lands on `/auth/setup` and asks for an own password
  (rule as everywhere, not the admin's one); only then is the sign-in complete. New field
  `admin_password_must_change` (default `True`); schema 18 adds `users.password_must_change` (additive — an older
  version ignores it, the admin's password then simply stays valid). `TinySesam.set_password(…, by_operator=True)`
  is the panel's path; every other call is the holder's own password and clears the mark.
- **The holder learns of new access (T-47, NIST SP 800-63B-4 §4.1.2.1).** New events for `on_security_event`:
  `signin_link_issued` (`ttl_min`, `by_operator`) and `device_signed_in` (`method`, `ip`, `agent`);
  `password_changed` carries `by_operator`. With a mailer TinySesam itself mails the verified address about new
  access — new passkey, TOTP, PIN, API key, QR-signed-in device, issued sign-in link, password set by an
  administrator, connected OAuth program, refresh-token reuse — at most one mail per account and event a minute, no
  link in it (new field `notify_new_access`, default `True`). The account page's "Recent activity" shows the
  admin's password reset (`password_set_by_admin`, "by an administrator") next to the link and QR sign-in lines.

### Changed — H2 defaults (behaviour of existing installations)

- **`admin_require_mfa` is now `True` (T-45, ASVS 7.5.3/8.4.2).** The admin panel and `require_admin` want a fresh
  confirmation: an admin session older than `stepup_max_age_sec` (15 min) goes to the reauth page first (password,
  TOTP or PIN) — an old session can no longer set passwords, issue sign-in links for any account or grant admin
  rights unasked. An admin with nothing to confirm with (purely federated) is not locked out: a fresh sign-in counts,
  and the reauth page now says "sign out and sign in again" instead of "set up a method". The panel follows the
  reauth hint by itself. **Way back:** `admin_require_mfa=False` (then `config_check` warns).
- **`qr_login_require_second_factor=True`:** only an account with TOTP or a passkey may approve a cross-device
  sign-in — the new device then has to present that factor too (`magiclink_require_second_factor`), so an approval
  talked out of the holder gives a half sign-in at most. **Way back:** `qr_login_require_second_factor=False`
  (number matching and freshness still apply).
- **`admin_password_must_change=True`** (above) and **`notify_new_access=True`** (above; without a mailer nothing
  changes). Way back: set them to `False`.
- `POST /auth/qr/approve` wants the form field `match`; an own approval page must send it.
  `LoginResult.next_factor` can be `"password_change"` (the half session owes an own password; `next_url` points
  to `/auth/setup`, which is now mounted wherever passwords are on).

### Changed — a new top bar, light and dark, a new favicon (T-64)

- **One top bar instead of the old page headers.** The account page, the admin panel and the setup, reauth, consent,
  QR-approval and gateway pages carry one bar: on the left the application logo (`brand_icon`, else a built-in mark),
  the name (`gate_brand` or `rp_name`) and configurable links; on the right an account menu with the account name,
  *Account*, *Admin panel* (admins only), *Light / Dark / System* and *Sign out* — now a POST with the CSRF field
  instead of a `GET /auth/logout` link. Sign-in and error pages show logo and name only. Below 640 px the links move
  into the menu, tap targets are at least 44 px, the menu follows the keyboard (`aria-expanded`, Escape closes and
  returns the focus, a click or the focus outside closes). The account page's own admin/sign-out links and the
  panel's "🧠 … · Admin" header with "← App"/"Logout" are gone (with `topbar_enabled=False` the account page keeps
  its links). Only a session gets the menu, never an API key.
- **Light and dark on every page, not only with C22.** Until now the built-in pages were dark only. The tokens now
  come in a dark and a light set, switched by the class `dark` on `<html>` — C22's switch (`localStorage.themeMode`,
  none = the system setting), set in `<head>` before the first paint. **Visible for existing installations:** with
  a light system setting the pages are now light. The defaults sit in the cascade layer `tinysesam`, so `brand_css`
  still wins whatever its selector: a `brand_css` that sets every token keeps its look in both modes; one that sets
  only some (say `--ts-accent`) now gets TinySesam's light values for the rest in light mode.
- **New built-in favicon:** a rounded tile with a keyhole, the same mark as the bar's logo (darker blue in light,
  lighter in dark mode). `brand_icon` overrides it as before.

### Added — a guide for AI coding assistants (T-65)

- **`skills/tinysesam/SKILL.md`** for assistants that build an app with TinySesam: recipes (FastAPI with mandatory
  TOTP, step-up, admin-created accounts with a sign-in link, API keys, forward-auth gate with the quickstart stack, app
  passwords for WebDAV/CalDAV/Git, OAuth for Claude Code, home
  network, C22 look and top bar), the switches and the pitfalls, with pointers into the docs. The repository is a
  Claude Code plugin marketplace: `/plugin marketplace add Ollornog/TinySesam`, `/plugin install tinysesam@tinysesam`.
- **`AGENTS.md`** for assistants that change TinySesam (layout, tests, generated files, backlog, security rules);
  `CLAUDE.md` imports it.
- `tests/test_repo.py` runs every Python block of both files and checks every name they mention — config fields,
  package names, environment variables, headers, routes and paths — against the code.

### Added — the top bar as a building block (T-64)

- Config: `topbar_enabled` (default `True`) and `topbar_links` — `(title, target)` pairs; a target is a path on the
  own origin or an https address on a host a `next=` may reach (`base_url`, `trusted_redirect_hosts`), anything else
  is a `ConfigError` (de + en).
- `auth.topbar_head(nonce=…)` and `auth.topbar(request, nonce=…, current=…)` give an app's own pages the same bar
  (tokens, bar CSS and the light/dark restore for `<head>`; the bar with the mount prefix and the session's menu).
  `ctx["viewer"]` names the signed-in account on the pages with the menu (`topbar.MENU_PAGES`).
- `render_panel(…, viewer=…, csrf=…)` for the panel's menu. Tests: `tests/test_topbar.py`, `top_bar` in
  `tests/test_browser.py` (menu by click and keyboard, admin entry, theme before the first paint and after a reload,
  sign-out, 390 px without sideways scrolling, CSP).

### Added — same look as an app built on C22 (T-61)

- **`c22_stylesheet`:** the path of the C22 stylesheet an app already serves (same origin only, checked at start).
  Set, every built-in page loads it and derives its `--ts-*` tokens from C22 through the new optional adapter
  `tinysesam/c22.css` — each entry falls back to TinySesam's own default, so without C22 nothing changes. Light/dark
  follows C22 (`html.dark` from `localStorage.themeMode`, else the system setting). No C22 JavaScript, no package
  dependency, CSP unchanged.
- **Tokens `--ts-danger-ink` and `--ts-success-ink`** (default `#fff`, as before): the text on destructive and
  success buttons, which used a fixed white.
- **`<link rel=stylesheet>` gets the response nonce** like `<script>` and `<style>`: under `csp="strict"` a
  same-origin stylesheet in `brand_head` was blocked before.
- `tests/fixtures/c22_tokens.txt` pins the C22 token names the adapter may read (C22 commit in its header,
  refresh with `tools/c22_tokens.py`); `tests/test_c22_adapter.py` checks completeness, fallbacks and wiring.

### Security — hardening, part 1 (H1, from the security review of 2026-11-20)

- **SAML: a response can no longer be replayed (ASVS 6.8.3, B-11).** The AuthnRequest ID lived only in the browser's
  flow cookie, and its value is the `InResponseTo` of the response — whoever had a `SAMLResponse` set the cookie
  themselves and signed in again until `NotOnOrAfter`. Now every sent request ID is stored server-side and consumed
  once, and every accepted assertion ID is remembered until `NotOnOrAfter` plus the clock drift (flow table, no
  schema change; `gc` removes them). New: `Store.claim_flow`; `SAMLClient(cfg, store=…)`.
- **Gateway: no `/docs`, `/redoc`, `/openapi.json` (ASVS 13.4.5, T-38).** They answered without sign-in — the schema
  mapped every route including the admin API, Swagger loaded from a third-party CDN. The examples switch them off too.
- **HSTS (ASVS 3.4.1, T-39):** new field `hsts` (default `max-age=31536000`, without `includeSubDomains`, no
  `preload`); with `https_mode="force"`, `install_https` sets it on every HTTPS response of the app, never over HTTP.
  Unparseable values are a `ConfigError`. All proxy templates under `deploy/forward-auth/` set it (the home-network
  template deliberately not: browsers ignore HSTS from an IP address); `acceptance.sh` checks it.
- **Password blocklist: the 10,000 most common passwords (ASVS 6.2.4, T-40)** of 8 characters or more, shipped offline
  (`tinysesam/common_passwords.txt`, SecLists, MIT; data public domain) — before, 128 entries. Passwords on it are
  refused when set; existing ones stay valid.
- **Supply chain (T-42):** the gateway image is scanned with Grype on every pull request (red on fixable findings
  ≥ high; exceptions only in `.grype.yaml` with an end date); OpenSSF Scorecard runs weekly; zizmor checks the
  workflows on every pull request and nightly. SECURITY.md names the deadlines for vulnerable dependencies
  (critical 7 days, high 30 days).
- **SECURITY.md (en/de, T-41)** no longer claims TOTP secrets are unencrypted (they are, since 0.21.0) and warns that
  the default key file beside the database also derives the gate-token key.
- Measured, no change needed (T-43): the plain and home-network Caddy templates do not let a `Remote-*` header sent by
  the browser through to the application — now pinned in `tests/test_gate_caddy.py`.

### Changed — own dialogs instead of the browser's system boxes, with a copy button (T-35)

- **No more `alert`/`confirm`/`prompt`.** The built-in pages asked, told and showed secrets in the browser's own boxes
  — unstyled, blocking the tab, a new API key in a plain text field. All 23 calls (account page, passkey sign-in,
  the offer after a factor change, admin panel) now use one building block, `tinysesam/dialog.py`: a native
  `<dialog>` opened with `showModal()`, styled only by the `--ts-*` tokens, without inline handlers, under the
  page's CSP nonce. Escape cancels (never confirms), Enter confirms, Tab stays inside, the focus returns to the
  button that asked; `role=alertdialog`, `aria-modal`, `aria-labelledby`. Texts en + de (`dlg.*` in `messages.py`).
- **Copy button for every secret shown once:** a new API key (account page and panel) and new recovery codes
  (account page) appear in a secret dialog with **Copy**; the TOTP setup page has a copy button below the codes,
  the admin's sign-in link (T-33) one next to the link. `navigator.clipboard.writeText` with "Copied"; without the
  clipboard API (plain HTTP) the text is pre-selected for Ctrl+C. The secret never goes into a URL, browser storage
  or the console.
- **Recovery codes on the account page** no longer stay printed below the 2FA section — they are shown in the
  dialog, once.
- **For own templates:** `ctx["dialog"]` holds the building block (`<style>` + `<script>`); `render_page` gives it
  the nonce. `tsAlert`, `tsConfirm`, `tsPrompt`, `tsSecret` and `tsCopy` return Promises (README, Look & feel).
- **Admin panel:** the wide user table scrolls inside its box instead of widening the page — on a phone a dialog
  centred in the wider page sat beside the screen. Panel text `admin.key_once` reworded (it is now the dialog's
  note), new `admin.key_new`.
- **Guard:** `tests/test_dialogs.py` fails on any system dialog call in the package, the website or the examples
  (with a scanner self-test), and checks building block, nonce, tokens and texts; `tests/test_browser.py` drives the
  dialogs with real key presses, reads the clipboard back and checks the fallback selection.

### Added

- **OAuth 2.1 for MCP clients (T-36, ADR-11):** TinySesam can be the authorization server for tools a person runs on
  their own computer — first of all Claude Code as an MCP client. The application behind the proxy contains no OAuth
  code: `/auth/forward` accepts the access token, checks account, grant and audience on every request and sets
  `Remote-*` as for a session; at a configured resource a 401 carries `WWW-Authenticate: Bearer resource_metadata=…`
  and `X-TinySesam-Reason: oauth`. New routes: RFC 8414 metadata (`/.well-known/oauth-authorization-server`, S256
  only, `iss` supported, `offline_access`, no CIMD), RFC 9728 metadata for the configured resources
  (`/.well-known/oauth-protected-resource/…`), open registration for public loopback clients
  (`/auth/oauth/register`, rate-limited, capped), `/auth/oauth/authorize` → TinySesam's sign-in (chain, TOTP, setup
  pass) → consent page (program marked "not verified", redirect host with a warning, resource, duration; CSRF,
  `frame-ancestors 'none'`, bound to the browser that started it), `/auth/oauth/token` (code with PKCE, 60 s, single
  use, a second use revokes; refresh rotation, a reused refresh token revokes the whole connection), and
  `/auth/oauth/revoke` (RFC 7009 without a client secret, as `claude mcp logout` calls it). Tokens are opaque
  (`tsat_`/`tsrt_`/`tsac_`, 256 bit + checksum), stored only as an HMAC digest with a pepper
  (`TINYSESAM_OAUTH_PEPPER`, `oauth_pepper_file`, otherwise a subkey of the master key). Access tokens live 1 h,
  refresh tokens 90 days without use and at most 180 days (absolute maximum on by default, ASVS 5.0 V10.4.8). The
  account page lists the connected programs with "Disconnect", the admin panel has a tab with all of them; locking an
  account disconnects its programs. New fields `oauth_enabled` (off), `oauth_resources`, `oauth_access_token_ttl_sec`,
  `oauth_refresh_idle_days`, `oauth_refresh_max_days`, `oauth_refresh_grace_sec`, `oauth_pepper_file`; new
  `on_security_event` events `oauth_device_connected`, `oauth_device_revoked`, `oauth_token_reuse`
  (`SECURITY_EVENTS` grows — an extension, the guard lists a changed constant as a break); schema 17 adds five tables,
  nothing existing changes. `deploy/forward-auth/Caddyfile` and `Caddyfile.gate` route the RFC 9728 path to
  TinySesam and pass the OAuth 401 through. `gc()` and `tinysesam gc` clean up codes, tokens, connections and unused
  registrations. Measured end to end with Claude Code 2.1.329 behind Caddy built from the template:
  `tools/oauth-e2e/e2e.py`.

- **Home network without a domain (T-37):** `docs/HOME-NETWORK.md` recommends a domain first — a publicly trusted
  certificate via DNS-01 works even for names that resolve only at home, and no device needs a CA — and describes the
  fallback: HTTPS on a bare IP address with Caddy's local CA (`tls internal`), how to export the root and trust it on
  Windows, macOS, Linux, Firefox, Android, iOS and in Claude Code (`NODE_EXTRA_CA_CERTS`), and the limits.
  `deploy/home-network/` is the template: a Caddyfile and an override for the reference stack (Caddy 2.11.9, pinned by
  version and digest, Dependabot entry). Measured against Caddy 2.11.9: `tls internal` issues a certificate with the
  IP as Subject Alternative Name (root 10 years, intermediate 7 days, leaf 12 hours), but behind a Docker bridge a
  client without SNI — every client of an IP address — fails the handshake unless `default_sni` names the address.
  A CI step checks exactly that handshake with the override's Caddy.
- **Configuration check:** a warning when `base_url` is an IP address (IPv4 or IPv6, with or without port), pointing
  to `docs/HOME-NETWORK.md` and recommending a domain. Passkeys do not work on an IP address at all — WebAuthn allows
  only domain names as the origin's host. Loopback (`127.0.0.0/8`, `::1`) and `localhost` stay silent: browsers
  treat them as a secure context over plain HTTP, and local development needs no CA.

## [0.25.7] — 2026-11-20

### Changed

Patch release cut by the release automation after Dependabot merges:

- ci: bump the all group in /deploy/gateway with 4 updates (#240)
- ci: bump caddy in /deploy/forward-auth/caddy-gate (#231)
- ci: bump caddy in /deploy/forward-auth/caddy-gate (#225)

### Changed — public API narrowed to the documented surface (M-5): no name had to go

- **The rule (decided before 1.0):** a Python name stays public only if the hand-written docs describe it — the
  READMEs, `CONFIGURATION.md`, `SECURITY.md`, `docs/`. `API.md` does not count: it is generated from the surface and
  lists everything. Whatever the docs do not name would have become internal once, before 1.0 — `_name`, the old
  name a `DeprecationWarning` alias until 1.0. Configuration fields and the HTTP/log contract stay as they are: they
  are the configuration and the protocol.
- **Measured:** 161 Python names in tiers A and B (methods, constants, properties, presets, exports, the fields of
  `LoginResult` and `PasswordChangeResult`; tier C — 38 aliases — is internal already). 157 were named in the docs:
  the tier-B building blocks have been listed in the READMEs (“For advanced use”) since 0.22.0, which already closed
  most of the gap the milestone recorded in 2026-09 (68 undocumented names of 105 at the time).
- **Renamed: none, so no new alias and nothing breaks.** Each of the four names the docs did not describe belongs
  to a documented use — an extension point, a building block the docs already send you to, or the examples — so
  they stay public (tier A) and are documented now instead:
  `auth.render_page(…)` (renders a page — your `set_template` replacement or the built-in one — from your own route;
  used by `examples/showcase.py` and the website demo), `auth.set_cookie(response, token, remember=None)` (puts the
  token from `start_session` / `complete_totp` into the session cookie), `TinySesam.FORWARD_HEADERS_DEFAULT` (the
  default `forward_headers` mapping, to change one header and keep the rest) and `TinySesam.SECURITY_EVENTS` (the
  event names of `on_security_event`). `set_cookie` had been named only in passing (and as `result.set_cookie` of
  the result types).
- **The guard keeps the rule:** `tests/test_api_surface.py` (`check_documented`) fails when a tier-A/B Python name is
  named in none of these documents (in code, not in prose); `API.md` and the READMEs say where the public surface
  is described.

### Added — "the admin creates accounts, a link signs them in": setup pass and chain alternatives (T-34)

- **Alternatives per chain step:** `login_chain=["password|passkey", "totp|passkey"]` — any one factor of a step
  satisfies it, and **one factor never satisfies two steps** (a passkey alone is not both). The type stays `list[str]`;
  a chain without `|` behaves exactly as before (strict order, next step = first factor not provided). With an
  alternative open, the next page is the one the account has set up (`X-TinySesam-Factor` names that factor).
  `config_check` refuses empty steps or alternatives (`"password|"`), unknown names in an alternative and chains that
  cannot be satisfied with each factor used once (`["password", "password"]`).
- **Setup pass after a sign-in link** (`GET /auth/setup`, page `account_setup`, replaceable): a link sign-in (mail,
  admin, app code, cross-device) of an account that cannot satisfy the `login_chain` with its factors leads into a
  setup pass — set up what the chain demands and the account lacks (password, TOTP with recovery codes, passkey, PIN;
  a choice where the step has alternatives), and only then is the sign-in full (under a new session token). The setup
  routes `POST /auth/password/set`, `POST /auth/pin/set`, `POST /auth/passkey/register/{begin,finish}` (new
  `?next=`) and the TOTP setup accept the half session for exactly the factor the pass offers now and answer with
  `next`. Rules: only with a `login_chain`; only where self-setup is allowed (`mfa_enrollment`, operator window); the
  half session reaches nothing else (no protected route, account page, admin, API key); it expires with
  `stepup_max_age_sec`; disabling the account or a password reset ends it; factors the account has are provided
  first (the link replaces none of them) and an existing TOTP/passkey comes before any setup (unless the operator
  opened a window); a factor is never replaced. Audit `setup_pass_start`, `setup_pass_done`, `password_set` /
  `pin_set` with `setup_pass=1`. Without a `login_chain` nothing changes.
- **`magiclink_first_login_only`** (default `False` = unchanged): a link signs in only an account that has never been
  fully signed in, or one that lacks a factor of the chain and may set it up itself. Otherwise the link is refused
  (403, "only for the first sign-in", audit `magic_first_login_only`), `create_signin_link` raises `ValueError` (panel
  400) and a requested mail is not sent. Not for the cross-device sign-in. `config_check` warns without
  `magiclink_enabled`.
- README (en/de): recipe "the admin creates accounts, a link signs them in".

### Fixed — the first complete sign-in after the TOTP step (T-34)

- **The first complete sign-in was not noted when the chain ended with the TOTP step** (`complete_totp`: mandatory
  TOTP setup under `login_chain`, or the TOTP code as the last step). The account stayed "never signed in", so
  `mfa_enrollment="first_login"` kept its self-setup window open and an operator window (`mfa_enroll_until`) was not
  closed. Now noted there as on every other path.

### Added — sign-in alternatives: cross-device (QR code), admin-issued link, self-request switch (T-33)

- **Cross-device sign-in** (`qr_login_enabled`, `qr_login_ttl_sec`, default 120 s): the login page offers "Sign in with
  another device"; the new device shows a QR code and a short code, a signed-in device approves at `/auth/qr/approve`
  after seeing the asking device (user agent, IP, age), and the new device gets its own session. Single use,
  rate-limited, audited (`qr_login_approve`, `qr_login_deny`, `qr_login`), counts as factor `magic` (so
  `magiclink_require_second_factor` applies). Only a full interactive session approves (no API key, no half sign-in);
  the session goes only to the device that opened the request (secret in the page, never on screen). Routes
  `POST /auth/qr/{start,status,finish,approve,deny}`, `GET /auth/qr/approve`; pages `qr_login`, `qr_approve`
  (replaceable, `TinySesam.PAGES`). Stored in `magic_token` (purpose `qr_login`) — no second token system. The QR code
  needs `base_url` and the extra `[qr]`; without `base_url` only the short code is shown and `config_check` warns.
- **Admin-issued sign-in link without mail**: panel button *Sign-in link* and `POST <admin>/api/users/{uid}/signin-link`
  (`{"ttl_min": …}`, 1 minute to 7 days), shown once as link and QR code; in code `auth.create_signin_link(user_id,
  ttl_min=None, next="/")` (tier B). Same token as the mailed link: single use, second-factor rule, discarded on disable
  and password reset. Address only from `base_url` (never the Host header), otherwise 503 / `ConfigError`. Audit
  `signin_link_issue` with the admin as `actor=`. Only from a session (not with an API key), not for service or
  disabled accounts; an owner's link only by an owner.
- **`magiclink_self_request`** (default `True` = unchanged): `False` removes `/auth/magic/request` (404) and the
  "email me a link" button, while issued links still redeem. `config_check` asks for a mailer only with the
  self-request, and warns when `login_chain` contains `magic` without it.

### Changed

- `TinySesam.PAGES` gains `qr_approve` and `qr_login` (T-33) and `account_setup` (T-34). The surface guard reports the
  changed tuple as a changed constant; nothing was removed.

### Fixed — account setup after the first sign-in (B-8, B-9, B-10)

- **B-8: the voluntary TOTP setup led nowhere.** `POST /auth/totp/setup` answered a fully signed-in user with
  `{"ok": true}` and no `next`, so the page stayed on "2FA active". It now returns `next` (the given target through
  `safe_next`; without one the account page when `account_enabled`, otherwise `login_redirect`).
- **B-9a: no recovery codes after setting up TOTP.** The setup created none; the account page then greeted the fresh
  2FA with "Only 0 recovery codes left". Confirming TOTP now creates `recovery_code_count` codes and returns them once
  (`recovery_codes`) — on the voluntary and on the mandatory (`login_chain`) path. The setup page shows them and leads
  on only after "I have written them down". Nothing in the history argued against it; the codes simply came only from
  the button. No step-up there (unlike `/auth/totp/recovery`): the session has just proven the new factor itself. The
  account page now tells "No recovery codes" apart from "Only n left". Audit `recovery_generate` and the event
  `recovery_codes_generated` now also appear at setup.
- **B-9b: the recovery warning wrapped into the button row.** The remainder line is a block of its own below the
  buttons (it ran over two lines at 1280 px and overlapped them) and follows "Generate recovery codes" (it kept the old
  number).
- **B-10: an account without a password could never get one.** The account page asked for the current password and
  `change_password` refused the empty one. Such an account (sign-in link, OIDC, passkey) now sees "Set password" without
  that field: new route `POST /auth/password/set` and tier-A building block `set_initial_password(request, new,
  csrf=…)`. Instead of the old password it requires freshness — a fresh step-up if the account has a factor, otherwise
  the age of the sign-in (`stepup_max_age_sec`) — plus CSRF, rate limit, password rule and the audit line
  `password_set`. Refused with an existing password (409, `change_password` stays the way), with password sign-in off
  (404) and with `ldap_enabled` (409). `PasswordChangeResult.REASONS` gains `has_password`, `directory`,
  `method_disabled`, `stepup`, `relogin`; the surface guard reports the changed tuple; nothing was removed.

### Added — release automation (kit 0.47.0)

- A merged Dependabot PR that changes the `Dockerfile` or the gateway lock (`deploy/gateway/requirements.*`) now cuts a
  patch release by itself: the auto-merge dispatches `release.yml` (`automatik=vorbereiten`); the kit script
  `scripts/_release_automatik.py` runs `scripts/_release.py <version>` (all version places), adds this changelog entry
  and opens `release/v<version>` with the app token; after the merge it runs `scripts/_release.py --check` and sets the
  tag; the tag run publishes the image and then opens the pin PR in the fleet repo (`fc-pin`, variable `PIN_REPO`).

## [0.25.6] — 2026-11-14

### Security — gateway image: opentelemetry-api 1.45.2

- `deploy/gateway/requirements.txt`: opentelemetry-api 1.45.1 → 1.45.2 (CVE-2026-126360, transitive via FastAPI); `audit`
  on `main` was red since 2026-11-14. Only that package was re-resolved. The library itself is unchanged.
- Dependabot (`uv`, `/deploy/gateway`) now also bumps transitive packages (`allow: dependency-type: all`) and runs weekly.
  Until now a fixed transitive package only arrived as a security update through the pip ecosystem, whose regenerated
  lock drops the uv output (`setuptools`, markers) — #223 was red.

### Fixed — Dependabot could not update the dress-rehearsal targets

- `.github/rehearsal/` → `tools/rehearsal/`. Dependabot may not open a pull request for docker files under `.github/`:
  the update of `pypiserver/pypiserver` v2.4.2 → v2.4.3 on 2026-11-12 ended with "The request contains invalid or
  unauthorized changes" (`dependency_file_not_supported`), and no PR was opened. `release.yml` reads the images from the
  new place; `tests/test_repo.py` now fails when a `docker`/`docker-compose` entry in `dependabot.yml` points into
  `.github/`. Repo layout only — nothing in the package changes.

### Fixed — CI: pull requests opened right after a release no longer fail on the missing own image

- `gate-caddy`, step "Accept the reference stack": a pull request tests its merge commit, so the skip "tag at the commit
  under test" (#208) never applied to it. Dependabot opened #212/#213 minutes after release 0.25.4, while the release
  run was still building `ghcr.io/ollornog/tinysesam:v0.25.4`; both went red with "not found". On a pull request the tag
  at the PR's base (`github.event.pull_request.base.sha`) now counts too. `tests/test_ci_reference_stack.py` gained both
  PR cases; mutations (comparison removed; any PR skips) turn them red. CI only — nothing in the package changes.

## [0.25.5] — 2026-11-12

**Who needs it:** everyone running the gateway with gate tokens (`TINYSESAM_GATE=1`) on a host whose clock is
corrected backwards after the gateway has started (typical: a VM after boot). No API break, no new schema, no new
setting.

### Fixed — gate token: no `iat` in the future after a backward clock step (B-7)

The gate token was stamped with TinySesam's internal clock, which never runs backwards (B6-9). After NTP stepped the
wall clock back by about a second (measured at every reboot of a production VM), that clock stayed ahead for the whole
process lifetime, and the token's `iat`/`nbf` lay up to a second in the future. caddy-jwt checks against its own clock
and rejected the fresh token (`"iat" not satisfied`) for the requests in the first second after it was issued — until
the gateway restarted. The gate token now takes `iat`/`nbf`/`exp` from the wall clock; everything stored in the database
keeps the monotonic clock. New helper `store.wall_now()`.

## [0.25.4] — 2026-11-12

**Who needs it:** everyone running the gateway image — it shipped Python 3.14.7 (CVE-2026-19445, CVE-2026-115557, both
critical in grype). Pull the new image. The library is unchanged. No API break, no new schema, no new setting.

### Security — gateway image: Python 3.14.7 → 3.15.2

- Base image `python:3.14-slim@51dafde…` (3.14.7) → `python:3.15-slim@65a65fc…` (3.15.2, newest stable line). Measured
  with syft 1.54.0 and grype 0.120.0 over the SBOM: 2 critical and 18 high → 0 critical and 2 high (only `zlib1g` of the
  Debian base, fixed in trixie-security, not yet in the base image).
- Lock list regenerated for Python 3.15 (`--python-version 3.15`). pydantic 2.13.5 → 2.14.3 and pydantic-core 2.46.5 →
  2.50.4: pydantic-core 2.46.5 has no wheel for CPython 3.15, the image build would compile it from source and fail
  (that is why Dependabot's base-image PR #202 was red). No other package changed.
- The probe of the lock list in `audit.yml` runs on 3.15, like the image.

### Changed — Dependabot checks the base images daily

The cooldown of the docker ecosystem is measured against the tag's last push on Docker Hub. Official images re-push
`3.x-slim` every few days, so the monthly run regularly found every candidate inside the cooldown, reported "up to date"
and kept the old digest for another month. The `docker` entry now runs daily; the three-day cooldown stays.

## [0.25.3] — 2026-11-07

**Who needs it:** everyone running the gateway with several OIDC clients (`oidc_clients`) and a provider whose own
session is shorter than `oidc_revalidate_minutes` (PocketID: one hour by default) — they had to sign in again every
hour (B-6). No API break, no new schema, no new setting.

### Fixed — gateway: a refresh exchange renews the application approval (B-6)

Every `oidc_session_refresh_minutes` TinySesam exchanges the refresh token per client (4a), but a yes from the provider
did not renew the approval of that client's application. After `oidc_revalidate_minutes` the approval went stale, forward
auth sent the browser to the provider — and once the provider's session had ended, that was a login form every hour.
Now a successful exchange confirms the existing approval of exactly this application (`store.confirm_oidc_grant`). It
never creates one (a withdrawn approval stays withdrawn), and with `allowed_groups` it renews only if the groups claim
was in the answer and passed. Revocation at the provider now takes effect within 15 minutes instead of 60; without a
refresh token, with an unreachable provider or a missing groups claim the redirect hop decides as before.

## [0.25.2] — 2026-11-01

**Who needs it:** everyone running the gateway image — it shipped joserfc 1.7.5 (CVE-2026-119284). Pull the new image.
The library is unchanged (it does not pin joserfc; upgrade joserfc in your own environment). No API break, no new schema.

### Security — gateway image: joserfc 1.7.5 → 1.7.7 (CVE-2026-119284)

The hashed lock list of the gateway image pinned joserfc 1.7.5; `pip-audit` reports CVE-2026-119284, fixed in 1.7.6.
Regenerated with `uv pip compile … --upgrade-package joserfc`; no other package changed. The library itself does not
pin joserfc.

## [0.25.1] — 2026-10-30

**Who needs it:** everyone running the gateway with WebSocket apps behind it — with a WebSocket library installed
(e.g. `uvicorn[standard]`) their forward-auth check was answered 403 (B-5); the image was not affected, it only logged a
warning pair per WebSocket connection, now gone. Own `uvicorn` invocation: add `--ws none`. No API break, no new
schema; some free-text log and error messages and the passkey sign-in dialogs are now English (or follow `lang`).

### Fixed — gateway: forward auth of WebSocket apps with a WebSocket library installed (B-5)

A forward-auth check of a WebSocket app arrives with the client's `Upgrade: websocket` (Caddy copies the headers).
With `websockets` or `wsproto` installed (e.g. `uvicorn[standard]`), uvicorn took it for a handshake and answered
**403** — the app was locked out. The gateway image had no such library, so it answered correctly, but logged
"Unsupported upgrade request" and "No supported WebSocket library detected" for every WebSocket connection.
`python -m tinysesam.gateway` now starts uvicorn with `ws="none"` and drops exactly these two warnings; your own
invocation needs `uvicorn tinysesam.gateway:app --ws none` (README, `--help`). Test `tests/test_gateway.py` through
a real uvicorn: the check with and without `Upgrade` header answers 401, the warnings are gone, other warnings stay.
Mutations: `ws="auto"` → 403, red; filter not installed → red.

### Changed — English string literals (T-29 follow-up)

PO decision 2026-10-29: English also in the string literals — log, error and output texts, test data, embedded code.
German stays only as the translation of the interface (`lang="de"`).

- **Translated:** about 3,000 string constants in 72 test files (passwords, user and account names, sample values,
  check names and assert messages, snippets run in subprocesses, the runner's own output), 11 in the package
  (`tinysesam/`: exceptions, a log placeholder, hard-coded German in two JavaScript snippets, internal keys; the HMAC domain label of the password-repetition
  fingerprints stays as it is, changing it would invalidate stored fingerprints),
  5 in `scripts/`, `examples/` and `web/`. Test semantics are unchanged (lengths of passwords, differing values, the
  German interface texts the tests pin, the German documentation the tests run, old stored values).
- **The guard `tests/test_english_code.py` reads string literals now** (same word list, no new guard): a German log
  text, exception text, assert message, password or user name turns it red. Exceptions are structural: the German
  half of the interface (`"de"` values, `config_check._DE`), German interface text a test asserts, old names the
  migrations must read, names the kit dictates, the German password blocklist and the probes of the guards. Whole
  files only for the three tests whose input is the old data and the two guards (`test_english_code.py`,
  `test_api_surface.py`). Self-test and mutations (a German log text, assert message and password turn it red; a German
  catalog entry and an old migration value do not) are in the guard.

Visible text changes (nothing that a stability tier promises):

| Where | Before | After |
|---|---|---|
| LDAP error (`DirectoryNotReachable`, log) | `…: Dienstkonto bzw. anonyme Suche abgewiesen (…)` | `…: service account or anonymous search rejected (…)` |
| LDAP error (`DirectoryNotReachable`, log) | `…: Suche abgewiesen (…)` | `…: search rejected (…)` |
| OIDC log line for an empty `sub` | `sub=<leer>` | `sub=<empty>` |
| Passkey login page, error dialogs | always German (`Passkey-Login fehlgeschlagen`, `Passkey abgebrochen: …`) | from the message catalog: `Passkey sign-in failed`, `Passkey sign-in aborted: …` (German: `Passkey-Login fehlgeschlagen`, `Passkey-Login abgebrochen: …`) |
| Account page, after “end other sessions” via re-authentication | always `✓ beendet` | the language table of the page (`✓ ended` / `✓ beendet`) |
| Log hint for SAML without `mapping` (`federation_bind_existing`) | `mapping={name: kennung}` | `mapping={name: identifier}` |
| Demo preview API (403 body) | `Vorschau — schreibende Aktionen sind abgeschaltet.` | `Preview — write actions are disabled.` |
| `tests/run_all.py` | `FEHLER: …`, `N/M grün, … übersprungen, … fehlgeschlagen`, `(nicht gefunden)`, `── Ende der Ausgabe ──` | `ERROR: …`, `N/M green, … skipped, … failed`, `(not found)`, `── end of output ──` |
| `scripts/_release.py` | `… Stelle(n)` | `… occurrence(s)` |

Internal (no output, no promise): the request context key `akteur` → `actor`, the rate-limit bucket
`audit:token_invalid_gedrosselt` → `audit:token_invalid_throttled`, the log dedupe key `xff-ungueltig:` →
`xff-invalid:`, the JavaScript helper `abgewiesen()` of the admin panel → `rejected()`.

## [0.25.0] — 2026-10-29

**Breaking — take a backup first (`tinysesam backup`, not `cp`).** The database migrates to schema 16 on the first
start, **forward only**: 0.24.x crashes on a migrated file, the only way back is `restore` of that backup (see
`docs/OPERATIONS.md`). Everything the stability promise names is English now, renamed once **without alias** — read
the rename tables below before updating: Python names and parameters, query parameter `signed_out=1`, CLI `--yes`,
stored and logged values (`reason=` instead of `grund=`, take the fail2ban filters from this release), the template
variable `TS_SHARE_PREFIX`, the Traefik middleware `tinysesam-strip-cookies`, the compose anchor `x-hardening`.
**Who needs it:** everyone — it fixes downloads with `;` in the file name behind a share exception (B-3) and `next`
on the login page (B-4), adds `tinysesam delete`, and is the base of the API freeze: the two-minor-version clock for
the new tier-A entries (hook, HTTP contract, security log) starts with this release.

### Fixed — CI: the release PR could not turn green (M-5)

The acceptance of the reference stack (`gate-caddy`, since 2026-10-11) pulls every image of
`deploy/forward-auth/docker-compose.yml` — including `ghcr.io/ollornog/tinysesam:v<version>`, which only the tag
builds. The release PR sets that version first, so the check was red on every release PR. The own image at the
package version is now skipped as long as its tag does not exist (`image-probe` builds and starts that image on every
PR); once the tag exists it is pulled like every other image.

### Added — the stability promise covers the hook, the HTTP contract and the security log (M-5, no break)

PO decision 2026-10-29: besides the Python names the promise now covers the following. **Nothing changes in the
code or in any existing tier** — this is new promise, measured by `tests/test_api_surface.py` (191 new entries in
`tests/api_surface.json`: A 106, B 85; the totals are now A 372, B 151, C 38; the entry “the last breaking pass” below re-tiers nine of them: A 371, B 152, C 38).

- **Tier A — `auth.cfg` (reading) and `auth.on_security_event`.** `auth.cfg` is the `TinySesamConfig` instance that was
  passed to the constructor. Writing it is **not** promised: it is a plain mutable dataclass, which field is read when is
  not part of the promise. The hook is called as `hook(event, account, details)`, synchronously, after the change is
  written; a failing hook does not abort the operation. The keys of `details` per event are pinned (a lost key is a
  break, a new one an extension).
- **Tier A — the forward and gate contract for proxies:** `/auth/forward`, `/auth/verify`, `/.tinysesam/*`,
  `/auth/gate/*` with their parameters; 21 observed cases of status code, redirect path, headers and cookies (the
  whole code exchange included); the `X-TinySesam-*` headers, the values of `X-TinySesam-Reason`, the request headers
  and the `roles` parameter the forward and gate paths read, the cookie names the gate sets.
- **Tier B — pages and API routes** (83 routes): path and method, not the HTML.
- **Tier A — the security log:** the logger names (`tinysesam`, `tinysesam.mail`, `tinysesam.security`), the format of the
  log file, the event words (`failed login`, `failed verification`, `deferred login|verification`, `repeated login`,
  `login ok`), their keys in order and the literal `method=`/`reason=`/`unban=` values that filters match. Free text
  after the keys is not promised. Documented in `docs/OPERATIONS.md`.
- **The clock** for these new tier-A entries starts with the release that introduces them (the next one after 0.24.13);
  the existing names keep theirs (0.22.0).
- `API.md` (generated) has the new sections “Attributes of `TinySesam`”, “HTTP contract” and “Security log”; both READMEs
  have a paragraph “Beyond the Python names”; `backlog/M-5-api-stable-1-0.md` has the addendum with the table and the
  open points.
- **Mutations (real runs on a copy of the tree, 24 of 24 turn the guard red):** a gate route renamed, a gate path
  renamed, an HTML page renamed (tier B), a route parameter dropped, a new route without a tier, a route registered
  with `add_api_route`, `X-TinySesam-Reason: role` changed, the status of "role missing" 403 → 401, of "signed in"
  200 → 204, `X-TinySesam-Location` renamed, `x-forwarded-uri` no longer read, the link cookie renamed, the logger
  renamed, `failed login` renamed, `unban=` → `lift=`, the log file format changed, a payload key renamed, the hook
  no longer isolated from the operation, `on_security_event` renamed, `auth.cfg` replaced by a copy, `auth.cfg`
  renamed away in the whole package, an entry without a tier, a gate route and the logger lowered to B.
- Refactor: the static reading of the `seclog` call sites moved from `tests/test_fail2ban_reason.py` to
  `tests/_seclog_ast.py`; both guards use it.

### Changed — the last breaking pass before the API freeze (M-5, PO decision 2026-10-29)

What the stability promise names is English and correctly tiered **now**. Everything below is a break against the
earlier state, made **once, without alias or transition** (nothing of it was released with the new promise). No stored
data changes, the schema version stays 15. **Take a backup before the update anyway** (`tinysesam backup`, not `cp`).

**Renamed**

| Old | New | Where | Tier |
|---|---|---|---|
| query parameter `abgemeldet=1` | `signed_out=1` | `GET /.tinysesam/start` (also written by TinySesam's own redirects) | A |
| query parameter `abgemeldet=1` | `signed_out=1` | `GET /auth/login` | B |
| message id `err.locked_serie` | `err.locked_series` | `add_messages`, `auth.t` | — |
| option `--ja` | `--yes` | `tinysesam restore`, `tinysesam delete` | outside the measured promise |
| template variable `TS_SHARE_PRAEFIX` | `TS_SHARE_PREFIX` | `deploy/forward-auth/Caddyfile`, `Caddyfile.gate` | outside the measured promise |
| log text `Hinweis-Warteschlange voll …`, `Mail-Warteschlange voll …`, `Hinweis-Auftrag gescheitert`, `Mail-Auftrag gescheitert` | `Notice queue full …`, `Mail queue full …`, `Notice job failed`, `Mail job failed` | logger `tinysesam.mail` | free text, not promised |
| log text `Erst-Admin per admin_identifiers vergeben`, `… per Einmal-Token vergeben` | `First admin granted via admin_identifiers`, `… via one-time token` | `tinysesam.security` | free text |
| log text `OIDC-Callback ohne passendes Flow-Cookie — abgewiesen`, `SAML-Antwort abgelehnt`, `(%d betroffene Hashes)` | `OIDC callback without a matching flow cookie — rejected`, `SAML response rejected`, `(%d affected hashes)` | `tinysesam.security` | free text |

Internal, not promised: the fields `abgemeldet` and `bindung` of the gate-link flow (stored for 2 to 10 minutes) are
`signed_out` and `binding` now. A login in flight during the update ends in a plain 400 and is repeated.

**Re-tiered**

| Entry | Before | Now | Why |
|---|---|---|---|
| `GET <oidc_callback_path>`, `POST /auth/saml/acs`, `GET /auth/saml/metadata`, `GET /healthz` | B | **A** | registered by hand at the identity provider and in the orchestrator |
| request headers `Accept`, `Referer`, `Sec-Fetch-Mode`, `Sec-Fetch-Site`, `X-Csrf-Token` | A | **B** | sent by browsers, no proxy has to set or pass them on specially |

Totals: A 371, B 152, C 38. Tier A for request headers is what a proxy sets or passes on: `Host`, `Authorization`,
`X-Api-Key`, `Cookie`, `X-Forwarded-For|Host|Proto|Uri`, `X-Original-Uri|Url`, `X-TinySesam-Roles`. `auth.cfg` stays tier
A for **reading only**; writing it is not promised.

**Deprecated policy for routes:** a path in tier B is announced in the CHANGELOG under “Deprecated” at least two minor
versions before it is removed or renamed (a route cannot raise a `DeprecationWarning`).

**Operators**

- **Proxy rules:** nothing to change unless a rule matches `abgemeldet`. A saved link with the old name still works, but
  without the hint “You have been signed out”. A rule that strips browser headers is not affected by the new tier.
  Whoever copied a Caddy template: rename `TS_SHARE_PRAEFIX` to `TS_SHARE_PREFIX` in the environment, otherwise the
  share exception stays off.
- **fail2ban:** the filters under `deploy/fail2ban/` and the keywords they match (`failed login`, `failed verification`,
  `reason=`, …) are unchanged in this pass; the filter update that goes with schema 15 (`reason=`) still applies. Only
  free text of a few log lines changed.
- **Scripts:** `tinysesam restore --db … --yes`, `tinysesam delete --db … --yes`.
- **Custom messages:** a text added with `add_messages` under `err.locked_serie` has to be moved to `err.locked_series`.
- **Rollback:** no SQL needed (`docs/OPERATIONS.md`, “Rollback to 0.24.x (schema 15)”, last paragraph).

**Still German on purpose:** the German interface texts (`lang="de"`). (Names of tables, columns and setting keys and the
private identifiers inside the library were German when this entry was written; they are English now, see "database
names, identifiers and comments are English; schema 16" above.) The inventory found nothing German left in a promised
name, key, value, header, cookie, logger, event word or log keyword.

**The guard** `tests/test_api_surface.py` got a check for what operators and proxies read (query and form parameters,
header and cookie names, logger names, event words, keys and values of the security log, message ids and placeholders,
the variables of the Caddy templates, command-line options, the free text of every log call) and holds both new tier
rules in both directions. Mutations (real runs on copies of the tree, 12 of 12 turn the suite red): `signed_out` back to
`abgemeldet` in `/auth/login` and in the redirect (`tests/test_gate_link.py`), a German value in a security-log line, a
German mail-queue log text, a German message id, the SAML ACS path renamed, `TS_SHARE_PRAEFIX` back, `--ja` back,
`/healthz` and the OIDC callback lowered to B, `X-Csrf-Token` raised to A, the stem `abgemeld` removed from the word list.

### Added — `tinysesam delete`: remove an account without the admin panel (T-27)

- New command `python -m tinysesam delete --db <file> <user>` (`#<id>` instead of the name works as in `rename`).
  It goes through the same deletion path as the panel's "Delete" (`Store.remove_account` with the address of a
  verified account counting as its own): rows in `users`, `oidc_identity`, `session` and the other credential tables
  go, the sign-in attempts go, the name in the audit log becomes `deleted#<id>`, and one `user_delete … source=cli`
  row is written. Not `Store.delete_user`, which leaves the name in every audit row.
- Same protection as the panel: an owner and the last admin are not deleted. The rule moved into
  `Store.deletion_guard` and is used by `TinySesam.delete_user` and the command alike, so the two cannot drift apart.
- Asks on a terminal; `--yes` skips the question for scripts; no terminal and no `--yes` refuses (exit 1). An unknown
  account or database ends with exit 1 and a clear message. The output names the account, the number of sessions,
  identity links and API keys and the replacement name — no address, no secret.
- Occasion: an acceptance test with a test account on an OIDC-only instance left a local account behind, and the CLI
  had no way to remove it. Test: `tests/test_cli_delete.py`.
- Mutations (real runs): the command bent to `Store.delete_user` -> the audit checks turn red; protection rule
  removed -> the owner check turns red; `--yes`/terminal check removed -> the "no terminal" check turns red.

### Fixed — `next` on the login page travels as one query value (B-4)

- The links of the login page (`/auth/register`, `/auth/magic/request`, the OIDC and SAML buttons) and the passkey
  script carried the return target with HTML escaping only. `&` cut the target off (`/a?x=1&y=2` lost `&y=2`), `+`
  came back as a space, `%3B` as `;`, and `&amp;` in a file name was escaped twice — the person landed on another
  file than the one requested. The target is now percent-encoded (`templates._next_q`); the server still decodes once
  and runs `safe_next`, so nothing about the open-redirect rules changes. Test: `tests/test_next_in_links.py`.
- The pins from the B-3 investigation (`;`, `%3B`, `&amp;`, query with `;` outside the share exception) stay:
  `tests/test_gate_link.py`, `tests/test_gate_caddy.py`.

### Fixed — share exception: a `;` in the file name no longer sends the download to the login (B-3)

- The path filter of the share exception (`@share` in `deploy/forward-auth/Caddyfile` and `Caddyfile.gate`, T-20)
  rejected **every** `;` and `%3B`, as a hardening against `/s/..;/admin`. Caddy matches the decoded path, so a share
  download with `;` or `%3B` in the file name (`/s/<token>/file_%3B%29.bin`) fell out of the exception and ran through
  the gate: 302 to `/.tinysesam/start`, the client received the login page instead of the file. A `;` now only counts
  behind a dot segment: `(?i)(^|/)\.\.?(/|;|%3b|$)|[\\\x00]|%(2e|2f|5c|00)`. `..;`, `.;`, `..%3b` and the doubly
  encoded `..%253b` stay closed; backslash, NUL, `%2e %2f %5c %00` and the case rule are unchanged. Tests:
  `tests/test_gate_caddy.py` (real Caddy, both templates), `tests/test_gate.py` (both templates carry the same filter).
- **Migration:** whoever copied the template into their own Caddyfile must take over the changed `not vars_regexp`
  line in the `@share` block. Without `TS_SHARE_PREFIX` (exception off) nothing changes.

### Security — authlib floor 1.9.1, setuptools 84.2.1, log filter for CodeQL

- Lower bound `authlib>=1.9.1` (extras `oidc`, `gateway`, `all`; previously 1.6.12): The lowest permitted resolution
  pulled in a version with seven known vulnerabilities (CVE-2026-96760, CVE-2026-114614 to -114618, CVE-2026-114620;
  fixed in 1.8.0, 1.9.0 and 1.9.1). The nightly `audit` had therefore been red for days. `tests/test_packaging.py`
  pins the new floor.
- setuptools 84.2.1 in the gateway image (`deploy/gateway/requirements.txt`) and in the build tools
  (`.github/bau/requirements.txt`), GHSA-xmj3-9gf7-h52w.
- `security.for_log` additionally removes line breaks via `.replace("\n", "")`. This changes nothing in effect but is
  the form CodeQL recognises as a filter against log injection (#266, `deferred login`). New test: a line break in
  name or address does not produce a second line in the deferral line.

### Changed — repository language is English (T-29); one-time breaking renames

The repository is now English throughout: documentation, CHANGELOG (with the English Keep a Changelog categories), backlog,
comments and docstrings, and the names of modules, scripts, test files and backlog files. The German user interface stays
available (`lang="de"`), the German READMEs and policy files stay under `i18n/`. The default language of the interface was
already English. The names below changed **once, without compatibility aliases** (maintainer decision); the library is
still below 1.0.

**Removed — deprecated tier-C names that still had a German spelling** (they were announced for removal with 1.0 anyway;
calling them now raises `AttributeError` instead of a `DeprecationWarning`):

| Old name | Use instead |
|---|---|
| `TinySesam.admin_claim_fehlgriff` | none; `/auth/claim-admin` logs by itself |
| `TinySesam.csrf_rotieren` | `set_cookie` / `issue_csrf` |
| `TinySesam.oidc_anwendung` | none; the mapping is in `oidc_clients` |
| `TinySesam.oidc_freigabe_gueltig` | none; the mapping is in `oidc_clients` |
| `TinySesam.sicherheitsereignis` | none; TinySesam calls the `on_security_event` hook itself |
| `TinySesam.token_abgewiesen` | none; the built-in token routes log by themselves |
| `TinySesam.vermerke_oidc_freigabe` | none; the mapping is in `oidc_clients` |
| `TinySesam.versuch_beginnen` | `login_password`, `login_pin` or `login_totp` |
| `TinySesam.APIKEY_AUDIT_FENSTER` | none, an internal value |
| `TinySesam.FOEDERIERTE_FAKTOREN` | none, an internal decision list |
| `TinySesam.RECOVERY_WARNSCHWELLE` | `recovery_codes_remaining` and your own threshold |
| `TinySesam.SERIE_PIN_FOLGE` | `login_pin` |

**Renamed — modules and files** (imports and links follow; nothing of this is public API except where noted):

| Old | New |
|---|---|
| `tinysesam/konfigpruefung.py` (`konfigpruefung.pruefe`) | `tinysesam/config_check.py` (`config_check.check_config`) |
| `tinysesam/geheimnis.py` (`Tresor`, `schluessel_laden`, `UMGEBUNG`, `PRAEFIX`) | `tinysesam/vault.py` (`Vault`, `load_key`, `ENV_VAR`, `PREFIX`) |
| `tinysesam/_veraltet.py` (`Veraltet`) | `tinysesam/_deprecated.py` (`Deprecated`) |
| `KONFIGURATION.md` | `CONFIGURATION.md` |
| `docs/BETRIEB.md` | `docs/OPERATIONS.md` |
| `scripts/_api_doku.py`, `_config_doku.py` | `scripts/_api_docs.py`, `_config_docs.py` |
| `scripts/_abbild_probe.sh`, `_artefakte_normalisieren.py`, `gate_messung.py` | `scripts/_image_probe.sh`, `_normalize_artifacts.py`, `gate_measurement.py` |
| `deploy/forward-auth/abnahme.sh`, `nginx-pfad.conf` | `deploy/forward-auth/acceptance.sh`, `nginx-path.conf` |
| `tests/test_anmelden.py`, `test_bestaetigen.py`, `test_login_modi.py`, `test_logout_modi.py`, `test_meldungen.py`, `test_selbstbedienung.py`, `test_unterpfad.py`, `test_typen.py` and 20 more | the English equivalents (`test_sign_in.py`, `test_confirm.py`, `test_login_modes.py`, …); `run_all.py` collects them by pattern |
| `backlog/<id>-<german-slug>.md` (39 files) | `backlog/<id>-<english-slug>.md` (ids unchanged) |

Left as they are because the shared test kit (`repokit sync`) depends on the names: `tests/voraussetzung.py` and the
kit-managed files themselves (the `werkzeuge.in` lists were renamed afterwards, see "English outside Python" below).

### Changed — English outside Python (T-29 follow-up)

The English-code rule now covers everything that is not Python, in one last breaking pass before the freeze, again
**without an alias**. Operators who copied a template, call a script or require a check by name: the names below changed.

| Old | New |
|---|---|
| Traefik middleware `tinysesam-cookies-weg` (`deploy/forward-auth/traefik.yml`) | `tinysesam-strip-cookies` |
| Traefik middleware `tinysesam-auth-redaktion` (example) | `tinysesam-auth-editors` |
| nginx location `/auth/forward-redaktion` (example, `nginx-path.conf`) | `/auth/forward-editors` |
| nginx variable `$ts_ck_zu` (`nginx.conf`, `nginx-path.conf`) | `$ts_ck_latch` |
| compose anchor `x-haertung` / `*haertung` (`deploy/forward-auth/docker-compose.yml`) | `x-hardening` / `*hardening` |
| Dockerfile stage `bau` (`deploy/forward-auth/caddy-gate/Dockerfile`) | `builder` |
| Response text `Kein Zugriff: fehlende Rolle.` (403 of `Caddyfile`, `Caddyfile.gate`, `nginx-path.conf`) | `Access denied: missing role.` |
| Example role names `redaktion` / group `mitarbeiter` in the templates and in `docs/OPERATIONS.md` | `editors` / `staff` |
| `deploy/forward-auth/acceptance.sh`: functions `pruefe`, `holen`, `zur_anmeldung`, variables `kopf`, `pfad`, `praefix`, `rot` | `check`, `fetch`, `to_sign_in`, `head`, `path`, `prefix`, `failed` (output unchanged) |
| `scripts/_image_probe.sh`: variables `ABBILD`, `WARTEN_S`, default image `tinysesam-probe:lokal`, German progress and error texts | `IMAGE`, `WAIT_S`, `tinysesam-probe:local`, English texts |
| `scripts/check.sh`: German messages (`Nur Text — Hygiene grün`, `✓ alles grün`, `Kein Python mit FastAPI …`) | `text only — hygiene green`, `✓ all green`, `No Python with FastAPI …` |
| Workflow job `pruefen` (`release.yml`) — **required check** | `verify` |
| Workflow job `bauen` — **required check** | `build` |
| Workflow job `pruefsummen` — **required check** | `checksums` |
| Workflow job `abbild-probe` — **required check** | `image-probe` |
| Workflow job `generalprobe-ziele` — **required check** | `rehearsal-targets` |
| Workflow job `generalprobe` — **required check** | `rehearsal` |
| Workflow job `generalprobe-beglaubigen` — **required check** | `rehearsal-attest` |
| Workflow job `image-beglaubigen` (tag only) | `image-attest` |
| Image tag of the dry run `trockenlauf`; registry user, password, tag and artifact `generalprobe`, `generalprobe-sbom`, `generalprobe.txt` | `dry-run`; `rehearsal`, `rehearsal-sbom`, `rehearsal.txt` |
| `.github/bau/`, `.github/generalprobe/` | `.github/packaging/`, `.github/rehearsal/` |
| `.github/audit/werkzeuge.in`, `.github/bau/werkzeuge.in` | `.github/audit/tools.in`, `.github/packaging/tools.in` (pins and hashes unchanged) |
| `audit.yml` resolutions `neu`, `boden`, `bau` (comments, temp files) | `newest`, `floor`, `build` |
| `ci.yml`: `baum-vorher.txt`, `bilder` | `tree-before.txt`, `images` |
| `.gitignore` / `MANIFEST.in` pattern `.befunde-*` | `.findings-*` |
| Dependabot group `alle` (`.github/dependabot.yml`, all comments now English) | `all` |
| Backlog `tags:` (`sicherheit`, `betrieb`, `doku`, `konten` … in 28 entries) | `security`, `operations`, `docs`, `accounts` … |
| `/seite` in the HTTP-contract example of the gateway callback (`API.md`) | `/page` |

The required checks of branch protection are the job names: the seven `release.yml` jobs above have to be switched to
the new names before the next merge.

**Docs.** `docs/OPERATIONS.md` pointed to names that no longer exist: `auth.store.schreibprobe()` → `write_probe()`,
`Store.loeschsperre` → `deletion_guard`, the setting `allowlist_nach_idp_entzug` → `allowlist_after_idp_revocation`,
`uhr_stand` → `clock_state`, `panel_sperren_bis` → `panel_lock_until`, the rate-limit bucket `wechsel` → `change`,
`login_attempt.offen` → `pending`, `<quelle>_kennung_geloest` → `<source>_identifier_unbound`, the identifier
collision message (`identifier '<x>': user_id=…`), the column `quelle` → `source`; the quoted log texts are the real ones
(`Healthcheck: database not writable`, `Open transaction found on the database connection …`,
`Redis rate limit unreachable …`, `LDAP directory unreachable (…)`, `… stored values rewritten to the English names`);
the examples use English names (`report`, `part`, `boss`). The resource example `fotos` in the READMEs is `photos`.
The backlog entries T-8, T-13, T-15 and T-27 name the current identifiers.

**Guards.** `tests/test_english_code.py` reads the non-Python files too (shell, workflows, compose, Dockerfiles, the
Caddy/nginx/Traefik templates, the `.in` lists, `pyproject.toml`, dot files; the file and directory names under
`.github/`, `deploy/`, `scripts/`; the English docs; the backlog tags) with the same word list and the same
exceptions. What the shared kit dictates (`_nur_text.sh`, `_residue_check.sh --seit`, `CI_KERNE`) stays in the kit's
spelling. `tests/test_repo.py` checks the other direction: every dotted Python name in the live docs (`auth.…`,
`Store.…`, `TinySesam.…`, `TinySesamConfig.…`, in backticks or code blocks) has to be defined by the package; old names
stay where the docs talk about the past (`tests/_german_words.history_lines`: old → new pairs, version numbers,
"German", `## Rollback` sections). Mutations: a German function in `acceptance.sh`, a German job id in `release.yml`,
the German response in the `Caddyfile`, a German log text in `OPERATIONS.md`, a German directory under `.github/`,
`auth.store.schreibprobe()` back in `OPERATIONS.md` — each turns the suite red.

### Changed — runtime texts are English (T-29)

- **Log lines, exception messages, CLI output, start-up warnings and the replacement texts of deprecated names are
  English now.** Whoever greps the service log for the old German wording has to adjust the filter. The fail2ban
  filters under `deploy/fail2ban/` are unaffected: `failed login`, `failed verification … reason=` and the other
  keywords were English before. The LDAP line "directory unreachable" now carries `reason=` instead of `grund=`.
- **Configuration check:** the findings of `TinySesamConfig.validate()` / the constructor (`config_check.check_config`)
  are English; with `lang="de"` they are the German texts of before (catalogue `config_check._DE`, English template as
  key; `tests/test_config_gate.py` checks that every template has a German version with the same placeholders).
- **E-mails** (sign-in link, password reset, invitation, address confirmation and change notice, lockout notice, …) now
  come from `messages.py` (`mail.*`): English by default, the previous German wording with `lang="de"`. The account
  page and the "no HTTPS" bar of the admin panel are translated the same way (`templates._ACCOUNT_TEXT`,
  `admin._WARN_HTTP`).
- `vault.load_key` returns its source as `environment` / `file` / `memory` / `beside_db` / `beside_db_new` (was
  `umgebung` / `datei` / `speicher` / `neben_db`); it only appears in `TinySesam._key_name_origin` and in the CLI output.
- `scripts/_api_docs.py` writes the English headings and no longer strips a German "stattdessen" prefix.
- **Still German on purpose:** the German user interface itself (`lang="de"`, `i18n/`) and the shared test kit
  (`tests/_kit/`, `tests/voraussetzung.py`, `scripts/_backlog.py`, managed by `repokit sync`). The database names
  and the private identifiers were German when this entry was written and are English since the entry "database names,
  identifiers and comments are English; schema 16"; the stored and logged vocabulary is English since schema 15.

### Changed — database names, identifiers and comments are English; schema 16 (T-29 follow-up, PO decision 2026-10-29)

Everything that was still German in the repository is English now, except the German interface texts and the shared
test kit. Done **once, without an alias or a transition** (before 1.0; no promised name of tier A or B changes: the
guard `tests/test_api_surface.py` measured 0 breaks and 0 extensions on tiers A and B). Data that is stored is migrated.

**Operators: take a backup before the update** (`tinysesam backup`, not `cp`). The first start renames the German
names inside the database file in one transaction and logs it at level INFO (the gateway image's log shows WARNING and above, so the line is not visible there; `PRAGMA user_version` shows 16) (`Database names renamed to English (schema
16) …`); a second start changes nothing, also on a read-only file. A file with old names that cannot be written does not
start (the new code needs the new names): mount it writable once. Schema 16 is a migration forward only: the hand-written rollback SQL and its test (E) in
`tests/test_db_names_migration.py` are dropped. The one way back is the backup from before the update: `restore` it
(with the OLD image the option is `restore … --ja`; same `TINYSESAM_SECRETS_KEY`), then start the old image. Never go
back without the restore: 0.24.13 on a migrated file aborts in the `Store` constructor (`no such column: quelle`),
the gateway restarts in a loop and creates empty tables with the old names meanwhile (the newer version merges them
correctly). A read-only mounted folder cannot hold a WAL database at all, so `restore` onto it fails as well
(`docs/OPERATIONS.md`, "Rollback of the English database names (schema 16)"). If you read the database with your own SQL (reports, dashboards), use the new names:

| Up to schema 15 | Since schema 16 |
|---|---|
| table `namensbindung` (`quelle`, `bis`) | `name_binding` (`source`, `until`) |
| table `oidc_sitzung` (`geprueft_at`, `erfolg_at`) | `oidc_session` (`checked_at`, `success_at`) |
| table `gate_abgemeldet` | `gate_signed_out` |
| table `fehlserie` (`topf`, `art`, `anzahl`, `seit`, `zuletzt`) | `failure_series` (`folded`, `kind`, `count`, `since`, `last_seen`) |
| `users.topf_name`, `topf_mail` | `folded_name`, `folded_mail` |
| `users.idp_bestaetigt_at` | `idp_confirmed_at` |
| `users.name_versuch_ab`, `mail_versuch_ab`, `name_audit_ab`, `mail_audit_ab` | `name_attempt_from`, `mail_attempt_from`, `name_audit_from`, `mail_audit_from` |
| `users.name_quelle`, `name_selbst_gewaehlt` | `name_source`, `name_self_chosen` |
| `federated_identity.quelle`, `kennung`, `gebunden_at`, `name_topf` | `source`, `identifier`, `bound_at`, `directory_name_folded` |
| `session.zuletzt`, `andere_beenden`, `bleiben_gewaehlt`, `nachfolger` | `last_seen`, `end_others`, `stay_chosen`, `successor` |
| `login_attempt.offen` | `pending` |
| indexes `idx_fed_quelle_user`, `ix_fed_name_topf`, `ix_users_topf_name`/`_mail` | `idx_fed_source_user`, `ix_fed_directory_name_folded`, `ix_users_folded_name`/`_mail` |
| triggers `trg_users_topf_name`/`_mail`, `trg_users_wechsel_name`/`_mail`, `trg_users_kennung_insert`/`_update` | `trg_users_folded_name`/`_mail`, `trg_users_change_name`/`_mail`, `trg_users_identifier_insert`/`_update` |
| `setting` keys `allowlist_nach_idp_entzug`, `idp_bestand_gesetzt`, `name_quelle_nachgetragen`, `name_selbst_nachgetragen`, `uhr_stand`, `panel_sperren_bis`, `foederation_seit:<source>` | `allowlist_after_idp_revocation`, `idp_inventory_set`, `name_source_backfilled`, `name_self_backfilled`, `clock_state`, `panel_lock_until`, `federation_since:<source>` |
| `federated_identity.identifier` placeholder `~ohne-kennung:<…>` | `~without-identifier:<…>` |

- **Migration** `Store._english_names`: runs before the schema script, only if an old name is present; drops the old
  indexes and triggers first, renames columns and tables, rewrites the six setting keys, the `foederation_seit:` prefix
  and the placeholder prefix. A table that exists under the old and the new name (an older version wrote into a migrated
  file without the SQL) is merged; a doubled column is left alone with a warning. Idempotent.
- **Internal string values** (not stored, no migration): the OIDC refresh result kinds `fehler`/`abgelehnt` →
  `error`/`rejected`, the pending marker `schwebend` → `pending`, the message kind `fehler` → `error` and the CSS classes of
  the message box (`meldung`, `meldungen`, `meldung.fehler`, `tsbg-quelle` → `notice`, `notices`, `notice.error`,
  `tsbg-source`; custom CSS that targets them has to follow), the rate-limit and log-once keys, the request-state key
  `tinysesam.csrf_neu` → `tinysesam.csrf_new`, the placeholder username prefix `reserviert-` → `reserved-` (accounts that
  already carry the old prefix keep their name; nothing depends on it), the example route `/sensibel` → `/sensitive`.
- **Identifiers**: about 3,100 German names (functions, methods, classes, parameters, variables, constants, attributes)
  in `tinysesam/`, `web/`, `examples/`, `scripts/` and `tests/` renamed; module `tinysesam/_vokabular.py` →
  `_vocabulary.py`. Parameters that were German and are English now include `Store.reserve_attempt(series=, as_pending=)`,
  `Store.clear_fails(since=)`, `TinySesam.maybe_promote_admin(email_confirmed=, factor=)`,
  `TinySesam.record_login(attempt=, source=, account=)` and `TinySesam.forward_login_url(direct=)` — **the last three are
  deprecated tier-C names** (removed by 1.0): their parameter names changed, so a caller that still passes the old
  keyword names to such an alias breaks one release earlier than announced (baseline updated, 0 changes on tiers A/B).
  Command line options of the maintainer scripts: `scripts/_release.py --pruefen` → `--check`,
  `scripts/_codeql.py --zeigen` and `scripts/_codeql_backlog.py --zeige` → `--show`.
- **Comments, docstrings and test descriptions** that were still German are English (finding ids `…-umgehung-…` →
  `…-bypass-…`). German texts that are quoted on purpose (old values, `lang="de"` expectations, German output) stay in
  backticks or quotation marks.
- **The guard** `tests/test_english_code.py`: a German word in an identifier, a file name, a SQL name (the schema and every
  SQL string of the package) or in a comment or docstring (outside `backticks` and quotation marks) makes the suite red.
  The word list is `tests/_german_words.py`; the exceptions are explicit and small (the kit files and the names they
  define, the migration code that has to name the old names). Self-test: every kind of finding is found in a probe, English
  twins and quoted old values are not; mutations: a German method, parameter, class, table or column (also in
  `store.SCHEMA` and in a query), comment and docstring put into real source text turn it red.
- **Left as it is, deliberately:** the German interface texts (`lang="de"`, `i18n/`), the shared test kit (`tests/_kit/`,
  `tests/voraussetzung.py`, `scripts/_backlog.py`, `scripts/_nur_text.sh`, `scripts/_residue_check.sh`, `.githooks/pre-push`
  and the kit-managed `dependabot-auto-merge.yml`; they change with `repokit sync`), the legacy values that the migrations read (`tinysesam/_vocabulary.py`, `Store.KEY_KINDS_OLD`), German test
  data (names, passwords, German UI expectations) and the deliberately German probes of the name guards (built from source
  text so that the code itself stays English).

### Changed — stored and logged vocabulary is English; schema 15 (T-29)

**Operators: read this before updating.** Take a backup first (`tinysesam backup --db …`; a plain copy of the `.db` file
misses the WAL). The first start with this version rewrites the stored values once (schema 14 → 15, idempotent — a
second run changes nothing). An older version can still open the migrated file but shows the new English names as
unknown (see "Rollback to 0.24.x (schema 15)" in `docs/OPERATIONS.md`).

- **Audit event names** (`audit.event`): `oidc_widerruf` → `oidc_revoked`, `lockout_serie` → `lockout_series`,
  `oidc_unbestaetigt` → `oidc_unconfirmed`, `api_keys_ruhen` → `api_keys_dormant`, `sperrhinweis` → `lockout_notice`,
  `recovery_verwaist_geloescht` → `recovery_orphan_deleted`, `login_lokal` → `login_local`, and the per-source families
  `<source>_kennung_{abgewiesen,gebunden,geloest,ungueltig,wechsel}` → `<source>_identifier_{rejected,bound,unbound,invalid,change}`,
  `<source>_namensbindung_zu` → `<source>_name_binding_closed`, `<source>_ohne_kennung` → `<source>_without_identifier`
  (source = `oidc`, `saml`, `ldap`). The complete tables are in `tinysesam/_vocabulary.py`.
- **Keys in audit details and in the security log**: `grund=` → `reason=`, `konto=` → `account=`, `quelle=` → `source=`,
  `durch=` → `by=`, `akteur=` → `actor=`, `alt=`/`neu=` → `old=`/`new=`, `kennung=` → `identifier=`, `art=` → `kind=`,
  `anzahl=` → `count=`, `fehlversuche=` → `failed_attempts=`, … and the values behind them (`kein_konto` → `no_account`,
  `konto_gesperrt` → `account_locked`, `falsches_geheimnis` → `wrong_secret`, `betreiber` → `operator`,
  `lokal` → `local`, `unban=ja|nein` → `unban=yes|no`, …). Existing rows are rewritten by the migration
  (`Store._vocabulary_english`); only whole `key=` tokens are touched, never free text. Code that reads audit rows
  understands both forms, so rows written by an older version after a rollback are not lost.
- **Substitute name** of a deleted account in the audit log: `gelöscht#<id>` → `deleted#<id>`. **Database trigger message**:
  `tinysesam: kennung vergeben` → `tinysesam: identifier taken` (the triggers are replaced on start; both messages are
  recognised when caught). **Series kind** `pin_folge` → `pin_chain` (`fehlserie.art`).
- **HTTP header** of `/auth/forward`: `X-TinySesam-Reason: app-fehlt|app-veraltet|app-abgemeldet` →
  `app-missing|app-stale|app-signed-out`. Proxy rules that match the old values must be updated.
- **Message placeholders** `{grund}` → `{reason}` and `{rollen}` → `{roles}` in `messages.py`. A custom text added with
  `add_messages` that still uses the old placeholders shows them unreplaced; rename them.
- **CSS variables** `--ts-bild-grund|-decke|-decke-rand|-staerke|-hell` → `--ts-image-base|-overlay|-overlay-edge|-strength|-brightness`.
  A `brand_css` that sets the old names has to be updated.
- **fail2ban — update the filters together with the release.** Every log line a filter under `deploy/fail2ban/` matches now
  states its cause as `reason=` (never `grund=`). The lines of the OIDC "account disabled" case and the passkey failures
  (`failed verification … method=oidc|passkey`) used `grund=` before, so the filter `tinysesam-verify-filter.conf` did **not**
  match them; it matches them now, which means such attempts count towards the ban. `tests/test_fail2ban_reason.py` checks
  every call site against the filter expressions.

### Changed — Python 3.13–3.15 (test kit 0.37.0)

- The matrix runs 3.13/3.14/3.15, `requires-python` is `>=3.13` (the last three stable Python series; 3.15.0 was released on 2026-10-09).
- CI: Where xmlsec has no wheel (3.15), lxml is built from source against the same libxml2 — otherwise SAML fails with "libxml2 library version mismatch". The nightly prerelease is now 3.16.

### Changed — Test kit 0.36.3: text fast path, text check, pins of the auto-merge template

- If a revision changes only text on the kit's allowlist (`*.md` in the root, `docs/`, `backlog/`,
  `changelog.d/`), `scripts/check.sh` runs only `tests/test_repo.py` (hygiene, links, anchors, frontmatter) instead of
  the full suite; the required checks still run and report green. Decision: `scripts/_nur_text.sh`, when in doubt the
  full suite.
- New check for dead links and anchors as well as broken frontmatter in Markdown.
- Dependabot no longer bumps `actions/create-github-app-token` here (`ignore`): The template owns the pin, it
  arrives with `repokit sync`. Before, every such PR never went green.
- Audit tools: certifi 2026.10.19 and uv 0.13.4 (PYSEC-2026-4320/-4321). The Dependabot PRs each bumped only one
  of the two, so the required check `audit` stayed red on every one.
- certifi 2026.10.19 in the gateway image as well (`deploy/gateway/requirements.txt`, PYSEC-2026-4320).

### Changed — Auto-merge with a GitHub App (kit 0.34.0)

- The auto-merge rebases stale Dependabot branches using an app token; merging is done with the app token,
  and the push starts the workflows on main by itself. In the `workflow_run` workflow, `tests/test_repo.py` allows exactly
  `actions/create-github-app-token` (by SHA) and `gh pr update-branch` in the job with write permission.

### Changed — Pages actions merge by themselves, acceptance after the merge (kit 0.32.0)

- `actions/configure-pages`, `upload-pages-artifact` and `deploy-pages` run only on main; there is no
  public probe for `deploy-pages`. Their updates now merge by themselves (`NACH_MERGE_ABGENOMMEN`),
  the follow-up run of `pages.yml` accepts them. If it fails, the old site stays online, and the red run
  is reported.

### Changed
- **The gateway lock list may carry a higher lower bound than the package** (`tests/test_repo.py`): Until now the test
  required equality between `deploy/gateway/requirements.in` and `pyproject.toml`. As a result, every uv PR from
  Dependabot stayed red (#159), because it bumps only `requirements.in`. Now the same packages apply, with no bound below
  that of the package. This way gateway updates merge by themselves, and the package's minimum version stays unchanged.
- **Dress rehearsal on every PR** (PO 2026-10-11, "automate everything without breaking anything"): The jobs
  `generalprobe*` in `release.yml` run the actions that so far ran only on the tag against throwaway targets on the
  runner (`.github/generalprobe/`). Login and push go to a local registry, the SBOM comes from the image pushed
  there, wheel and sdist go to a local package server, and only a probe file is attested.
  This way their updates merge by themselves too. `tests/test_repo.py` requires that every action of the tag runs in the same
  version in the rehearsal and that the rehearsal attestation never attests an artifact.
- **Auto-merge from the repokit template** (kit 0.30.2): The exception for this repo is now the rule for all
  repos. Merging happens as soon as every required workflow is green for exactly this head.
- **Dependabot merges everything the required checks accept, majors included** (PO 2026-10-11, deliberate exception for this
  repo). Only PRs with foreign commits, red required checks and actions that run only on the tag remain manual. Such a
  PR stays open and reaches the PO as a notification. The waiting period of three days stays.
- **`docker-compose` (deploy/forward-auth) is now accepted**: New step in the job `gate-caddy`. It resolves the
  compose file, pulls every image by tag and digest and checks the Caddyfile with exactly the Caddy from the
  compose file. This way these PRs merge by themselves too.
- **`gate-caddy` is a required check.** It was previously missing from the branch protection. A Dependabot PR for the
  `caddy-gate` image could therefore merge before the job had finished.

## [0.24.13] — 2026-10-11

**Who needs it:** everyone with `csp='strict'` (default). No API break, no new schema.
**Behavior change:** The CSP of the built-in pages carries `form-action`. Forms may now only submit to the own
site and to the targets from the own configuration, or be redirected there.

### Security
- **CSP: `form-action`** (DAST 2026-10-11, ZAP 10055-13 "Failure to Define Directive with No Fallback"): The directive
  does not fall back to `default-src` — an injected form was previously allowed to submit anywhere. Now
  `form-action 'self'` plus the targets TinySesam itself redirects to: `base_url`, the OIDC issuer and its
  logout endpoint (once loaded), the SAML IdP as well as `trusted_redirect_hosts` and client hosts as `name:*`
  (`safe_next` allows any port there). Only `'self'` would have broken, in Chrome, every redirect after submitting to a
  protected host (signing in with `next`, signing out at the provider, "Continue as …") — Chrome checks
  `form-action` there too, Firefox does not. Browser test `tests/test_csp_form_action.py`: A redirect to an
  allowed host arrives, a form to a foreign origin is blocked; two mutations red.

## [0.24.12] — 2026-10-11

**Who needs it:** apps with their own TinySesam behind a TinySesam gateway. No API break, no new schema;
without `cookie_prefix` everything stays as it was.

### Added
- **`cookie_prefix`** (default `tinysesam_`): Prefix of the cookies of this installation — session, CSRF, approval and the
  flow cookies of OIDC, SAML and passkey. For an app with its own TinySesam **behind** a TinySesam gateway:
  Its proxy templates strip every `tinysesam_*` cookie before the app (B-20), including its OIDC flow cookie — the
  return from the provider was rejected ("without matching flow cookie"), and one landed back at the login. With e.g.
  `cookie_prefix="myapp_"` its cookies get through. Explicitly set names and the gateway's cookies
  (`__Host-tinysesam_gate|link|linkflow`) stay. The config check rejects a broken prefix and a gateway
  (`forward_auth_enabled`) with a foreign prefix — the templates would otherwise no longer strip its session.
  Test `tests/test_cookie_prefix.py` plays through start → proxy rule from `Caddyfile.gate` → return.

### Changed
- **Lock list of the gateway image: Dependabot regenerates it completely (uv instead of pip).** New input
  `deploy/gateway/requirements.in` (= `dependencies` + extra `gateway` + setuptools, replaces `bau.in`), header with the
  `uv pip compile` command line. The pip ecosystem bumped the list line by line and did not carry over new transitive
  dependencies (#126). `tests/test_repo.py` keeps input and pyproject equal, checks the command line and that no
  folder belongs to pip AND uv at the same time; auto-merge accepts `uv`.
- Dependencies of the gateway image (fastapi 0.142.2, cryptography 50.0.2) and of the audit tools (uv 0.12.23 among others)
  bumped, hash lists regenerated. fastapi 0.142 newly needs `opentelemetry-api`; Dependabot's line update (#126)
  did not pick up the new dependency, image build and audit went red.

## [0.24.11] — 2026-10-10

**Who needs it:** gateways in `direct` mode. No API break, no new schema.
**Behavior change:** In `direct` mode, the "Signed out" page returns to the application by itself after 10 seconds.
Whoever wants to leave it standing sets `forward_logged_out_sec` to 0.

### Added

- **"Signed out" continues on** (`forward_logged_out_sec`, default 10, 0–300; gateway
  `TINYSESAM_FORWARD_LOGGED_OUT_SEC`):
  - After "sign out everywhere" the page stays that long, with a running-down bar, then it goes to the application.
    The gate forwards on to the provider, and a new sign-in begins there.
  - A `meta refresh` in the head, no script. The bar is pure CSS and is dropped under `prefers-reduced-motion`.
  - Applies on the app host (`/.tinysesam/after-logout`) and on the gateway (`/auth/gate/logged-out`), only in
    `direct` mode. In `page` mode the login page itself shows the sign-out.
  - Tests in `tests/test_gate_link.py` and `tests/test_logout_modes.py`. The mutations "never continue" and
    "continue in `page` mode too" are red.

## [0.24.10] — 2026-10-09

**Who needs it:** everyone who lifts the fail2ban ban of an IP after a successful sign-in. No API break.

### Added

- **`login ok … unban=ja|nein`** in the security log:
  - `ja` appears only if there is no failed attempt against a **different** account from this IP within the lockout window. Own
    typos beforehand do not interfere.
  - This way an attacker with an own account cannot lift their ban by signing in between two volleys.
  - Test in `tests/test_password_repetition.py`. The mutation "always ja" is red.

## [0.24.9] — 2026-10-09

**Who needs it:** everyone with password sign-in whose users have devices with an old password, and everyone with
background images. No API break, no new schema.
**Behavior change:** The same wrong password from the same IP to the same account now counts only once. Whoever wants the
old behavior sets `password_repeat_memory` to 0.

### Added

- **Repeated passwords count once** (`password_repeat_memory`, default 5; `password_repeat_window_sec`, default
  24 h; both adjustable in the panel):
  - A phone that keeps asking at regular intervals with the old password locks neither account nor IP, and fail2ban does not ban it.
  - The repetition gets the same 401 and appears as `login_repeat` in the audit and as `INFO repeated login …`
    in the security log.
  - Only 8 bytes of PBKDF2 (20,000 rounds, salt from a derived subkey) are remembered, in memory only.
  - Every other wrong password counts in full.
  - `tests/test_password_repetition.py`. The mutation without fingerprint is red (429 from the sixth attempt).
- **`INFO login ok user=… ip=… method=…`** in the security log for every complete sign-in.

### Changed

- **Background images brighter and there faster:**
  - New tokens `--ts-bild-staerke` (.6) and `--ts-bild-hell` (.8), the darkening is lighter.
  - The first image appears after 0.5 s instead of 3 s.
- The logger `tinysesam.security` now writes to the file from INFO instead of WARNING.

## [0.24.8] — 2026-10-09

**Who needs it:** everyone whose pages should get their own look. No API break, no new schema.
**Behavior change:** Without `brand_icon`, the built-in pages now carry a built-in favicon. Whoever wants none
sets `brand_icon="none"`.

### Added

- **Background images** (`brand_backgrounds`, `brand_background_seconds`, `brand_background_credit_text/_url`; gateway
  `TINYSESAM_BRAND_BACKGROUNDS…`):
  - Several images cross-fade slowly, with a very dark darkening layer over them. With "reduce motion" the
    first one stands still. A discreet source credit appears at the bottom right.
  - The images are in the nonce-protected page `<style>`, never in `style=`. The strict CSP stays in place and releases
    for images exactly the origins of the https addresses entered.
  - The configuration check (already in the constructor) rejects addresses with quotation marks, parentheses, backslash or
    spaces (CSS breakout), as well as `javascript:` and `//`.
  - In the gateway, foreign addresses are allowed only with `TINYSESAM_BRAND_BACKGROUNDS_EXTERN=1`, otherwise startup aborts.
  - `tests/test_background.py`. Two mutations are red: without character check and without CSP extension.
- **Built-in favicon:** a plain key as a `data:` URI that switches between light and dark. Without a
  favicon the browser requests `/favicon.ico`, which in front of a gate is a protected path.

## [0.24.7] — 2026-10-08

**Who needs it:** gateways in front of several applications of a company or brand. No API break, no new schema. Without
the new setting nobody sees anything new.

### Added

- **Brand in front of the applications** (`gate_brand`, in the gateway `TINYSESAM_GATE_BRAND`): If set, the
  login page is titled "Sign in to <brand>" and names the application below it ("App: <name>", from `forward_apps`). Without a brand
  it stays at "Sign in to <application>". `tests/test_gate_brand.py` covers both cases, the application without a name and
  the escaping (mutation: brand ignored → red).
  With a brand the page title is "<brand> Login".
- **Favicon in the gateway** (`TINYSESAM_BRAND_ICON` → `brand_icon`, so it applies to all built-in pages). Only
  values from the own origin are allowed: a path `/…` or a `data:image/…` URI. A foreign URL, `//…`, `javascript:` or
  `data:text/…` aborts startup, because otherwise every visitor of the login page would contact third parties. Tested,
  the mutation without the check is red.

### Changed

- **CI: `release.yml` does not load buildx from the Actions cache** (`cache-binary: false` on
  `setup-buildx-action`, zizmor `cache-poisoning`, hardening baseline M6/B1). PR runs fill the cache too;
  in the workflow that publishes, the tool should not come from it.
  `tests/test_repo.py` requires the setting (mutation: line removed → red). No release needed.

## [0.24.6] — 2026-10-08

**Who needs it:** everyone with the built-in pages. No API break, no new schema. **Whoever has custom CSS**
(`brand_css`) and styled `.err`, `.ok` or the gray hint line of the login page there: These messages
are now `.meldungen > .meldung.{info|ok|warn|fehler}`.

### Changed

- **Messages as separate boxes below the card, each with an icon.** Until now every page put its message into the
  card itself: errors as a red line (`class=err`), success as `class=ok`, the hint after signing out as a gray line.
  Now there are four kinds: hint ⓘ, success ✓, warning ⚠ and error ⊗. Each is a separate box below the card,
  equally wide, with `role=status` or `role=alert`. The icons are inline SVG in `currentColor` (nothing is
  loaded), the colors come from the existing tokens `--ts-{info,ok,warn,err}-*`. Converted are sign-in,
  TOTP, registration, login link, forgot and reset password, step-up, PIN, resource unlock and "Link
  invalid". The admin panel (wide layout without card) keeps its warning bar.
- `_page`/`_doc` have a slot below the card (`unten`).

## [0.24.5] — 2026-10-08

**Who needs it:** operators of the central gateway with login mode `page`. No API break, no new schema.

### Changed

- **After signing out, straight to the login page** with the hint "You have been signed out." instead of an intermediate page
  "Signed out → Sign in again" whose only button led exactly there. This applies to the return from the provider
  (`/.tinysesam/after-logout`) and to `/auth/gate/logged-out`, in the code exchange with login mode `page`. The
  hint travels along in the flow (`/.tinysesam/start?abgemeldet=1` → login page). In `direct` mode the
  "Signed out" page remains, because there would be no login page of its own there.
- The login page can show a hint without error character (`info`).

## [0.24.4] — 2026-10-08

**Who needs it:** operators of the central gateway with login mode `page`. No API break.

### Changed

- **The login page in the code exchange shows the app** ("Sign in to <app>" instead of the installation name): The
  path from the gateway to the sign-in now carries `gate_host`, the name is supplied by `forward_apps`.

## [0.24.3] — 2026-10-08

**Who needs it:** operators of the central gateway with app hosts that are also reachable bypassing it (e.g. directly
in the VPN). No API break, no new schema.

### Added

- **`/auth/gate/logged-out?host=…`** on the gateway: "Signed out" with "Sign in again" to exactly this app. For
  paths on which the app host has no TinySesam in front of it. There the app's proxy can pass `/.tinysesam/logout`
  on to the gateway and ends up here.
- **`TINYSESAM_OIDC_NAME`** in the gateway: label of the sign-in button (default "SSO").

### Changed

- Signing out at the gateway without a session (`/auth/gate/logout`) now leads to this page instead of to
  `/.tinysesam/after-logout` of the app host, which a path bypassing the gate does not know.
- **CI: every job with `timeout-minutes`** (measured maximum duration × ~3, e.g. `repeat` 30, `full` 15, `image` 30)
  and `apt-get` with `Acquire::Retries=3` and `Acquire::http::Timeout=30`. Before, GitHub's default of 360 min applied,
  and a hanging Ubuntu mirror blocked PR #135. `tests/test_repo.py` requires the limit in all 20 jobs.

## [0.24.2] — 2026-10-07

**Who needs it:** operators of the gateway (`tinysesam.gateway`). No API break, no new schema.

### Added

- **Start page of the gateway:** `/` shows signed-in users "Signed in as …" with sign-out (POST, CSRF), otherwise it goes
  to the sign-in. Until now the gateway's address answered with `{"detail":"Not Found"}` in the browser.
  New page `gateway_home` (replaceable via `set_template`).
- **Error pages in the gateway:** Browsers get the error page in the branding (`install_error_pages`), API clients
  still get JSON.

### Changed

- Instead of Starlette's English default text ("Not Found"), error pages show the text of the configured language,
  where there is one (`error.404`, `error.405`). Custom messages stay unchanged.

## [0.24.1] — 2026-10-07

**Who needs it:** everyone who runs 0.24.0 as a central gateway (`gate_link_enabled`). No API break,
no new schema.

First operation of the central gateway (0.24.0) in the browser over the public path — three findings.

### Fixed

- **Signing out "everywhere" left the session on the gateway in place** if the app had already been signed out "only here"
  beforehand: Without a link, the app host did not know the session. Now it forwards to
  `/auth/gate/logout?host=…` on the gateway, where it ends (with provider logout). From a foreign site,
  the confirmation prompt comes first on the app host (logout CSRF); without a session, also at the gateway back to
  `after-logout` instead of in circles.
- **False alarm at startup:** "Forward auth without cookie_domain … separate sign-in per host" also appeared with
  `gate_link_enabled`, where host-only is intended.

### Added

- **`TINYSESAM_LANG`** (`en`, `de`) in the gateway — until now its pages were always English. Unknown values
  are a startup error.

## [0.24.0] — 2026-10-07

**No break** of the public API — an extension: a central gateway for many apps, without the
session ever reaching an app.

**What stands out on update:**

- **Schema 14:** The first start creates the table `gate_link`. An older version opens the file with the
  warning "newer schema version" and leaves the table in place.
- Without `gate_link_enabled` nothing changes.

### Added — Central gateway with code exchange (T-26)

- **`gate_link_enabled`** (gateway: `TINYSESAM_GATE_LINK=1`): One TinySesam protects many app hosts without
  the session cookie being on the parent domain. An app host gets only its own link cookie (`__Host-tinysesam_link`) via `/.tinysesam/start` →
  `/auth/gate/authorize` → `/.tinysesam/callback`,
  valid exclusively for it. The one-time code is valid for 120 s, exactly once, only for its host and only in
  the browser that began the flow (binding cookie). `rd` accepts only paths of the app host.
- `/auth/forward`, sign-out (`/.tinysesam/logout`, `after-logout`) and "Continue as …" understand the
  link; signing out "everywhere" at one app ends the session at the gateway. "Sign out only here" releases the
  link and lets the next exchange run via "Continue as …".
- Configuration check: not together with `cookie_domain`, not without gate token and `base_url`.
- **Schema 14:** table `gate_link` (additive).

## [0.23.0] — 2026-10-07

**No break** of the public API — extensions only (`tests/api_surface.json`). New is the gate in front of
third-party applications ([M-6](backlog/M-6-gate-in-front-of-third-party-apps.md)): gate token, login and logout modes,
share exceptions, measurement and acceptance.

**What stands out on update:**

- **Schema 13:** The first start creates two tables (`gate_abgemeldet`, `oidc_id_token`). An older
  version then opens the file with the warning "newer schema version" and leaves both in place.
- **Gateway (`oidc_gateway()`, image):** Whoever is not signed in now goes **directly
  to the provider** when requesting a page (`forward_login="direct"`), instead of first seeing the login page. Back to the previous
  behavior: `TINYSESAM_FORWARD_LOGIN=page`.
- **Gateway:** `oidc_rp_logout` is now on — signing out also ends the session at the provider, with
  `id_token_hint`. For the return at the provider, enter `https://<app>/.tinysesam/after-logout` as the Logout
  Callback URL (`docs/OPERATIONS.md`, checklist).
- **Several OIDC clients:** A session without approval for an application now goes to the provider instead of
  into a loop (B-2) — whoever worked around this so far can remove the detour.
- The Caddy templates pass `/.tinysesam/*` to TinySesam and have a (switched-off)
  share block. Whoever maintains their own version: adopt both blocks, otherwise signing out at the
  application leads nowhere.

### Added — Measurement and acceptance of the gate (T-24)

- `scripts/gate_measurement.py` (with `hey`): With 20 simultaneous requests, the path via
  `/auth/forward` manages about 3,200 requests per second at 6 ms median, the gate token about 40,000 at 0.4 ms.
  Result and setup in `docs/OPERATIONS.md`.
- `deploy/forward-auth/acceptance.sh`: acceptance of a real deployment from the outside (sign-in,
  remote user, `/.tinysesam/*`, share path and path tricks, gate token, sign-out). The Caddy test runs
  it against the test setup.

### Added — Configuration check for gate operation (T-23)

Warnings, startup succeeds: `gate_token_ttl_sec` above 900 (revocation delay); gate without a protected
host (no token would be issued); `forward_apps` without forward auth; `forward_login="direct"` with sign-out
`all`/`ask`, but without `oidc_rp_logout` — the next page request would silently sign in again.

### Added — Share exceptions in the Caddy templates (T-20)

- Block `@share` in `Caddyfile` and `Caddyfile.gate`: public paths (share links) without
  sign-in, without identity, without TinySesam cookies. Off until `TS_SHARE_PRAEFIX` is set.
- The **raw** path is checked: With Caddy's `path` matcher, `/s/..;/admin` got through (Tomcat/Spring:
  `/admin`), and `/x/../s/a` was compared as `/s/a` but passed on raw. The rule rejects `.`-
  and `..` segments, `;`, backslash, NUL and their encoded forms; `tests/test_gate_caddy.py`
  measures 16 such paths against Caddy.
- On this path, the normal template also strips the browser's `Remote-*` headers.

### Added — Signing out at the application (T-22)

- **`/.tinysesam/logout`** on the application's host (both Caddy templates pass `/.tinysesam/*` past the
  gate to TinySesam). **`forward_logout`** (default `all`) or `forward_apps[host].logout`,
  overridable in the link with `?scope=app|all`:
  - `all` ends the session and, with `oidc_rp_logout`, the one at the provider. Back via
    `/.tinysesam/after-logout` (enter at the provider as Logout Callback URL), a "Signed out"
    page.
  - `app` ends only this application: The session stays, the host lets it through again only after "Continue as …"
    on the login page (`POST /auth/gate/resume`) or a new sign-in.
  - `ask` asks.
  From a foreign site (`Sec-Fetch-Site: cross-site`) the user is asked first, as with `/auth/logout`.
- **`id_token_hint` on logout at the provider.** TinySesam stores the sign-in's ID token encrypted
  and sends it along — together with the `client_id` of the client through which the sign-in ran. PocketID does not end
  its session without the hint, but stops at a confirmation prompt. Also applies to
  `/auth/logout`.
- `oidc_gateway()` now sets `oidc_rp_logout=True`. Gateway: `TINYSESAM_FORWARD_LOGOUT`, `logout` in
  `TINYSESAM_FORWARD_APPS`.
- New pages `gate_logout` and `gate_logged_out` (replaceable via `set_template`).
- **Schema 13:** tables `gate_abgemeldet` and `oidc_id_token`, additive. An older version opens the
  file with the warning "newer schema version" and leaves both tables in place.

### Added — Login modes in front of the gate (T-21)

- **`forward_login`**: `"page"` (library default) sends someone not signed in to the
  login page, `"direct"` sends a page request straight to the identity provider and back to the
  requested address. **`oidc_gateway()` sets `"direct"`** (PO decision 2026-10-03). A page request is recognized
  by `Sec-Fetch-Mode: navigate` (otherwise `Accept: text/html`); background requests
  continue to the login page and thus do not begin an OIDC flow of their own. `direct` requires OIDC as the
  only method, otherwise startup aborts.
- **`forward_apps`** per host: `name` (login page "Sign in to Wiki") and `login` (overrides
  `forward_login`). An unknown key or value aborts startup. Gateway:
  `TINYSESAM_FORWARD_LOGIN`, `TINYSESAM_FORWARD_APPS` (JSON).

### Fixed

- **B-2 — endless loop with several OIDC clients.** If someone was signed in but had no (valid) approval
  for THIS application, `/auth/forward` sent them to the login page, and that sent
  them — signed in — back to the application. In addition, the login page's OIDC button lost the parameter
  `app=`, the round ran via the default client, and the approval for the application never came into being. Now:
  The re-check leads directly to `/auth/oidc/start?app=…`, the login page sends a session without
  approval to the provider instead of back, the button carries `app=`, and `/auth/oidc/start` without `app` takes the
  client for the host of `next`.

### Added — Gate token: the proxy checks by itself ([ADR-9](backlog/ADR-9-gate-token-at-the-proxy.md), T-19)

- **`gate_token_enabled`** (default off; gateway: `TINYSESAM_GATE=1`): A successful check on
  `/auth/forward` additionally returns the header `X-TinySesam-Gate-Cookie` with a short-lived token
  signed with Ed25519. The proxy sets it as cookie `__Host-tinysesam_gate` on the application's host and
  then checks it itself — measured through a real Caddy: ten asset requests,
  zero calls to TinySesam. If the token is missing or expired, the previous path via
  `/auth/forward` applies, with the request's method and body preserved.
- Issued only for a full session (no API key), only for protected hosts
  (`trusted_redirect_hosts`, `oidc_clients`, `base_url`) and only after a passed check. Required
  roles are in the target group (`app.example.com|roles=admin`), a token without role information does not apply
  on a path with roles. The claims follow `forward_headers`.
- **No second secret:** The signing key is derived via HKDF from the installation's base key
  (`TINYSESAM_SECRETS_KEY` or `<db>.key`). New: `tinysesam gate-key --db …`
  prints the public key for the proxy; `auth.gate_public_key()` and `auth.gate_issuer()`
  (tier B) provide the same in code.
- New fields `gate_token_ttl_sec` (default 300, allowed 30–3600 — that is how long a revocation does not take effect
  at the proxy) and `gate_cookie_name` (form `__Host-tinysesam_<name>`, otherwise startup aborts).
  Gateway: `TINYSESAM_GATE_TTL_SEC`.
- Template `deploy/forward-auth/Caddyfile.gate`, build of a Caddy with the plugin caddy-jwt in
  `deploy/forward-auth/caddy-gate/Dockerfile` (version and digest pinned, Dependabot bumps the
  image). New CI job `gate-caddy` builds exactly this image and runs `tests/test_gate_caddy.py`
  against it.

### Changed — CI and release (for developers; nothing changes in the package)

- E2E stage: OIDC green again (T-25). The test account now belongs at the provider to a group that is approved only for
  the stage's client. On a freshly built stage all three paths run green; without the
  approval OIDC goes red.
- `tests/test_prebooking_pending.py` no longer waits a fixed time until the parallel sign-ins
  have arrived in the pending directory, but for the state itself (T-18). The suite was once
  red under load, the cause presumably exactly these wait points.
- **The number of parallel test jobs comes from the runner, not from detection.** `tests/run_all.py`
  took half of `os.cpu_count()` without `CI_TEST_JOBS`. In a container that reports all cores of the
  host, not the CPU quota: A runner with two cores on a host with twelve started six
  jobs. Now `CI_TEST_JOBS` (by hand) applies, otherwise `CI_KERNE` (set by the CI runner), otherwise 2. An
  invalid value in either of the two variables aborts. For this, `tests/test_repo.py` calls the
  kit check `pruefe_parallel_worker` (kit 0.27.1).
- `tests/test_runner.py` now checks that every suite has its own throwaway directory
  (TMPDIR, HOME, XDG_*) and that it is deleted afterwards. Until now nothing guarded that: a
  shared, never-deleted directory for all suites stayed green.
- **After a Dependabot auto-merge, CI runs on main.** With `gh pr merge --auto`, GitHub merged
  on behalf of the workflow token, and such a merge starts no workflow. After #114, neither CI nor audit, CodeQL or Pages ran on
  main. Now `dependabot-auto-merge.yml` starts via
  `workflow_run` as soon as a required workflow has finished. It waits with a deadline until GitHub reports the PR
  as mergeable, merges itself (without `--auto`, with `--match-head-commit`) and then triggers
  `ci.yml`, `audit.yml`, `codeql.yml` and `pages.yml` via `workflow_dispatch`. If a
  required check is red, the PR gets a comment instead of silently hanging.
- `tests/test_repo.py`:
  - The trigger must name exactly the required workflows, and exactly what a push to main would start is
    triggered.
  - `workflow_run` is allowed, but only without any action. Scorecard objects to it anyway only in
    combination with a checkout of the PR code.
  - 10 mutations red.
- **CodeQL is a required check** (`CodeQL (python)` and the result `CodeQL`), so codeql-action updates
  merge by themselves too. The parts of an action (`github/codeql-action/init` and
  `/analyze`) are now bumped together by Dependabot: Bumped individually they ran in different versions,
  and CodeQL aborted (#110/#111). `tests/test_repo.py` requires a shared group for every
  action with several subpaths and checks that every workflow in `PFLICHT_WORKFLOWS` runs on every
  PR.
- **Dependabot no longer bumps `pydantic-core` on its own.** pydantic pins it exactly; a
  single bump broke `pip check` in the image build and in the audit (#81, #112). The new required checks
  stopped the auto-merge of #112, as intended.
- **Dependabot updates merge by themselves if a required check accepts them** (patch and minor,
  after a 3-day waiting period). Majors and everything no required check examines remain manual; the PR
  then gets a comment saying why. Automatic are `pip` (build tools, gateway lock list,
  audit tools), `docker` (base image) and only the actions that run in a required workflow
  on the PR. Login, attestation, SBOM and PyPI upload run only on the tag and therefore
  remain manual, as does the compose example.
  `.github/workflows/dependabot-auto-merge.yml` has two jobs: The check logic runs without
  write permission. The job with write permission calls only `gh pr merge --auto --match-head-commit` or
  `gh pr comment`. `tests/test_repo.py` allows exactly these two commands, not `gh pr`
  across the board. The positive list now compares up to three words.
- **The release dry run runs on every pull request.** Until now no required check accepted the pinned
  build tools (`.github/bau`), the image's lock list (`deploy/gateway`), the
  base image in the `Dockerfile` and the build's actions. An update that breaks the sdist or the
  image was noticed only at the next tag. Now every PR builds wheel, sdist and the image
  for both platforms, but publishes nothing. The PR skips the suite in `pruefen`
  because `ci.yml` runs it on the same commit.
- **New `abbild-probe`:** The image must start before it is pushed. `scripts/_image_probe.sh`
  builds it, starts it without network and with placeholder values, waits for the HEALTHCHECK from the
  `Dockerfile` and requires `/healthz` 200 with the version from `pyproject.toml`. The job has no
  write permission; `image` depends on it.
- **New `pruefsummen`:** Wheel and sdist are downloaded the way `release` and `pypi` receive them,
  and checked with `sha256sum -c` against `SHA256SUMS`. `release` depends on it.
- The dry run from a branch whose name contains a slash (and from every PR:
  `108/merge`) previously aborted at the image tag. Outside a tag the image is now called
  `trockenlauf`; it is never pushed anyway.
- `tests/test_repo.py` pins down all points.

### Changed — Test run (for developers; nothing changes in the package)

- **Under `FAIL` every failed check is listed.** `tests/run_all.py` showed of a red
  suite only the last 2000 characters. If an early check failed, its `FEHL` line was missing from the
  log, as seen in the CI job `repeat`. Now all `FEHL` lines are listed up front above the
  excerpt, and the excerpt begins at a line boundary.
- **The suites run in parallel.** `tests/run_all.py` runs them simultaneously; how many
  is set by `CI_TEST_JOBS` (default: half the cores, at least one; a value
  other than an integer ≥ 1 aborts with exit 2). The first line names the number
  (`▸ Test-Jobs: N`), the log still follows the order of the files, and
  `CI_TEST_JOBS=1` is the serial run of before. Measured on 12 threads (6 jobs, without
  browser test): full run 237 s → 40 s, slim run (without extras) 466 s → 42 s; serial with
  the cheap hashes 179 s and 177 s respectively.
- **Cheap password hashes only in the test run.** The collective run starts every suite via
  `tests/_starter.py`, which lowers scrypt and argon2 **in the test process**. In the slim run,
  about two thirds of the suite time previously went into scrypt. The package has **no** switch for this —
  no environment variable, no setting; `tests/test_runner.py` pins that down. Suites that check
  hash parameters or runtimes themselves keep computing with the real values, as does every
  directly started suite.
- **No suite writes into the tree or shares anything with another one anymore:** mypy puts
  its cache into the suite's sandbox (before: `.mypy_cache/` in the tree), `scripts/check.sh` builds
  the website into a throwaway directory (before: `_site/`, which was deleted afterwards — including an
  own one), `tests/test_ratelimit.py` no longer talks to a real Redis on `localhost:6379`, and
  `tests/test_ldap.py` keeps its "dead" port occupied until the probe is finished.
- **A check that went red under load:** `tests/test_values_english.py` compared the order
  of `list_api_keys` (sorted by seconds) — if the keys were created in two different seconds,
  it was red although every kind was right. Now per key via its name.

## [0.22.0] — 2026-09-27

> **Breaks the interface — read before updating.** German names, parameters, keys and values
> of tiers A and B are now English, **without alias**; internal names (tier C) warn; `POST
> /auth/password` no longer accepts an API key. Schema 12 (stored key kinds in English) — **back up the database
> before updating**; going back to 0.21.x needs the SQL from `docs/OPERATIONS.md`.
> Whoever uses TinySesam only via the documented tier A paths (router, guards, `create_user`,
> configuration) will not notice any of this — cross-checked with three consumers.

**Classification of the public API (tiers A/B/C) — plus the secure login building block
(`login_password`, `login_pin`, `login_totp`) for custom login pages and the same building blocks for
custom step-up and password-change pages (`confirm_password`, `confirm_pin`, `confirm_totp`,
`change_password`); the internal names (tier C) warn and are dropped with 1.0, the German
names of tiers A and B are now English (without alias) — likewise their keys and values, including the
stored ones (schema 12); the lock by the operator has a public method
(`auth.set_disabled`), `auth.store` is internals without a promise. And two findings from operation: the
first-admin token no longer appears in the log in the container, a group rule without scope `groups` is
reported.** What stands out on update:

- **The public API has tiers** (PO decision 2026-09-26): **A** public and stable from
  1.0, **B** for advanced users (building blocks for custom account and admin pages), **C** internal.
  Only A carries the promise from M-5 — two minor versions without a break, counted from this release. B
  stays, but is reworked or removed after a `DeprecationWarning` has pointed to it for two
  minor versions. C is not part of the promise and is dropped with 1.0.
  **Whoever embeds TinySesam checks `API.md` for the tier of their calls** — there
  every name now stands under its tier, the C names as a table with their replacement (including
  `check_password`, `check_pin`, `verify_totp`, `record_login`, `is_locked`, `sec`). The READMEs
  explain the tiers ("Public API: three tiers" / "Öffentliche API: drei Stufen").
- **German names of tiers A and B are now English — without alias** (PO decision 2026-09-27).
  Methods, constants, parameters and the attributes of `ConfigError` are renamed, like the rest
  of the tier A interface. **There is no alias:** The promises of the tiers begin only with
  this release, and none of the consumers we know uses any of the old names. Whoever calls one
  of them gets an `AttributeError` or, for a keyword parameter, a
  `TypeError` — **switch over according to the table**; positional calls with a renamed parameter
  keep working. No configuration field is affected (those were already English), nor
  is any database column.

  | up to 0.21.x | from 0.22.0 | Tier |
  |---|---|---|
  | `foederation_nachbinden(quelle, *, zuordnung=None, ausfuehren=False)` | `federation_bind_existing(source, *, mapping=None, apply=False)` | A |
  | `loese_fremde_bindung(quelle, user_id)` | `federation_unbind(source, user_id)` | A |
  | `SICHERHEITSEREIGNISSE` | `SECURITY_EVENTS` | A |
  | `change_username(user_id, neu, ip=None, *, durch_betreiber=False)` | `change_username(user_id, new_username, ip=None, *, by_operator=False)` | A |
  | `create_user(…, *, name_selbst_gewaehlt=False)` | `create_user(…, *, self_chosen_name=False)` | A |
  | `public_base(request=None, kandidat="")` | `public_base(request=None, candidate="")` | A |
  | `ConfigError.feld`, `ConfigError.besitzer_id` | `ConfigError.field`, `ConfigError.owner_id` | A |
  | `MissingExtra(nachricht, extra="")` | `MissingExtra(message, extra="")` | A |
  | `andere_sitzungen(request, user, token=None)` | `count_other_sessions(request, user, token=None)` | B |
  | `api_key_art(key)` | `api_key_kind(key)` | B |
  | `darf_mfa_einrichten(user_id, jetzt=None)` | `mfa_enrollment_allowed(user_id, now=None)` | B |
  | `kennung_vergeben(kennung, exclude_id=None)` | `identifier_taken(identifier, exclude_id=None)` | B |
  | `nach_der_antwort(resp, auftrag, bei_ueberlauf=None)` | `after_response(resp, task, on_overflow=None)` | B |
  | `nur_foederiert(user_id)` | `federated_only(user_id)` | B |
  | `passwort_mangel(password, *, …)` | `password_policy_error(password, *, …)` | B |
  | `pfad(request, pfad)` | `browser_path(request, path)` | B |
  | `sperre_aufheben(user_id, methoden=None)` | `lift_lockout(user_id, methods=None)` | B |
  | `apply_factor(…, email_bestaetigt=None)` | `apply_factor(…, email_verified=None)` | B |
  | `flow_cookie_name(basis)` | `flow_cookie_name(base)` | B |
  | `request_email_change(user_id, neu, base_url)` | `request_email_change(user_id, new_email, base_url)` | B |
  | `require_public_base(request=None, kandidat="")` | `require_public_base(request=None, candidate="")` | B |
  | `FOEDERIERTE_QUELLEN` | `FEDERATED_SOURCES` | B |
  | `MFA_ENROLLMENT_ARTEN` | `MFA_ENROLLMENT_MODES` | B |
  | `NACHBINDUNG_GRUENDE` | `NAME_BINDING_REFUSALS` | B |
  | `SEITEN` | `PAGES` | B |
  | `TinySesamConfig.pin_als_erstfaktor()` | `TinySesamConfig.pin_as_first_factor()` | B |
  | `TinySesamConfig.pruefen()` | `TinySesamConfig.validate()` | B |

  The keys and values that these names return or accept have been English since the second
  PO decision of the same day as well — next item. Audit events and their details
  (`ldap_kennung_gebunden`, `durch=betreiber`), the lines for fail2ban and all columns of the
  database stay. Only log lines that name a call have changed: the hints to
  `auth.federation_unbind(…)`, `auth.federation_bind_existing(…, mapping=…)` and
  `auth.change_username(…, by_operator=True)`, and the summary line of the existing-account binding in the
  security log begins with `federation_bind_existing(<quelle>)`.
- **The keys and values are English too — without alias, and the database follows**
  (PO decision 2026-09-27, "translate everything, DB values too"): what tiers A and B
  return or accept, what goes to `on_security_event`, the context of custom pages and the
  JSON responses of the routes. **Whoever reads one of these keys or compares one of the values
  switches over according to the table** — an old key is a `KeyError`, an old value compares
  silently unequal; `create_api_key(kind="automat"|"mensch")` and `POST /auth/apikeys` with an old
  `kind` are an input error (`ConfigError` or 400), whose text names the new name.

  | Where | up to 0.21.x | from 0.22.0 |
  |---|---|---|
  | `federation_bind_existing()` — report | `quelle`, `ausgefuehrt`, `gebunden`, `konflikt`, `mehrdeutig`, `nicht_im_verzeichnis`, `ohne_kennung`, `abgewiesen`, `lokal` | `source`, `applied`, `bound`, `conflict`, `ambiguous`, `not_in_directory`, `no_identifier`, `refused`, `local_password` |
  | … per entry | `lokal`, `verzeichnis`, `kennung`, `grund`, `gebunden_an`, `treffer` | `local`, `directory`, `identifier`, `reason`, `bound_to`, `matches` |
  | … reasons (`reason`) outside of `NAME_BINDING_REFUSALS` | `kein_konto`, `dienstkonto`, `gesperrt`, `schon_gebunden` | `no_account`, `service_account`, `disabled`, `already_bound` |
  | `NAME_BINDING_REFUSALS` — keys (the explanations now in English) | `adresse_als_name`, `kennung_ungueltig`, `konflikt`, `anders_gebunden`, `name_selbst_gewaehlt`, `name_aus_quelle`, `frist` | `address_as_name`, `invalid_identifier`, `conflict`, `bound_elsewhere`, `self_chosen_name`, `name_from_other_source`, `binding_window_expired` |
  | `gc()` | `fehlserien` | `failure_series` |
  | `create_api_key()`, `POST /auth/apikeys` | `verworfene_rollen` | `dropped_roles` |
  | Kind of an API key: `create_api_key(kind=…)` (also the default), `api_key_kind()`, `list_api_keys()`, `GET /auth/apikeys`, `GET <admin_path>/api/users/{id}/keys` | `automat`, `mensch` | `automation`, `human` |
  | `current_user()` via an API key | `_key_art` | `_key_kind` |
  | `confirm_email_change()` | `"vergeben"` | `"taken"` |
  | `peek_magic()`/`redeem_magic()` of an address-change link — `payload` | `alt` | `old` |
  | `on_security_event`: `username_changed`, `email_changed` | `alt`, `neu` | `old`, `new` |
  | … `recovery_code_used` | `verbleibend` | `remaining` |
  | … `recovery_codes_generated` | `anzahl` | `count` |
  | … `totp_disabled` | `recovery_codes_geloescht` | `recovery_codes_deleted` |
  | … `api_keys_revoked` | `anzahl`, `grund`: `sperre`, `admin_passwort`, `passwort_reset`, `sitzungen_beendet` | `count`, `reason`: `account_disabled`, `admin_password_reset`, `password_reset`, `sessions_revoked` |
  | Context of custom pages (`set_template`) | `ctx["praefix"]`; `ctx["zweck"]` (page `magic_confirm`) | `ctx["prefix"]`; `ctx["purpose"]` |

  The event names (`SECURITY_EVENTS`), the remaining reasons (`LoginResult.REASONS` …), the
  page names (`PAGES`) and the keys of the other JSON responses were already English.
  `own_events()` still names the names of the audit events (including German ones such as
  `ldap_kennung_gebunden`) — those are audit values, and they stay.

  **Stored values, schema 12.** Two of them are in the database: the kind of each API key
  (`api_key.kind`) and, in the open address-change link, the previous address (`magic_token.payload`).
  The first start of 0.22.0 rewrites them, raises the stamp to 12 and says so in the log (`…
  gespeicherte Werte auf die englischen Namen umgeschrieben`); no column changes. An old value
  is still read correctly (a `mensch` key counts as `human`, i.e. only with a session),
  and every start catches up keys that an older version has issued in the meantime.
  **Going back to 0.21.x** (measured with 0.21.0): It opens the file and warns at startup
  ("Die Datenbank trägt Schema-Version 12, diese TinySesam-Fassung kennt nur 11 …"), but treats a
  `human` key as an automation key — **there it works without a session**, with the rights of the
  account without admin flag. Before starting a 0.21.x version, therefore run the SQL from `docs/OPERATIONS.md`
  ("Rückschritt auf 0.21.x"): `UPDATE api_key SET kind='mensch' WHERE kind='human'` etc.,
  then set the stamp back to 11.

  **Audit and log lines stay as they were** — operators' filters depend on them. They
  still contain the old names: `apikey_create`/`apikey_use` `art=automat|mensch`,
  `<quelle>_namensbindung_zu grund=<abbreviation up to 0.21.x>` (e.g. `grund=name_aus_quelle`),
  `totp_disable … recovery_codes_geloescht=`, `recovery_used … verbleibend=`, the lines in the
  security log (`API-Key der Art 'mensch' ohne passende Sitzung …`, the reason for a name binding
  that was not made). Whoever infers an audit line from an interface value
  therefore still reads the old spelling there.
- **Account dicts carry only the account's fields now.** `get_user`, `find_user`,
  `identifier_taken`, `current_user`, `session_user`, `pending_user`, `verify_api_key`,
  `LoginResult.user` and the `require_*` guards return `id`, `username`, `display_name`, `email`,
  `email_verified`, `is_admin`, `is_owner`, `roles`, `is_service`, `disabled`, `first_login_at`,
  `mfa_enroll_until`, `created_at` (plus `_via`, `_key_kind` depending on the path). Up to 0.21.x the whole
  database row went out, including the store's bookkeeping under German column names (`topf_name`,
  `topf_mail`, `name_quelle`, `name_selbst_gewaehlt`, `idp_bestaetigt_at`, `name_versuch_ab`,
  `mail_versuch_ab`, `name_audit_ab`, `mail_audit_ab`) — internals that should carry no promise.
  `verify_api_key` now returns a dict instead of a `sqlite3.Row` as the account, `list_api_keys`
  a list of dicts (columns of `api_key`, `kind` in English).
- **An operator locks an account in code with `auth.set_disabled(user_id, True)`** (new, tier A,
  PO decision 2026-09-27) — same effect as "Lock" in the panel, which calls the method:
  operator note, end sessions, revoke API keys, discard open one-time tokens, audit.
  Up to 0.21.x `docs/OPERATIONS.md` showed `auth.store.set_disabled(uid, True,
  durch_betreiber=True)` for this — **that set only the note**; sessions, keys and links stayed valid.
  Whoever adopted that switches over. **`auth.store` is internals** (tier C): no tier,
  no promise, no transition period. Where the docs still name a call (the write probe for a
  custom health check, `drop_oidc_grants_for_user`, `backup` from Python), it says so there. The
  panel now answers `POST <admin_path>/api/users/{id}/disable` for an account that does not exist
  with 404 instead of 200 (before: "ok" plus audit line, without anything happening).
- **The internal names (tier C) warn.** 42 methods and 7 constants are now internally called `_name`
  (`check_password` → `_check_password`, `record_login` → `_record_login` …, list under
  "Deprecated"), `complete_mfa` is an alias of `complete_totp`. The old name does the same as
  before until 1.0, but triggers a `DeprecationWarning` with the replacement on every call (constants: on read).
  Python does not show it outside `__main__` — **whoever embeds TinySesam runs
  their tests once with `python -W error::DeprecationWarning`**. A subclass of
  `TinySesam` that overrides one of these names gets a `RuntimeWarning` on definition:
  The built-in routes now call `_name`, the override no longer takes effect.
- **Test fakes on an old name no longer take effect.** `auth.check_password = fake` or
  `mock.patch.object(auth, "rate_ok", …)` replaced what the built-in routes called up to 0.21.x.
  Since this release they call the `_` names (`_check_password`, `_rate_ok` …) — such a fake
  is never called, and the test silently checks something else (measured: 0 calls, the login succeeds
  with 303). **Set fakes on the new name** (`auth._check_password = fake`). Assigning to
  an old name on the object now triggers a `RuntimeWarning` (visible without a filter) that names the
  target; a patch on the class (`mock.patch.object(TinySesam, "check_password", …)`) replaces
  the alias itself, goes unnoticed and takes no effect either.
- **Custom login pages use `login_password`** (PO finding 2026-09-26). Whoever followed the pattern "Your
  own login page" of the README up to 0.21.0 (`check_password` + `start_session`) has **no protection
  against password guessing** on their own route — no lockout, no counter, no
  series, no throttle, no line for fail2ban. Switch to `auth.login_password(request,
  username, password, next=…, csrf=…)` (for the second step `login_totp`, for the PIN
  `login_pin`): It returns a `LoginResult` (`if not result: …`, otherwise
  `result.redirect()`), and it protects exactly like `POST /auth/login`, because that route calls it.
  Whoever only wanted to change the look replaces just the page (`set_template("login", …)`).
  The old checkers warn since this release and name the replacement.
- **Custom step-up and password-change pages use `confirm_*` or `change_password`**
  (PO decision 2026-09-27). Whoever asks again themselves before a sensitive action and calls
  `verify_user_password`, `verify_user_pin` or `verify_totp` for it has **no lockout,
  no counter and no line in the security log** there — the same applies to a custom account page that
  checks the old password this way and then calls `set_password`. Switch to
  `auth.confirm_password(request, password, next=…, csrf=…)` (or `confirm_pin`,
  `confirm_totp`; result a `LoginResult`, on success `result.redirect()`) and
  `auth.change_password(request, current, new, csrf=…)` (result a `PasswordChangeResult`).
  Both protect exactly like `/auth/reauth` and `POST /auth/password`, because those routes call them.
- **`POST /auth/password` no longer accepts an API key** — 403 with the text "Ein Passwort ändert ein
  Mensch: angemeldete Sitzung nötig, ein API-Key genügt hier nicht" (`api.password_needs_session`).
  Up to 0.21.x a key together with the old password changed the account's password and ended
  **all** of its sessions in the process (it had none of its own, after all). Whoever sets a password by machine
  does so as an operator (panel, `set_password`). Without a session, the 401 now carries a
  text ("nicht eingeloggt") instead of a bare `Unauthorized`.
- **An empty field is no longer a failed attempt — and neither is a method that is not offered.**
  `/auth/reauth` without a filled-in field answers 400 ("Bitte alle Felder ausfüllen.") instead of 401,
  `POST /auth/password` with an empty `current` 400 instead of 403; neither counts toward the lockout anymore
  (as at login). If a form sends `/auth/reauth` a method that is not
  offered to the account (`stepup_options()`; the built-in page shows only the offered ones — affected
  are custom templates and crafted requests), that is 403 without a failed attempt instead of 401 with one. Which
  field counts is still determined by the order code, PIN, password; what is new is only that a
  filled-in but not offered field is no longer silently passed over.
- **The first-admin one-time token goes into a file without a console** (T-17). If there is no admin and
  stderr is not a terminal (container, journal, pipe), the token for `/auth/claim-admin` is now
  in `<db_path>.claim` (permissions 0600), and the log names only the path — in the container thus
  `docker exec … cat /data/app.db.claim` instead of `docker logs`. After redeeming, the
  file disappears. On a console it stays with stderr; `admin_claim_token_file` takes precedence as before. Whoever
  waited for the line with `?token=` in the logs (script, instructions) now reads the file.
- **New startup warning: group rule without scope `groups`** (T-16). Whoever uses `oidc_allowed_groups` or
  `oidc_group_role_map` via the claim `groups` and does not request the scope `groups`
  sees a warning at startup. With PocketID (and other providers that bind claims to scopes)
  this situation means: everyone is rejected or gets no role. Remedy
  `oidc_scopes="openid profile email groups"`, in the gateway the new variable
  `TINYSESAM_OIDC_SCOPES`. TinySesam does not request the scope itself; if the provider supplies the
  claim without a scope (mapper), the warning is moot.

### Added

- **`auth.set_disabled(user_id, disabled)`** (tier A, PO decision 2026-09-27): lock or unlock an account as
  operator, with the panel's effect — operator note (no
  confirmation link lifts the lock, not even one that only comes into being afterwards, H-18), end all
  sessions, revoke API keys (event `api_keys_revoked` with
  `reason="account_disabled"`; on unlocking they stay revoked), discard open one-time tokens, audit `user_disable`/`user_enable` with `uid=…` (and `api_keys_revoked=…`). In a
  request the line names the signed-in account — exactly the line the panel itself wrote up to 0.21.x —,
  without a request the affected one. An owner cannot be locked
  (`StateError`, nothing happens), an unknown ID returns `False`. What depends on the caller
  (not locking oneself, only an owner changes an owner account) is still checked by the panel. The
  route `POST <admin_path>/api/users/{id}/disable` calls the method (one source).
- **Value check in the name guard** (`tests/test_api_surface.py`, `pruefe_werte`): Besides the names,
  it now measures the keys and values of tiers A and B — on a sample instance (result dicts
  of `gc`, `create_api_key`, `list_api_keys`, `federation_bind_existing` with all parts and
  reasons, `peek_magic`, `confirm_email_change`, the account dicts, `ConfigError.field`; the
  payload of every event on a hook; the context of custom pages via recording templates;
  the JSON of `/auth/me`, `/auth/apikeys` and `<admin_path>/api/users` including `disabled_by`; the
  stored values in the file), on the constants and configuration defaults and in the source code
  (every call of `_security_event` and `render_page`, every key a renderer reads from
  `ctx`, every JSON response of the route modules) — currently 790 entries. Red on a German word (the same
  list, extended by the words and stems of the values) and on every name up to 0.21.x (`ALTE_WERTE`,
  also `alt`, which as an English word is not in the list); plus a minimum set per path,
  self-tests (an old key in `gc()` of a subclass, in an event, in the context,
  in a JSON response) and the wiring.
- **Tests:** `tests/test_values_english.py` — a file from 0.21.x (old values, stamp 11)
  migrates at startup, the keys work as before (human key only with a session), a second
  start changes nothing; mixed values after a rollback (stamp 12, `mensch`/`automat` and
  a link with `alt`) work correctly, even without a restart; the SQL from `docs/OPERATIONS.md` restores
  the state of 0.21.x and a later start migrates again; a file with
  old values (stamp 12) starts read-only, an upgrade without write permission aborts; the old kinds are an
  input error with a hint; `set_disabled` with every effect, owner protection, unknown ID,
  the same audit line via the panel and an AST guard that the panel route only
  calls the method.

- **Warning for a group rule without scope `groups`** (T-16, finding from operation 2026-09-27):
  `config_check` checks per client — the single client with `oidc_scopes`, each application from
  `oidc_clients` with its `scopes` and its group rule (otherwise the global one) — whether a
  group rule runs via the claim `groups` without the scope `groups` being requested. A
  warning, not an error, no requesting on its behalf. For Entra ID (`login.microsoftonline.com`) it stays silent:
  There `groups` is not a scope (AADSTS650053), groups come as an "optional claim". SAML and LDAP
  have no counterpart in the configuration (no scopes; the IdP or the directory releases the attribute
  or not) — `docs/OPERATIONS.md` names the symptom. Gateway: new variable
  `TINYSESAM_OIDC_SCOPES` (default `openid profile email`), before, the scope could not
  be set there at all. Test: `tests/test_operations_findings.py` (a).
- **Secure login building block for custom pages: `login_password`, `login_pin`,
  `login_totp`** (tier A, PO finding 2026-09-26). Each method does what the built-in route
  does — and the built-in route calls it (one source, no drift): check CSRF (`csrf=`, otherwise
  header `X-CSRF-Token`; 403), throttle per IP, book the attempt in advance atomically (failed attempts per
  identifier, address and pair, series; for the PIN login and PIN bucket, behind a supplied
  factor under its own series kind), with LDAP the fallback to the directory including pending state and
  rollback on an outage ("one identifier, one account" included), audit and security log
  (the same fail2ban lines), then the session or the next factor. `login_totp` accepts
  TOTP and one-time codes, like `POST /auth/totp`. Expected outcomes are results, not
  exceptions; only what the route also throws is thrown (403 on CSRF, the unexpected).
- **`tinysesam.LoginResult`** (export, tier A): the result — `ok` (also `bool(result)`),
  `reason` (`LoginResult.REASONS`: `ok`, `missing`, `invalid`, `locked`, `locked_series`,
  `ratelimit`, `directory_down`, `method_disabled`, `no_session`), `status` (the status of the
  built-in page), `message` (translated), `next_url` (checked target), `next_factor` (open
  factor), `done`, `user` (only on success); `set_cookie(response)` and `redirect()`. A
  frozen dataclass; the session token is deliberately not a field (no `repr`, no `asdict`) —
  fail-closed: A failure carries none, whoever ignores the result signs nobody in.
  `locked` includes the deferral behind a pending directory sign-in (G9), otherwise the
  reason would reveal that someone else is currently signing in under the identifier. The names of the building block are
  English like the rest of tier A (PO decision 2026-09-27); `reason` is an abbreviation for
  programs — the audit and log lines (including those for fail2ban) stay as they are. The guard
  measures the type too (area `LoginResult` in `tests/api_surface.json`: fields with type and default,
  methods, `REASONS`), `API.md` describes it in a section of its own. The
  step-up building blocks `confirm_*` return it too (see below); there `method_disabled` means 403 and
  `no_session` means 403 if the request shows an API key instead of a session.
- **Secure building blocks for custom step-up pages: `confirm_password`, `confirm_pin`,
  `confirm_totp`** (tier A, PO decision 2026-09-27). The same pattern as `login_*`, for the
  confirmation before sensitive actions: check CSRF (`csrf=`, otherwise header `X-CSRF-Token`), require a full
  session (an API key does not count: `no_session`, 403 — not even next to a half
  session), allow only a method that `stepup_options()` offers the account (`stepup_methods`,
  `stepup_strict`; otherwise `method_disabled`, 403, without a failed attempt), throttle per IP, book the attempt
  in advance atomically in its own bucket (`reauth_max_attempts`; if the page offers the PIN, the
  PIN bucket counts too, C-3), audit and security log (`failed verification`, `stepup`), then
  freshness (`mfa_at`) with a new session token (F-06) — the old one remains valid for `session_rotation_grace_sec`
  without freshness (A-6). An empty field is `missing` (400) and does not count.
  `confirm_totp` accepts no one-time code, like the built-in page. **The result is `LoginResult`**
  and not a type of its own: A confirmation is a renewed sign-in on the running session, the
  fields fit without remainder (on success `done=True`, `next_factor=None`), and `redirect()`/
  `set_cookie()` set the renewed token — a type of its own would have repeated every field. Three
  names instead of one `confirm(…, password=…, pin=…, code=…)`: like `login_*` exactly one secret per
  call, no order that silently passes over a field. `POST /auth/reauth` calls them.
- **Secure building block for a custom password-change page: `change_password`** (tier A):
  the same logic as `POST /auth/password`, which calls it — CSRF, full session (no API key),
  throttle per IP, advance booking in its own bucket (`password_change_max_attempts`, per account; a
  typo here does not lock the sign-in, R4-10), the old password checked against the session's ID
  (R4-12), the password rule, on success end the other sessions (the own one stays), discard open
  address-change links, audit `password_change` including `api_keys_active=n`. The result is the
  new export **`tinysesam.PasswordChangeResult`** (tier A): `ok` (also `bool(result)`), `reason`
  (`PasswordChangeResult.REASONS`: `ok`, `missing`, `invalid`, `locked`, `ratelimit`, `policy`,
  `no_session`), `status` (what the route answers: 200, 400, 401, 403, 429), `message` (translated;
  for `policy` the violated rule), `api_keys_active` (that many API keys survive the change —
  deliberately, and it is not concealed). A type of its own, because a password change signs nobody in
  and rotates no token: `next_url`, `next_factor`, `done`, `redirect()` would have no
  meaning, `api_keys_active` only it has. The guard measures it like `LoginResult` (own
  area in `tests/api_surface.json`), `API.md` describes it in a section of its own.
- **Tests:** `tests/test_confirm.py` — a custom step-up page via `confirm_*` locks after N
  failed attempts in the `reauth` bucket (even the correct password then makes nothing fresh, the
  sign-in stays open), throttles per IP and on success makes fresh, with a new token and
  grace period of the old one; without a session, with a half session and with an API key (also next to a half
  session) no effect and no attempt; only offered methods, empty does not count, PIN bucket,
  no one-time code. A custom password-change page via `change_password` locks, checks the
  rule, ends the other sessions, discards the open address change and names the API keys;
  CSRF via field and header, the result type. The same sequence via `/auth/reauth` or
  `POST /auth/password` and via a custom route yields the same statuses, texts, audit,
  security-log and attempt lines. An AST guard pins down that both routes call their building block
  and not an inner checker themselves; the README examples run verbatim and must
  lock; the names are English and tier A. The guard in `tests/test_stepup.py` now
  also sees a sink that is merely passed along (`run_in_threadpool(auth.change_password, …)`), helpers
  that are called as a method (`self._nur_mit_sitzung`), and checks the body of a sink itself.
- **Tests:** `tests/test_sign_in.py` — a custom login page via the building block locks after N
  failed attempts (429 `locked`), throttles per IP (`ratelimit`) and locks the series
  (`locked_series`); LDAP fallback, outage with and without a local password, "one identifier, one
  account"; PIN in the guest path and in the chain step, TOTP with one-time code and without a session; CSRF,
  fail-closed, the result type. The same sequence via the built-in route and via a custom one
  yields the same statuses, audit, security-log, attempt and series lines (password, LDAP,
  PIN, TOTP). An AST guard pins down that `login_submit`, `pin_submit` and `totp_submit` call their
  building block and not an inner checker themselves; the README example runs verbatim and
  must lock. The guard in `tests/test_stepup.py` counts `login_*` among the places with
  session effect. A fake on the old name (`auth.check_password = fake`,
  `mock.patch.object(auth, "rate_ok", …)`) is never called and warns, the same on the new one
  (`auth._check_password`) takes effect. A name guard measures the building block's interface on the object
  (every method that returns a `LoginResult`, including parameters; type, module, fields, methods,
  `REASONS`): no German word, every name in tier A.
- **Name guard over the whole interface of tiers A and B** (`tests/test_api_surface.py`,
  `pruefe_namen`): every name in the store in A or B, the parameters of every method and function on the
  live object, all configuration fields, the public attributes and constructor parameters
  of the exported error types — currently 596 entries. Red on a German word: whole words from
  a list, word stems even in the middle of a word (`SICHERHEITSEREIGNISSE` is only one
  after splitting) and umlauts. Plus a minimum set (one mandatory entry per kind, number of parameters and
  fields) against a measurement that silently sees less, and self-tests on a sample class: every
  old name stands out, English lookalikes (`series`, `start`, `binding`, `base`) do not, tier C
  stays outside. Section (k) in `tests/test_sign_in.py` uses the same list.

- **Tier per public name, and the guard requires it** (PO decision 2026-09-26).
  `tests/api_surface.json` keeps every entry as an object: the measured value (`sig`, for
  constants `wert`, for configuration fields `feld`) plus `stufe` (`"A"`, `"B"` or `"C"`);
  the exports are an object instead of a list. `tests/test_api_surface.py` is red as soon as a
  public name carries no or an unknown tier, and names it. `--update` measures anew,
  carries over the tiers (and all other decisions on the entry) from the same name, but
  never assigns one itself: A new name comes in without a tier and keeps the guard red until
  someone decides — a silent "A" would have promised every helper method without an underscore
  forever. A reported break carries the name's tier (`[A] …`). Currently: A 252 (including
  `login_*`, `confirm_*`, `change_password`, `set_disabled`, the 11 names on the result type
  `LoginResult` and the 6 on `PasswordChangeResult`), B 64, C 50 of 366 names.
- **Tier C as a warning alias** (`tinysesam/_deprecated.py`). Every C name is a
  `Deprecated("_name", "<replacement>")`: a descriptor that passes through unchanged to the implementation
  and triggers exactly one `DeprecationWarning` in the process — on call, not already on
  lookup (`hasattr`, `getmembers`), for constants on read; the warning points to the
  caller and names the replacement. Signature and docstring come from the target. An assignment on the object
  (test fake) is stored as before and read via the old name, **but no longer takes effect** —
  the routes call `_name` —, which is why it triggers a `RuntimeWarning` with the target (see "What stands out on
  update"); `del` restores the alias. `tests/test_api_surface.py` pins down:
  C entry in the store
  (with `ziel`, `seit`, `bis`) exactly if the class carries an alias; the target is called `_name`
  (only exception `complete_mfa` → `complete_totp`, tier A); every alias warns exactly once, with
  replacement and "is dropped with 1.0", at the caller, and passes arguments through unchanged; an
  assignment on the object warns exactly once (RuntimeWarning, with target, at the assignment); no
  code in `tinysesam/`, `examples/`, `scripts/` and `web/` uses an old name (AST, in the package
  also as a string for `getattr`); from version 1.0 on every remaining alias is red; `seit`
  matches the CHANGELOG — if the alias stands under "Deprecated" only in `[Unreleased]`, `seit` must be
  greater than the most recent release, otherwise exactly the release that introduces it (the classification
  was built with `seit: 0.21.0`, then 0.21.0 went out without it, and only the field was
  checked, not its value). In addition,
  `tests/run_all.py` sets a warning filter for every suite that turns such a warning from a module of the
  package into an error — so a dynamic access stands out too as soon as a suite runs through the path;
  the guard measures the filter's effect in a process of its own.
- **README: the tiers and a section for advanced users** (EN/DE). The B building blocks are listed
  grouped by purpose — custom account page, custom admin panel, mail and token flows,
  custom routes and extension points —, `apply_factor` with a warning of its own (attaches a factor
  to the session unchecked). `tests/test_repo.py` checks that every B name from the store appears there in
  both languages.
- **Documented after the fact what consumers use but no README showed** (all tier A):
  `create_user` (section "Accounts in code" / "Konten im Code"), `has_role` (roles),
  `current_user` including its distinction from `session_user` (guards), `session_cookie_name` with
  `start_session` for the tests of one's own app — explicitly as a session **without checking**, not
  as a login path —, and that `TinySesamConfig` is and remains a dataclass
  (`dataclasses.fields(TinySesamConfig)`).

### Security

- **The first-admin one-time token was in the log in the container** (T-17, finding from operation
  2026-09-27). Without `admin_claim_token_file` it went to stderr — and directly after it the line "The
  value is deliberately NOT in the log". In a container stderr is the log (`docker logs`, any
  log shipping): Whoever could read it and had an account on the instance became admin with the token,
  as long as there was none yet. Now: If stderr is not a console (`sys.stderr.isatty()` false),
  TinySesam writes the token to `<db_path>.claim` (0600) and names only the path; after
  redeeming, the file is deleted, a start with an admin clears away a leftover, after expiry
  its content is invalid. Without a database file (`:memory:`) or if the file is not created, only
  stderr remains — and the log line then says that the value is in the service's log, instead of claiming
  the opposite. Also applies to the output at the moment of an IdP withdrawal (G6). Test:
  `tests/test_operations_findings.py` (b).
- **The pattern "Your own login page" of the README was unprotected against password guessing**
  (PO finding 2026-09-26). It showed `check_password` + `start_session` as building blocks; but the inner
  checkers `check_password`, `check_pin`, `check_ldap` and `check_saml` do not throttle by themselves —
  lockout, failed-attempt counter and series lockout are set only by the built-in routes. Whoever followed the pattern
  up to 0.21.0 has no protection against guessing on their own login route. The
  README now shows two secure paths: for a custom look, replace only the page
  (`set_template("login", …)`, the form still goes to the built-in route), for a custom
  route the building block `login_password` (or `login_totp`, `login_pin`), which the
  built-in routes call themselves; its example runs verbatim in the test and must lock. The
  checkers are in tier C, their warning names the building block. Also unthrottled was `verify_totp`
  from the same example — a six-digit code; its replacement is `login_totp`.
- **Custom step-up and password-change pages had only unthrottled checkers** (PO decision
  2026-09-27). For the confirmation before sensitive actions and the password change there were only the
  built-in routes; whoever built a page of their own was left with `verify_user_password`,
  `verify_user_pin`, `verify_totp` and `set_password` — without lockout, counter and log line, an
  unlimited oracle for the password (and the short PIN) of an account whose session one
  already has. Now there are `confirm_*` and `change_password` (tier A), the built-in routes
  call them; the warnings of the old checkers name them.
- **`POST /auth/password` accepted an API key.** The account came from `current_user()`, and that
  falls back to the key without a session: An automation key together with the old password changed
  a human's password and ended all of their sessions in the process. `/auth/reauth` has rejected keys
  since 0.20.1; the password change now does too (403, `api.password_needs_session`). A key is
  a machine sign-in, knowing the old password does not make it a human.

### Changed

- **Keys and values of tiers A and B in English, schema 12** (PO decision 2026-09-27): the
  table is under "What stands out on update". `Store.SCHEMA_VERSION` is 12 — a
  data migration without a new column, but with values that 0.21.x reads differently (a `human` key would count
  there without a session); the stamp is exactly the place where an older version warns about it.
  `api_key.kind` is rewritten on every start, the payload of an address-change link only by the jump to
  12 — on every start the search through all one-time tokens would run (measured in
  `tests/test_legacy_data.py`, "Aufwand": 540 SQLite steps more with 20,000 tokens); old values
  are read correctly in both places. A file with old values at stamp 12 starts read-only
  and keeps going (warning in the log). The reason for the collective key revocation comes from a fixed
  list (`_KEYS_WIDERRUFEN_GRUENDE`); any other value is a programming error (`ValueError`),
  not a silent new abbreviation.
- **Account dicts only with the account's fields** (`_KONTO_FELDER` — a list of the allowed columns
  instead of the forbidden ones: A new column of the store does not silently become a promise).
- **The panel route "Lock" calls `auth.set_disabled`**; the steps are now only there.

- **The German names of tiers A and B are now English, without alias** (PO decision
  2026-09-27): 11 methods, 5 constants, 2 methods of `TinySesamConfig`, 18 parameters in 14
  methods, the attributes `ConfigError.field`/`.owner_id` and the first parameter of
  `MissingExtra` — the table is above under "What stands out on update". Package, routes,
  examples, tests and docs now call only the new names; `API.md` and `CONFIGURATION.md` are regenerated.
- **`POST /auth/login`, `/auth/pin` and `/auth/totp` are thin wrappers around `login_*`.** The
  whole flow moved from `router.py` into the building blocks; the routes now only render the result.
  Responses, texts, audit and log lines stay the same (measured against a custom route over
  the same building block). Three small things change: An unexpected exception in the PIN or
  TOTP check now closes the pre-booked attempt immediately as a failed attempt (before, only for the
  password; previously its series pre-booking stayed in memory). `/auth/pin` answers 404
  if `pin_enabled` was switched off at runtime (the route had existed since startup, but on
  a full session it kept confirming PINs). And the replacement texts of the C aliases (`check_password`,
  `check_pin`, `check_ldap`, `verify_totp`, `verify_recovery_code`, `is_locked`, `is_pin_locked`,
  `rate_ok`, `record_login`, `begin_attempt`, `login_redirect_after`) now name the
  building block instead of the route.
- **`/auth/reauth` (submit) and `POST /auth/password` are thin wrappers around `confirm_*` and
  `change_password`.** The flow moved from `router.py` into the building blocks; the routes now only choose
  the filled-in field or read the JSON and output the result. Responses, texts, audit and
  log lines stay the same (measured against custom routes over the same building blocks) except for the
  points under "What stands out on update". `POST /auth/password` now checks the old password in the
  thread pool — before, argon2 ran in the event loop and held up every
  other request of the worker for the duration of the check. The replacement texts of the C aliases `verify_user_password`,
  `verify_user_pin`, `verify_totp`, `is_reauth_locked` and `is_password_change_locked` name the
  new building blocks.
- **`API.md` is organized by tier** (A "public, stable from 1.0", B "for
  advanced users", C as a table "Deprecated — dropped with 1.0" with replacement instead of explanation) and
  explains up front what each tier promises. New
  in it: the constants of tiers A and B (explanation from the `#:` comment, plus the value) and
  `tinysesam.current_version()`; the hygiene check requires an explanation for them too.
  `CONFIGURATION.md` names the tier of the fields — all A except the tombstone `totp_required` (B).
  Until now it said "measured, not selected": what was frozen was whatever carried no underscore.

### Deprecated

- **50 internal names (tier C) — dropped with 1.0.** Since this release the
  implementation is called `_name`; the old name passes through unchanged until 1.0 and triggers a
  `DeprecationWarning` on call (constants: on read) that names the replacement. The replacement per name
  is listed in `API.md` ("C · Deprecated — fällt mit 1.0 weg"). **With 1.0 all old names are dropped.**
  - **Sign-in checkers without their own throttle — replacement: `login_password`, `login_pin`,
    `login_totp`, for step-up `confirm_password`, `confirm_pin`, `confirm_totp`, for the
    password change `change_password` or the built-in routes (`/auth/resource/{name}`,
    `/auth/saml/acs`), custom look via `set_template`:** `check_password` → `_check_password`,
    `check_pin` → `_check_pin`, `check_ldap` → `_check_ldap`, `check_saml` → `_check_saml`,
    `check_resource` → `_check_resource`, `verify_totp` → `_verify_totp`, `verify_recovery_code` →
    `_verify_recovery_code`, `verify_user_password` → `_verify_user_password`, `verify_user_pin` →
    `_verify_user_pin`.
  - **Lockouts and bookkeeping — replacement: `login_*`, `confirm_*`, `change_password` or the
    built-in routes, which check and book atomically:** `is_locked` → `_is_locked`, `is_pin_locked` → `_is_pin_locked`,
    `is_password_change_locked` → `_is_password_change_locked`, `is_reauth_locked` →
    `_is_reauth_locked`, `is_resource_locked` → `_is_resource_locked`, `is_totp_setup_locked` →
    `_is_totp_setup_locked`, `rate_ok` → `_rate_ok`, `record_login` → `_record_login`,
    `begin_attempt` → `_begin_attempt`.
  - **Session, sign-in chain, CSRF:** `session_from_request` → `_session_from_request` (replacement
    `current_user`/`session_user`), `next_login_step` → `_next_login_step`, `factor_entry` →
    `_factor_entry`, `login_redirect_after` → `_login_redirect_after` (replacement `next_url` on the result
    of `login_*`), `rotate_csrf` → `_rotate_csrf` (replacement `set_cookie`/`issue_csrf`),
    `verify_csrf` → `_verify_csrf` (replacement `require_csrf`), `unlock_resource` → `_unlock_resource`,
    `mfa_pending` → `_mfa_pending`.
  - **First admin, demo, log:** `maybe_promote_admin` → `_maybe_promote_admin` (replacement
    `admin_identifiers`/`ensure_admin`), `consume_admin_claim` → `_consume_admin_claim`,
    `admin_claim_failure` → `_admin_claim_failure`, `seed_demo` → `_seed_demo` (replacement
    `demo_mode=True`), `purge_demo` → `_purge_demo` (replacement `demo_mode=False`), `send_signup_notice`
    → `_send_signup_notice`, `security_event` → `_security_event`, `token_rejected` →
    `_token_rejected`.
  - **Forward auth and several OIDC applications:** `forwarded_url` → `_forwarded_url`,
    `forward_login_url` → `_forward_login_url`, `forward_response_headers` →
    `_forward_response_headers`, `oidc_application` → `_oidc_application`, `oidc_approval_valid` →
    `_oidc_approval_valid`, `record_oidc_approval` → `_record_oidc_approval`, `is_secure` →
    `_is_secure`.
  - **Hardening values:** `sec` → `_sec` (replacement `all_security()`).
  - **Constants (warn on read):** `APIKEY_AUDIT_WINDOW` → `_APIKEY_AUDIT_WINDOW`,
    `DEMO_USERS` → `_DEMO_USERS`, `FEDERATED_FACTORS` → `_FEDERATED_FACTORS`, `IDENTIFYING` →
    `_IDENTIFYING`, `RECOVERY_BYTES` → `_RECOVERY_BYTES`, `RECOVERY_WARN_THRESHOLD` →
    `_RECOVERY_WARN_THRESHOLD`, `PIN_CHAIN_SERIES` → `_PIN_CHAIN_SERIES` (replacement `login_pin`; came with
    0.21.0, whose CHANGELOG named it for custom PIN pages — hence an alias and not merely
    renamed).
  - **`complete_mfa` → `complete_totp`** (same behavior; not an underscore name, the alias points
    to the public method). In the guard its return type is now measured too
    (`-> Optional[str]`), before there was none.

### Fixed

- **The API guard lost `*` and `/` in signatures.** `signatur()` in
  `tests/test_api_surface.py` assembled the parameters one by one; the markers for
  keyword-only (`*`) and positional-only parameters (`/`) were dropped in the process, although the docstring
  promised to measure exactly that. A `*` inserted later — every positional call
  breaks — looked like no change. Now the markers are in the store (10 signatures re-measured:
  `login_*`, `change_username`, `create_user`, `federation_bind_existing`,
  `password_policy_error` and the presets `active_directory`, `entra_id`, `oidc_gateway` — none of them
  has changed), an inserted `*` or `/` is a break, a keyword-only parameter with a default
  appended at the end remains an extension. A store from before 0.22.0
  (`git show v0.21.0:tests/api_surface.json`) can still be compared: Its signatures
  are read in as "measured without markers" and compared without markers. The same bug was
  in `scripts/_api_docs.py` — `API.md` showed e.g. `login_password(…, password, next=…)`, as if
  `next` could be passed positionally too; the guard keeps both versions equal.

## [0.21.0] — 2026-09-27

**Big release — back up the database and read the list below before updating.** It fully closes
the third audit (T-13): all findings, all remainders named as limits, two review rounds against the
fixes. Who needs it: **every app under a subpath** (T-15 — up to 0.20.1 the built-in pages pointed
out of the mount), **anyone using LDAP or SAML** (addresses, binding via the stable identifier,
"one identifier, one account"), and everyone affected by the security fixes. New: owners, username
and address in self-service with `Remote-Id`, revocation via the identity provider, encrypted TOTP
secrets, renaming by the operator (panel, `tinysesam rename`), `foederation_nachbinden`. Schema 11
(additive; 0.20.x opens the file afterwards only with a warning).

**When updating:** `login_path`, `login_redirect`, `logout_redirect` and `admin_path` are paths of the
app **without** the subpath prefix — that comes from the path of `base_url` (T-15, see "Changed").
What else you will notice:

- **New passwords need 15 characters** as long as the password alone can sign in (default).
  Existing ones stay valid.
- **New required dependency `cryptography`**; TOTP secrets are now stored encrypted. Without
  `TINYSESAM_SECRETS_KEY`/`secrets_key_file`, TinySesam creates `<db>.key` next to the database —
  **back this key up separately**; without it, all accounts have to set up TOTP again.
- **Sessions without an explicitly chosen "stay signed in" end after 8 hours of inactivity**
  (`session_idle_minutes`) — OIDC and link sessions too.
- **Owners exist**: The oldest active admin that was set by hand becomes owner on the first start.
- **Addresses from SAML and LDAP no longer go straight into the account** (`saml_email_trusted`,
  `ldap_email_trusted`, both default off): If mail is set up, the holder confirms them via a
  link; new SAML accounts with `@` in the name get a substitute name. **If you maintain your directory
  (nobody changes their own `mail` attribute), set `ldap_email_trusted=True`** — otherwise
  LDAP users get a confirmation link on their next login.
- **API keys of OIDC accounts go dormant** when the provider says no or the account has gone 30 days
  without confirmation — a sign-in via the provider wakes them.
- **The database enforces the shared identifier space** (G12c): `store.create_user`,
  `store.set_username` and `store.set_email` raise `sqlite3.IntegrityError` if the name or address
  is already the identifier of another account — **even for look-alike names such as `Alice`/`alice`**. Anyone
  calling the store directly must catch this. `auth.create_user` raises the same `ConfigError` in a race as
  for a taken identifier; `e.besitzer_id` can then be `None`. The startup message now names
  every collision in the existing data, not just "name = someone else's address".
- **`tinysesam unlock` takes the identifier as typed** — name, address or the name in the
  directory — and clears the counters under it even without an account; it returns 1 only if nothing
  was there (G5). Failed attempts that were counted under the new identifier before a rename or address change
  are no longer wiped by the next sign-in; they expire with the lockout window (G2).
- **PIN behind another factor** (G7): If a strict `login_chain` requires the PIN behind another
  factor (`["password", "pin"]`), the login page no longer shows a PIN field, and `/auth/pin`
  answers 404 without a session — that path never led to a full session. **`pin_login=False` with such a
  chain now works** (previously a dead end). Failed attempts in the PIN step after the first factor are no longer cleared
  by "forgot password" (as with TOTP); the operator still can (panel reset, `tinysesam
  unlock`). An app that uses a route chain with the PIN first for guests under such a chain
  loses that entry point.
- **LDAP: sign-ins wait briefly instead of being locked** (G9): In the first window of a
  directory outage, a sign-in can take up to 12 s instead of getting 429 right away. New in the
  security log: `deferred login user=… ip=… reason=pending` — a deferral, not a lockout; the
  bundled fail2ban filters deliberately do not match the line.
- **LDAP/SAML bind an unbound account via the name for only 30 days** (G1): counted per
  source from the first start after the update or from the creation of the account
  (`federation_name_binding_days`). After that the sign-in is rejected (`<source>_namensbindung_zu`,
  the log line names the identifier and the remedy). **Bind the existing accounts once:**
  read `auth.foederation_nachbinden("ldap")` as a dry run, then run it with `ausfuehren=True`; SAML with
  `zuordnung={name: nameid}`. The startup message names, per source, how many accounts are affected.
  `federation_name_binding_days=-1` restores the old behavior. **Self-registered or
  self-renamed accounts never bind via the name** (G2-N), **nor do accounts that another
  source created** (attack round 2026-09-26): An account created via OIDC does not bind
  via the name to LDAP or SAML, one created via LDAP not to SAML and vice versa — also in the
  existing data, as far as the origin is documented. If you run several sources from the same directory,
  you will notice this from `<source>_namensbindung_zu grund=name_aus_quelle`; a single account is opened
  with `auth.loese_fremde_bindung(quelle, user_id)`.
- **If the identity provider takes the right from the last admin, `admin_identifiers` stays closed** (G6):
  The allowlist then promotes nobody. Back into the panel via the one-time token that
  TinySesam writes to the console at that moment (or to `admin_claim_token_file`), or
  `tinysesam owner`. **Keep at least one owner by hand.**
- **Route chains with the sign-in link require the second factor** (G10): If an account has TOTP or
  a passkey, `require(factors=["magic"])` lets it through after the link only with this factor —
  like the global policy (`magiclink_require_second_factor=False` turns off both).
- **Changing the address to a taken address now looks like any other** (G12b): In that case too,
  the notice goes to the previous confirmed address, and the request consumes the account's quota
  (`mail_per_address_max` per `mail_per_address_window_sec`). **`request_email_change()` then still
  returns a send function** — whether a link went out is told by its return value
  (`senden() -> bool`). An app that read `request_email_change(…) is not None` as "link sent"
  is wrong. The account page shows `email_change_taken`/`_reserved` (older
  rows too) as `email_change_requested` and no longer shows `federation_email_confirm` at all; the operator's audit log
  keeps the real names.
- **Confirmation links for addresses from LDAP/SAML count sends** (G12a): at most one
  delivered per account and day (if a link lives longer, `email_change_ttl_min`, as long as that), now
  across all workers; a throttled target address or a failed send is retried after
  `mail_per_address_window_sec` instead of the next day. The rejection of a
  taken or reserved address counts the same way. The audit line `federation_email_confirm`
  is only created after sending; its detail begins with `konto=<id>`, that of the lines
  `email_change_requested`/`_taken`/`_reserved` from this path with `konto=<id> quelle=<source>` —
  if you read the log by machine, adapt your reader.
- **One identifier, one account (review round 2026-09-27):** If the identifier typed belongs locally to an
  account (name or address) but the LDAP entry for it belongs to another — a local account has the same name as
  someone in the directory, or a filter on `mail` hits the address of a local account —,
  **the sign-in via LDAP is rejected** (failed attempt, audit `ldap_kennung_abgewiesen
  grund=kennung_zweier_konten lokal=<id> verzeichnis=<id|neu>`, log line with remedy: rename the local
  account). Until then it signed the directory entry in or created an account `ldap-…`.
  **The name under which another account signs in via LDAP counts as taken**
  (registration 409, rename rejected, `store.create_user`/`set_username` raise
  `IntegrityError`), and a renamed LDAP account keeps its old name as the directory name.
- **No open registration and no self-rename next to LDAP** (PO decision 2026-09-27):
  `allow_signup=True` together with `ldap_enabled=True` is a setup error, and
  `change_username` rejects everyone who is not an operator next to LDAP (the account page does not
  offer it). Anyone who registered in advance with the name or directory address of a person who has never signed in,
  or renamed themselves that way, would otherwise lock that person out under this
  identifier (consequence of "one identifier, one account"). There, the operator creates accounts (panel,
  `create_user`) and renames them (panel, `tinysesam rename`).
- **Route chains only tighten the global rule** (PO decision 2026-09-27): `require(factors=[…])`
  lets a session that the global sign-in still owes a factor (TOTP of an account that has
  one; the next step of the `login_chain`) through only after that step — even with
  `factors=["password"]`. Until then the route chain overrode the global rule; if you used it
  as your own, weaker sign-in (route `["password"]` without TOTP, route `["magic"]` under
  `login_chain=["password", "totp"]`), you now get the missing step.
- **LDAP: a sign-in queries the directory for at most 25 s in total** (review round 2026-09-27,
  `ldap_.GESAMT_FRIST_SEK`). Each response gets its share: with search-then-bind and StartTLS,
  2 s per response of the service account (with `ldaps://` 3 s, without TLS 4 s), then the user connection
  gets the rest, at most 10 s per response. **A directory that answers more slowly now counts as unreachable**
  (503, no failed attempt, pause of the outage marker) — previously each response waited up
  to 10 s, so a sign-in took up to 100 s.
- **Serial lockout: texts per way out** (review round 2026-09-27). The login page (`err.locked_serie`)
  names the operator first, the password reset only conditionally — the same for every kind. The lockout notice and
  the security log (`Anmeldung für user=… gesperrt: … Aufheben: …`) name the reset only if it
  lifts the lockout (not for failed attempts after the password: TOTP, PIN in the chain step). If you read
  the log line by machine, mind the text after `Aufheben:`.
- **`/auth/pin` with a half session** checks the PIN only if it is the open step of the
  `login_chain` (review round 2026-09-27); otherwise guest path or 404. In classic mode with
  `pin_login=False` this is again the behavior of 0.20.x.
- **New CLI commands:** `tinysesam rename --db <file> <name|#id> <new>` (rename as operator,
  G13) and `tinysesam owner --db <file> <name>` (emergency route to owner).
- **Back up the database before updating** — schema 11; 0.20.x opens it afterwards with a warning.

### Added

- **Renaming accounts as operator (G13).** Until then this was possible only for the holder themselves or from
  the embedding service — even an identifier collision reported by the startup could be resolved neither in the
  panel nor in the CLI. Now: panel "Rename", `POST <admin_path>/api/users/{id}/username`
  (same rules as self-service via `change_username`, plus the owner protection; an
  audit line `username_changed … durch=betreiber akteur=<admin>`) and `tinysesam rename --db <file>
  <name|#id> <new-name>` (length, control characters, mutually free, no other person's address as name; if the
  database rejects it, a clear message; audit `quelle=cli`). Both rename as operator: The "chosen
  by themselves" marker (G2-N) is dropped. The startup messages about collisions and control characters name both ways.
- **Binding existing accounts to LDAP/SAML: `auth.foederation_nachbinden(quelle, *, zuordnung=None,
  ausfuehren=False)`** (G1). LDAP searches the directory for each account without an identifier
  (`LDAPClient.eintrag_suchen`, service account or anonymous, exactly one hit); SAML and individual
  accounts take `zuordnung={name: identifier}`. Default is a dry run; the report names for each account
  `gebunden`, `konflikt`, `mehrdeutig`, `nicht_im_verzeichnis`, `ohne_kennung`, `abgewiesen` (with
  reason, `TinySesam.NACHBINDUNG_GRUENDE`) and `lokal` (accounts with a local password, only reported),
  with display name and address here and in the directory side by side. Also
  `federation_name_binding_days`, `create_user(…, name_selbst_gewaehlt=False)` for own
  registrations and for accounts from an own identity provider, and
  `change_username(…, durch_betreiber=False)` for renaming by the operator (G2-N).
- **Changing username and email address yourself (PO decision 2026-09-25).** On the account page,
  with a fresh step-up. The address counts only after a click on the link sent to the new one (with proof),
  the old one gets a notice, open links to it expire; a taken address gets
  no link with the same response, and neither does an address from `admin_identifiers` (otherwise
  another account, after the holder clicked in good faith, would carry the confirmed allowlist address and, on an
  instance without an admin, be the first admin). The name follows the same rules as on creation, plus: no
  other person's address as name, no name from `admin_identifiers`; in mail mode it follows the address.
  Switches `self_service_email_change`, `self_service_username_change` (both on),
  `email_change_ttl_min`. API: `change_username`, `request_email_change`, `confirm_email_change`;
  events `username_changed`, `email_changed`.
- **Confirming addresses from SAML and LDAP by link (PO decision 2026-09-25).** If the
  operator does not trust the source, a confirmation link goes after sign-in to the address from the
  source — the same way as for the address change in self-service; only the click makes it the
  address of the account, with proof. Only for accounts without a confirmed address, at most one delivered per
  account and day (across all workers, G12a), none while an address-change link of the account is open
  (to whichever address, since the review round 2026-09-27); a taken address
  gets none, and its rejection counts like a send. Switch
  `federation_email_confirm` (default on; needs a mailer and `base_url`). Also, per source an
  optional proof attribute for IdPs that maintain it: `ldap_attr_email_verified`,
  `saml_attr_email_verified` — a true value (`true`, `1`, `yes`) confirms the address of this
  login and, like the switch, also carries the first admin via an allowlist address (the
  configuration check says so at setup).
- **`Remote-Id` in the forward-auth default** — the account ID, stable across renaming and
  mail changes. **When updating:** Set the header in the proxy too (the examples under
  `deploy/forward-auth/` do) — a proxy that does not set it itself passes through one sent by the
  browser.

- **Grace period after step-up (A-6).** A step-up gives the session a new token (F-06); a
  request from a second tab that was in flight at that moment failed once as a result. The old
  token now stays valid for `session_rotation_grace_sec` (default 10) seconds — without step-up freshness,
  not as a session of its own, and it ends with the new one. `0` = the old behavior.
- **Upper limit without a successful re-check (4a).** If the re-check at the provider
  fails permanently because of an error of the client or of the provider itself, an OIDC session ends after
  `oidc_session_max_unverified_hours` (default 25) hours without a yes (`oidc_unbestaetigt`). Not a
  no from the provider — the API keys do not go dormant because of it. `0` = no limit.

- **Owner.** Owners are admins who cannot be deleted, locked or stripped of their rights; the role
  can be passed on, several can be owners, there is always at least one. Only an owner
  grants it — and only an owner changes an owner account (password, keys, passkeys, sessions,
  lock, roles); the protection also applies in code (`set_disabled`, `delete_user`). **The
  hardening values in the panel are saved only by an owner** — otherwise an admin could tighten the lockout and
  lock the owner out with a few failed attempts; all admins may read them, and without an owner
  (existing data with only IdP admins) it stays as before. The first admin
  of an instance is its first owner; in existing data the oldest active admin set by hand becomes
  owner (not a service account, not locked; line `owner_grant` in the audit log) — if there is none,
  the log names the emergency route. An owner is always an admin "by hand" — no
  identity provider takes the right from them (H-5). Emergency route: `tinysesam owner --db … <name>`.
  Panel: column and button "Make owner / Give up owner". API: `auth.set_owner(uid, bool)`.
- **Inactivity timeout (F-05, ASVS 7.3.1).** `session_idle_minutes` (default 8 h) for every
  session for which "stay signed in" was not explicitly chosen (also persistent ones from OIDC
  or a sign-in link), `session_idle_minutes_remember` (default off) for the chosen ones. The last request
  is stored on the session (`session.zuletzt`, written at most once per minute).
- **Revocation follows the identity provider (4a).** The refresh token of an OIDC session is stored
  encrypted on it, one row per client; every `oidc_session_refresh_minutes` (default 15)
  the next request triggers the exchange at the provider — in the background, without waiting for it,
  and of many parallel requests exactly one (rotation). Nobody queries locked accounts. If it refuses (locked, deleted, removed from the group, withdrawn from the application),
  the session ends (`oidc_widerruf` in the audit log); groups, allowed groups and the admin flag
  granted by the provider are re-evaluated — H-5 thus takes effect within minutes. A provider that
  is unreachable signs nobody out (new attempt after a minute). Needs a provider that issues
  refresh tokens.
- **Notice to the holder when their account is locked because of failed attempts (ASVS 6.3.5).** With
  sending configured to the confirmed address, at most one per lockout window (counted in the
  audit log, so across all workers), without a link.
  Opt-out: `notify_login_failures=False`. Lookup and sending happen in the background, via
  a separate outbox — the response reveals neither existence nor runtime.
- **Security events for the revocation of API keys**: `api_key_revoked`, `api_keys_revoked`
  (limit e).
- **API keys follow the identity provider (finding 8).** Until now a no from the provider (4a) ended only
  the session; the account's automation keys kept running up to `apikey_default_days` — the same
  class of error as PocketID CVE-2026-43983. Now they go dormant immediately (`api_keys_ruhen` in the audit log),
  and likewise without confirmation by the provider within `oidc_apikey_confirm_days` (default 30, 0 = no
  deadline) — this also hits someone who now works only by script. Nothing is deleted,
  because `invalid_grant` does not distinguish "locked" from "expired": The next sign-in via
  the provider wakes the keys. Only accounts with an OIDC binding; column `users.idp_bestaetigt_at`, for
  existing data the deadline starts with the update.
- **The sign-in link requires the second factor if there is one (ASVS 6.3.6, option C).** If
  an account has TOTP or a passkey, the link alone no longer signs in fully — not even in a chain
  like `["magic"]`, not in a route chain `require(factors=["magic"])` (G10) and not for
  an account with only a passkey (the classic policy always required
  a set-up TOTP). Accounts without a second factor are still signed in by the link alone.
  Configurable: `magiclink_require_second_factor` (default on). An account with a passkey sets
  up a further factor (TOTP self-setup in a chain) only if the passkey was presented in
  the same session or the operator opened a window — otherwise it would go
  around the passkey via the sign-in link or "forgot password".
- **SAML and LDAP addresses: the operator says per source whether to trust them** (point 5, option B;
  defaults after PO decision 2026-09-25). `ldap_email_trusted` and `saml_email_trusted`, both
  default off. Trusted: The address counts as confirmed, goes on as `Remote-Email` and carries
  rights (first admin). Not trusted: like H-3 for OIDC — no address in the account, no
  `Remote-Email`, and with SAML an account name with `@` (also `＠`) yields to a substitute name; the
  normal path is then the confirmation link (below). The protection from F-14 thus applies again by default to LDAP
  too.
  With a source that is not trusted, an unconfirmed name is never assigned via the name to an existing account
  (otherwise `bob@example.com` from an IdP with self-registration would take over the local
  account `bob@example.com`); without a stable identifier it is rejected. Unconfirmed means: for SAML a
  name with `@` or one taken from the address attribute itself, for LDAP an input that equals the
  `mail` value of the entry (also `chefin` without `@`; a UPN as bind identifier stays).
  Substitute names `saml-…`/`ldap-…`. An identifier with surrounding whitespace or control characters is
  rejected instead of trimmed.
- **Account names with control or format characters no longer exist** (pre-existing, attack on the
  third round). `chefin\x01` was a different name from `chefin` for TinySesam, but the header sanitizing
  of forward-auth turned it into `Remote-User: chefin` — the protected app saw someone else's account. `create_user`
  rejects such names (registration and panel with 400), federated paths
  fall back to a substitute name. Existing data with C0 control characters in the name gets no approval
  from `/auth/forward` any more (403); names with other format characters (such as ZWNJ) do not collide
  and continue to pass. The startup names such existing accounts.
- **4a: An error of the client is not a no to the account.** `invalid_client` (e.g. after a
  secret rotation), `unauthorized_client`, `unsupported_grant_type` and every 401 used to end
  sessions — and since finding 8 would have shut down the keys of everyone affected. They now count like
  an unreachable provider (as do 5xx). Every other 4xx remains a no — including Dex'
  `invalid_request` for a revoked token. A row of a client that was removed from `oidc_clients`
  or recreated at the provider (different `client_id`, now on the row) is
  discarded instead of exchanged. A yes whose question went out before a no does not overwrite the no
  (race of two exchanges). If the session gets a new token during the exchange, the rotated
  refresh token still ends up on its row (previously it was lost, and the next
  exchange was a no with PocketID).

### Security

- **After a revocation by the identity provider, the allowlist does not reopen (G6).**
  Measured: `admin_identifiers=[chef@…]` and an admin group at the provider; when the group is dropped,
  H-5 took the flag — and in the same login `maybe_promote_admin` (via `apply_factor`, there
  was no admin) promoted the person again: as admin "by hand" (1) AND first owner, a right that no
  provider takes away any more and that can be neither deleted nor locked; likewise every other account from
  the list. Now the revocation of the last admin sets the marker `allowlist_nach_idp_entzug`
  (setting, no schema), after which the allowlist refuses (`admin_bootstrap_denied nach_idp_entzug`).
  The one-time token for `/auth/claim-admin` goes to the operator immediately (until then only at startup),
  `tinysesam owner` remains. Test: `tests/test_t13_decisions.py`.
- **Route chains require the second factor after the sign-in link (G10).** `_link_braucht` ran
  only for the global policy; `require(factors=["magic"])` let an account with TOTP or passkey through with
  the mailbox alone (measured: global route 401, this one 200). Now the same rule in both
  places; a chain that itself contains `totp`/`passkey` gets no double step. Test:
  `tests/test_t13_decisions.py` (3c).
- **Binding via the name with a deadline (G1).** An account without an identifier from LDAP/SAML (existing data from before
  F-11, advance creation) bound the next sign-in under its name — without a limit on time or
  origin, also replacing an origin placeholder, and `federation_require_stable_id`
  changed nothing about it. Measured: a dormant account `jsmith` with admin right, two years old; a
  new directory entry `jsmith` with a foreign identifier took it over including admin. Now only
  `federation_name_binding_days` (default 30, `0` = only explicitly, `-1` = unlimited, anything below
  a setup error) from the source's marker (`foederation_seit:<source>`, set once at the
  first start with the source switched on) or the creation of the account; afterwards rejection as in case 3.
  The same applies without a stable identifier to the first assignment of an existing account.
  `loese_fremde_bindung` opens the binding for one account (table `namensbindung`), the new
  `foederation_nachbinden` binds the existing data explicitly — with the same decision as
  the sign-in (`_nachbindung_grund`). Test: `tests/test_federation_legacy.py`.
- **A self-chosen name does not bind via LDAP/SAML (G2-N).** A local account `eve` renamed
  itself to `chefin` on the account page, a name that existed only in the directory; the
  sign-in of the real chefin bound her identifier to eve's account, the role from
  `ldap_group_role_map` came with it — and eve kept signing in with her password (pre-existing
  also via `allow_signup`). Now an account from registration (also with invitation) or
  from renaming in self-service carries the marker `users.name_selbst_gewaehlt` and is never bound via
  the name (audit `<source>_namensbindung_zu grund=name_selbst_gewaehlt`); one created by the
  operator or renamed with `durch_betreiber=True` is not. Existing data gets the
  marker once on the first start from the audit log (`signup`/`username_changed` under the current
  name since creation).
- **A name from another source does not bind either (attack round 2026-09-26).** G2-N
  covered only registration and renaming. But an account that OIDC, SAML or LDAP creates carries
  the name the person has THERE — with an IdP that allows self-registration, a self-chosen one
  (`preferred_username`, NameID, `uid`). Measured: `chefin` via OIDC, then the real chefin via
  LDAP — her identifier and the role from `ldap_group_role_map` ended up in the OIDC account, and the
  attacker kept signing in via OIDC; via SAML likewise, with `__admin__` up to the admin flag.
  Conversely, a SAML self-registrant with `uid=chefin` took over the account that LDAP had created.
  Now the creation records the source (`users.name_quelle`), and a DIFFERENT source never binds the
  account via the name (`grund=name_aus_quelle`); the same source still replaces its placeholder
  with the real identifier. A "chosen by themselves" marker for every federated creation (the form
  recommended in the finding) would have broken exactly that: After `ldap_attr_id`, every LDAP account without an
  identifier would have been rejected. Renaming resets the origin. Existing data gets it on the
  first start, once, where it is documented: OIDC (the callback creates every linked account itself)
  and an LDAP/SAML binding from the second of creation; accounts from before the identifiers (up to 0.19)
  stay without and are subject to the deadline. Test: `tests/test_federation_legacy.py`.
- **`objectGUID` from the raw bytes** (side finding to G1): Without a schema, ldap3 decodes a value
  that happens to be valid UTF-8 to text — a GUID made of bytes below 0x80 arrived as text with
  control characters, the format check rejected it as tampered, and the person never got
  in via LDAP again. `objectGUID` is now always read raw and stored as hex, any other
  `ldap_attr_id` only if its text carries control characters.
- **Identifier space enforced in the database (G12c).** Username and address are one space
  (`find_user` searches both, the lockout counter folds `Alice`/`alice`, `Émile`/`émile`, full-width
  and Unicode/A-label domains together), but the database knew only `UNIQUE(username)` (BINARY)
  and the index on the address. The check happened before writing (`kennung_vergeben`), separately from
  writing: Two simultaneous requests for the same identifier — one as name, one as address, also
  an address change against a registration — both got through, or one ended with a 500.
  Now two triggers over the counting buckets (`trg_users_kennung_insert`/`_update`, only
  built-in SQL functions, via the existing indexes) reject every newly assigned identifier that already
  belongs to another account — in the same statement as the write. The loser of a
  race gets the same answer as for a taken identifier: `ConfigError` from
  `create_user` (`e.besitzer_id` can then be `None`), 409 or the neutral page for
  registration, 409 in the admin API and when confirming an address change (audit
  `email_change_taken … wettlauf=1`), 400 when renaming; an address from OIDC/LDAP/SAML is
  not filled in (audit `<source>_email_taken … wettlauf=1`). The address change in mail mode
  writes address and name in one transaction (`store.adresse_wechseln`). Existing
  collisions stay and can be resolved; new: `store.topf_kollisionen()`, and
  `kennungs_kollisionen()` compares via the counting bucket instead of NOCASE. Anyone who sets the same address again
  keeps their counting bucket (previously it was NULL until the next backfill).
  ⚠️ **For direct store callers:** `store.create_user`/`set_username`/`set_email` raise
  `sqlite3.IntegrityError` ("tinysesam: kennung vergeben") instead of creating a collision.
  **Way back:** The triggers stay in the file and keep working under 0.20.x; remove them with
  `DROP TRIGGER trg_users_kennung_insert; DROP TRIGGER trg_users_kennung_update;`
  (docs/OPERATIONS.md, "Kennungsraum"). Test: `tests/test_identifier_space.py`.
- **No oracle for taken addresses on address change (G12b).** The response was identical,
  but three channels revealed whether an address is already the identifier of another account (measured): The
  notice to the own, confirmed address came only for a free one; the request for a taken one
  returned before the per-account throttle — after three probes of taken addresses the link to
  an own control address still went out, after three of free ones it no longer did; and the account page
  named `email_change_taken` or `_reserved`. Plus the runtime: taken is one row written
  and 417 SQLite steps, free two and 450, plus the send after the response (median in
  one process 2.3 versus 3.9 ms). Now one branch for every target: first the throttles, then in every
  case a token (for "taken"/"reserved" a throwaway token, already expired when
  created, following the pattern of R4-03) and an audit line, then always a sender that sends the
  notice to the own address. The account page maps the event names
  (`own_events`); a rejection on confirming (409) keeps its name. Identical are thus
  response, mails to the requester, quota, display and the sequence of SQL statements.
  **Remaining:** no index hit against a non-hit (microseconds), and the throttle per
  target (`wechsel:<address>`) still reveals whether an address received three
  change requests in the last 15 minutes — regardless of whether it is taken. Test:
  `tests/test_self_service.py` (G12b), `tests/test_source_address.py` (account page LDAP).
- **Confirmation links from LDAP/SAML: count sends, dampen attempts (G12a).** The daily quota
  (`quellmail:<id>`, in memory per process) was consumed before the attempt: A throttled
  target address or a failed send cost the link for a whole day, and two workers
  on one database sent two on the same day. Now the database counts the send — the
  line `federation_email_confirm … konto=<id>` is created in the outbox and only if the mail
  went out (`Store.quellmail_seit`, via `idx_audit_ts`) —, and likewise the rejection of a
  taken or reserved address (its line `email_change_taken`/`_reserved` begins on
  this path with `konto=<id> quelle=<source>`): at most one completed request per account and day,
  for as long as a link is valid, if that is longer. Dampening the rejection only in memory at first
  was an oracle (attack round 2026-09-26): one more row per worker and until restart, the
  account page of an LDAP user who maintains their own `mail` showed one request for a free address,
  for a taken one one more with each worker. The memory now dampens only the
  transient in the window of the mail throttle. `_token_mail` reports whether the mail went out.
  **Remaining:** If the send to a free address fails, the next sign-in may try again after the
  window — a taken one has no send that could fail. Test:
  `tests/test_source_address.py` (G12a, a1-02).
- **Open one-time links fall with every defense** (self-service attack round, finding 1): The
  password reset (also by the admin) and "end all sessions" discard all open links of the
  account, the password change on the account page and "end other sessions" open
  address changes. Before, an address change that an intruder had
  requested from their session survived the defense — one click on their link afterwards, and the next reset went to them.
  The request itself now goes as a notice to the previous confirmed address, and the mail names the
  account for which confirmation is being made.
- **SAML proof attribute confirms the address, not the name** (finding 1 of the LDAP/SAML round): An
  account name with `@` stays only if it is exactly the confirmed address. Otherwise an IdP with
  self-registration (NameID `bob@example.com`, own address confirmed) would have taken over the local account
  `bob@example.com` via the name.
- **Address change: throttled per account, checked folded.** An account no longer scatters change mails to
  any number of foreign addresses (quota as per target address); the address is first
  folded, then checked (`x＠…@example.com` otherwise produced an address with two `@`). A
  proof attribute consisting of whitespace counts as not set everywhere (before: check "never", runtime "yes").
- **Change requests have their own mail quota** (bucket `wechsel`, like the
  registration notice after attack A2): Anyone with an account requests the change to a still-free address. In the
  shared bucket of sign-in link and reset it would have used up the quota with which the later holder
  of that address sends themselves a sign-in link.
- **TOTP secrets encrypted at rest, mandatory (H-14/H-15).** AES-256-GCM (`cryptography`); the
  key comes from `TINYSESAM_SECRETS_KEY`, `secrets_key_file` or `<db>.key` (0600, next to the
  database — then loudly warned). Existing data is encrypted at startup; a key that does not
  fit aborts startup instead of letting every TOTP sign-in fail silently (also checked against
  the refresh tokens). The key file is created atomically, also with several workers. `tinysesam
  backup` reminds you to back up the key separately. SQLite overwrites deleted data
  (`secure_delete`) so that replaced plaintext does not remain in free pages of the file.
- **Registration without a runtime oracle (ASVS 6.3.8).** With confirmation and name = address, the
  "address taken" branch wrote only an audit line, the free branch account, lock and token —
  measurable in the response time. Now the same work (placeholder with random name, cleared
  by `gc()`). Without confirmation, registration necessarily reveals taken addresses; the
  configuration check warns about it.
- **An identifier belongs to the account only from its joining** (limit a, complete with G2). A
  sign-in clears only failed attempts counted from then on under name or address — not those a
  stranger made earlier under the then-free identifier (they count in the throttling of their
  IP). Until 2026-09-26 the limit was the creation of the account: After a rename, an address change
  or the backfill of an address from OIDC, the first sign-in also cleared the foreign attempts,
  the account page showed the previous owner's sign-in including IP, and deletion rewrote their
  audit lines. This now applies to the full sign-in, the success of the first factor
  (`record_login`), the account page and deletion. The limit is an id watermark per identifier
  (`users.name_versuch_ab`, `mail_versuch_ab`, `name_audit_ab`, `mail_audit_ab`, set in the same
  UPDATE as the identifier): exact even in the second of creation, independent of the clock; merely
  changing the spelling (`B1` → `b1`) does not move it. A raw UPDATE of name or address
  raises it (recalculation trigger, the stricter direction). Existing data: NULL, then as before the creation.
  The series (B2-6) still ends only with the first full sign-in — it has no IP and protects
  only the one to whom the identifier now belongs. Schema stays 11 (additive). Test:
  `tests/test_identifier_join.py`.
- **LDAP: the series under the name in the directory (G5).** After a rename in the directory
  (locally `alice`, bound via the stable identifier, there `alice.neu`) the series (B2-6) counts under
  `alice.neu`, but clearing happened only under `alice` and the address: Own typos added up
  over the years, a stranger locked the person out permanently with enough failed attempts, and the
  documented way out `tinysesam unlock alice.neu` aborted with "no account". Now every
  successful sign-in records the directory name on the binding (`federated_identity.name_topf`), and
  full sign-in, panel reset, `tinysesam passwd` and `unlock` clear it too
  (`store.zaehl_kennungen`) — not if it belongs locally to another account. `unlock` takes the
  identifier as typed and clears even without an account (existing data in which the name is not yet recorded).
- **The PIN behind another factor is a follow-up factor (G7).** The series (B2-6) counts per kind,
  and a self-service reset clears the shares of the first factors (R2-2). The kind was the
  method — it did not know the position: In a chain `password → pin`, the failed attempts of the
  PIN step were booked like those of a first factor, and whoever had mailbox and password got a
  fresh series against the PIN with each reset. Now the path decides: A PIN behind an already provided
  factor — half session in the chain step, full session in a route chain — books under `pin_folge` and
  stays after the reset like TOTP; a PIN as first factor (without a session) still books under
  `pin`, which the reset clears. The full sign-in, the panel reset and `tinysesam unlock` clear
  both. Window and PIN bucket still count as `pin`. Plus two findings on the same path:
  **N1** — with `pin_login=False` a chain `password → pin` was a dead end: The PIN step ran
  via the guest path, and that answered 404. Now `/auth/pin` recognizes the half session like
  `/auth/totp` and asks only for the PIN (without a name field); `pin_login` applies only to the guest path — since
  the review round 2026-09-27 only if the PIN is its chain step (p2 F1, below).
  **N2** — in a strict chain `password → pin`, the guest path without a password answered a
  wrong PIN with 401, the right one with 303: an oracle, and a PIN entered first
  never satisfies the strict chain anyway. The PIN is no longer a first factor there
  (`TinySesamConfig.pin_als_erstfaktor()`, read by login page and `/auth/pin`). In a NON-strict
  chain it remains one; the configuration check then warns and advises `pin_login=False`.
  If the form in the chain step names a different account, it remains an identity switch via the
  guest path (404 if closed). The account page still shows its PIN section where the login page
  no longer offers the PIN, and also with `pin_login=False` if the chain requires a PIN. New
  for own PIN pages: `begin_attempt(…, series_kind=auth.PIN_CHAIN_SERIES)`. The lockout notice by
  mail also names the operator as a way out for the series (since the review round 2026-09-27 the reset
  only if it clears the series, below). **Way back:** An older version counts
  `pin_folge` too and clears it only with a full sign-in or by the operator — stricter.
  Test: `tests/test_pin_sequence.py`.
- **LDAP: a directory sign-in no longer clears foreign counters (G5-N1).** A filter on
  `mail` also resolves the address of a local account to a third party whose `mail` attribute is that value.
  Every sign-in of the third party reset the account window of the holder — distributed guessing
  without a limit except series and IP limit. `record_login` has `konto=` for this (appended, default
  `None`); the bundled login route passes it through on a directory sign-in.
- **An identifier never checks the secrets of two accounts (review round 2026-09-27, p1-d).** G5-N1
  protected only one direction. Under one identifier, the login route checked the local password of the
  account AND the LDAP password of the entry that can be bound via the stable identifier to ANOTHER account.
  If a local account had the same name as another person in the directory (after a
  rename there, in the panel, in the CLI or in self-service, by registration) or carried
  their directory address (filter on `mail`, `ldap_email_trusted=False`), each of its
  sign-ins cleared window and series under this identifier. Measured with all defaults: 120 failed attempts
  against the LDAP password from one IP, no 429, after which the right password opened the session
  of the person. Now `check_ldap` rejects if the entry leads to a different account than
  `find_user` — bound, via the name or newly created —, before anything is written
  (account, binding, roles, address); the route books a failed attempt. And the name on the
  binding of another account (`federated_identity.name_topf`) is taken: `kennung_vergeben`,
  the identifier triggers of the database (index `ix_fed_name_topf`) and `tinysesam rename`. Test:
  `tests/test_t13_decisions.py`.
- **After renaming an LDAP account, its old name remains the name in the directory (p1-b).**
  If the account had the same name locally as in the directory, nothing was recorded on the binding; after renaming,
  panel reset and full sign-in no longer cleared the series under the directory name (429 until
  `tinysesam unlock`), and the name was free locally. Now every rename records the old name
  in the same transaction (only with a real identifier, not with the origin placeholder).
- **A stale directory name does not clear a foreign series (p1-a).** After rename and
  reassignment in the directory, two accounts carried the same name; every full sign-in of the
  previous holder ended the series under which the new holder was being guessed against, and `tinysesam
  unlock` named the account with the younger binding. Now the sign-in under the name deletes it
  from foreign bindings, `zaehl_kennungen` also checks foreign bindings, and `unlock` names no account
  when there are two holders (existing data).
- **A writer that carries the counting bucket along raises the watermark (p1-c).** `store.set_email` from
  0.20.1 (after a downgrade) sets address and bucket in one statement — the recalculation trigger
  did not fire, and the first full sign-in cleared the stranger's failed attempts under the new
  address. New triggers `trg_users_wechsel_name`/`_mail`. Test: `tests/test_identifier_join.py`.
- **Route chains no longer fall below the global rule (PO decision 2026-09-27, "align").**
  `require(factors=["password"])` let an account with TOTP onto the route with the password alone,
  `["pin", "password"]` likewise, and under `login_chain=["password", "totp"]` the password sufficed.
  Now the session must first be full for the global rule (`mfa_ok`); a half one goes to its
  missing step (`next_login_step`). No new parameter. Test: `tests/test_t13_decisions.py`.
- **The deletion promise (H-13) covers spellings, earlier identifiers and the own values (p2 F4,
  already on main).** After deletion, these remained: `login_fail` lines with the RAW input
  (`Émile `, ` emile@…`, full-width), the sign-in under the earlier name including IP, `alt=` in
  `username_changed`/`email_changed` and `neu=`/`an=` of a never-redeemed address change or from
  LDAP/SAML. Now the block scan compares the column `username` in the counting bucket (not if a
  remaining account shares the bucket), earlier names and addresses come from the own
  change lines and apply in their span, and in the own lines `alt=`, `neu=` and
  `an=` are replaced. Test: `tests/test_audit_round2.py`.
- **The half session checks the PIN only as its chain step (review round 2026-09-27, p2 F1).** Since
  G7-N1, `/auth/pin` accepted any half session. In classic mode with `pin_login=False` and an
  account with TOTP and PIN, whoever had only the password got 401 for a wrong PIN and 303 for the
  right one (0.20.x: 404) — an oracle. In a strict chain `password → totp → pin`, a
  PIN was in the session before the TOTP; its order could never be satisfied afterwards, and every further
  sign-in in the same browser got stuck on it until sign-out. Now the half session (GET
  and POST) counts only if the global `login_chain` requires the PIN, it is still missing and — strictly —
  it is the next step; otherwise guest path or 404. Test: `tests/test_pin_sequence.py` (j);
  `tests/test_stepup.py` had pinned the 401 for the classic case and expects 404 again.
- **No oracle via the in-flight window of the outbox (p2 F2).** The line
  `federation_email_confirm` is created only after the send, a rejection immediately, and
  `offener_token` asked only for a link to the SAME address. If the link to `target@` was still in the
  outbox (slow relay), a second worker after a change of the own
  `mail` attribute sent one to `probe@` — if it arrived, `target@` was free; plus two links on one day.
  Now every open address-change link of the account holds it back (`store.offener_token(…, email=None)`).
  Test: `tests/test_source_address.py`.
- **`lockout_serie` exactly at the transition (p2 F3, already on main).** What was logged was the
  series state at booking, including pending pre-bookings: If the holder (right
  password) and an attacker were pending at limit−2 simultaneously and her full sign-in ended the series,
  `lockout_serie` stood in the audit log and "locked" in the security log, although nothing was locked.
  Now the settled state counts: `store.reserve_attempt` returns it after booking (an
  immediately settled booking exceeds the limit there — reported if the series is
  still standing at completion), `store.finish_attempt(…, serie=)` returns it before and after
  completion, both in one transaction (`BEGIN IMMEDIATE`; a pending one exceeds the limit only there). Test:
  `tests/test_prebooking_pending.py` (real burst with and without pending: exactly one line).
- **LDAP: total deadline so that a running sign-in never counts as a confirmed failed attempt (p2 V1).**
  An open pre-booking counts after `Store.VORBUCHUNG_SCHWEBE_SEK` (30 s) as the failed attempt of a
  dead process. ldap3 knows only a deadline per response (10 s), and a search-then-bind with
  StartTLS waits up to ten times — a slow but answering directory let a still-running
  sign-in count as a confirmed failed attempt: real lockout, lockout mail and `failed login`
  for third parties. Now `ldap_.GESAMT_FRIST_SEK = 25`, distributed over the wait points (the service account
  at most half of the rest); if the rest does not suffice, the directory counts as unreachable
  before it is queried — never as "wrong password". Test: same place (ldap3 dummy with its own clock).
- **The way out of the series depending on kind.** The self-service reset does not clear TOTP and the PIN in the
  chain step (G7); if these alone reached the limit, lockout notice and
  security log still named the reset — the holder reset their password and stayed locked.
  Now they name it only if it lifts the lockout (`store.fehlserie_ohne`), otherwise the operator.
  The login page shows everyone the same text, which names the operator first — a text per kind
  would reveal that someone is guessing at the second factor and the account therefore exists. Test:
  `tests/test_pin_sequence.py`.
- **A full queue discards the confirmation link.** If the notice outbox returned the send
  (queue full), the token of the never-delivered link stayed open and held back, via
  `offener_token`, every new one until its expiry. Now it expires immediately; the same applies to
  the address change in self-service (`request_email_change` passes along `senden.verwerfen`, the route
  passes it through as `bei_ueberlauf`). Test: `tests/test_source_address.py`,
  `tests/test_self_service.py`.
- **LDAP: the first window of an outage no longer locks anyone (G9).** The login route books every
  attempt in advance as a failed attempt (R7-2) and takes it back on a directory outage (F-23) —
  only once the outage is reported, for a directory that drops packets, that is after the
  timeout (up to 10 s; since the total deadline, p2 V1 above, the share of the wait point). Before the
  first timeout the outage marker knows nothing yet: Anyone who
  knocked in those seconds saw the pending pre-bookings as failed attempts. Measured with 15 hanging sign-ins
  behind a NAT address: Alice and the emergency admin with the right password got 429, the
  security log `failed login … reason=lockout_user|lockout_ip` (fail2ban banned the address), Alice
  a mail "Locked sign-in" — afterwards not a single failed attempt was in the table. Now
  the pre-booking of an LDAP sign-in is pending in the database (`login_attempt.offen`, schema stays
  11, additive) until the directory has answered. If a sign-in would fail **only** on pending
  pre-bookings, it waits until they are decided — at most 12 s
  (`ldap_.VERBINDUNGS_TIMEOUT` + 2), at most 8 waiters per process —, and then continues normally.
  Anyone who gets no waiting slot or exceeds the deadline gets 429 as with a lockout (no
  new oracle), but in the security log `deferred login user=… ip=… reason=pending`: no lockout,
  no hit for the fail2ban filters, no lockout notice, and never the text of the series lockout. A
  rule that applies even with the confirmed failed attempts alone locks as before — a burst of
  wrong passwords waits along and then gets the real lockout (R7-2 remains). An open
  pre-booking that nobody completed after 30 s (`Store.VORBUCHUNG_SCHWEBE_SEK`, process
  died) counts as a failed attempt; an unexpected exception in the check turns the attempt immediately
  into one. Also: completion or withdrawal of an attempt and its pre-booking in the series now run
  in one transaction — separately, a waiter read the series in between one too high. New:
  `begin_attempt(…, schweben=)`, `store.count_fails(…, nur_bestaetigt=)`,
  `store.reserve_attempt(…, schweben=)` (response `(None, "schwebend")`), `store.finish_attempt(…,
  serie=)`, `store.cancel_attempt(…, serie=)`, `store.fehlserie_bestaetigt()` — all appended, with
  default. `is_locked()` reports a deferral as `True` (with `deferred login`, without mail). Without LDAP
  nothing is pending, behavior is unchanged. **Way back:** An older version does not know the column
  and counts open rows as failed attempts as before. Test: `tests/test_prebooking_pending.py`.

- **Sign-in locked after 100 failed attempts in a row (B2-6).** The previous thresholds count only
  within the window (`lockout_window_sec`) — anyone who guesses more slowly than the threshold could guess indefinitely. Now
  every failed sign-in attempt under a name extends a series; at the limit
  (`account_max_consecutive_failures`, panel, 10…100000) the sign-in is locked, even with the
  right password, and the lockout **does not expire**. It ends with a full sign-in
  (also via passkey, sign-in link or OIDC), a password reset, a new password from the
  panel or `tinysesam unlock`. Counting is per name, whether the account exists or not — the message
  ("Zu viele Fehlversuche in Folge …") reveals nothing. A wrong attempt that is not a sign-in
  (password change, step-up, area PIN) does not count. `gc()` clears untriggered series after
  90 days of rest, triggered ones never. The series is checked and pre-booked **in the same transaction**
  as the attempt (a parallel burst at the limit gets one attempt, not one per request);
  a correct first factor takes back only its own pre-booking, a directory outage
  does not count. The **self-service reset clears the shares of the first factors** (password, PIN
  as first factor — which anyone can produce, even a stranger without a secret); **TOTP failures
  remain**, as do those of a PIN behind an already provided factor (G7) — the same reason
  as R4-13: The mailbox does not prove the second factor, and these failures are produced only by someone who already has the
  first. The operator clears everything: password reset in the panel, `tinysesam unlock`.
- **Password minimum length 15 if the password alone can sign in (B2-4, NIST SP 800-63B).** New
  passwords (registration, reset, change, panel, CLI) need at least
  `password_min_length_single_factor` (panel, default 15). It applies as long as the global
  chain enforces no second factor — i.e. by default — **and also when accounts may set up the
  required second factor themselves** (`mfa_enrollment` `first_login`/`grace`):
  Whoever knows only the initial password binds their own authenticator there. Only with
  `login_chain=[…second factor…]` AND `mfa_enrollment="strict"` does `password_min_length` (8) apply.
  If you do not want the stricter rule, set the new threshold to 8. The CLI does not know the
  configuration and takes the stricter one.
- **An admin flag granted by the identity provider goes away again when it no longer delivers the group
  (H-5).** Mapped roles were already revoked, the admin flag was "grant only". It now
  carries a mark (`users.is_admin=2`, still a truth value); only this flag is taken back by the
  provider at the next login, with line `idp_admin_revoke`. An admin from panel, CLI,
  `admin_identifiers` or `/auth/claim-admin` stays untouched. Flags from before do not carry the
  mark and also stay. The panel writes the admin flag only on a
  real change — before, every saving of the roles silently turned the 2 into a 1.
- **An IdP address without proof is not used (H-3).** Until now OIDC took over an address without
  `email_verified=true` into the account and passed it on as `Remote-Email`, just without rights in
  TinySesam — a protected app that assigns users by address never saw the mark. Now:
  no account name from it (not even via a `preferred_username` that is an address — Keycloak
  "Email as username", Entra UPN —, checked after Unicode folding, so `＠` too), no address
  in the account, no `Remote-Email`. If the provider delivers the proof
  later, it is backfilled, provided it is free. A provider that never sends the claim (Entra
  ID) needs `oidc_email_verified_default=True`. SAML and LDAP deliver no proof; for them
  the operator decides per source ("SAML and LDAP addresses" under Added).
- **Email collision at OIDC login (F-27)** was already caught (409, `oidc_ident_taken`) and
  now has a test; an unconfirmed foreign address no longer collides at all since H-3.

### Changed

- **The installation guide leads with PyPI.** TinySesam has been there since 0.19.0 (every tag goes
  to PyPI via Trusted Publishing, ADR-6), but both READMEs still said "not on PyPI" and
  sent everyone via Git. Now `pip install "tinysesam==X.Y.Z"`, the Git tag as an alternative; the
  guard in `tests/test_repo.py` that pinned the wrong statement now checks the opposite.

- **The built-in pages carry the subpath (T-15).** Under `uvicorn --root-path /sso` behind
  a proxy that strips `/sso`, or as `Mount("/sso", app)`, forms, links,
  fetch calls and redirects pointed out of the mount until now (`/auth/login` → 404), only the
  links that were sent were right. Now the prefix comes from **one** source: the path of
  `base_url` (where it belongs according to the docs anyway), without `base_url` from the `root_path` of the
  request. This also makes guards of a host app outside the TinySesam mount and the
  forward-auth login URL correct. New: `auth.pfad(request, pfad)` for own redirects to pages of
  TinySesam, `safe_next(next, request)`, `ctx["praefix"]` for own templates (whose output
  otherwise remains unchanged). **When updating:** `login_path`, `login_redirect`, `logout_redirect`
  and `admin_path` are paths of the app **without** prefix — if you entered it by hand until now
  (`/sso/auth/login`), remove it; the configuration check warns about it.
- **Without `next` a sign-in leads to `login_redirect`.** The routes had `next="/"` as
  default, `login_redirect` applied only to an invalid target — different from how the configuration
  describes it ("target after successful login"). With the default `"/"` nothing changes.

- **License as SPDX expression (PEP 639, T-7):** `license = "MIT"` with `license-files`, the
  license classifier is dropped. Building thus needs setuptools ≥ 77 (`build-system.requires`); the
  old table form is no longer accepted by setuptools from 2027-02-18.

- **PIN as first factor remains allowed — recorded as a decision (B2-8, ADR-8).** Nothing
  changes in behavior; the PIN attempts (`pin_max_attempts`) now sit in the panel right next to the
  login lockout, PIN failures count in the series (B2-6). README and `docs/OPERATIONS.md` show the
  pattern "general page with PIN, detail page with `require(factors=["pin", "password"])`".
- Order of the hardening values in the panel: what is set together is placed together.
- **The panel names the reason for a lockout** (limit b): "locked (confirmation / app)" (lifted by the
  confirmation link) instead of just "locked" (operator). Until 2026-09-26 the text did not reach the
  panel (the list of panel texts did not know it, the badge stayed empty), nor did the texts of the
  owner buttons — and "Make owner / Give up owner" was never wired, the click did nothing
  (G3). A test now checks every text the panel script reads and every action a button
  names (`tests/test_admin_account.py`); the browser test clicks the owner button and "Rename".
- **Indexes on the audit log** (limit c) for search by name and time. The search in the detail text
  on deleting an account is narrowed by no index (substring) — it remains a scan, but ran in
  ONE write transaction: With a large log, every sign-in and every other worker waited out the
  whole search. Since G4 it reads in blocks by `id` (5000 rows) without a write lock and writes
  only the hits in short transactions, the row read fresh there (`tests/test_audit_round2.py`,
  120,000 rows).
- **Chain with mandatory setup (password → totp → pin): the offer to end the other sessions
  returns** (limit d, ASVS 7.4.3). The page asks after the setup; the consent is
  redeemed as soon as the last factor is confirmed (`/auth/sessions/revoke-after-login`,
  response field `other_sessions_after`).

- **The button in the release workflow is a dry run.** Triggered by hand (`workflow_dispatch`),
  `release.yml` checks and builds everything, including the image for both platforms, but publishes
  nothing — no release, no PyPI, no image in the registry, no attestation. Before, the button would
  have failed at the tag comparison (a branch name is not a tag). Without a tag,
  `scripts/_release.py --check` checks the version states; `tests/test_repo.py` pins that every
  publishing job depends on the tag.

- **Test base on kit 0.21.8:** The kit check that looks for `splitlines()` closes its files again
  (CodeQL `file-not-closed`, rejected as a kit finding in 0.20.1 and fixed at the source). Newly
  wired: `pruefe_veroeffentlichen_am_tag` — in a tag-triggered workflow with a button,
  nothing publishes without a tag (the general version of the guard from the release dry run).

## [0.20.1] — 2026-09-24

**Security follow-up — apply promptly if you use a second factor or API keys.** Via
`/auth/reauth`, API key and password replaced the second factor; via `/auth/pin`, automation key and PIN
became a full admin session (both pre-existing, see "Security").

Follow-up to 0.20.0. Two consumers reported findings **in** TinySesam while lifting:
Both had to rebuild TinySesam for the CSRF cookie of their own pages, and the promise "fresh
CSRF token on login" held only at the end of a TOTP step. The attack on these changes
also found a pre-existing hole in step-up (`/auth/reauth`, see "Security"), and a second round
the same class in `/auth/pin`: Automation key and PIN became a full admin session. No
schema change, no new configuration.

**Before updating:** nothing to set. Good to know:

1. **After a sign-in, the CSRF token from before is no longer valid.** A form opened in
   another tab before the sign-in answers once with 403. Tests that keep sending a token read before
   the sign-in afterwards do likewise — read the token from the cookie again after the sign-in.
2. **Anyone who combines `csrf_cookie_name` + `issue_csrf()` + a copied Set-Cookie line for own
   pages** can replace that with `auth.ensure_csrf(request, response)`. Anyone who, after an
   own sign-in, renders a form in the **same** response, gets its token with
   `ensure_csrf()` **after** `set_cookie()` — via the FastAPI response parameter. A finished
   response (Jinja's `TemplateResponse`) is then already rendered, its form would carry the old
   token (403): A response that signs in or out redirects instead of delivering a form.
3. **`/auth/reauth` answers an API key with 403** (`api.stepup_session`). A key could never
   confirm anything there — it does not reach step-up freshness —, but the route accepted it and
   could be abused with it (see "Security"). Anyone calling it from an automation
   now gets the rejection instead of an ineffective 303.
4. **For `/auth/pin` an API key is a guest.** Without a full session, the POST answers with 404 for
   `pin_login=False` and the GET redirects to the sign-in; with `pin_login=True` the
   PIN needs the user field as with any guest. As an additional factor without a user field, the PIN applies only
   to a session. The same applies to the TOTP step, the TOTP setup and
   sign-out: They see only the account from the cookie. **Own routes** that call `apply_factor()` for
   "the signed-in account" or refresh the session take the account from the new
   `auth.session_user(request)` instead of `current_user()` (see "Security").

### Added

- **`auth.session_user(request) -> Optional[dict]`** — the account of the full session of this
  request, never from an API key; a half session returns None (that is read by `pending_user()`).
  Without a full session `current_user()` falls back to the key and is thus the wrong source
  for every place that applies a factor to the session (`apply_factor`, `complete_totp`),
  refreshes it or ends it (see "Security"). The built-in routes have taken the account there
  from here since; the rule is in the docstring of both methods.
- **`auth.ensure_csrf(request, response) -> str`** — ensure a valid CSRF cookie and
  fetch the token for the form, without rebuilding TinySesam. An existing, valid token
  stays (no Set-Cookie line, the forms of other tabs remain valid); otherwise it sets a
  new one, with the same attributes as `issue_csrf()`. If the response has already rotated the token
  (sign-in) or deleted it (sign-out), it returns the new one or sets a fresh one — never the old one
  from the request. For finished responses (Jinja's `TemplateResponse`): `csrf_token(request)` before
  rendering, `ensure_csrf(request, response)` after; both return the same token in the same request
  — not in a response that signs in or out: The page is rendered before the token
  changes, its form would carry the old one. Redirect there (added after the attack on the
  change: the promise "same token" had silently not held at this point, fail-closed
  with 403; `tests/test_csrf.py` pins the limit and the way out). Examples for template and
  JS in both READMEs ("CSRF on own pages"). Before, there was only `issue_csrf()` (always rolls
  anew — the "form expired" trap in the other tabs) and `csrf_token()` (sets
  no cookie).
- **The properties are in the frozen API surface** — `session_cookie_name`,
  `csrf_cookie_name`, `resource_cookie_name` (`tests/api_surface.json`, new section
  `TinySesam.eigenschaften`; `API.md` with its own section). The guard explicitly excluded properties until
  now: Precisely the names to which section 0.20.0 sends every embedding
  app could be silently renamed. A self-check in the test requires the three and
  measures that a rename is reported as a break — even before `--update`.

### Changed

- **Test base on kit 0.21.6:** The hygiene checks give line numbers like the editor
  (before, `splitlines()` shifted them past U+2028 and relatives).

- **A CSRF cookie that does not look like a token is replaced** instead of adopted — in
  `render_page()`, `csrf_token()`, `ensure_csrf()` and in the admin panel alike: only `A–Z a–z 0–9 _ -`,
  32 to 128 characters. Before, any cookie value landed unexamined in the form field. The comparison
  of the double submit (`verify_csrf`) is unchanged.
- **The admin panel sets its CSRF cookie via `ensure_csrf()`** and thus with the same
  attributes as every other setter.
- **`issue_csrf()` and `rotate_csrf()` replace a CSRF line** that the response already carries,
  instead of appending a second one.

### Security

- **Every sign-in rotates the CSRF token, sign-out deletes it** — as the docstring of
  `rotate_csrf()` promises ("on login"; OWASP CSRF Prevention Cheat Sheet: "changes with each
  login"). It was called only at the end of a TOTP step. Password, PIN, sign-in link,
  registration, OIDC, SAML and passkey left the token standing, and `auth.logout()` did not delete the
  cookie: The token survived sign-out and re-sign-in until the browser was closed.
  Now centrally instead of per route: Every session row is created in `_sitzung_anlegen()`, one that is
  already fully signed in there is noted, and `set_cookie()` rotates the token in the same response.
  This applies to every built-in path and to an app's own sign-in route (`start_session` +
  `set_cookie`). A step-up (`/auth/reauth`, TOTP on a full session, `rotate_session`) and the
  first step of a chain do not rotate. `logout()` — thus also `POST /auth/logout` and
  sign-out via GET from the own page — deletes the CSRF cookie with Secure and path; the next
  page sets a fresh one. `tests/test_csrf.py` runs through every sign-in path individually (old token
  403, new one valid, the follow-up page renders with the new one), a guard over the source code pins
  that sessions are created only in `_sitzung_anlegen()` and the session cookie is set only in
  `set_cookie()`.
- **`/auth/reauth` confirms only a session now, never an API key — key and password replaced
  the second factor there** (pre-existing, reproduced on 0.20.0; found in the attack on the
  CSRF changes). The route checked the factor of the account from `current_user()` and then made
  the session from the cookie full. With a **half** session (first factor provided, TOTP
  open), `current_user()` falls back to the API key, so check and effect hit
  different things: With the session cookie of a half-signed-in other person, one's own
  automation key and one's own password, their session was fully signed in without their TOTP ever
  being asked. In one's own account, automation key and password replaced the TOTP and brought back the
  admin flag that an automation key alone does not carry (R6-5). Prerequisites were a
  valid API key (`apikey_enabled`) and — for the other account — its half session cookie.
  Now `GET` and `POST /auth/reauth` answer an account that does not come from the session with
  403 (`api.stepup_session`) before any factor is checked; a key can never reach step-up freshness
  anyway (`stepup_fresh()`). `tests/test_stepup.py` reproduces both paths and
  checks that the step-up of a full session continues to work via TOTP.
- **`/auth/pin` turned automation key and PIN into a full admin session — even with
  `pin_login=False`** (pre-existing, reproduced on 0.20.0; second attack round against 0.20.1,
  the same class as `/auth/reauth` above). `pin_submit` read "already signed in" from
  `current_user()`, and without a full session that falls back to the API key. A pure
  key request without a cookie thus counted as signed in: The bolt `pin_login=False` ("the PIN is
  not a first factor") did not engage, the PIN of the key account was checked, and `apply_factor()` created
  a new, full session for lack of one — including the admin flag that an automation key never carries
  (R6-5), and thus admin panel, key management and factor setup. With the half session
  of another person in the cookie, the same request replaced their cookie. Prerequisites were a
  valid key (`apikey_enabled`), `pin_enabled` and the PIN of the key account; with `pin_login=True`
  the PIN is a first factor anyway, the key gained nothing there. **Now centrally instead of per
  route:** The account of a place with session effect comes from `auth.session_user()` (new, see
  "Added"), for which a key is "not signed in" — in `/auth/pin` (GET and POST),
  `/auth/reauth` (the bolt from above now runs through it), the TOTP step, the
  TOTP setup and sign-out. Going through the class, two more harmless places
  turned up: The TOTP step checked the code of the key account on the full session of a locked account,
  and sign-out logged the key's account for a key without a session. A guard in
  `tests/test_stepup.py` reads every function of the package: Whoever creates a session, attaches a
  factor to it, refreshes it or ends it must not take its account either directly or via a
  local helper from `current_user()`, `require_user()`, `require_role()` or `require_admin()`;
  self-probes pin that it sees every promised form. The behavior probe
  next to it reproduces the path (key + PIN → 404, no session, no admin; half foreign session
  stays unchanged; the PIN as additional factor of a full session continues to work).

### Fixed

- **Docs: backup before the update if the installation is at 0.17.x or older.** The
  note "before the update `tinysesam backup`" did not work out there: The subcommand exists only
  since 0.18.0, and the first start of the new image already migrates. Both READMEs and the
  0.20.0 section now name the way: take the backup with the new version before it starts
  (`docker compose run --rm --no-deps --entrypoint tinysesam <service> backup …`, for the
  library after installing and before the restart), or, with the service stopped, copy the `.db`
  together with `-wal`/`-shm`. Reproduced on a file created with 0.16.0: The backup
  carries the old schema, the source stays unchanged.
- **Docs: the CSRF cookie name in own JS.** "Own JS reads the CSRF name from
  `auth.csrf_cookie_name`" (0.20.0) was shortened: JavaScript cannot read a Python property. The
  page passes the name on via a template variable or `<meta>`, or the script takes the
  token from the form field of `ensure_csrf()`. Clarified in the 0.20.0 section, in both
  READMEs and in `CONFIGURATION.md` (`cookie_host_prefix`).
- **Docs: 0.19.0 promised too much for factor setup.** Behavior change no. 3 said that the setup
  too (`totp/setup`, `passkey/register/*`) requires a freshly confirmed session. The code
  requires an interactive session there (`require_session()`, no API key), not a fresh
  confirmation — that is also what the finding further below says. The sentence is corrected with a date, the code
  stays.

## [0.20.0] — 2026-09-24

**Security release, with breaking changes — every installation should apply it, but not blindly.**
It closes the remaining three 1.0 blockers of the third audit (F-11 stable identifier for LDAP and
SAML, F-12 LDAP transport, F-16 SP identity) and the remaining findings from T-13; afterwards
the merge itself was attacked and hardened.

**Before updating:**

1. **Take a backup** (`tinysesam backup`). The database moves from schema 8 to **10**; a
   downgrade to 0.19.x needs the backup. **From 0.17.x or older** (added in 0.20.1):
   The subcommand exists only since 0.18.0, and the first start of the new image already migrates.
   So take the backup with the new version before it starts — `docker compose pull`,
   then `docker compose run --rm --no-deps --entrypoint tinysesam <service> backup --db
   /data/gateway.db /data/vor-update.db`, only afterwards `docker compose up -d`; for the library
   `python -m tinysesam backup --db … <target>` after installing, before the restart. `backup`
   opens the source read-only. Or stop the service and copy the `.db` together with `-wal` and `-shm`.
2. **Everyone is signed out once after the update** (`__Host-` cookies).
3. **Check own JS and own routes:** read the CSRF cookie name from `auth.csrf_cookie_name`
   (not from `cfg.csrf_cookie`, not hard-coded `tinysesam_csrf`); own JS gets it from
   the page, via a template variable or `<meta>` — a Python property cannot read it
   (clarified in 0.20.1; since 0.20.1 `auth.ensure_csrf()` sets cookie and token for own
   pages). Set the token returned by `complete_totp()` into the cookie; sign out via
   `POST /auth/logout`.
4. **Check the configuration:** `ldap://` without StartTLS is a setup error, as is text instead of a number
   in number fields (`smtp_port="587"`). Set `base_url` if mail or SSO is involved.
5. **If you adopted the nginx template**, pull in the `map` lines.

The details follow — first the points from the blockers, then "T-13: the remaining findings" and
"T-13: attack on the integration".

**Behavior change.** `ldap://` without StartTLS is now a **setup error**. Anyone who talks to a
directory in plaintext has to say so explicitly with `ldap_allow_plaintext=True`.
→ **To do:** either `ldaps://` in the URL, or `ldap_start_tls=True`, or set the switch
(only sensible if the traffic never leaves the machine).

### Changed

- **The release script now replaces only pins** (`scripts/_release.py`): Before, it rewrote every
  occurrence of the old version, including narrative text like "0.19.0 raised to schema 8". It
  now also recognizes the German section `[Unveröffentlicht]`.
- **Test base on kit 0.21.5** (from 0.18.0). Newly wired: `pruefe_testdateien_gerufen` asks
  from outside whether every test file has a runner — an unwired test passes its own
  call check by staying silent. The secrets fence knows `pat` assignments and the
  `nbp_` format; the name fence also checks word components. The CI records the state of the tree
  before the suite and checks against it afterwards: Since kit 0.20.1, the backlog check without a
  before-state reports only "not decidable" (exit 2) instead of a documented backlog. Since
  0.21.2 a collector (`tests/run_all.py`) counts only if a runner also calls it.

- **The container image builds on Python 3.14** instead of 3.12 (`python:3.14-slim`, pinned
  by digest). 3.14 is the upper bound of the supported matrix; before the switch it was checked that all
  extras install and import in the target image.

### Security

- **Every `actions/checkout` sets `persist-credentials: false`** (nine places, no exception).
  **Level of this rule: own hardening, not a documented standard** — GitHub recommends it nowhere
  explicitly. What it brings: By default, checkout stores the token in a way that **any
  later step in the same job** can read it. Since v6 it lies under `$RUNNER_TEMP` instead of
  `.git/config`, so the risk is smaller than the often-cited reasoning suggests — but it
  does not disappear, and after checkout foreign code runs here (`pip install -e`,
  third-party actions). No exception needed, because no job of this repo pushes or tags via git;
  measured, not assumed.

- **Dependabot bundles only patch and minor now** (`update-types`). A major would otherwise land in the
  monthly group PR and be waved through with it: The same check that suffices for three harmless
  patches would then also decide on a version jump with a break. Majors come individually
  — there the package's CHANGELOG is the work, not the green tick of the CI.

- **LDAP and SAML bind to a stable identifier, not to the username** (F-11, schema 9).
  A name is not forgery-proof: Anyone who renames in the directory or recreates a deleted account
  under the same name got, up to 0.19.0, **the same local account including its
  roles** — without knowing the local password. Together with the unchecked SP identity
  (F-16) this was the account takeover that the audit report rated critical. OIDC had its own
  mapping from the start with `issuer`+`sub`; LDAP and SAML had none.

  Mapping is now done via `objectGUID`/`entryUUID` (LDAP, `ldap_attr_id`) or the
  `NameID` (SAML, `saml_attr_id` for IdPs with transient NameIDs). Four cases, and the third
  is the bolt: Identifier known → this account, **even if the name changed**. Identifier
  unknown and name free → create and bind. Identifier unknown, but the account of this name
  already carries a **different** identifier → **reject**, with an audit line. Identifier unknown and the
  account still unbound → **rebind**, once, also logged.

  The rebinding is the path for existing data: Accounts from before this version have no
  identifier, and at some point each one has to go through it. It relies one last time on the
  name — and never again afterwards. Anyone who has really moved in the directory releases the binding
  explicitly (`auth.loese_fremde_bindung("ldap", uid)`); that this is a deliberate step
  and not a side effect of a sign-in is the point.

  **If the directory delivers no stable identifier**, it stays with the name — the unprotected
  state —, and one line per source in the security log says so.
  `federation_require_stable_id=True` turns that into a rejection. The default is the soft
  version, so that nobody is left standing at a locked door after the update.

- **The SAML self-description no longer listens to the requester** (F-16). python3-saml builds from
  `https`, `http_host` and `script_name` the address it considers its own, and uses it to compare
  the `Destination` of the assertion. These three values came from `X-Forwarded-Proto` and the
  `Host` header — so the requester helped determine the comparison: They presented an assertion
  whose `Destination` names their host, and set the header to match. The check
  succeeded although the assertion was never meant for us. Together with binding via the
  bare username (F-11) this was an account takeover without knowing the local password.

  The `req` set now comes from `saml_.request_kontext()` and thus from the **checked
  base** — the same one from which entity ID and ACS URL are built. All three values say
  the same thing, and none listens to the requester. The path part of an app mounted under a subpath
  travels along, but not twice.

- **The service account's password went over the wire in plaintext** (F-12). With
  search-then-bind, `auto_bind=True` was in the connection and `start_tls()` one line later:
  The bind was thus done before the line was encrypted. An eavesdropper needed
  no attack, only patience — and on **every** sign-in, because the search runs every time.
  Now `AUTO_BIND_TLS_BEFORE_BIND` switches to TLS first; the user connection did it
  right from the start.

- **The directory's certificate is checked** (F-12, `ldap_tls_verify`, default on).
  `ldap3.Server(...)` without `tls=` checks nothing at all — encrypted thus meant only "not
  readable by someone who is not sitting in between". Anyone who redirects the traffic holds out their own
  certificate, gets both passwords and passes the response on to the real directory;
  for both sides the process looks normal. An internal CA belongs in
  `ldap_tls_ca_file`; `ldap_tls_verify=False` remains possible and reports itself at setup.

- **Plaintext is no longer a default** (F-12, `ldap_allow_plaintext`, default off). Up to 0.19.0
  `ldap://` without StartTLS was the delivery state, and the configuration check said nothing
  about it. Now setup fails with a text that names both ways out.

### Security — T-13: the remaining findings of the audit report

Ten areas, **161 items fixed**, 2 were already done, 6 stay open with justification
(backlog T-13). Every fix was then specifically attacked and improved.

**Behavior changes — read before updating:**

- **Everyone is signed out once after the update.** Session, CSRF and unlock cookies are now called
  `__Host-tinysesam_*` (where the browser allows it). Own code takes the CSRF name from
  `auth.csrf_cookie_name`; own JS gets it from the page (template variable or `<meta>`,
  clarified in 0.20.1 — which also brought `ensure_csrf()`). Turn off: `cookie_host_prefix=False`.
- **Signing out is a POST** (`POST /auth/logout` with CSRF). A `GET` from a foreign page asks first.
- **Sign-in and confirmation links redeem only by button** (POST), no longer on opening —
  mail scanners no longer consume them that way.
- **Login lockout counts per account+IP**; a stranger no longer locks an account out. New threshold
  `account_attempt_factor` per account across all IPs.
- **LDAP groups compare by DN components**, not by substring. A key that would now match only
  as a substring reports itself once in the security log.
- **Password reset by mail revokes the API keys**; pure SSO accounts get no reset link.
- **`set_security()` checks limits** and raises `ConfigError` instead of silently accepting.
- **New blocklist for passwords** at every setting place (offline, extensible).
- **SMTP checks the certificate** (`smtp_ca_file` for own CA).
- **Never-confirmed accounts** are cleared by `gc()` after the link expires.
- **Schema 10** (first start migrates): indexed counting buckets, operator mark on panel locks.
  Back up first (`tinysesam backup`) — a downgrade needs the backup.
- **The CSRF cookie is called `__Host-tinysesam_csrf` even with `cookie_domain`.** Anyone who sets it themselves
  or reads it in JS takes the name from `auth.csrf_cookie_name` (not from `cfg.csrf_cookie`); it reaches
  JS via the page, via a template variable or `<meta>` (clarified in 0.20.1).
- **Break: `complete_totp()`/`complete_mfa()` rotate the token on step-up too** — the
  returned token belongs in the cookie, otherwise the user is signed out.
- **Text instead of a number in number fields of the config is a setup error** (e.g. `smtp_port="587"`
  straight from an environment variable) — convert with `int()` yourself beforehand.
- **Self-registration creates the address as unconfirmed** until the link is redeemed
  (exception: invitation to exactly this address).
- **`trusted_redirect_hosts` no longer count as own origin** in the CSRF origin check;
  behind a proxy that rewrites the host, set `base_url`.

#### Session, cookies, CSRF

**Security**
- Session, CSRF and unlock cookies are now called `__Host-tinysesam_session`, `__Host-tinysesam_csrf` and `__Host-tinysesam_runlock`, where the browser allows it (Secure, no `cookie_domain`, `cookie_path="/"`). The CSRF cookie and the flow cookies of OIDC, SAML and passkey are always host-only and carry the prefix even with `cookie_domain` set. Where the prefix applies, a neighboring subdomain can no longer plant cookies (cookie tossing, login CSRF). Without `__Host-` on the session cookie, i.e. with `cookie_domain`, `cookie_host_prefix=False`, a different `cookie_path` or `cookie_secure=False`, it can still set the session cookie (known limit, SECURITY.md). Turn off with `cookie_host_prefix=False`. **Break:** After the update everyone is signed out once. Own code takes the name from `auth.csrf_cookie_name` instead of from `csrf_cookie`; own JS gets it from the page, via a template variable or `<meta>` (clarified in 0.20.1). (H-1, F-02, A-1, A-7)
- The CSRF check examines the origin before the token comparison: With `Sec-Fetch-Site: same-origin` it is passed, otherwise a set `Origin` must be an own host. Foreign origin and neighboring subdomains get 403. **Limit:** If a usable `Origin` is missing (absent or `null`) and `Sec-Fetch-Site` is missing too, the token alone decides. This applies to every browser over HTTP (`cookie_secure=False`, except `localhost`), because browsers send `Sec-Fetch-Site` only to HTTPS. There, a neighboring subdomain with `Origin: null` gets as far as the token, and without `Secure` the CSRF cookie carries no `__Host-`. Over HTTP the origin check therefore does not protect against login CSRF from the neighborhood. Behind a proxy that rewrites the host without setting `X-Forwarded-Host`, browsers without `Sec-Fetch-Site` fail (Safari before 16.4, every browser over HTTP). For that, set `base_url` or, if need be, `csrf_origin_check=False`. (H-2, A-3)
- An area unlock issues a new unlock token every time, a planted token holds nothing afterwards (F-01). Logout also ends the area unlocks of this browser (F-08).
- A step-up (reauth or renewed factor) gives the session a new token. Lifetime, sign-in time and cookie kind ("stay signed in" yes or no) are retained. (F-06, A-2)
- `GET /auth/logout` from a foreign page no longer signs out but asks. New is `POST /auth/logout` with CSRF check. (F-07)
- `POST /auth/sessions/revoke` requires a fresh confirmation (`X-TinySesam-Reauth`). `GET /auth/sessions` requires a real session, an API key is not enough. (F-09)
- `csrf_enabled=False` together with `cookie_samesite='none'` aborts setup. (F-03)
- `cookie_secure=False` on a request over HTTPS (also behind a TLS proxy) appears once per instance in the security log. (F-04)

**Changed**
- Factor changes (TOTP, PIN, passkey) report `other_sessions` in the response. The account page and the TOTP setup then offer to end the other sessions. With mandatory TOTP setup during sign-in, the offer comes only if the confirmation completes the sign-in (TOTP is the last step of the chain). **Known limit:** If another step follows (`password → totp → pin`), the setup reports `other_sessions: 0`, and the PIN step afterwards offers nothing either. The offer is then dropped entirely, the way to the other sessions is the session list on the account page. If the confirmation is too old, the path leads via reauth back to the account page (`?revoke_others=1`), where it is asked once more. (B1-7, A-5)
- `set_cookie(response, token)` now aligns the cookie kind without `remember` with the session to which the token belongs. Before, the default was always "persistent". With an explicit `remember` everything stays as before. (A-2)
- New: `auth.session_cookie_name`, `auth.csrf_cookie_name`, `auth.resource_cookie_name`, `auth.flow_cookie_name(base)` as well as the config fields `cookie_host_prefix` and `csrf_origin_check`.

#### Headers and injection in pages

**Security**
- Every response of a TinySesam route now carries `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Cache-Control: no-store` and `Vary: Cookie`. This also applies to raised errors (401/403/redirects via `exc.headers`), to the 422 of input validation and to the error pages and the JSON 500 from `install_error_pages`. The 422 is still built by the handler the app registered for it. Routes of the host remain untouched (route class instead of middleware). With `csp='strict'`, `X-Frame-Options: SAMEORIGIN` is added. (R8-5, R4-08, R5-2, A2)
- The admin panel runs under the same nonce CSP as the other pages, without inline handlers and without `style=`. (R8-1)
- Escaping: `rp_name` in the admin panel (R8-3), key, passkey and session fields on the account page (`esc0` replaces all five HTML special characters, R8-6), username in the showcase on `/demo` (R8-2).
- `csp`: A typo like `'Strict'` or a policy without a single known directive aborts setup instead of silently turning off the CSP. `pruefen()` also reports this afterwards. An unknown directive next to known ones (e.g. `require-sri-for`, `disown-opener`) produces only a warning, because the browser applies the rest of the policy. (B3-2, A3)

**Fixed**
- The hardening headers in `exc.headers` no longer lowercase existing keys. An exception handler of the host that reads `exc.headers["Location"]` redirects correctly again for the admin panel without a session. (A1)

#### OIDC, SAML, LDAP (incl. proxy templates)

**Security**
- **OIDC: PKCE (S256) is always on** (F-20, H-12). The verifier stays on the server, an intercepted code cannot be redeemed without it.
- **OIDC: ID token without `exp` is rejected** (F-25). A few seconds of clock lead at the IdP are tolerated (`leeway=60`, F-26).
- **OIDC: An error response from the IdP on discovery or JWKS is no longer cached** (F-24).
- **SAML: SHA-1 in signature or digest is rejected** (F-21).
- **SAML: The ACS is rate-limited, and every substantive rejection (group, no account, locked) appears with reason and IP in the audit log** (F-22).
- **LDAP: Groups are no longer compared by substring** (F-19). `group_match` now also applies to LDAP. A `memberOf` DN matches as a whole DN, as a partial DN from the front (`cn=admins,ou=groups`) or via the CN (`admins`), each only with whole components. So `admin` no longer matches `cn=nicht-admin,…`. This also applies to `ldap_allowed_groups`. **Behavior change:** A key that matched only as a substring (e.g. `ou=groups` or `staff` for `cn=staffextern`) no longer matches. The security log reports it once on the first affected login. `group_match="substring"` brings back the old comparison.
- **LDAP: A directory outage is not a failed attempt** (F-23). The login route answers with 503 and writes an audit line `ldap_unavailable`. Neither a lockout nor a `failed login` for fail2ban is booked against LDAP users. A wrong **local** password counts as a failed attempt even during the outage, otherwise the local emergency account could be guessed without limit (A-1). Connection timeout 10 s.
- **No reset link for pure SSO accounts** (H-4): Accounts bound to OIDC, LDAP or SAML that have no local password get no reset link. The outward response stays the same. If an account comes from a directory without a stable identifier, TinySesam still remembers the origin at login (A-4). If a real identifier comes later, it replaces this mark.
- **Proxy templates: The TinySesam cookies no longer go to the protected app** (B-20, A-2, A-5). Caddy and both nginx templates remove all `tinysesam_*` cookies (session, unlock, CSRF, also with `__Host-`/`__Secure-`) before the app or before PHP and leave other cookies alone. Traefik cannot remove individual cookies. `traefik.yml` names the gap and brings the middleware `tinysesam-cookies-weg` for apps without their own cookies. **Existing installations: update your own proxy configuration.** Anyone who has renamed cookies enters the names into the pattern.
- **nginx templates set `X-Forwarded-For` in the sub-request themselves** (NEU-1). Before, the value sent by the client arrived at TinySesam and determined rate limit, IP lockout and fail2ban.

**Changed**
- LDAP sign-ins and local sign-ins are separated in the audit log (`login_ldap` / `login_lokal`), `login_fail` names `quelle=` (F-29).
- The configuration check no longer names `ldap_enabled` as a remedy for "no method" and warns on LDAP without `password_enabled` (F-30).
- Caddy template: comment and test on the Go-canonical spelling in `{rp.header.…}` (H-16).

#### Mail paths and registration

**Security**
- **One-time links no longer redeem via GET (R4-02).** `GET /auth/magic/{token}` and `GET /auth/verify/{token}` now show only a confirmation page (new page `magic_confirm`). Redeeming is done via `POST` with a CSRF token. Mail scanners and preview bots thus no longer consume the link and sign nobody in. **To do:** Anyone who replaces the page `magic_confirm` via `set_template` or redeems the link via GET themselves switches to POST.
- **No account probing via registration (R4-03, improvement A1).** With `signup_verify_email`, a taken address answers like a free one, and the holder gets a notice without a token. The username is now checked before the address. With a taken address, a locked placeholder without an address occupies the name, and `gc()` removes it after expiry. A username must not be someone else's email address (new message `err.username_is_address`). Without confirmation it stays at 409.
- **Throttle per target address (R4-04, improvement A2):** `mail_per_address_max` / `mail_per_address_window_sec` (3 per 15 min) for sign-in link and reset. Rejection is invisible, the audit log shows `mail_ratelimit`. The registration notice has its own bucket so that strangers cannot lock the holder out of their own links.
- **Sending after the response (R4-05, B6-6).** The built-in routes send via their own mail worker (`mailer.Postausgang`) with a capped queue. This removes the timing oracle, and a hanging mail server no longer occupies the thread pool.
- **Email normalization (R4-06, improvements A5/A6).** `norm_email` folds via NFKC and writes umlaut domains as A-labels. `valid_email` rejects invisible characters and script mixing, but allows the scripts of one language together (kanji with kana, hanja with hangul, Han with Bopomofo). Existing addresses in Unicode form are still found by the search, even if the input comes as an A-label.
- **Never-confirmed accounts are cleaned up (R4-09).** `gc()` and `tinysesam gc` remove them as soon as the confirmation link has expired (counter `unverified_accounts`).
- **Links go to the stored address (R4-11)**, not to the input.
- **Failed send (B6-5, B6-12).** The token expires immediately. If the confirmation mail of a registration fails, the account is rolled back instead of lying around as a corpse with HTTP 500.
- **Invalid one-time tokens leave a trace (B5-18, improvement A3).** They appear in the audit log as `token_invalid`, globally capped at 20 per minute plus a line `token_invalid_throttled`. In the security log each appears as `failed verification` (not the login jail). `GET /auth/reset` without a token does not count.
- **SMTP TLS checks certificate and hostname (B3-1, improvement A4).** An own CA is given via `smtp_ca_file`. **BREAK – To do:** A relay with a self-signed certificate now needs `smtp_ca_file`, and a relay via IP address needs as `smtp_host` the name from the certificate. Otherwise no mail goes out any more. A missing `smtp_ca_file` path is a setup error. `smtp_host` as an IP address triggers a warning at startup. A certificate error on sending names the remedy in the log.

#### Lockouts and throttling

- **Atomic lockouts (R7-2, R3-2, R3-7):** Login, TOTP, PIN, area PIN, step-up and password change now check and book an attempt in one step (`begin_attempt()`, `Store.reserve_attempt` with `BEGIN IMMEDIATE`). A parallel burst no longer gets over the lockout limit.
- **No more foreign lockouts (R7-6/H-8):** The first threshold of the login lockout applies per pair of account and IP (`max_login_attempts`). Per account, a higher threshold applies across all IPs (new: `account_attempt_factor`, default 3). A single stranger no longer locks the holder out, distributed guessing remains limited. **Behavior change.**
- **Account threshold counts under the folded identifier (R7-6/H-8, re-check):** Counting happened under the raw typed identifier. Variants like `' opfer'` or `'OPFER\t'` hit the same account but each filled a counter of its own, so the account threshold bound nothing. Now all paths count, clear and unlock (`tinysesam unlock`) under the same identifier, trimmed and lowercased (`norm_kennung`).
- **Area PIN (R7-3):** per IP `resource_max_attempts`, per area `account_attempt_factor` times that. A stranger no longer locks an area for everyone. **Behavior change.**
- **Full sign-in clears all sign-in failed attempts (R7-1):** new `sperre_aufheben()`, for username and email. The own buckets of account page, step-up and area stay.
- **Reset lifts the password lockout (R4-13/H-10):** The number appears in the audit log, TOTP and PIN failed attempts stay.
- **Redis outage (B6-1, B6-2):** Fallback to an in-memory limiter instead of "allow everything", ping at startup, one message each for outage and return, pause after an error, short socket timeouts.
- **In-memory RateLimiter capped (R7-5):** at most `max_keys` keys (LRU).
- **`/auth/claim-admin` throttled (B5-16):** Failed attempts land in the audit log (`admin_claim_fail`) and in the security log as `failed verification`.
- `is_pin_locked` reports its rejection. The area PIN writes `grund=falsches_bereichsgeheimnis` instead of `kein_konto`.

#### Password and factors

**Changed — password rule at every setting place (T-13: B2-5/H-17, R4-07, B2-13; follow-up A-3, A-5, A-6, A-7)**
- **New passwords are checked everywhere against an offline blocklist.** This applies to registration, reset, account page, admin panel and `tinysesam passwd`. Rejected are known passwords (even dressed up, e.g. `Passwort2026!`) and trivial patterns: repetitions, counting and keyboard sequences, also descending, wrapped or composed (`0987654321`, `12341234`, `asdfasdf`, `11112222`, `qwerasdf`). Likewise context words: `rp_name`, username and name part of the email, **also in their parts** (`Mustermann1990!` for `max.mustermann@…`). There are no composition rules (NIST SP 800-63B). **Behavior change:** Weak passwords accepted until now are now rejected with 400. The admin panel did not check at all until then.
- **Maximum length 256 characters** for new passwords at all setting places (R4-07).
- **New: `password_blocklist_file`**, an own blocklist (one password per line, `#` = comment). Lines that are not UTF-8 are read as Latin-1. Mixed leak lists like `rockyou.txt` thus load instead of aborting startup. A missing or unreadable file aborts startup with `ConfigError`.
- **`tinysesam passwd` follows the same rule:** New are `--blocklist-file` and `--rp-name`, because the CLI reads no config.

**Added — notification on factor changes (T-13: B2-2/H-6)**
- **`auth.on_security_event = hook`**, called as `hook(event, account, details)` for `password_changed`, `pin_set`, `pin_disabled`, `totp_enabled`, `totp_disabled`, `recovery_codes_generated`, `recovery_code_used` (with remainder), `passkey_added`, `passkey_removed` and `api_key_created`. Opt-in, TinySesam sends nothing itself. An error in the hook does not undo the change but lands in the security log. Described in SECURITY.md.

**Changed — TOTP setup (T-13: B2-3, B2-12/R3-6; follow-up A-1, A-4)**
- **The setup code is valid exactly once.** After confirmation it no longer signs in at `/auth/totp`. **Behavior change for integrators:** Tests that call `totp_confirm(uid, now())` and then `verify_totp(uid, now())` with the same code turn red. There, confirm with the code of the previous time step.
- **Mandatory setup under `login_chain=["password","totp"]`:** The confirmation immediately completes the TOTP step of the sign-in too (new session token, JSON `{"ok": true, "next": …}`), and the page redirects to the target. `next` travels through the setup. Before, the consumed code at `/auth/totp` would have fed the login lockout and the fail2ban jail.
- **`POST /auth/totp/setup`** is throttled, has its own lockout bucket (`totp_setup_max_attempts`, separate from the login lockout) and logs (audit `totp_enable`). If TOTP is already confirmed it answers with **409** like GET and `/start`. `totp_confirm` rejects a confirmed TOTP: no false `totp_enabled`, no second code checker.

**Changed — recovery codes and reset (T-13: B2-7, R4-14; follow-up A-8)**
- A consumed recovery code produces the audit line `recovery_used` with remainder, a security-log line and the event `recovery_code_used`. The account page shows the remainder and warns from three.
- **The password reset by mail revokes the API keys** like the admin reset (behavior change).
- `POST /auth/reset` checks the link before the password rule. An invalid or expired link immediately reports "Link invalid" instead of "Password too weak".

**Security — known limit (T-13: H-14/H-15)**
- TOTP secrets are stored unencrypted in the database. This is now described in SECURITY.md as a limit, with an operations recommendation. The encryption itself is deferred.

#### Audit and forensics

- **Audit log: who, from where, what exactly (T-13).** `audit()` adds IP and signed-in account from the running request. TOTP, recovery, PIN, key, reset and verify lines therefore name account and IP, and `tinysesam audit --user X` finds them (B5-02). When an admin creates or revokes a key or sends an invitation in the panel, `akteur=<admin>` with IP appears in the log (B5-04, R6-3). If a key is used, `apikey_use` is created (throttled per key, IP and hour); if it is rejected, `apikey_denied` with reason and a seclog line is created. This also applies on POST routes with a CSRF exemption (B5-05). `totp_enable` is written on confirmation, `recovery_used` with the remaining count on redemption (B5-07). `user_roles` and `security_update` log the state before → after (R6-7). Anyone who reads the audit log or session list in the panel leaves a line themselves (B5-12).
- **Log injection closed (B5-06, B5-14).** `tinysesam audit` and the logger `tinysesam.security` neutralize control characters in every argument. This covers C0, DEL, C1 (NEL, CSI), U+2028/U+2029 and bidi control characters.
- **The ip column contains an IP (B5-15).** `X-Forwarded-For` is adopted only as a valid, canonical address, an IPv6 zone specification (`%…`) is dropped. Anyone who changes the zone per request via a pass-through proxy thus escapes neither rate limit nor IP lockout.
- **Rejected forward-auth (B5-17).** A 401 with invalid proof produces, throttled, `forward_denied`. `forward_denied` and `forward_role_denied` write the URL without query and fragment (`?…`) so that unlock tokens and codes do not land in the log.
- **Retention and deletion (B5-11, H-13).** New are `audit_retention_days` (takes effect via `gc()` and `tinysesam gc --audit-days N`) and `audit_ip_pseudonymize` (truncates to /24 or /48). `delete_user` replaces the account in the audit log with `gelöscht#<id>`: in the column `username`, also for sign-in attempts under the email address (whose attempt lines are deleted), also for `akteur=` and for the address in the detail text. Same-named words in foreign lines, such as `admin=0->1`, stay.
- **Panel: revoke foreign passkeys, delete accounts (B5-08).** The own account and the last admin cannot be deleted.
- **Account page: latest events (H-7).** The list shows time, event and IP, but no detail text. If an admin triggered the event, "by an administrator" appears there instead of their IP.

#### Admin and configuration check

**Security**

- **Admin panel: The last active admin can no longer be stripped of their rights** (R6-1). The request gets 400. Locked accounts and service accounts do not count as "another admin".
- **No admin service account via the panel any more** (R6-2). On creation and via the roles route there is 400, before it was silently discarded or silently set.
- **Hardening thresholds have limits** (R6-4, B2-9, `security.SECURITY_GRENZEN`). Until now a typo could shut down the instance permanently, e.g. `rate_limit_max=0` (every sign-in rejected, including the one to turn it back) or `max_login_attempts=0`. The panel now checks on the all-or-nothing principle. The limits forbid shutting down, not tightening: attempt counters from 1, `lockout_window_sec` 60 s to 30 days, `rate_limit_max` from 3, `rate_limit_window_sec` up to 1 day, `password_min_length` 8 to 128.
  **Behavior change:** `set_security()` raises `ConfigError` on an unknown key or a value outside the limits. Up to 0.19.x an unknown key silently dropped out, and every value was accepted. An old value in the database beyond the limits is **pulled to the nearest limit**, not set to the default. This way an upgrade does not loosen a stricter setting, only an unreadable value falls back to the default. On the first read there is a line in the security log. `Infinity` in the panel yields 400 instead of 500.
- **An API key no longer mints a key** (R6-6). The panel key route requires a session. The admin flag is dropped for every key kind except `mensch` (fail-closed), before only for `automat`.
- **An unusable scope or expiry when creating a key yields 400 with a reason instead of HTTP 500** (R6-8), in the panel as under `/auth/apikeys`.
- **Login URL at forward-auth** (R5-1): With `cookie_secure=True`, `X-Forwarded-Proto: http` no longer downgrades the scheme (except loopback). A user part from `X-Original-URL` (`https://fremd.example@app.example.com`) no longer lands in front of the host.
- **`trusted_proxies`: One invalid entry no longer invalidates the whole list** (B3-3). Each entry is checked individually, and the configuration check rejects hostnames and typos.
- **Later config changes are checked before the routes are built** (B3-14, A2). `router()` and `admin_router()` re-check everything that would have made the constructor fail: `config_check`, cookie fields and the bolts of the constructor (`admin_identifiers` next to open registration/auto-create, `login_identifier`, `forward_headers`, `totp_required`). Before, for example, `auth.cfg.allow_signup = True` after the constructor next to `admin_identifiers=["chef"]` built a router in which the first visitor registered as first admin. `pruefen()` still returns a list.

**Changed**

- **New configuration errors that can make existing configs fail at startup. Check before upgrading:**
  - `stepup_methods` with an unknown method (`"topt"`) or a disabled one (`"pin"` without `pin_enabled`) (B3-6). Before, the confirmation silently fell back to the password.
  - `trusted_proxies` with an entry that is not an IP network (B3-3).
  - `passkey_enabled`: `origin` is not an origin (path, trailing slash) or `rp_id` does not fit it (B3-10). If `origin` differs from `base_url` or the developer values are still there, there is a warning. `origin` may, as with py_webauthn, be a **list**, each entry is checked.
  - Number fields outside their limits (B3-12, `config_check.ZAHLENGRENZEN`), for example `session_ttl_hours=0`, `magiclink_ttl_min=0`, `recovery_code_count=0` or a negative `stepup_max_age_sec`. `True` instead of a number is also an error, and **text instead of a number as well**: `smtp_port="587"`, say straight from an environment variable, now aborts setup with "is not an integer". In 0.19.0, text in these fields still built, so these newly break: `pin_min_length`, `apikey_default_days`, `resource_unlock_ttl_hours`, `magiclink_ttl_min`, `smtp_port`, `smtp_timeout`, `recovery_code_count`, `mfa_enrollment_grace_days`, `stepup_max_age_sec`, `session_ttl_hours`, `session_ttl_transient_hours` and `oidc_revalidate_minutes`, i.e. every field in `ZAHLENGRENZEN` but two. `admin_claim_ttl_min` already failed in 0.19.0 with a `TypeError` instead of a message (except with `admin_enabled=False`), and `audit_retention_days` is new. → **To do:** convert beforehand yourself, `smtp_port=int(os.environ["SMTP_PORT"])`. The bundled gateway already converts its environment variables.
  - `signup_verify_email=True` without `signup_require_email=True` (B3-16). Anyone who gave no address was active immediately without confirmation. Also errors: `cookie_domain` that does not cover the host of `base_url`, and `admin_path`/`login_path`/`oidc_callback_path` without a leading `/`. Warnings exist for swapped session durations and for `signup_invite_only` without `allow_signup`.
  - `demo_mode=True` next to OIDC/SAML/LDAP/forward-auth and on a database with existing accounts that never was a demo (B3-8). A real demo still starts, even with registered visitors.
- **Warning on an open forward-auth gate** (H-11, B3-9): auto-create without `*_allowed_groups` or without `oidc_clients`, or open self-registration in front of forward-auth. The bundled compose and the gateway docs say where the circle is limited.
- **If `base_url` is emptied after the constructor, the mail routes and the admin invitation answer with HTTP 503 instead of an uncaught 500.** The 503 comes from the route (`router._mail_basis`). → **Integrator:** Correct the paragraph "**The 500 stays.** … and the 500 as what comes out today" in the entry on `require_public_base()` (CHANGELOG.md around lines 495-500) accordingly to 503.

**Docs**

- **CONFIGURATION.md: descriptions no longer slip** (B3-15). The generator attaches indented continuation lines to the right field and removes the `#:` colon. The file is regenerated, as is API.md.

#### Operations and runtime

**Changed**
- **`/healthz` now writes instead of only reading** (B6-4): A read-only database or a dead connection reports **503** `{"status": "degraded"}` instead of a permanent 200. Anyone who embeds TinySesam as a library builds the same check with the new `auth.store.schreibprobe()`. A real write happens at most every 5 s (`Store.SCHREIBPROBE_SEK`), in between the probe only checks the connection. A flood on the open path thus does not occupy the write lock and does not wear out an SD card. A database that has just become read-only is noticed after 5 s at the latest.
- **HEALTHCHECK in the image waits 12 s/15 s instead of 4 s/5 s**: longer than the wait for a locked database, so that a short lock (checkpoint, backup) does not mark the container unhealthy.
- **`busy_timeout` explicitly 10 s** (`Store.BUSY_TIMEOUT_MS`, B6-11) instead of Python's silent 5 s: A second writer makes a sign-in wait and does not abort it with `database is locked`.
- **Locked accounts get `403 api.account_disabled` instead of a session** (H-18): Sign-in link, passkey and every other factor no longer create a session for a locked account. TOTP no longer makes a half session full after the lock. The lock in the panel discards open one-time tokens (new: `Store.revoke_user_magic_tokens()`), so an old confirmation link no longer lifts it.
- **Monotonic time source for all deadlines in the database** (B6-9, new: `tinysesam.store.jetzt()`): If the system clock jumps back (NTP, Pi without a backup battery, VM snapshot), expired sessions, one-time tokens and step-ups no longer revive. Across a restart the database carries the state: It saves it at most every minute in the setting `uhr_stand`. Limit: What expired in the last minute before the restart or during an idle period entirely without writes counts again after a boot with an old date, until the clock has caught up. If the clock jumped forward wrongly, timestamps stay there until the wall clock catches up.
- **For tests of embedding apps:** `time.time` is looked up on every call and not bound at import. `mock.patch`, `monkeypatch` and freezegun therefore also advance TinySesam's clock. It cannot be turned back that way: After unpatching it continues counting from the advanced state, under freezegun it stays there until real time catches up (the protection from B6-9).
- **If `[argon2]` is missing at runtime** (B6-8), startup names the number of affected hashes along with `pip install 'tinysesam[argon2]'`. In operation, the remedy appears once per process in the log (new: `Store.zaehle_argon2_hashes()`).

**Fixed**
- `pop_flow()` hands out WebAuthn challenge and OIDC `state` exactly once, even with two simultaneous callbacks and across process boundaries (R3-8).

**Docs**
- New: `docs/OPERATIONS.md` with failure behavior (B6-13), session and federation management (F-10), sign-in paths and their strength (B1-11) and the open ASVS L3 items (B1-12). `test_repo` checks the page's numbers against the code, including the ratio of HEALTHCHECK to `busy_timeout`.

#### Supply chain and publishing

**Security**

- **Vulnerability gate in the CI** (B4-2). The new workflow `audit.yml` runs `pip-audit --strict` over the newest and over the lowest allowed resolution (`lowest-direct`) of all extras. Every hashed lock list is added. It runs on every PR, on `main` and nightly. Up to 0.19.0 a PR with a vulnerable resolution went green, because a Dependabot alert is not a gate. The gate gets its own tools from a pinned, hashed list.
- **The image's lock list is checked for completeness** (B4-7, re-check). The image installs with `--no-deps`. If a Dependabot bump brings a new dependency along, it is missing in the list, and pip does not notice. The image would then abort only at startup. Now `pip check` and the import run in the Dockerfile. `audit.yml` runs the same steps on every PR on Python 3.14.
- **No pip in the final image, true again.** Since the switch to 3.14 the deletion paths still pointed to `python3.12`, so pip was in the image again. The paths are now given as patterns, and a test requires the Python series from the `FROM`.
- **Whoever holds an identity does not run foreign code** (B4-4). `release.yml` is split. Checking and building run only with read permission. Release, PyPI and the attestation of the image run without checkout and without pip. Up to 0.19.0 `pip install ".[all]"` ran in the same job that attested with `id-token: write`. Every dependency could thus have issued an attestation on the identity of the workflow. `tests/test_repo.py` reads the permissions in every spelling: block, flow map, `write-all` and inherited from the workflow level. Such jobs may start only a short list of commands in `run:`, and local actions are forbidden there.
- **Tools of the actions in a fixed version** (B4-6). `setup-qemu` and `setup-buildx` pulled `tonistiigi/binfmt:latest` (runs privileged), `buildkit:buildx-stable-1` and the runner's buildx. Now each of these tools is pinned with version and digest. `build` and `setuptools` come from a hashed list, and building is done without isolation.
- **The gateway image is reproducible** (B4-7). It installs from `deploy/gateway/requirements.txt`, pinned with hashes and universal for amd64 and arm64. TinySesam itself is installed without network. There is no `pip install --upgrade pip` any more, and the build runs with `SOURCE_DATE_EPOCH` and `rewrite-timestamp`.
- **Scorecard criteria guarded** (B4-14). Dangerous-Workflow, Token-Permissions, Pinned-Dependencies (partly), SAST, Security-Policy, License, Dependency-Update-Tool, CI-Tests and Binary-Artifacts are checked offline. The injection guard checks every `${{ … }}` expression that touches `github.event` or `github.head_ref`. This also applies inside `toJSON()` or `format()` and in the `script:` of `actions/github-script`.

**Changed**

- **Behavior change: The reference stack is hardened** (B4-11). `deploy/forward-auth/docker-compose.yml` pins Caddy to a version and digest instead of `caddy:2`. Both services run `read_only`, with `cap_drop: [ALL]` and `no-new-privileges`. Caddy gets back only `NET_BIND_SERVICE`. → **To do**, if you adopted the compose: Everything a service writes at runtime needs a volume or a `tmpfs`. Own additions that need further capabilities must explicitly bring them back.
- **Wheel and sdist are bit-reproducible** (B4-8). Both artifacts are built with `SOURCE_DATE_EPOCH` = timestamp of the commit and then normalized with `scripts/_normalize_artifacts.py`. The sdist gets fixed timestamps, order, owner, permissions and a fixed gzip header. In the wheel the file permissions are fixed, because setuptools otherwise adopts the umask of the checkout (0002 on Ubuntu/Mint, 0022 on the runner). Rebuilding works like this: run the same steps on the tag, then `sha256sum -c SHA256SUMS`.
- **Dependabot raises what is pinned** (B4-3, B4-12). The pip entry for `/` was ineffective because Dependabot never raises open `>=` floors. It is replaced by entries for the hashed lock lists and for the compose stack. The floors are now checked by the audit gate.
- **The sdist contains nothing gitignored any more** (B4-13). `MANIFEST.in` mirrors `.gitignore`. Before, `python -m build` from a used working tree put, for example, an `examples/app.db` or a `.env` into the package.
- **`SECURITY.md` names reachable reporting paths and deadlines** (B4-10). There are two paths: the private advisory and an email for everyone without a GitHub account. The deadlines are 7, 14 and 90 days, the same in both languages.

### Security — T-13: attack on the integration

The ten branches were merged and then attacked themselves: 18 findings at the seams,
each reproduced twice, fixed; the fixes were attacked again and improved. What
of it matters for the update:

- **Lockouts:** The account lockout counts Unicode spellings of an address together (NFKC, IDNA —
  before, there were 2^16 buckets for `victim@example.com`). The TOTP setup checks and books in
  one step. A directory outage is not queried again for 30 s
  (`ldap_.AUSFALL_PAUSE_SEK`), after which exactly one sign-in checks again; this way pre-booked
  attempts no longer hang until the timeout. LDAP inputs over 256 (name) or 1024 characters
  (password) no longer go to the directory. A failed write access (such as the
  write probe of `/healthz`) no longer leaves an open transaction behind that answered every sign-in with
  500.
- **One deletion path:** `gc()`, `tinysesam gc`, the rollback of a registration and `delete_user`
  run via `Store.konto_entfernen`: audit log anonymized, sign-in attempts gone — but only
  what arose from the creation of the account on. Look-alike names such as `Émile`/`émile` count as taken.
  The bucket check for this is indexed (schema 10); in the first version it made
  registration a runtime oracle for taken addresses.
- **Admin:** Revoking a foreign passkey reports `passkey_removed`
  (`auth.remove_passkey`). Roles are checked before writing (`roles=[1]` gave an admin flag
  without an audit line). The panel shows the reason for a rejection instead of reporting "saved".
  Locks in the panel carry the operator mark (`disabled=2`); no confirmation link lifts them,
  not even one that arises only afterwards, and the migration lifts locks from 0.19.x with an
  open link on them (as far as the audit log still knows them).
- **Traces:** Invalid tokens at `POST /auth/reset` and `GET /auth/register?invite=` write
  `token_invalid` / `failed verification` again.
- **Session:** The step-up via `POST /auth/totp` rotates the token (F-06). The origin check
  rejects `Origin: null` from the neighborhood over HTTPS; over HTTP browsers send no
  `Sec-Fetch-Site`, there the token alone decides. Cookies under the old names from before
  `__Host-` are deleted by every built-in route that writes the session, plus `auth.logout()` and
  `auth.rotate_session()`. The nginx templates filter twelve TinySesam cookies and pass on no cookie
  at all if there are more (fail closed) — **To do:** update adopted `map` lines.
- **Configuration:** Limits for `audit_retention_days` (0–3660) and `oidc_revalidate_minutes`
  (0–43200, warning above 1440); `tinysesam gc` checks deadlines before the first deletion step;
  `tinysesam passwd` reads the minimum length by the same route as the web
  (`security.haertung_lesen`). The confirmation token is created in the request, only the send
  waits.
- **Known limits** (SECURITY.md, OPERATIONS.md, backlog T-13): With `cookie_domain`,
  `cookie_host_prefix=False`, a different `cookie_path` or over HTTP, any host under the
  domain can plant a session cookie. In a chain `password → totp → pin` the
  offer to end the other sessions is dropped. In the first window of an LDAP outage, attempts
  still hang until the timeout. API keys report `on_security_event` only on creation.
- **Tests:** If `node` is missing, it is red instead of silently skipped (`TINYSESAM_OHNE_NODE=1` as a
  visible opt-out). The guards over transactions, settings access, number fields and
  deletion paths recognize the class instead of one spelling and each carry a self-probe.

## [0.19.0] — 2026-09-22

**Security release.** The third audit (red/blue, 139 confirmed findings) named 16 items as
blockers for 1.0; this version closes them except for the three that concern LDAP and SAML
(F-11, F-12, F-16 — they are tracked in T-13 and need a migration of the identity binding). It also
brings T-14: several applications behind **one** installation, with one approval per application
that follows the identity provider.

**The database moves from schema 5 to 8.** Take a backup before the update — a rollback
to 0.18.x needs it (`tinysesam backup`).

**Behavior changes in this round.** Six items change what an existing installation
does — each item says what to do; the rationale is given further down at the finding
the item comes from.

1. **`base_url` is mandatory** as soon as a mail path (`magiclink_enabled`, `password_reset_enabled`,
   `signup_verify_email`), `oidc_enabled` or `saml_enabled` is on. The warning became an
   **error**: the instance no longer starts otherwise. → **To do:** enter the public
   address of this app (`base_url="https://auth.example.com"`, locally
   `"http://127.0.0.1:8000"`, under a subpath with prefix `"https://example.com/sso"`). The
   error message at startup says exactly that. Anyone who passes the base themselves now takes it from
   `auth.public_base(request)`, not from the request.
2. **An email address only supports a permissions decision with proof** (new column
   `users.email_verified`, schema 5). Via OIDC the claim `email_verified` counts; SAML and
   LDAP have none — there, an address from `admin_identifiers` never promotes anymore.
   → **To do:** existing accounts are not affected (`ALTER TABLE … DEFAULT 1`). Anyone who
   previously set the first admin via `admin_identifiers` + SAML/LDAP uses `/auth/claim-admin` and
   then the group mapping. Anyone running an IdP that never sends the optional claim (Entra ID)
   and vouches for its addresses themselves sets `oidc_email_verified_default=True`.
3. **Self-service management of factors is behind step-up.** `totp/disable`, `totp/recovery`,
   `pin/set`, `pin/disable`, `passkey/delete` require a freshly confirmed session.
   (Correction 0.20.1: this text used to say that, since the lookup, the **setup**
   (`totp/setup`, `passkey/register/*`) also required a freshly confirmed session. That was never true — the code
   requires an interactive session there (`require_session()`, no API key), but no fresh
   confirmation; that is also how the finding on factor setup further down has it.)
   → **To do:** configure nothing; anyone building their **own** account page evaluates the hint header
   `X-TinySesam-Reauth` and redirects to `/auth/reauth`, otherwise the buttons fail silently with 403.
4. **An API key no longer gets onto these routes** — it is a machine credential and never provides
   an interactive factor; the response is **403**. → **To do:** move automation that
   previously set or removed factors via a key to another path (admin API or database). In return, a
   leaked CI key can no longer do anything there.
5. **The lower bounds of the dependencies are raised** — `fastapi>=0.133.0`,
   `python-multipart>=0.0.31`, `authlib>=1.6.12`, without upper bounds. → **To do:** anyone who pins versions
   (lockfile, constraints, distribution package) updates them; with `authlib 1.3.0` a
   forged ID token was possible.
6. **Failed attempts count in their own buckets instead of the login bucket.** A password change,
   step-up confirmation and area PIN have their own thresholds (`password_change_max_attempts`,
   `reauth_max_attempts`, `resource_max_attempts`, 5 each); their log lines carry the distinct words
   `failed verification` and no longer hit the bundled fail2ban jail.
   → **To do:** anyone using the jail takes over the updated
   `deploy/fail2ban/tinysesam-filter.conf`; anyone who also wants to ban these failed attempts additionally takes
   `tinysesam-verify-filter.conf` together with the milder jail, which is disabled by default.

⚠️ **For embedding apps** there are two more changes to documented methods: `create_user()`
now raises `ConfigError` on a duplicate **username** instead of `sqlite3.IntegrityError`, and
`store.set_email()` also writes the confirmation flag, **unconfirmed** by default
(`verified=True` for the proven case). Both are described below at their finding.

**Docs reconciliation: 70 places where the docs said something different from the code.** Seven surfaces
were measured against reality — both READMEs, CHANGELOG, docstrings, `deploy/`, `web/`,
backlog. The finding was not that sentences sounded outdated: **Ten of the places were defects
in the code or in a shipped template**, which only became visible because someone read the
promise next to it. They are listed under "Fixed" and "Security".

### Fixed — 0.18.0 would have locked out every scrypt installation

**Anyone running TinySesam without the `[argon2]` extra could no longer sign in after updating to
0.18.0.** The hash format `scrypt$salt$dk` did not carry its parameters, and 0.18.0 raised
`p` from 1 to 3 (OWASP): `verify_password` recomputed every existing hash with the new value and
arrived at a different result. No error, no message — just "password does not match", for every
account at once. The new format `scrypt$n$r$p$salt$dk` states the parameters; the old one is recomputed with
the values of back then and silently raised to today's at the next login.
It would have hit exactly the installations the fallback was built for.

### Fixed

- **`login_chain=["password","totp"]` was a dead end for accounts without TOTP.** The correct
  password led to `/auth/totp`, which, for lack of a secret, redirected back to the login page — and
  the setup page required a fully signed-in user, which can never exist under this chain. Neither in nor to
  the setup; the operator had to go to the database. Now
  the path leads to the setup (new: `auth.totp_enrollment_user(request)`). Whoever stands there has
  already provided their first factor; they are signed in only after a code from the new secret.
- **The migration left plaintext approvals behind.** The cleanup of `resource_unlock` hung on
  `0 < PRAGMA user_version < 4` — the stamp itself only arrived with 0.18.0, an existing file carries
  0 there. So the condition was wrong in exactly the case it was written for. Detection
  now works on the value, not on the stamp.
- **`tinysesam audit --user NAME` often did not find the entries.** Filtering was not done in SQL,
  but by sifting through the most recent rows afterwards: a brute-force wave pushed the sought entry out of the
  window, and the command reported "No entries for 'X'." with exit 0 — in the very case it was needed.
- **The bundled Caddy template protected nothing.** `reverse_proxy /auth/forward <upstream>`
  is a **path matcher** in Caddy, not a rewrite: the auth check only ran for requests to
  `/auth/forward`, every other path fell straight through to the app. Now `rewrite /auth/forward`
  in the block, as in Caddy's own expansion of `forward_auth`.
- **The login redirect of the Caddy template pointed nowhere.** `{rp.header.X-TinySesam-Location}`
  found nothing: Caddy stores response headers under the Go-canonical name
  (`X-Tinysesam-Location`), and the placeholder is looked up character for character. The result was a
  302 with an empty `Location`.
- **`deploy/forward-auth/docker-compose.yml` produced a stack that does not run.** The mounted
  Caddyfile pointed to `127.0.0.1:8000` — nothing listens there in the Caddy container. The upstreams
  now come from the environment; the compose file sets the service names.
- **The image's `HEALTHCHECK` followed redirects**, although the comment next to it claimed the opposite:
  `urlopen` brings the redirect handler in the default opener and reported the status
  of the redirect target. Now via `http.client`, which never redirects on its own.
- **systemd silently discarded `Documentation=` in `tinysesam-gc.service`** — the umlaut in the URL anchor
  made the line invalid.
- **The quickstart of both READMEs no longer built.** The first block a new user
  copies turns on `oidc_enabled=True` and set no `base_url` — since the tightening
  further down, that is exactly a `ConfigError` in the constructor. The rule arrived, the example stayed:
  the same class of error as `pip install tinysesam`, the first line anyone tries
  was the first one to fail. `base_url` is now in both examples, with the sentence explaining why.
  So that this does not happen again, **the hygiene check builds every config example of both READMEs** and
  runs the complete blocks in a throwaway directory (`tests/test_repo.py`) — until now
  it only measured numbers in the text, not whether an example runs.
- **Two operator messages named paths that do not exist.** The new collision guard at
  startup advised "Change one of the two identifiers (admin panel or CLI)" — neither can
  do that: the admin API offers create, lock, roles, password and keys, but no rename, and
  the CLI does not create accounts at all. It now names what exists
  (`store.set_email(…)`, otherwise the database) — together with the side effect this path has since the
  item on `set_email()` further down: the new address is stored **unconfirmed**
  (`users.email_verified=0`); anyone who has proof for it passes `verified=True`. Likewise in
  the configuration check: "The
  first admin then only comes about via `admin_identifiers` or the CLI" → `ensure_admin()`
  in your own service. It is the same false CLI promise that this entry has
  already retracted once elsewhere.

### Security

- **A passkey must verify the human, not just the key** (`passkey_user_verification`,
  default `"required"`, B2-10). In TinySesam a passkey signs in **on its own** — it is not a second
  factor but a complete login. Without user verification it only proves **possession**: the
  unlocked computer, the plugged-in stick, the phone briefly set down are then enough.

  Up to 0.18.x the request said `preferred` **and** the response was not even checked
  (`require_user_verification=False`) — so an authenticator could say no and still be accepted.
  The request was non-binding in both directions. Now it is required and checked.
  `"preferred"` remains possible for a stock of old authenticators, but is flagged at
  startup and in the configuration check.

- **The passkey path is throttled and leaves traces** (B2-10, B5-01). It was the only
  sign-in route without a brake, and every call to `login/begin` created a `flow` row that
  only expired after five minutes — a convenient way to make the database grow. Nothing was
  logged at all: neither the creation of a passkey (a new full login path on the account),
  nor its deletion, nor a failed sign-in. Anyone probing here did so unobserved.
  Now the rate-limit bucket counts too, and creation, deletion and failed attempt appear in the audit log;
  the failed attempt additionally carries the event word the fail2ban jail matches on — it **is**
  one.

- **Two kinds of API key, and neither is an admin API anymore** (`kind`, R6-5). A key was
  previously a complete write interface in the name of its owner. For an admin, that
  meant: create users, set `is_admin`, reset passwords, change thresholds — without a second
  factor and without the CSRF layer, because neither applies to a key. A leaked
  CI key was the instance. The existing role scope did not help: it narrows the **roles**, the
  admin flag comes from the account row and remained untouched.

  Now a key says what it is. `kind="automat"` (default) works alone, but **never carries
  the admin flag** of its owner and satisfies no route that requires admin — the path for
  services, scripts and CI. `kind="mensch"` is valid **only together with a valid session
  of the same account** and carries the full rights for that — the path for a tool that a human
  operates themselves. Leaked on its own, such a key is worthless. The session must belong to the key's account;
  any sign-in is not enough.

- **An API key now expires on its own** (`apikey_default_days`, default 90;
  `apikey_allow_unlimited`, default off). Without a value, a key was **unlimited** until now, and
  that was the most common case — a secret that nobody revokes anymore, which outlives the person
  who issued it and the project it was meant for. `expires_days=0` still explicitly means
  "unlimited", but needs the permission and then appears in the audit entry. A
  negative value remains an expiry in the past, i.e. a key that is dead from the start.

  **Existing files:** schema 7 backfills the kind, as `automat` — the narrower interpretation.
  A key that could previously serve admin routes loses that; that is exactly the point. A
  rejected call leaves a line in the security log.

- **A disabled account gets nothing at all on SSO login anymore** (F-17). The OIDC callback ran
  completely through for a `disabled=1` account: groups were adopted, the admin flag could be
  set, a login entry was created — only the session was missing at the end. Disabling an account
  is the answer to "this person should not be able to do anything anymore"; that its roles still change
  in the process is the opposite of that, and in the log the process looked like
  a successful sign-in. The check now sits **before** any write access, with an audit line and
  a line in the security log. Local password login and panel always checked this; the
  federated side was the gap.

- **The UserInfo response must belong to the ID token** (F-18). In the callback it is laid
  over the claims and supplies groups, email and thus indirectly roles and the admin flag — but unlike
  the ID token it is **not signed**, but an ordinary response to a
  bearer token. OIDC Core 5.3.2 therefore explicitly requires checking its `sub` against that of the ID token
  and otherwise **not using** the response. Exactly that was missing: anyone who presented an access token
  of another account pushed the attributes of a different person into their own session.
  If the `sub` does not match, the response is now discarded entirely — not partially adopted —,
  and the claims of the signed token remain the only source.

- **An ID token for another application is rejected** (F-15, OIDC Core 3.1.3.7). Only
  that the own `client_id` **appears** in `aud` was checked. A token may however name several
  recipients, and then only `azp` says for whom it was issued. Without this check,
  a token made for another application of the same provider and merely naming us as well
  was enough (token substitution): anyone who got a token at any client of this provider got
  in here with it too. Three rules now apply — several `aud` require an `azp`, an
  existing `azp` must be the own `client_id`, and that must be in `aud`. Since
  `oidc_clients` (T-14) this weighs doubly: otherwise the token of app A would also be good for app B and
  the approval per client would be bypassed.

- **A made-up `Host` can no longer switch off a warning.** `security.einmal_melden()` records
  what already has a hint line in the security log, so that a page load with twenty
  subresources does not write twenty identical lines. The key is the **host from the
  request**, and the cap of 512 entries applied for the lifetime of the process: anyone who tried 512
  different `Host` values silenced the spot until restart — after that the notice about the **real**
  operational error was missing too. Noise thus turned into targeted switching off.
  The cap now applies per time window (`_GEMELDET_FENSTER_SEK`, one hour), and reaching
  the cap writes **one** line — an invisible suppression would be the same hole
  again. Found when attacking this round's own fixes (C-4).

- **`base_url` is checked by the same rule as a derived base.** The form check
  now sits in `security.normalisiere_basis()`; `security.sichere_basis()` merely puts the
  question "is this an own host?" in front of it. Before, only the **derived** branch went through the
  check, while a configured `base_url` merely saw `strip().rstrip("/")` and the
  configuration check accepted it with a coarse scheme-and-host pattern. That let through what fails in the
  other branch: userinfo in the host (`https://wer:was@auth.example` — it would appear
  in every reset link and every redirect URI), a fragment or a query (the appended
  token ended up behind the `#` and never reached the server), an invalid port, a path with
  `..`. The configuration check now rejects this at construction and additionally reports when a
  usable address would be **changed** along the way — with the value that should be entered
  instead. `public_base()` normalizes as a floor underneath (a config can still be changed after the
  constructor). (C-7)

- **The promise "a replaced base reports itself" also holds with the same host.** Only
  the hostname was compared, so only a change of the name was reported. An app mounted under `/sso`
  that passes `https://auth.example.com/falsch` to its own form got no line — although
  exactly this wrong prefix arrives as a 404 at the recipient. The whole
  normalized base is now compared. (C-5)

- **The ID token no longer decides itself how it is verified.** `authlib.jose.jwt` is a
  decoder with a default set, and that set contains HS256: if no algorithm is
  named when decoding, the **header of the token** decides — that is, the sender. Up to authlib 1.3.0 this
  allowed forging an ID token using the public key from the JWKS as the HMAC secret
  (GHSA-5357-c2jx-v7qh, algorithm confusion); the public key is public by definition,
  the attacker would have picked the `sub`. The declared floor fit that:
  `authlib>=1.3` allowed exactly this version, and anyone who pins a version (lockfile,
  constraints, distribution package) got it too. Now both — `OIDCClient.ID_TOKEN_ALGS`
  names exclusively asymmetric algorithms (RS/PS/ES/EdDSA) and is set when decoding,
  independent of version; a later extension by HS\* or `none` is rejected by the client with
  `ConfigError`. And the lower bounds are raised, to the measured gap-free floor
  (OSV, as of 2026-09-22): `fastapi>=0.133.0` (only from there is starlette >= 1.3.1 allowed),
  `python-multipart>=0.0.31`, `authlib>=1.6.12`. **No** upper bounds — a cap in a library
  blocks exactly the update that brings the next fix.
  `tests/test_packaging.py` also measures the bounds against a frozen table, so that the floor
  does not age again. Found in the third audit (B4-1 from [T-13](backlog/T-13-audit-2026-09-22-round-3.md)).
- **An unconfirmed IdP address could determine the first admin.** `admin_identifiers` is the
  documented bootstrap path. For open registration, TinySesam requires a confirmed
  address for it — the OIDC path, however, read `email` unconditionally and overlooked the standard claim
  `email_verified` (OIDC Core 5.1). Anyone who entered the admin address at an IdP with self-registration or in a
  second tenant was first admin at the first login. Now a
  missing claim counts as *unconfirmed* (fail-closed, with log and audit line), and this
  address never supports the first-admin decision — not even for an existing account
  that already carries it, and not via a later login that brings no proof
  itself (`maybe_promote_admin(user, email_bestaetigt=…)`, passed through by `apply_factor`;
  without this parameter the flag on the account decides). **The address is still kept:**
  Only the proof is remembered separately, in the new column `users.email_verified`
  (schema version 5; an `ALTER TABLE` with `DEFAULT 1` makes every existing account behave exactly as
  before). *Discarding* the address was the first version of this fix, and it
  cost more than it protected: an IdP that never sends the optional claim (Entra ID)
  made every newly created account be named `oidc-<sub>` instead of like the address, and
  `Remote-Email` went out empty to the protected app — the same person ended up after the update in
  a *different* account of the app, and reset as well as magic link were closed to them. Because the claim is
  optional, `oidc_email_verified_default` (default `False`) now decides what the
  **silence** of a provider means; anyone who vouches for their addresses themselves sets it to
  `True` and can use `admin_identifiers` even with such an IdP. A claim that explicitly
  says `false` remains a no in both cases — and `_flag_wahr` reads it in the forms that
  real providers send (`True`, `"true"`, `"True"`, `1`, `"1"`; everything else, including the
  string `"false"`, is no — a truthiness check on the raw value would have
  let it through, and no test held that down). Address and
  proof are always taken from the SAME document: the callback merges ID token and
  userinfo document, and when mixing, an `email_verified=true` from one could end up attached to the
  address from the other. Second, the guard that forbids allowlist **usernames**
  hung on `allow_signup` alone — for auto-creation by an IdP (`oidc_auto_create`,
  `saml_auto_create`, `ldap_auto_create`) it did not apply, although the name comes from foreign
  hands there too (`preferred_username`); it now covers all four doors.
  **Via SAML and LDAP there is no such proof at all — there an allowlist address
  never promotes.** The bolt initially hung on the OIDC callback alone: SAML ACS and LDAP login called
  `apply_factor` without the argument, and `None` means "no foreign IdP involved" — it ran past the
  bolt, so an IdP with self-registration or a directory in which the user maintains their own
  `mail` attribute continued to determine the first admin. Now both
  paths explicitly pass "no proof", and the rule itself is **fail-closed**:
  `maybe_promote_admin` receives the **factor**, and for a federated factor (new:
  `TinySesam.FEDERATED_FACTORS`) an address only counts with an explicit `True` —
  a future federated path that forgets to pass the proof thereby refuses instead of
  promoting. LDAP needs the explicit pass-through in addition, because it deliberately writes the factor
  `password` and cannot be recognized by the factor name. The configuration check names
  the combination allowlist **address** + `saml_auto_create`/`ldap_auto_create` and the proven
  path (`/auth/claim-admin`, then the group mapping). The address itself stays
  in the account — it is the attribute that directory or IdP supplies; it merely no longer carries a
  permissions decision.
  **That at first only closed the first login, and the attack then needed exactly one
  click more.** Without explicit proof, the **flag on the account**
  (`users.email_verified`) decides — and `check_ldap`/`check_saml` created that with the default "proven"
  although by definition nothing is proven via these paths. The attacker thus signed in
  once via the directory (promotion correctly refused), set up a PIN or a passkey in their
  freshly signed-in session — self-service, intended in one's own session — and was first admin
  at the second login: this factor is not federated, passes no proof, and the flag said "proven". Measured with a
  directory in which the user maintains their `mail` attribute themselves. **Now both paths create
  with `email_verified=False`**: the address is in the account, the flag claims nothing.
  The rule is thus the same across all sign-in paths — an address supports a
  permissions decision only if *this* login proves it (OIDC claim) or a dedicated
  confirmation path has proven it. The two bolts for SAML (pass-through of the ACS route,
  `FEDERATED_FACTORS`) and the one for LDAP are now measured **individually**: before, each
  covered the other, a refactoring could have lost the remaining one unnoticed.
  Evidence in `tests/test_saml.py`, `tests/test_ldap.py` and `tests/test_audit_round2.py`.
  Found in the third audit (F-14 from T-13; the two follow-up findings B-bypass-1 and
  B-bypass-10 of the second attack round).
- **⚠️ `store.set_email()` now carries the confirmation flag along — behavior change for
  embedders.** Since `users.email_verified` decides about permissions, a leftover
  flag was the proof of the **old** address applied to the **new** one: an account with a confirmed
  `eve@example.com` whose address was rewritten to the allowlist address was first
  admin at the next login, without anyone confirming anything. The docstring explicitly called
  leaving it in place "fail-closed" and justified it with the *other* direction
  (unconfirmed stays unconfirmed) — this one was fail-**open**. Address and flag now go
  into the database in ONE statement, by default as **unconfirmed**; anyone who has proof
  for the new address says so (`set_email(uid, mail, verified=True)`). Within the package itself
  the method has no caller — the trap was set for embedders. Evidence in
  `tests/test_audit_round2.py`. Found in the third audit (B-bypass-8 from
  [T-13](backlog/T-13-audit-2026-09-22-round-3.md)).
- **LDAP no longer follows a referral — it cost the service account's password.** ldap3
  follows a `SearchResultDone resultCode=10` on its own and builds a new connection
  to the host that the **response** names — with the same credentials. TinySesam set the
  parameter nowhere. Reproduced with two LDAP servers on loopback: server A answered the
  search with a referral, and at the foreign server B the complete BindRequest arrived with the DN and
  cleartext password of the service account — on the user connection it would have been the password of the
  person signing in. A referral does not need a taken-over directory for this: on a
  cleartext connection any eavesdropper in between injects it. Now `auto_referrals=False` on
  **every** connection and `allowed_referral_hosts=[]` on the server (second lock, in case
  a connection is ever created without the parameter); without following, the search ends empty and
  the sign-in fails, instead of giving away credentials. Deliberately hard and without a switch —
  anyone searching across several AD domains queries the Global Catalog. So that this price does not
  accrue **silently** (without following, every sign-in looks like a wrong password, and
  for every user of the domain at the same time), the discarded referral now writes a
  line via `tinysesam.security` and names the referred host — through the same sanitization
  as the username, so a line break from a foreign response does not create a second,
  made-up log line. The Global Catalog hint (port 3268/3269) is now in the
  LDAP section of **both READMEs** instead of only in the source. Finding **F-28** from
  [T-13](backlog/T-13-audit-2026-09-22-round-3.md). Side finding at the same spot: ldap3 rejects `ldap_bind_dn`
  without `ldap_bind_password`, the error was swallowed in the login and looked like a wrong password
  for every user — the configuration check now reports the combination at construction.
- **The `Host` header poisoned the reset, sign-in and confirmation link.** In ten places
  TinySesam derived the public address from the request itself — six times as
  `cfg.base_url or str(request.base_url)` (magic link, reset, confirmation, OIDC post-logout,
  OIDC redirect URI, admin invitation), three times for SAML, once in the forward-auth redirect.
  The derived part is the raw `Host` header, i.e. an input of the requester (no proxy
  and no ASGI server checks it). Anyone who triggered "forgot password" for a **foreign** mailbox
  and set `Host:` in the process made the real app send a real mail with a **valid reset token** whose link pointed to the attacker's server; the same for magic link, email confirmation and admin invitation.
  `trusted_redirect_hosts` only protected `?next=`, not this path (CWE-644). Now
  `TinySesam.public_base()` decides everywhere: `base_url` wins, otherwise a derived host only counts
  if it is in `trusted_redirect_hosts` or is loopback. The same check covers
  OIDC redirect URI and post-logout, SAML entity ID/ACS and the forward-auth redirect; each
  of these places is measured individually (`tests/test_security_findings.py`), after in a
  mutation trial all four could be reverted to the old form without a single check turning red.

  **The documented methods now follow the same rule too** — `magic_url()`, where all four
  mail paths converge, and before it `send_password_reset`, `send_login_link`, `send_verify_email`
  and `create_invite`. Before, the check sat only in the route: an app with its own "forgot
  password" form that followed the obvious pattern `str(request.base_url)` stayed fully
  vulnerable, while the built-in route had long been sealed. It is **one** rule, not a
  second rulebook: `_gepruefte_basis()` calls `public_base()` and turns the empty result
  into an error. If `base_url` is set, **it wins unconditionally here too** — the passed address does not
  come into play at all. That is more than "a foreign host is rejected": if several own
  names are in `trusted_redirect_hosts` (the normal case with SSO), the `Host` header could otherwise still
  *select* which of them ends up in the reset link. Without `base_url` — the only setup in which
  anything is derived at all — a foreign base is rejected with `ConfigError`, **before**
  the token is issued (no unusable token is left lying around) and before the account lookup (the exception
  does not reveal whether the address exists). The check is **idempotent**: the senders check before
  the token is issued, `magic_url()` checks once more afterwards — the path portion no longer grows in the process
  (an intermediate version appended it again on every pass and sent out links with a fourfold
  prefix, i.e. 404). A test counts the occurrences instead of checking `startswith`.

  **`base_url` is now mandatory — a deliberate behavior change, and the first version of this
  fix was too soft.** The paragraph here promised "visible error instead of guessed address";
  for the two most common paths only the first half held. `/auth/forgot` and
  `/auth/magic/request` wrote an audit line when the base was missing and rendered
  **the success page unchanged**: HTTP 200, "mail is on its way", no mail. The same generic
  response that prevents user enumeration concealed a total outage here — anyone who updated without
  `base_url` lost password reset and magic link for **all** users, visible only
  in one log line. The other paths (OIDC start, registration with confirmation, admin invitation,
  SAML) answered with **500** in the middle of the sign-in attempt, although it was already clear at construction that
  it cannot work. And `config_check` called it only a **warning**: if `base_url` stayed empty
  and — the normal case with forward-auth/SSO — several names were in
  `trusted_redirect_hosts`, the runtime check was satisfied by any of them; the attacker triggered the
  reset for a foreign mailbox, set `Host:` to a **different** co-trusted host and
  the token went out there.

  Both are closed: `config_check` reports an empty `base_url` as an **error** as soon as a
  mail path (`magiclink_enabled`, `password_reset_enabled`, `signup_verify_email`),
  `oidc_enabled` or `saml_enabled` is on — construction then fails with `ConfigError`, instead of
  permitting an operation that silently does the wrong thing. Thus `base_url` wins everywhere an absolute
  address goes **into foreign hands** — mail link, OIDC redirect URI, post-logout, SAML entity ID/ACS —,
  and the `Host` header has no say there anymore. **One exception, and it is named:** without
  `cookie_domain`, `forward_login_url()` builds the login page on the requested host if that is in
  `trusted_redirect_hosts`. The session cookie is then host-only; if the login URL
  pointed elsewhere, the sign-in silently went in circles. `config_check` announces this case at
  startup, and it reaches no further than `trusted_redirect_hosts`.

  At runtime there is no silent success: the new method
  `TinySesam.require_public_base()` raises `ConfigError` with a clear message, where before a
  success page stood ("mail is on its way", HTTP 200, no mail — the same response that prevents
  user enumeration, thereby concealing the total outage). `forward_auth_enabled`
  remains a warning — its redirect stays relative without a base and hits the same browser;
  where the `Host` header previously wrote an absolute address into `X-TinySesam-Location`, a path now stands.
  **The 500 remains.** This used to say "where before a success page or a 500
  stood"; that promised more than is measured. No route catches the `ConfigError`, an
  ASGI server turns it into a server error — for the regular setup that is meaningless,
  because `config_check` no longer lets it arise at all, it only affects a config that was changed AFTER the
  constructor. Both are measured (`tests/test_security_findings.py`): no 200,
  no mail sent, and the 500 as what comes out today. The hint about the missing base
  appears **once per process and host** in the security log, not per request: forward-auth asks
  on every anonymous request, one page load is twenty subresources — exactly the file
  the fail2ban jail points to would otherwise have filled up.

  Additionally the **`root_path`** is included — **for the sent links**:
  `base_url="https://example.com/sso"` keeps its prefix, a derived base takes over the
  subpath from the request, and both carry it in the link exactly **once**; before, an app
  mounted under a subpath sent links into a 404. **The built-in pages do not carry the subpath:**
  Their form targets and links are root-absolute (`/auth/register`, `/auth/forgot`,
  …), and `login_path`/`login_redirect`/`logout_redirect` go out unchanged. Anyone mounting under
  `--root-path /sso` behind a proxy that strips `/sso` gets working
  mails and a sign-in into a 404. The limit is measured (`tests/test_security_findings.py`
  on a real mount) and tracked as a task: [`backlog/T-15`](backlog/T-15-subpath-mounting.md).

  **For operators — what to enter:** Anyone who previously ran without `base_url` and uses a mail path,
  OIDC or SAML must set `base_url` to the public address of this app, otherwise the instance
  no longer starts: `base_url="https://auth.example.com"` (locally
  `base_url="http://127.0.0.1:8000"`, mounted under a subpath with prefix,
  `"https://example.com/sso"` — for the mail links, see above). The error message at startup
  says exactly that.

  **For embedders:** Anyone who passes the base themselves takes it not from the request but from
  `auth.public_base(request)` (empty = abort). If `base_url` is set, it replaces a differing
  value — that also lifts an `http://` from a TLS-terminating proxy to the configured
  address, instead of letting it silently wander into the mail link; once per host a line
  about it appears in the security log. Without `base_url`, a foreign host gets `ConfigError` instead of a link.
  Found in the third audit (R4-01 = R8-4 from [T-13](https://github.com/Ollornog/TinySesam/blob/main/backlog/T-13-audit-2026-09-22-round-3.md)),
  sharpened further in the follow-up rounds N1 and N6.
- **A foreign registration could occupy the login identifier of an existing account.** The two
  namespaces were only checked separately — the address against `users.email`, the username
  against `users.username`. In the default mode `login_identifier="both"`, however, the sign-in searches
  **both** columns and, for an identifier with `@`, lets the email win: anyone who entered the email of an
  existing account as a *username* — or its username as an email — occupied
  its identifier. The owner, even an admin, got 401 from then on despite the correct password, and
  `/auth/password` checked its secret for the stranger's session instead of their own: a
  password oracle without throttle, lockout and log line. Both identifiers must now be free **crosswise**;
  the check sits in `create_user` and thus applies to every path that creates an
  account — registration, invitation, admin API, `ensure_admin`/`create_service` and the
  automatic creation from OIDC/LDAP/SAML, which fails closed instead of overwriting a foreign
  identifier. (The CLI was initially in this list too — it cannot create any accounts at all.) What this promise means on the **federated** paths is now also
  stated in tests: OIDC falls back to a free name (both namespaces are checked), an address that cannot
  be sidestepped ends with **409**, LDAP with **401**, SAML with **403** — each a clean
  rejection with an audit line (`oidc_ident_taken`, `ldap_ident_taken`, `saml_ident_taken`), no
  500 in the middle of the sign-in process. `/auth/password` additionally checks against the
  **ID** of the own session instead of via the identifier, so that a collision from legacy data there
  no longer takes effect. New: `auth.kennung_vergeben(kennung, exclude_id=None)`.
  **For embedding apps — ⚠️ behavior changes here:** With a duplicate **email**
  everything stays as in 0.18.x (`ConfigError`, wording "E-Mail-Adresse ist bereits vergeben").
  A duplicate **username**, by contrast, ran into the database up to 0.18.x and came back as
  `sqlite3.IntegrityError` ("UNIQUE constraint failed: users.username"); now
  `create_user()` catches it beforehand and likewise raises `ConfigError`, with the text "Benutzername
  ist bereits vergeben". Anyone who catches `IntegrityError` no longer catches this case — the
  signature is unchanged, so `api_surface.json` does not see the change; it is therefore stated
  here and in the docstring (→ API.md). Likewise the **wording depends on the field**: the new trigger
  (username equal to a foreign email and vice versa) carries the text of the field that collides,
  not always that of the email. An earlier draft of this entry claimed the opposite.
  The case is anyway better distinguished **without** text comparison: `e.feld` is
  `"username"` or `"email"`, `e.besitzer_id` names the account the identifier belongs to. And because the database has no UNIQUE index across BOTH
  namespaces — check and INSERT in `create_user` are not atomic, and a database
  from before the fix long carries the collision —, **startup now reports existing
  cross collisions** with both account IDs, instead of silently carrying them along
  (`store.kennungs_kollisionen()`). Cleanup is by hand: which account keeps the name
  cannot be decided by a library. Found in the third audit (R4-12 from T-13).
- **`/auth/password` was a silent password oracle — and it did not even check the own account.**
  The query of the old password was the only secret check running without the triad of the
  login path: no throttle, no lockout, no recorded failed attempt — any number of attempts,
  never a 429, no line for the security log or fail2ban, while the same slip at the login
  locks after a few tries. In addition it resolved the account via the **login identifier**
  (`check_password(u["username"], …)` → `find_user`) instead of via the ID of the own session: anyone who owned an
  account whose username equals the email of another guessed the password
  **of this foreign account** through it — and a hit silently set their own password, so it stayed invisible even on success. Now: `verify_user_password(u["id"], …)` plus `rate_ok` →
  `is_password_change_locked` → `record_login(…, "password_change")`; the dedicated method
  ensures that a hit here does not clear the failed attempts of the login path.
  The lockout is a **separate, method-bound bucket** with its own threshold
  (`password_change_max_attempts`, default 5) — the same design as the PIN counter. The first
  attempt attached the route to the login lockout, and that counts method-blind: five typos on
  the own account page thereby locked the **sign-in** for `lockout_window_sec`, including the
  route through which the lockout could have been worked off — and behind NAT, three
  mistyping colleagues locked, via `ip_attempt_factor`, the login of a completely uninvolved fourth.
  Therefore `is_locked` now only counts what was a **sign-in attempt**
  (`security.NICHT_LOGIN_METHODEN` as an exception list, so that a new sign-in method
  counts on its own). Guessing is still throttled, locked and logged
  unchanged — just where the guessing took place. **The price, stated openly:** instead of one bucket there are, at the end of this
  round, **five** — sign-in, PIN sign-in, password change, step-up confirmation and area PIN,
  5 attempts each within the window (the last three were added with the follow-up work below). The step-up page
  also checks the PIN lockout of the sign-in, otherwise a PIN locked there could
  be guessed on here. Anyone who exhausts all buckets has
  more attempts than before; in return, a typo on the account page locks nobody's
  sign-in anymore, and each bucket hits exactly the one who guessed.
  New: `auth.is_password_change_locked(username, ip)` and
  `store.count_fails(..., exclude_methods=…)`. Evidence in `tests/test_hardening.py`.
  Found in the third audit (R4-10 from [T-13](https://github.com/Ollornog/TinySesam/blob/main/backlog/T-13-audit-2026-09-22-round-3.md)).
  **Reworked (second attack round) — the fix fell short in three places:**
  1. **The exception list named only `password_change`.** `record_login()` is called in the router with
     five methods; `reauth` (step-up confirmation) and `resource` (area PIN without
     account) continued to count into the login bucket. Five typos on the reauth page
     thereby locked the **sign-in** of the same account, and with the area PIN — which every visitor
     may try — three areas of five slips each were enough to lock, via `ip_attempt_factor`,
     the sign-in of completely unrelated accounts from the same address. Both now have
     their own bucket (`auth.is_reauth_locked`, `auth.is_resource_locked`, thresholds
     `reauth_max_attempts`/`resource_max_attempts`); `NICHT_LOGIN_METHODEN` is **derived** from the
     mapping `security.EIGENE_SPERRE`, so a method without its own brake can no longer be
     entered at all. A test holds the list against the methods the router really calls
     with, via AST — exactly that was missing, otherwise the gap would have been noticed.
  2. **The non-login line hit the bundled fail2ban jail.** `failed login user=…
     ip=… method=password_change` matched the shipped `failregex` character for character
     (`maxretry = 6`): eight typos of a **signed-in** user at their own old password
     produced eight bannable lines, and from the app lockout on, every further click accelerated the
     ban. Non-sign-ins now carry their own event word **`failed verification`**
     (`security.log_ereignis`) and pass the jail by; anyone who wants to ban them anyway
     adds the new filter `deploy/fail2ban/tinysesam-verify-filter.conf` together with the milder,
     **disabled-by-default** second jail (useful above all for publicly
     offered area PINs). Everything is still logged unchanged.
  3. **The separate bucket brought along the NAT amplification it was meant to abolish.** It initially
     also counted per IP (`limit * ip_attempt_factor`): three mistyping colleagues locked the
     fourth's **own** password change — a lockout that did not exist at all on 0.18.x.
     `is_password_change_locked` and `is_reauth_locked` now count **per account only**; anyone
     guessing there already needs a valid session of exactly this account, so the victim is
     always the signed-in user themselves. Against knocking from outside, `rate_ok(ip)` still stands.
     `is_resource_locked` keeps the IP threshold: there an unauthenticated person guesses, and without it
     guessing could continue endlessly via ever new area names.
- **A `GET` on `/auth/totp/setup` could remove the confirmed second factor.** The page
  called `totp_begin()` unconditionally and wrote a fresh, unconfirmed secret over the old one:
  TOTP dropped to "unconfirmed", the ten recovery codes stayed behind orphaned, no
  audit line was created — and after that the password alone sufficed for a full session. CSRF did not help
  here: a GET carries no token, and `SameSite=Lax` (default) sends the
  session cookie on a top-level navigation; a click on a foreign link was enough.
  Now `totp_begin()` refuses to start as long as a **confirmed** TOTP exists (new
  error type `StateError`, exported), the route answers with `409`, the repelled attempt goes
  into the audit log as `totp_setup_denied`, and a new setup clears orphaned recovery codes.
  The path to switching authenticators leads through the regular disabling
  (`POST /auth/totp/disable`, CSRF-protected and logged); the setup for accounts
  **without** TOTP — also from a `login_chain` — remains open unchanged.
  **Reworked:** The finding text demanded two things — refuse when TOTP is confirmed *and*
  begin the setup only on explicit request. The second was missing: for every account
  without confirmed TOTP, **every** GET still generated a fresh secret and thereby replaced
  a running setup attempt — a foreign link invalidated the QR image that had just been scanned
  (the confirmation then failed inexplicably) and triggered audit lines from outside.
  The secret is now created exclusively in the new, CSRF-protected route
  **`POST /auth/totp/setup/start`**; the GET only shows the button that triggers it (new
  texts `setup.start`/`setup.start_hint`, de/en). **For embedding apps with their own TOTP page:**
  `totp_begin()` now **raises**, namely `StateError` — which inherits from
  `TinySesamError`/`RuntimeError` and **not** from `ConfigError`; anyone who catches the
  documented type otherwise gets a 500 in their own route. Because `api_surface.json` freezes signatures
  and does not see raised types at all, [API.md](API.md) from now on lists the
  error types together with the hierarchy (generated from the docstrings).
  Finding **B2-1** from [T-13](https://github.com/Ollornog/TinySesam/blob/main/backlog/T-13-audit-2026-09-22-round-3.md).
- **The first-admin one-time token was in plaintext in `security.log`.** As long as there is no admin,
  TinySesam writes a hint to `/auth/claim-admin?token=…` at startup — up to 0.18.x
  including the value, via `security.seclog`. With `security_log` set, that is exactly the
  file the bundled fail2ban jail points to: it was created without a permission setting (measured
  `-rw-rw-r--`), logrotate keeps it for weeks, every log shipping takes it along. Anyone who could
  read it and had any account on the instance redeemed the token and was admin. Now
  the value goes to **stderr** — the operator's console, the only recipient the docstring ever
  meant — or, new, into a dedicated file: `admin_claim_token_file` (created with **0600**,
  permissions set before writing even for an existing file). The log only says
  *where* the token lies. In addition, `attach_security_log()` creates the log file itself with **0640**
  instead of with the umask — also the one newly created after a rotation —, because it contains
  usernames and IP addresses; an already existing world-readable file is reported but not
  rewritten. A configuration check rejects `admin_claim_token_file == security_log`.
  **For operators:** 0640 means owner and group. A log shipper that runs as a *third*
  user (neither owner nor in the group) loses read access — and not
  at the update, but only at the next rotation, when the handler recreates the file. Anyone who
  needs it grants access via the group: logrotate line `create 0640 tinysesam adm`. That
  used to be only in the fail2ban template and is now also in the `security_log` section of
  CONFIGURATION.md and both READMEs. What the fix does **not** solve and which is therefore listed as a known limit
  in SECURITY.md and both READMEs: the token is redeemed via a **URL**
  (`GET /auth/claim-admin?token=…`, and for a non-signed-in call additionally in the `Location` of the
  login redirect) and thus passes through proxy access logs, `Referer` and browser history; by
  default it also goes to **stderr**, which journald, `docker logs` and any log shipping
  collect. Neither yields a permanent secret (redeemable exactly once, expiry via
  `admin_claim_ttl_min`, route 404 as soon as an admin exists) — set a short expiry, where stderr
  is collected use `admin_claim_token_file`, redeem immediately.
  Found in the third audit (B5-03 from [T-13](https://github.com/Ollornog/TinySesam/blob/main/backlog/T-13-audit-2026-09-22-round-3.md)).
- **The OIDC discovery document is now checked against the configured issuer.** Until now
  TinySesam took `issuer`, `token_endpoint` and `jwks_uri` from the document unchecked and on retrieval also
  followed redirects — a 3xx on the well-known path would have sufficed to replace all three, and the
  ID token check would have verified against the issuer *from the document* (RFC 8414 §3.3, OIDC Discovery §4.3
  require the comparison). Now: no redirect, only 200, and `issuer` must match `oidc_issuer` —
  otherwise `ConfigError` with both values. The key under which accounts are stored in the database remains
  the issuer from the document; through the comparison it is now the same as in the configuration.
  Found in the third audit (PocketID symbiosis, RB-03).
- **CodeQL backlog cleaned up.** 61 open alerts lay on `main`, unassessed. They do nothing — until a pull request touches one
  of their lines and the merge hangs on a `note` thread. Reviewed ([T-12](https://github.com/Ollornog/TinySesam/blob/main/backlog/T-12-codeql-backlog.md)):
  **one real finding** — `examples/showcase.py` put the username unescaped into the demo pages
  `/app` and `/sensibel` (fixed with `html.escape`); **nine false alarms** rejected with reasons
  (fixed redirect paths, logged IPs instead of secrets, sha256 for random API keys, a
  deliberately 0644 file in the test); the rest cleaned up mechanically (unclosed files in tests,
  URL substring checks, unused imports, empty `except` with a justification). New:
  `scripts/_codeql_backlog.py` writes the open list into the backlog, so that new alerts
  land in the repo and not only in the mailbox.
- **`auth.seed_demo()` now checks itself whether `demo_mode` is on.** The docstring promised that
  all along, the body did not hold to it: a direct call created `demo` and `demoadmin` — the latter
  with `is_admin=1` and the documented default password, both immediately able to sign in, without the
  warning in the log that demo mode otherwise emits.
- **`deploy/forward-auth/nginx.conf` passed a client header through to the app.** `Remote-Name`
  was missing in the template, and an unset header is not omitted by nginx but passed on
  unchanged: anyone who sent `Remote-Name: chef` had it delivered behind the
  auth check, as if it came from TinySesam. All four headers are now set.
- **The fail2ban filter promised a protection it does not deliver.** The anchoring `^…$` keeps
  fragments out, but an injected line from a manipulated username is
  complete and well-formed — it matches just the same. The protection is solely the sanitization in
  0.18.0; the comment now says so.
- **The second factor could be dismantled without fresh confirmation — and via API key.**
  `POST /auth/totp/disable`, `/auth/totp/recovery`, `/auth/pin/set`, `/auth/pin/disable` and
  `/auth/passkey/delete` hung on `current_user()` alone. A session whose step-up had long
  expired — a 403 on every `require(mfa=True)` guard — could thereby delete TOTP, issue itself
  ten fresh recovery codes and remove PIN as well as passkey: of all things, the
  management of the factors stood behind no barrier. Added to that was the second half: `current_user()`
  also accepts an **API key**, and a machine credential never provides an interactive
  factor — a leaked CI key silently dismantled the second factor of its owner. All
  five routes now require `require_mfa()`: interactive session with fresh confirmation, constructively
  unreachable for an API key (403, "Step-up-MFA nötig — nur per interaktiver Sitzung").
  For `/auth/pin/set` this applies to **replacing** a PIN; that the same route also creates the first one
  is the special case in the item below. The account page now evaluates the hint header
  `X-TinySesam-Reauth` itself and redirects to the reauth page instead of failing silently —
  this is now measured where it takes place: in the browser test (expired freshness, click on
  "turn off 2FA", landing on `/auth/reauth`, the factor is still there afterwards). In the process it turned out that
  the two delete buttons of the account page reported success **unconditionally** ("✓ entfernt") and reloaded
  — even on 403 or 500. They now check the response. Finding **R3-3** from
  [T-13](backlog/T-13-audit-2026-09-22-round-3.md).
- **The bolt against the dismantling API key could be bypassed via factor SETUP.** `require_mfa()`
  only covered the dismantling; `GET/POST /auth/totp/setup` and `POST /auth/passkey/register/{begin,finish}`
  still hung on `current_user()` alone — and that accepts an API key, for which the
  CSRF check does not apply anyway (`_csrf_entbehrlich`). That left two paths open: the key reads
  the TOTP secret in plaintext from the response of the setup page and confirms it (afterwards
  the **key holder** controls the second factor — the real user is locked out, and with a
  known password it is the full takeover), or it registers its own passkey. A
  passkey is a full login: through it the key got a fresh interactive session and
  thus stood after all in front of exactly the routes that were meant to lock it out. The setup now requires
  the same as the dismantling — a session, no machine credential (new:
  **`auth.require_session()`**, 403 "Einen Anmeldefaktor richtet ein Mensch ein …"). `register/finish`
  additionally binds the new passkey to the signed-in account instead of only to the flow cookie.
  Attack against the R3-3 fix, reproduced in the third audit.
- **The first PIN of a purely federated account was unreachable behind `require_mfa()`.**
  `/auth/pin/set` replaces a PIN — and is at the same time the only way to **create** one. An account
  without password, PIN and TOTP (OIDC/SAML/LDAP) has nothing with which it could perform a step-up:
  `stepup_options()` is empty, and after `stepup_max_age_sec` (default 900 s from login) had elapsed
  the route answered 403 — the reauth page offered a **password field** for it, which this account
  does not have, and every hopeless attempt counted into the same brute-force lockout. For an account that has **no** factor at all, **creating** now hangs on the age of the sign-in (new: **`auth.login_fresh()`**, the same span,
  measured from login instead of from factor confirmation); **replacing, dismantling — and creating for
  every account that has anything to confirm at all — remain behind `require_mfa()`**. The
  restriction is deliberate: with `pin_login`, a PIN is a full first factor, a
  stolen fresh session cookie would otherwise set up its own access that outlives the theft. For an account with a password that means: confirm first (the
  account page leads there on its own via `X-TinySesam-Reauth`), then the first PIN. An
  earlier draft of this entry read as if a fresh sign-in sufficed everywhere — the
  rule is now measured in `tests/test_pin_stepup.py`, instead of merely described. If the sign-in is too old as well, the response says what helps ("melde dich neu
  an") and **no longer** refers to the reauth page. With an empty list of methods the page now shows
  no form at all, and a POST there is not logged as a failed attempt.

### Added

- **Several applications behind one installation** (`oidc_clients`, T-14). Who may enter which
  application is decided by the identity provider — with PocketID via the group approval per
  OIDC client. This approval hangs on the **client**, not on the user: with a single client
  there is only one answer for all applications, and whoever may enter one may enter all. The previous
  workaround was a separate instance per application — three containers, three databases, three
  audit logs for the same people.

  Now `oidc_clients` assigns each protected host its own client at the **same** provider
  (`client_id`, `client_secret`, optional `scopes`, `allowed_groups`, `group_role_map`). All
  point to **one** redirect URI: which client is meant is stated in the process on the server,
  not in the address — so at the provider the same one is entered everywhere. `/auth/forward`
  now asks two things instead of one: signed in, **and** approved for this application.
  If the approval is missing, it does not go with 403 against the human, but with 401 via the provider
  — it decides, it shows its own refusal.

  The approval is stored in the new table `oidc_grant` (schema 6), per session and application, with
  the roles the provider yielded **for this application**. A configuration without
  `oidc_clients` behaves not one byte differently from 0.18.0.

- **Revocation follows the provider** (`oidc_revalidate_minutes`, default 0 = off; the preset
  `oidc_gateway()` sets 60). Without revalidation, an approval once granted held until the expiry
  of the session — by default **seven days**. A group removal in the provider took no effect for that long,
  and that is exactly the case for which the approval is maintained there. When the period expires,
  the next request takes the detour via the provider; its session in all likelihood
  persists, the human sees a flicker instead of a sign-in form. If the provider says no, the
  approval is gone **for this one application** — the session and the other applications remain.

  Deliberately **without a refresh token in the file**: the silent path via a refresh grant would have placed
  a usable secret per session in the database. The detour via the provider needs
  none and answers the same question.

  The hour is a trade-off, not a formula: every revalidation is a detour via the provider,
  and for a human at the browser that is a flicker, but for an open form or a
  running XHR request a break. Compared with seven days, the order of magnitude is what
  matters; between 15 and 60 minutes a removal is rarely decided, but how
  often it hits someone in the middle of work is.

- **Gateway environment variables** for this: `TINYSESAM_OIDC_CLIENTS` as JSON or per host
  `TINYSESAM_OIDC_CLIENT_<HOST>_ID`/`_SECRET`. The hostname from the variable name is matched against
  `TINYSESAM_PROTECTED_HOSTS`, because a `_` in the name can stand for a dot **or** a
  hyphen — without the matching, an entry would silently arise for a host
  that does not exist, and the assignment would never apply. If nothing matches, a log line says so.

- **`stepup_strict`** (default `False`): turns `stepup_methods` into a barrier. Until now the
  list was only a wish — anyone who had set up none of the named methods confirmed with
  whatever they had, including the password they had just signed in with. That is
  no step-up. With `True` the area stays locked until the method is set up;
  the page now says so too, instead of showing a form without fields.
- **`auth.require_session(request)`** and **`auth.login_fresh(request)`** — the two barriers
  from the items above, also for custom account pages: "signed in, but not via API key" and
  "the sign-in is at most `stepup_max_age_sec` old". Pure extension, not a break.
- **`auth.is_reauth_locked(username, ip)` and `auth.is_resource_locked(username, ip)`** together with
  the thresholds **`reauth_max_attempts`** and **`resource_max_attempts`** (5 each, changeable in the
  panel like the others): the dedicated buckets for step-up confirmation and area PIN. In addition
  `security.EIGENE_SPERRE` (method → bolt; `NICHT_LOGIN_METHODEN` is derived from it) and
  `security.log_ereignis(method)` for the event word of the log line.
- **`deploy/fail2ban/tinysesam-verify-filter.conf`** plus the jail `[tinysesam-verify]` in the
  template — the milder, disabled-by-default second jail for `failed verification`.
- **`recent_audit(limit, username=…)`** filters in SQL (see `audit --user` above).
- **Three guards in `tests/test_repo.py`**: The number of test files named in both READMEs and
  the Python range are measured against reality, and as long as the version is below 1.0,
  no README may show a PyPI installation. Exactly these three numbers were wrong — numbers
  that nobody re-measures go stale with the next commit.
- **`tests/test_legacy_data.py`** — 28 checks on what an upgrade must survive.
- **Promises of this cycle that nobody had measured now have a test** — each
  proven by a mutation trial (revert → red, otherwise green), after all of them could be reverted with the full suite 46/46:
  `ConfigError.feld`/`.besitzer_id` **and** the unchanged message text
  "… ist bereits vergeben" (`tests/test_identifier.py`); the **PIN** delete button of the account page,
  which reports success only after `r.ok` — only the 2FA button was covered, and that in the browser test,
  which never gets to see the PIN section (`tests/test_account.py`); the binding of
  `passkey/register/finish` to the signed-in account, against a foreign flow planted
  (`tests/test_methods.py`); and that the two operator messages only name paths that exist
  (`tests/test_security_log.py`, `tests/test_security_findings.py`).

### Changed — Python 3.12 is the new lower bound (matrix 3.12 / 3.13 / 3.14)

**`requires-python` rises from `>=3.10` to `>=3.12`.** Anyone running TinySesam on 3.10 or 3.11
will no longer get a new package at the next pip update — that is the purpose of the
declaration, and it is the only place that can say so honestly.

Behind it stands not a number but a window: **the last three stable minors**. Python 3.10
goes EOL on 2026-10-31. The promise "runs from 3.10" had been thin lately anyway — it stood in
pyproject, but the lower bound never moved along, and every library underneath
follows sooner or later.

The matrix thus runs **3.12, 3.13, 3.14** instead of 3.10–3.14 as before; the classifiers for 3.10 and
3.11 are dropped (an unmeasured promise is an assertion — the suite enforces that). The
upper bound deliberately stays at 3.14: **3.15 appears on 2026-10-01**, but still runs only in the
nightly job with `continue-on-error` and moves into the gate only once it has actually been green there.

The matrix is now maintained in **one** place instead of three.

### Changed

- **The installation instructions lead with the git tag.** Both READMEs began with
  `pip install tinysesam` — the name is not registered on PyPI, the command ends with
  `No matching distribution found`. The first line anyone tries was the first one to
  fail. Publication happens with 1.0 ([ADR-6](backlog/ADR-6-publish-to-pypi.md)).
- **The status section of both READMEs** described the state of 0.5/0.6 ("17 and 22 test files respectively")
  for a package with two security audits, SAML, gateway and command line behind it.
- **`web/flows.py` names `ldap_enabled`** in the section "External IdProvider". The page
  promises in its preamble that the config that turns it on stands next to each heading — for
  one of the three named methods it was not there.
- **Docstrings** that were no longer correct: `mailer` (there is no `send()`, the mailer is
  called), `gateway` (`[gateway]`, not `[oidc]` — that is the library without a server),
  `router` (14 conditional blocks, not two), `mfa_pending` (no longer "enforced globally"),
  `create_api_key` (raises on an empty scope).

## [0.18.0] — 2026-09-21

**Security release. Anyone running TinySesam should update** — six vulnerabilities, each proven with
its own reproduction script, including role escalation and account substitution.
The details are under "Fixed"; the tests for them pin down every reproduced attack
so that it does not come back.

**This version is deliberately NOT 1.0.** The jump had been prepared and was rolled back:
a maturity review from four independent angles found 47 findings, 12 of which were
reproduced individually — **12 held up, 11 of them blockers**. A package with role escalation does not carry a
"Production/Stable" label, and a PyPI release is irrevocable. The maturity level therefore remains
at `4 - Beta`.

**Why nobody noticed is the real finding:** `tests/run_all.py` booked real
failures as "skipped". The suite was green because it did not measure. That was
repaired first — everything else would have been built on sand.

**The PyPI preparation stays in** (metadata, Trusted Publishing, packaging test,
`MANIFEST.in`) — it will only be published with 1.0. Until then, installation continues
via the pinned Git tag.

### Added — supply-chain hygiene (CodeQL, Dependabot for pip, digest pin)

From research into what an open-source auth package should have before 1.0:

- **Static analysis** did not run at all so far. New: `.github/workflows/codeql.yml`
  (`security-and-quality`, weekly and on every PR). For an auth package this was the
  most glaring gap — the OpenSSF Scorecard check `SAST` would have scored 0.
- **Dependabot only covered `github-actions`**, not `pip`: there were no regular version PRs for `fastapi`, `authlib`,
  `python3-saml` & co. Dependabot reports security vulnerabilities
  repo-wide anyway — but an auth package should not stay on yesterday's version
  until someone finds one. Grouped into one PR per month so that a solo project does not drown
  in noise. The base image is watched as well.
- **The Docker base image is pinned by digest** instead of by tag. `python:3.12-slim` points
  here today and elsewhere tomorrow; two builds of the same commit produced different
  images.

Already fulfilled and therefore mentioned only for completeness: **Private Vulnerability Reporting**
is enabled in the repo (checked, not assumed) — SECURITY.md promises the channel, and
it exists.

### Security — second audit: repairing the repairs

Four independent angles, this time aimed at the fresh code itself. **43 findings, 5
blockers** — and three of them were holes that appeared while closing the first six.
That is the real yield of this round: whoever closes a hole does not check their own
closure. Evidence in `tests/test_audit_round2.py` ([T-9](backlog/T-9-audit-2026-09-21-round-2.md)).

**The first admin could still be hijacked — via the username.** The new guard
requires an *email* in `admin_identifiers` when signup is open, on the grounds that "whoever has the
mailbox has the name". But `maybe_promote_admin` still compared *name OR email*,
and a username is a free text field: whoever registered as `username="chef@example.com"`
and confirmed their own mailbox became the first admin. The hole had merely moved.
Now the rule is: an entry with `@` is matched only against the email, one without `@` only against the name.

**An API key scope that shrank to nothing became "inherits everything".** `["lagre"]` — a
typo — was trimmed to `[]`, and `[]` means "no scope" in the database. The trimming
that was supposed to limit made the key **more powerful**. Such a key is no longer created at all;
what was meant is known only to the caller.

**The CSRF check had a switch chosen by the client.** `require_csrf` skipped itself
as soon as any `X-API-Key` header was present — unchecked, even with `apikey_enabled=False`, and
afterwards authentication continued via the session cookie. It is now skipped only for a
**real** key without a session.

**A scoped key issued itself a more powerful one.** Key management
now requires an interactive session: keys are issued by a human, not by a key.

**A TOTP code was valid any number of times for 90 seconds** — two separate clients could fully sign in with
the same code. NIST SP 800-63B is unambiguous: "Verifiers SHALL accept a given OTP
only once while it is valid." The consumed time step is now recorded (schema 3).

**The unlock token for locked resources was stored in plaintext** in the database and was
identical to the cookie — the same threat model that justifies the session migration, just
one table further (schema 4).

**The migration was not atomic.** `ALTER TABLE` commits on its own; an abort before it
left plaintext tokens in the `token_hash` column — permanently, because detection never
kicks in again afterwards. Now everything runs in one transaction (`BEGIN IMMEDIATE`), and detection
looks for rows that do not look like a hash: this **heals** an already damaged file.
Solved along the way: with several workers, one died at startup with `no such column: "token"`.

**The first-admin guard, `POST /auth/magic/request`** (the only state-changing route without
CSRF) and **[B-1](backlog/B-1-admin-panel-rotates-csrf.md)** (the panel rolled a new CSRF token on every
call) are also closed — B-1 was filed as "after 1.0" and, through the new
CSRF checks, now affected more paths.

**Further:** recovery codes 64 → **112 bits** (the NIST threshold for unsalted hashing);
scrypt fallback moved to an approved OWASP combination; scrypt hashes now upgrade to argon2
when the extra is installed later (before, existing accounts stayed on the
weaker scheme forever); the session token is renewed on a change of privileges and the CSRF token
rotated at login (both OWASP); `/auth/oidc/start` is rate-limited (before, the only
flow-creating route without it).

### Fixed — `tinysesam backup` modified the file it was supposed to back up

`_oeffne()` used the full `Store` constructor — which sets `journal_mode=WAL`, creates tables
and **migrates**, all before a copy exists. Anyone who did the one right thing before an update
and made a backup thereby lifted the running installation to the new schema while the old code
was still running. The way back was closed, and afterwards a file in the old schema existed nowhere.

`Store.sichere_datei()` now opens read-only. Measured against a real 0.17.0 file: source
unchanged, copy complete and in the old schema.

**And restoring was not documented** — with the same WAL trap, mirrored: after
a crash, `-wal`/`-shm` lie next to the file, SQLite replays them onto the freshly restored
file, the old state is back, and `integrity_check` says `ok`. New: **`tinysesam restore`**,
which enforces the order and verifies the backup before it overwrites anything.

### Added — tools for incident response

**`tinysesam audit`** and **`tinysesam unlock`**. The audit log was readable only via the admin panel,
that is, only as a signed-in admin — unreachable precisely when sign-in
is the problem. And a brute-force lock could not be lifted selectively at all; what remained was
`gc --attempts-older-than 0`, which clears the failed attempts of **all** accounts.

In addition, the log now records **why** a sign-in failed (`kein_konto`,
`konto_gesperrt`, `falsches_geheimnis`). The HTTP response deliberately still does not — only the operator reads along in the
log, and there the three most common causes were previously
byte-identical.

**The healthcheck queries the database** (`SELECT 1`, 503 on failure). Before, it only reported that
the process was alive: after a rollback or with a full volume, the service returned 500 to all
signed-in users while Docker kept the container as `healthy` indefinitely.

**`deploy/systemd/`** ships a timer and service for `gc` — the README pointed to it without
a template being included — along with a word on retaining the audit log (it stores
IP addresses) and on the `VACUUM` without which `gc` does not give back disk space.

**The shipped Compose file and the shipped fail2ban jail did not fit together:** the
Compose file set no `TINYSESAM_SECURITY_LOG` and mounted no log directory, so the jail
pointed to a file that never existed. Two building blocks that each looked right and together
did nothing.

### Fixed — fail2ban could be turned against third parties

The username went **unfiltered** into the log line that fail2ban reads. A `\n` in it creates an
extra line; with a line break at the front and the back, the real `ip=` entry is pushed onto
a following line that the filter no longer matches, leaving a freely invented one
in between. fail2ban then counts the failed attempts of an IP **chosen by the attacker**, while the
real one produces zero hits — with `maxretry = 6`, six requests suffice to lock out
any address. Proven against real fail2ban 1.1.1.

Control characters are now dropped, the length is capped, and the shipped filter is anchored to
the whole line (`^…$`) — anyone running an older version should adopt the filter.

### Fixed — the project's own checks claimed more than they measure

Every promise was cross-checked by mutation; seven did not hold:

- **In the git worktree, the entire repo hygiene check evaded itself** — there `.git` is a *file*, and
  the check asked `.is_dir()`. Private infrastructure, secrets, SHA pins: all gone, run
  green.
- **`run_all.py` had no floor:** exit 0 even with "0 green, everything skipped".
- The **PyPI secret check** could be defeated with a `name:` above the step.
- **`test_repo`** caught `import subprocess`, but not `from subprocess import run` and not
  `os.system` — right next to a security claim. It now runs over the syntax tree, including
  alias resolution.
- **`test_api_surface`** did not freeze class attributes (`FORWARD_HEADERS_DEFAULT` is a
  promise in the docs and could have been changed silently).
- **`test_core_install`** measured text occurrences instead of behavior in two places.
- **`test_types`** ran mypy without `--check-untyped-defs`: 120 of 410 functions unchecked,
  including all four presets. With the depth, six real errors turned up immediately.

Two suites had also **cemented the TOTP replay** (the same code twice). A
test that secures a broken behavior is itself a finding.

### Changed — ⚠️ note when updating: what changes in behavior

**The public surface almost does not break:** no method was removed or renamed, no
parameter dropped, no config field changed its type. The seven signatures that
`tests/api_surface.json` records as changed are exclusively `x: bool = None` →
`x: Optional[bool] = None` — identical at runtime, just annotated more honestly.

**One exception: `passkey_enabled` is now `False`** (before `True`) — the only
default that changed. It was `True` even though `webauthn` is not in the core
but in the `[passkey]` extra: the very first step of an installation without extras crashed with
`ModuleNotFoundError: webauthn`. Anyone who uses passkeys and **never set** the switch
must set it now (`passkey_enabled=True` plus the extra) — otherwise the passkey routes and the button
on the login page disappear after the update. Stored credentials remain in the
database and are immediately usable again as soon as the switch is set.

**Behavior changes nonetheless**, and exactly where a security fix demands it. No
API guard sees that. The list, sorted by impact:

**Startup aborts when the configuration contradicts itself** (new; before, it ran):

| Configuration | Why `ConfigError` now |
|---|---|
| `totp_required=True` | The switch was never read — it promised 2FA and delivered none. Replacement: `login_chain=['password','totp']` |
| `admin_identifiers=[…]` + `allow_signup=True` | Whoever guesses the address registers under it and becomes admin. Allowed with a confirmed email |
| `cookie_samesite` outside `lax/strict/none` | Starlette only checked at the first cookie — and under `python -O` not at all |
| `cookie_samesite='none'` without `cookie_secure` | The browser discards such a cookie; sign-in would never arrive |
| no active sign-in method | Nobody can sign in, and nothing said so |
| `login_chain` with a disabled or unknown step | The chain is unfulfillable, the user ends up in a loop |

**Anyone using the Store API directly** reads `row["token_hash"]` instead of `row["token"]` —
session tokens are now stored in the database only as sha256. The write paths
(`set_session_mfa`, `set_session_factors`, `delete_session_by_handle`) take this handle and
**throw** on a plaintext token instead of silently running into the void. The database migrates itself
on first start; **existing sign-ins stay valid**.

**Six user-facing methods now return a `dict`** instead of a `sqlite3.Row` (`get_user`,
`find_user`, `check_password`, `check_ldap`, `check_saml`, `pending_user`). Access via
`u["name"]` works unchanged; `.get()` now works in addition. Anyone type-checking
against `sqlite3.Row` must adjust.

**Four routes now require a CSRF token** — `POST /auth/totp/disable`, `/auth/totp/recovery`,
`/auth/pin/disable`, `/auth/apikeys/{id}/revoke` —, and in the admin panel it applies to **every** non-read
method. A custom UI that calls these endpoints without `X-CSRF-Token` gets 403.

**Further behavior changes:**

- **SAML is now exclusively SP-initiated.** IdP-initiated logins no longer work
  (the entry point is `/auth/saml/login`), and the flow cookie survives the IdP's cross-site POST
  only with `cookie_secure=True`.
- **Forward-auth headers always go over the wire as UTF-8.** A downstream app that
  reads `Remote-Name` as Latin-1 sees garbled characters for umlauts — in return, names
  like "Иван" work at all for the first time.
- **API keys are taken along when locking out:** admin password reset, locking an account and
  "end **all** sessions" (`scope=all`) revoke them. Your own password change does not.
- **An API key can never have more roles than its owner.** Keys that previously
  carried invented roles lose them on next use.
- **A successful login now clears only the failed attempts of the same method.** Anyone who relied on the
  earlier behavior will see locks on other factors persist longer.
- **HTTP error texts are translated.** Anyone who checked for the German wording of a `detail` message
  must switch to the status code.
- **A newly created database gets `0600`.** Existing files are not changed —
  but a second process running under a different identity can no longer read a new file.

**The second audit added further behavior changes:**

- **A TOTP code is valid exactly once.** Anyone who submits the same code twice — an automation, a
  test, a double-click on "Submit" — gets a rejection the second time. Two of our own
  suites had done exactly that.
- **API keys are issued from a session, not with an API key.**
  `POST /auth/apikeys` and `…/revoke` respond with 403 if the caller is signed in via key.
- **An API key scope that matches no role of the owner is rejected** instead of trimmed
  (`ConfigError`). Before, this produced a key that inherited *all* roles.
- **The CSRF exception applies only to a real API key without a session.** Anyone who previously sent an
  arbitrary `X-API-Key` header and signed in via cookie now gets 403.
- **`POST /auth/magic/request` requires a CSRF token.**
- **The session token is renewed at the second factor.** Anyone who holds on to the token itself (instead of
  following the cookie) must adopt the new value; `complete_totp()` returns it.
- **`admin_identifiers` now distinguishes:** an entry with `@` applies only to the email, one
  without only to the username. Anyone who meant both enters both.
- **Unlocks for locked resources from before the update are discarded** — they
  cannot be converted. Affected users reopen the resource with their secret.
- **`forward_headers` requires strings or lists of them**; `None` and numbers are now rejected at
  construction instead of producing a 500 later.

**Not affected:** `complete_mfa()` remains as an alias of `complete_totp()`, all
previous exports remain, and the four new error types inherit from the built-in type they
replace — `except ValueError` and `except RuntimeError` still catch.

### Security — six holes closed, each with its attack recorded

Found in the maturity review before the planned 1.0. Each of the six was reproduced
individually before it was repaired, and each now has a check in
`tests/test_security_findings.py` — named after the **attack**, not the function: anyone
who sees one of them red knows immediately what has become possible again. Every fix was additionally cross-checked by
switching it off (mutation): without it the check goes red, with it green.

**Role escalation via self-issued API keys.** A user could give their own key
any roles — including `admin`. `create_api_key` now trims them to the roles
of the owner and reports the discarded ones back. And because a key outlives its owner: on
verification it is trimmed again with the owner's current roles, a revoked right does not live on
in the key.

**The OIDC callback was bound to no sign-in attempt.** Whoever held a valid authorization code
could redeem it in a stranger's browser (login CSRF). The flow is now tied to a
short-lived, httponly cookie; the callback requires it, compares in constant time,
and deletes it afterwards.

**SAML accepted assertions that were never requested.** `InResponseTo` bound the response to
nothing — python3-saml checks the field only if it is present at all; a response without it
passed. The ID of the AuthnRequest is now kept and strictly required on redemption.
This version is thereby explicitly **SP-initiated**: IdP-initiated logins no longer exist.
Note: the flow cookie must survive the IdP's cross-site POST, which works only with
`SameSite=None; Secure` — with `cookie_secure=False` the config value stays as it is and a
real IdP login fails (the reason is then in the `tinysesam.security` log).

**Four state-changing routes without CSRF protection.** Disabling TOTP, reissuing the
recovery codes, disabling the PIN and revoking API keys could be triggered
from foreign pages — the second factor could be disabled via a form. All four
now require a token; in the admin panel this applies to **every** non-read method. In addition,
disabling TOTP and PIN appeared in no log: anyone who loses the second factor should be able
to read up on it.

**A successful password cleared the lock on the second factor.** `record_login` cleared
*all* failed attempts of an account on success, including those of TOTP — whoever had the password
thereby reset the counter and could keep guessing the second factor. Now only the method
that actually succeeded is cleared.

**The first admin could be hijacked via registration.** `admin_identifiers` vouches for which
*name* becomes admin — not who gets it. Together with open self-registration, the first
person to guess the address signed in under exactly that one. The constructor now rejects this
combination and names the viable ways (a confirmed email address, or the
one-time token under `/auth/claim-admin`).

### Added — two reference works, both generated

**[`CONFIGURATION.md`](CONFIGURATION.md)** lists all **119** config fields with type, default and
meaning. 39 of them appeared in no documentation before. Generated from the comments in `config.py`
(`scripts/_config_docs.py`) so that it cannot drift apart again — and 32 fields that had no
comment at all now have one. A check demands both: dump up to date, no
field without an explanation.

**[`API.md`](API.md)** lists the frozen surface with signature and first sentence: **106
methods** of `TinySesam` plus the 6 presets of `TinySesamConfig`, 112 entries in total.
68 of them appeared in no documentation before: anyone embedding TinySesam saw the promise "this surface
stays stable" without a place stating what it contains. All now have a docstring.
(Generated like `CONFIGURATION.md` — the number in this paragraph is the state of this release, the
current one is in the file itself.)

**Open and deliberately not decided in passing:** *which* of these methods should be public
in the long run. The surface was measured (everything without a leading underscore), not selected —
that is a product decision and is tracked in [M-5](backlog/M-5-api-stable-1-0.md).

### Fixed — contradictions in the configuration were noticed only at login

An app **without a single active sign-in method** started without complaint. A `login_chain` that
names a disabled method is unfulfillable and sends the user in circles. OIDC without
`issuer` failed only at the click on "Sign in". `tinysesam/config_check.py` now checks this
at construction and reports **all** findings together — anyone with three things wrong should read them once
and not start three times.

The line between error and warning is not strictness but repairability: what is
inherently unfulfillable aborts construction; what may still come later — a mailer is
typically set after the constructor — is logged. In addition a guard for
`cookie_samesite`, which Starlette previously checked only at the first cookie (and under `python -O`
not at all).

### Changed — `complete_totp()` instead of `complete_mfa()`

The old name promised more than the method does: MFA is the whole chain, here it is about exactly
one factor — and the docstring itself called it "backward compatible", without there having been
any other. `complete_mfa` remains as an alias and is not removed.

### Changed — the API guard captures more

It recorded the name and type of config fields, but **not the defaults**: `session_ttl_hours`
could be silently changed from 168 to 1 — a behavior break for anyone who never touched the field.
Likewise the **return types** of the methods were missing; `-> dict` to `-> str` would have gone through
unnoticed. Both are now measured as well.

### Changed — the source package carries the test suite, in full

Until 0.18.0, `MANIFEST.in` contained `prune tests`, with this reasoning: setuptools pulls in only
`tests/test_*.py` by an old heuristic (without `run_all.py`, without `_kit/`), and two
suites need something a sdist never contains anyway. That reasoning no longer holds. Since this
version, a suite **cancels itself** when a prerequisite is missing (`tests/voraussetzung.py`,
exit 77) — the repo-bound ones thus skip themselves cleanly in the source package and name the reason.

Anyone repackaging TinySesam (a distribution, conda, an internal wheel) can verify the build with it,
and that is the point of a source package. Measured in the unpacked sdist of this release
(the numbers grow with every new suite, the sentence behind them stays: nothing falls over, and what
cancels, cancels):

```
41/45 grün, 4 übersprungen, 0 fehlgeschlagen
```

`examples/showcase.py` and `deploy/` are now included as well — both are linked in the README,
and a dead link is more annoying in a tarball than on the web, where GitHub sits next to it.
`web/` stays out: the generator of the project page is a repo matter, not part of the library's source.

### Fixed — error types, schema stamp, recovery codes

**There were no error types one could react to.** What was thrown was `ValueError`
(configuration) and `RuntimeError` (missing extra); anyone who wanted to tell at startup whether
the configuration is wrong or a package is missing had to read the message text — and that is
translated as of this version. New and exported: `TinySesamError`, `ConfigError`, `MissingExtra`
(carries the name of the extra as a field), `MailNotConfigured`. Each additionally inherits from the
built-in type it replaces — `except ValueError` still catches, nothing breaks.

**A missing extra reported itself differently depending on the method**: understandable for passkey, otherwise as a
`ModuleNotFoundError` from deep inside the library or only at the first login as a 500. Now
in two stages:

* **At construction** TinySesam warns if a fully configured method cannot find its module
  — in the log, with the missing install line.
* **On the first real use** a readable `MissingExtra` is raised (with the extra's name as a
  field) instead of a bare `ModuleNotFoundError`.

Why not simply abort at construction: a client is replaceable — `auth.ldap = own_client`
is a legitimate path, and four of our own suites take it. A guard that trips already at the switch
forbids it. The first version did exactly that and paralyzed the `minimal` job of the CI;
now it raises only where it can never be wrong.

**The database carried no schema stamp.** Which state a file is in could only be guessed from its
column names, and a file from a *newer* version was silently opened by an older one. Now
`PRAGMA user_version` is set, and a file from the future announces itself.

**Recovery codes carried 48 bits.** They replace the second factor and stay valid until they are
used — unlike a TOTP code, which is worthless after 30 seconds. Newly generated ones carry
**112 bits** (`RECOVERY_BYTES = 7`, two halves per code); existing ones stay valid (only the hash
is stored anyway). Above in the same section the value is stated correctly — here, until
2026-09-21, the 64 from an intermediate state stood.

### Fixed — the responses spoke German, even in English

**32 HTTP responses carried hard-coded German text** — CSRF errors, "admin rights required", OIDC and
passkey messages —, even in an installation with `lang="en"`. The UI was bilingual, the
responses to machines and proxies were not. They now go through the translation table
(prefix `api.*`, separate from the `err.*` of the UI pages). A hygiene check forbids hard-coded
text in an `HTTPException` so that the gap does not grow back on its own.

For this, `OIDCClient.exchange()` accepts the caller's translation function (`t=auth.t`).
The client itself knows no language — it speaks the protocol, not to the user; without `t`
its two messages stay English, instead of slipping German to a caller with `lang="en"`.

### Fixed — the gateway did not start by its own instructions

The README named `pip install 'tinysesam[oidc]'` and `python -m tinysesam.gateway` in the same
breath. But `[oidc]` brings no ASGI server: the start command ended in a
`ModuleNotFoundError: uvicorn`, which looked like a defect instead of a missing line in the
install command. That the Docker image ran was due to a patch in the `Dockerfile` that installed `uvicorn`
by hand on the side — it hid the gap in the extra.

New: **`pip install 'tinysesam[gateway]'`** (= `[oidc]` plus server). If the server is missing anyway,
the gateway says which line is missing instead of showing a stack trace. `--help` now prints a
help text and exits with 0 — before, the question landed in the uvicorn import and afterwards in a server
on `0.0.0.0:8000`: anyone who wanted to know what the thing is called had it running. An unknown
argument ends with 2.

### Fixed — the PyPI page showed a dead logo and seven dead links

`README.md` is also the project description on PyPI, and there nothing resolves relative
repo paths. All links in this file are now absolute; a check pins it down. The
German version under `i18n/` is read only on GitHub and may stay relative.

In the same go: both READMEs advertised an **update button** in the admin panel ("mode manual/auto,
version pin, update now"). It has deliberately not existed since 0.12.0
([ADR-2](backlog/ADR-2-no-self-update.md)) — the panel shows the version and a notice.

### Fixed — `Typing :: Typed` was a promise nobody had measured

The package carries the classifier and a `py.typed`: the promise to every user that the
annotations are correct and their type checker may rely on them. At the first measurement
there were **30 errors in 6 files**.

The most tangible of them: six user-facing methods were annotated `-> Optional[dict]` and
returned a `sqlite3.Row`. Anyone who believed the promise and wrote `user.get("email")` got
an `AttributeError` from a line that, according to the type, could not be wrong. `get_user`,
`find_user`, `check_password`, `check_ldap`, `check_saml` and `pending_user` now
really return a `dict` — at the store level the Row remains, where it is documented and intended.

The remaining 24 were annotation errors without runtime effect (mostly `x: bool = None` instead of
`Optional[bool]`), plus two places where an abort path was not annotated as such
(`_deny`, `_redirect_factor` are now `NoReturn`).

**A real bug turned up in the process:** `cookie_samesite` was never checked. Starlette rejects
a wrong value with an `assert` — so only at the first cookie, and under `python -O` not at all;
the typo would then end up in the `Set-Cookie` header. The constructor now checks it, including
the combination `samesite='none'` without `cookie_secure` (which a browser discards).

So that the promise stays **measured**: `tests/test_types.py` runs mypy over the library and
additionally checks against the actual return value what the signatures promise. mypy runs in CI and
is included in the `ci-python-web` image — without that, the suite skipped itself, and the
run still looked green.

**On the API surface:** `tests/api_surface.json` records the new annotations as a "break".
It is not one: `x: bool = None` and `x: Optional[bool] = None` behave the same at runtime,
the signature has merely become more honest. No caller has to change anything.

### Fixed — a security switch that never did anything, and a page list that was wrong

**`totp_required` had no wiring.** The switch was in the config, in both READMEs
("enforce 2FA") and on the website — and was read nowhere. Anyone who set it
believed the second factor enforced and did not have it. A security switch without effect is more dangerous
than none at all, because it ends the search for the right way. The constructor now rejects it and names
the path that works: `login_chain=['password', 'totp']`. The docs name it as well.

**`set_template` accepted names that did not exist.** The docstring listed `'magic_sent'` and
`'resource_pin'` — neither ever existed — and left out seven real pages. A
typo had silently no consequence: the custom page was registered and never served. The
list is now `TinySesam.SEITEN` in the code, an unknown name is an error, and a
check compares it against the pages that `render_page()` actually serves.

**SECURITY.md named `0.5.x`** as the series that receives security fixes — thirteen
minor versions old. It now points to the CHANGELOG head instead of a number that goes stale.

### Fixed — behind a proxy, all users appeared under one IP

Four findings, one theme. Common consequence: lockout, rate limit and fail2ban acted **collectively**
instead of per user — and in the worst case fail2ban bans the proxy, that is, everyone. None of it looked like
an error.

**SSO and passkey logins wrote the raw peer IP.** `oidc.py` and `webauthn_.py` accessed
`request.client.host` directly and thereby bypassed `trusted_proxies`; behind a proxy, its
address ended up in the session list, in the log and in the IP lock. Both now use
`client_ip()`. An unused helper in `router.py` that pretended to do the same wrongly
is gone.

**The default does not fit in a container — and that stayed silent.** `trusted_proxies` is set to
`127.0.0.1/32`; in a container, however, the proxy is a different container. X-Forwarded-For is then
discarded without anything reporting it. `client_ip()` now notifies once per peer,
with concrete advice (`trusted_proxies=['<network of the proxy>']`).

**`0.0.0.0/0` devalues X-Forwarded-For instead of trusting it.** If every address counts as a proxy,
none remains as the client — `client_ip()` falls back to the peer IP. That sounds generous
and is the opposite. This case now reports itself as well.

**The shipped Compose file made exactly this mistake.** `TINYSESAM_TRUSTED_PROXIES: "0.0.0.0/0"`
is replaced: the example brings its own network with a fixed subnet and enters that —
a bridge address assigned by the Docker daemon could not be entered at all. A check
pins this down.

### Fixed — promised Python versions are now measured

The classifiers promised 3.10 to 3.14, the CI matrix ran **3.10, 3.12 and 3.14** — 3.11 and
3.13 were a claim. The matrix now runs all five, and a hygiene check compares
classifiers against the matrix: whoever promises a version in future must also run it (or remove the
classifier).

The trigger was a failure of our own: `tests/test_core_install.py` imported `tomllib`, which exists
only from 3.11 — on 3.10 the test died. Because `ci-local` runs only **one** Python version, this
was noticed only in the GitHub matrix; the gate did what it is there for. The test now reads the
core dependencies from the **package metadata** (`importlib.metadata.requires`) instead of from
`pyproject.toml` — that runs on every version and also measures closer to the subject: what is
really there after `pip install tinysesam`. A second hygiene check catches standard-library
names that are younger than the oldest promised version.

### Fixed — operations: backup, cleanup, log ([T-8](backlog/T-8-maturity-review-remaining-findings.md))

**A file copy of the database was worthless.** It runs in WAL mode; anyone who backs up only the `.db`
gets a torso — measured, the copy of an instance with five accounts did not even contain the
table `users`, and you only notice when restoring. New: `tinysesam backup --db … <target>`
and `store.backup(path)` via SQLite's online backup, during operation, with the same narrow
permissions as the source.

**Cleanup had no way in from outside.** `auth.gc()` existed, but nothing called it, and in the
gateway image one could not get at it. New: `tinysesam gc --db …` for cron or a systemd timer.
Incidentally: `python -m tinysesam --help` now exits with 0 instead of 2 — a question is not a typo.

**From the first log rotation on, the guard no longer watched.** The security log ran through a
`FileHandler`, which keeps the inode open: logrotate renames, creates anew, and from then on TinySesam
wrote into the *renamed* file. The fail2ban jail read the empty new one — without error, without
message. Now a `WatchedFileHandler`, which checks inode and device before every line.

**The app lockout blinded fail2ban.** As long as an account was locked, the app answered 429
without logging an attempt — the log fell silent at exactly the moment the IP
should have been banned. Rejections due to lockout or rate limit now write a line,
**in the same format as a real failed attempt**, so that the shipped filter takes effect immediately,
even in installations that never touched their filter file. The reason is attached as `reason=`
(`lockout_user`, `lockout_ip`, `ratelimit`).

**Admin actions appeared in the log without actor and without IP.** It recorded *that* an account
was locked, not by whom — with several admins exactly the question asked afterwards.
All eight panel actions now run through a common path that records both.

### Security — four findings from the second round ([T-8](backlog/T-8-maturity-review-remaining-findings.md))

The maturity review reported 35 further findings that nobody had reproduced individually. They are
examined in turn — confirmed, refuted or filed as a matter of taste. These four were
confirmed:

**Session tokens were stored in plaintext in the database.** Now only their sha256 is stored there; the
plaintext lives between `create_session()` and the cookie. Everything that comes out of a session row
(`token_hash`) is thereby a handle: it names a session for ending and is useless
for signing in. The pattern already existed in the same house — `magic_token` has kept it that way from the start.
**Existing sign-ins survive the migration:** the hash can be computed from the plaintext,
the migration computes it on first start. Anyone using the Store API directly reads
`row["token_hash"]` instead of `row["token"]`; the write paths (`set_session_mfa`,
`set_session_factors`, `delete_session_by_handle`) take this handle and **throw** on a
plaintext token instead of silently running into the void.

**The admin panel handed out the session tokens of all users.** `GET /admin/api/sessions` returned
the real token of every foreign session to the browser — meant for ending, suitable for taking over.
It now returns the handle.

**The database was created world-readable (0644).** It holds password hashes,
TOTP secrets and email addresses. A new file is now created directly with `0600` — not
via `chmod` afterwards, which would have a window in which it stands open, and exactly in that window
SQLite writes the schema into it. WAL and SHM hold the same data and get the same permissions. An
**existing** database is not rewritten (a deliberate group share is the
operator's decision), but it is named in the log together with the necessary command.

**API keys survived lockout.** A key hangs on no session; whoever reset an account
only closed the front door. Now: the **admin reset** and **locking** an account
revoke the keys (the intent is unambiguous there). Your **own** password change deliberately leaves
them in place — a routine change should not shut down automations —, but names their
number in the response (`api_keys_active`) and in the log. "End all sessions" (`scope=all`)
takes them along, "end others" does not. (The key of a **deactivated** account was never valid —
`verify_api_key` checks the flag; the reported finding reached further here than it held.)

### Added — publishing to PyPI is prepared (not yet carried out)

Metadata, `MANIFEST.in`, a packaging test and the release workflow are ready. **Installation
continues via the pinned Git tag** — the upload happens only with 1.0, and 1.0 comes only
once the findings from the maturity review are worked off.

The packaging test paid off immediately: the sdist contained **half a test suite**
(setuptools pulled in `tests/test_*.py` by an old heuristic, without `run_all.py` and without
`_kit/`) — what would have shipped is a suite that fails at import.

**Publishing happens without a secret.** The release workflow identifies itself to PyPI via its
own OIDC identity (Trusted Publishing) — no token in the repo, none to rotate, none that
could be extracted from a run. Each file additionally carries a PEP 740 attestation:
verifiable which commit it was built from. It is triggered solely by a tag that a
human sets. Rationale and the one-time setup: [ADR-6](backlog/ADR-6-publish-to-pypi.md),
fields in the head of `.github/workflows/release.yml`.

[ADR-1](backlog/ADR-1-pypi-deferred.md) ("deferred until 1.0") is thereby set to `verworfen` — with
a pointer to its successor and unchanged text. The decision was not wrong, it has been fulfilled.

**On the API surface.** Measured for the window `v0.16.0` → `v0.17.0`: **zero breaks, zero
extensions** — there the surface is the same character for character. That was the third
condition for 1.0 and is proven for this period. **For 0.18.0 this no longer holds**: this
release brings new methods (`complete_totp`, `rotate_csrf`), new exports (`TinySesamError`,
`ConfigError`, `MissingExtra`, `MailNotConfigured`) and the changed default of
`passkey_enabled` — the clock for "two minor versions without a break" thereby restarts.

It does not carry 1.0 anyway: the promise never had to hold under changes, because 0.17.0 did not touch
the library at all. And the security fixes of this version change **behavior**
that users could (wrongly) assume until now — a measured surface says nothing about that.
[M-5](backlog/M-5-api-stable-1-0.md) remains open.

### Added — `tests/test_packaging.py`: the package as it arrives

Up to here, what lies in the repo was checked. On PyPI, what lies in the wheel counts — and those are
two different lists. A wheel missing a file installs cleanly and is noticed only
on a stranger's machine; a version in the index cannot be taken back.

The suite therefore **builds** wheel and sdist (offline, from the versioned files, outside the
working tree) and looks inside: every versioned file under `tinysesam/` is in the wheel — today
that is only `py.typed`, but the first template someone adds is silently missing without an entry under
`[tool.setuptools.package-data]`. Plus the metadata the index depends on:
no more `Private :: Do Not Upload`, maturity level matching the version, every Python version run by CI
also declared as a classifier, lower bound equal to `requires-python`, all five
project links set, README as Markdown in the package. And that the release workflow
publishes without a secret.

`setuptools` thereby becomes part of the test environment — since Python 3.12 a fresh environment no longer
ships it. The CI jobs and `scripts/check.sh` install it explicitly; if it is missing, the suite is
red instead of skipped. A test without prerequisites must not look green.

### Fixed — the sdist contained a test suite that could not be started

Found by the new packaging test, on the first run. setuptools pulls `tests/test_*.py`
into the source package by an old heuristic — but neither `tests/run_all.py` nor `tests/_kit/` nor
`tests/api_surface.json`. Anyone who unpacked the sdist found a suite that fails at import.
That is worse than none: it claims a testability that does not exist.

A `MANIFEST.in` now decides the question explicitly. The first answer to it was
`prune tests` — the sdist as the **source of the library**, without a test suite, because two suites
need something a source package never contains anyway. That answer **did not hold within the
same release** and was replaced: since this version, a suite cancels itself when a prerequisite
is missing (exit 77), and so the sdist carries the **complete** suite (`graft tests`, plus
`examples/` and `deploy/`). The section further above — "the source package carries the test suite,
in full" — is the state that ships.

### Changed — package metadata completed

`Development Status` to `4 - Beta` (in the first attempt this said `5 - Production/Stable` — reverted with
the withdrawal of 1.0, the rationale is in the head of this release), the supported
Python versions (3.10–3.14)
as classifiers, plus `Typing :: Typed`, `Topic :: Security` and the audience of administrators.
`[project.urls]` now names all five targets a visitor to the index page looks for: website,
docs, repo, CHANGELOG, issues. The short description is English like the README and website, instead of
German and three times as long.

Deliberately **not** switched: `license` stays the table form instead of the SPDX expression from
PEP 639. That requires setuptools ≥ 77, and builds also happen with older ones — the reason is in
`pyproject.toml` right next to it, so that it does not have to be worked out anew next time.

## [0.17.0] — 2026-09-20

A release **with no change to the library**: anyone who embeds TinySesam gets the same code
as with 0.16.0 — the wheel differs only in its version number. It is still worthwhile, because
the image is built with updated tooling and because the **clock for 1.0 starts running** here:
`tests/test_api_surface.py` pins down the public surface, and M-5 requires two minor versions
without a break. 0.17.0 is the first of them.

If you are on 0.16.0 and need none of this, you can skip it.

### Changed — all GitHub Actions brought up to date

Eight actions updated, including one major (`setup-python` 6 → 7: removes the `pip-install` input,
which we never used). For each one the **runtime at the new SHA** was checked — all eight
run on `node24`. That is the point a SHA pin alone does not cover: it freezes the action,
not the Node version it runs on; an outdated runtime goes unnoticed until GitHub
switches it off.

Five of the updates arrived as individual proposals, three had not been reported by anyone yet. Combined,
because `main` is required to be "up to date": every single merge would have made the other four
stale and triggered six CI runs.

### Added — the public API is measured, not asserted

Both of the last two releases broke the API, and both times it was only noticed while writing the
CHANGELOG. `tests/test_api_surface.py` now pins down the surface (manager methods,
config fields, presets, exports — 231 names) and reports every deviation. It forbids nothing, it
forces a deliberate decision: `python tests/test_api_surface.py --update`, then commit.

The distinction matters here: a **break** (removed, renamed, incompatible signature) is
something different from an **extension** (parameter with a default value appended — existing calls keep
working). A guard that cries wolf over harmless changes gets clicked away, and then the
real one is missed. Counter-check with the two real cases: `require_role` (keyword-only) is reported
as a break, `magic_url` (new parameter with a default value) as an extension.

### Added — `scripts/_release.py`: the manual steps before a release

The version appears in six places and in the CHANGELOG. Maintaining that by hand worked,
because a test complains when you forget one — but "works because a test complains" is
a loop of error and correction, not a procedure. `python3 scripts/_release.py 0.17.0` sets
everything and closes the CHANGELOG section; `--pruefen` only checks.

Deliberately **not** included: tagging and pushing. A human presses the button — the same separation as
with rollout. Both feed into [M-5](backlog/M-5-api-stable-1-0.md).

## [0.16.0] — 2026-09-19

> ⚠️ **Breaking change.** `/auth/magic/…` confirmation and invitation links that have already been sent
> become invalid — anyone with such emails in circulation has to resend them after the update.

The release from real-world use. Anyone who hangs TinySesam in front of third-party apps as **forward auth** should
install it: there was a silent redirect loop there, roles could not be checked at the proxy at all,
and which headers go out was not configurable. Anyone who embeds it **in** their app
gets dedicated endpoints for email confirmation, invitation and password reset (until
now they all hung on the magic link), `require_role()` with multiple roles, and a maintenance command for
the case where the admin password is gone.

On top of that, two things you cannot see but that count: the three sign-in ceremonies
(passkey, OIDC, SAML) ran **against real counterparties** for the first time — and found
a bug right away. And every artifact of this release carries a signed provenance attestation
plus an SBOM.

### Changed — the E2E stage is built by playbook, no longer by hand

`tests/e2e_stage.py` needs an instance with a real domain, a real certificate and an
identity provider next to it. Until now that existed only because someone had set it up — what exactly
was running was known only to whoever was there. Now a run builds it from a fresh throwaway container,
and the second run changes nothing. The playbook lives in the deploy repo: addresses and
credentials do not belong in a public repo; only the call leads from here. Closes
[T-6](backlog/T-6-stage-via-playbook.md).

### Added — provenance and contents of the artifacts are now attested

A digest proves that an artifact has not changed since it was built — **not who
built it**. Anyone who gains access to the registry can push their own image under the same tag;
anyone who only pulls the tag notices nothing.

Every release therefore now carries a provenance attestation signed via **Sigstore** and an
**SBOM** — for the gateway image as well as for the wheel and sdist. Signing uses the OIDC identity
of the release workflow: no key that has to be handed out, and none that can be lost.
The image attestation is additionally stored in the registry and can therefore be verified even without this repo.

```bash
gh attestation verify oci://ghcr.io/ollornog/tinysesam:vX.Y.Z --owner Ollornog
```

The SBOM is generated from the **pushed** image, not from the build directory — otherwise it would describe
something other than what was delivered. Closes
[T-5](backlog/T-5-verify-image-signature.md).

### Fixed — a rejected SAML assertion could not be diagnosed

`SAMLClient.process()` threw away `get_errors()` and `get_last_error_reason()` and returned only `None`;
the ACS then showed the **magic-link** error page ("this link is invalid,
expired or already used"). Anyone debugging a SAML sign-in therefore saw a message about
a link that never existed, and nothing appeared in the log.

The reason now goes to the `tinysesam.security` logger — and only there: whoever sends the response
should not learn why it failed. The ACS answers with 400 and a message
that talks about the identity provider.

Found on the first run against a **real** IdP: Keycloak's entity ID is `…/realms/<realm>`,
not the SSO URL. Without `saml_idp_entity_id` the check therefore rejects every assertion — previously
silently. The field already existed; the config and both READMEs now state when it has to be
set.

### Added — `tests/e2e_stage.py`: the ceremony against a real instance

Passkey, SAML and OIDC had so far only been tested for **structure**: what was checked was that the right
fields are set and the right switches are flipped — never the ceremony itself against a
real provider on a real HTTPS domain.

The new run does exactly that, in a real browser via the DevTools protocol: register a passkey
and then sign in passwordless (virtual authenticator, but real `rp_id`), SAML against
a real IdP, OIDC against a real provider. It drives the **built-in** UI,
not rebuilt JS — otherwise the test would be checking its own code.

Deliberately **not** a CI test and deliberately not named `test_*.py` (otherwise `run_all.py` picks it
up): CI has no domain, no certificate and no IdP; a test that reproduces those checks
the dummy. Intended as a smoke test after deploy. Addresses and credentials come from the
environment, never from the repo; every part without configuration is **skipped** and reported as such,
never silently counted as passed.

Two things the run learned while it was being built: it waits for **states** instead of for the
clock (fixed wait times made it moody), and it **cleans up after itself** — otherwise the
account accumulates another passkey on every pass. It reports a rate limit or lockout as
such, instead of saying "sign-in failed" and sending the search in the wrong direction. All three paths run through against real counterparties, and the run turns red when
it is broken (wrong password at the IdP, unknown credential: exit 1). Closes
[T-1](backlog/T-1-e2e-against-real-idp.md).

### Changed — shared test base on repokit 0.9.0

`repokit sync`. Two fixes, both reported from a fresh bootstrap: the hygiene test fired
on `runs-on: ubuntu-latest  # niemals self-hosted` — that is, on a line that
follows the rule and gives the reason for it (it now reads the code without the comment behind it, and only
that). And `_backlog.py index` wrote "— — done" for a milestone without tasks, where
checkbox and text contradicted each other.

### Changed — email confirmation, invitation and password reset have their own endpoints

> ⚠️ **Breaking change.** `/auth/magic/…` confirmation and invitation links that have already been sent
> become invalid.

All four token purposes ran through `/auth/magic/{token}`, and this route existed only with
`magiclink_enabled=True`. Anyone who switched off the sign-in link by email — an obvious step as soon as you use
passwords or SSO — thereby lost **email confirmation and invitation as well**, two things
that have nothing to do with it. During the rework a third case turned up: the reset route required
`password_reset_enabled AND magiclink_enabled`, although it had long had its own endpoint.

| Purpose | before | now |
|---|---|---|
| Sign-in link | `/auth/magic/{token}` | unchanged |
| Confirm address | `/auth/magic/{token}` | `/auth/verify/{token}` (tied to `signup_verify_email`) |
| Invitation | `/auth/magic/{token}` | `/auth/invite/{token}` (tied to `allow_signup`) |
| Password reset | `/auth/magic/{token}` → detour | `/auth/reset?token=…` directly (tied to `password_reset_enabled`) |

**Breaking:** Confirmation and invitation links already sent to `/auth/magic/…` are
invalid. Anyone with such emails in circulation resends them after the update. `/auth/magic/{token}`
now accepts only `login` tokens and rejects others **without consuming them**.

Anyone who builds the links themselves: `auth.magic_url(raw, base_url, purpose)` picks the path per purpose
(`TinySesam.TOKEN_PATHS`). Closes
[T-4](backlog/T-4-verification-without-magic-endpoint.md).

### Fixed — browser test: the test server port was a race

`tests/test_browser.py` found the port for the uvicorn test server by binding a socket,
closing it again and passing on the number. In between, another process could take it —
on a runner with parallel jobs not a thought experiment, and the test then turns red rarely and
inexplicably. The socket now stays bound and is passed to `uvicorn.Server.run(sockets=[...])`;
the window no longer exists. Chrome had already solved the same problem on its side for a while
(`--remote-debugging-port=0` + `DevToolsActivePort`). Closes
[T-2](backlog/T-2-do-not-search-free-port-yourself.md).

### Added — `forward_headers`: which headers the forward-auth response sets

The set was fixed: `Remote-User/-Name/-Email/-Groups`, the Authelia convention. Not every
downstream app understands these names (Grafana wants `X-WEBAUTH-USER`, applications shaped by oauth2-proxy
want `X-Auth-Request-*`), and not every operator wants to hand out all four — the
email address, for example. Both were previously possible only by bending it in the proxy.

`forward_headers` maps **field → header name** (`user` · `name` · `email` · `groups`), one field
may point to several names. The mapping is the **complete** list, not an addition:
`{"user": "X-WEBAUTH-USER"}` sends exactly this one header. Leaving something out is therefore the way
not to hand it out. Empty = unchanged, the previous set.

It is validated at startup: a typo in the field name would otherwise silently drop the header, and a
header name with a line break would be header injection. Closes
[T-3](backlog/T-3-forward-auth-header-fine-tuning.md).

## [0.15.0] — 2026-09-19

Forward auth from real-world use — four findings from a third-party deployment that hung TinySesam in front of
a grown site, plus the follow-up in the app. Anyone who embeds TinySesam **in** their app
gets `require_role()` with multiple roles (see the breaking point below) and, with
`security_log`, a fail2ban jail that works without manual effort. Anyone who hangs it in front of third-party apps as **forward auth**
should install this release: there was a silent redirect loop there.

In addition, as begun in the previous cycle, the work on the safety net (backlog in the repo,
nonce-based CSP) — these are invisible to anyone embedding it.

### Fixed — forward auth sent users into a silent endless loop

Without `cookie_domain` the session cookie is **host-only**. The login URL was nevertheless always built on
`base_url`: TinySesam set the cookie on host A and sent the browser to host B, where
it is not sent along — the proxy asked again, it went back to the login. No error message,
no log line, just a loop. Reported from a third-party deployment.

Without `cookie_domain` the login URL is now built **on the requested host**, provided it is listed in
`trusted_redirect_hosts` — the same whitelist prevents a forged
`X-Forwarded-Host` from redirecting anyone. `base_url` remains untouched: OIDC/SAML callbacks still need
the one fixed address. At startup TinySesam also says that multiple hosts without
`cookie_domain` yield **no** shared SSO — that is provable in advance, the hosts are in the
own configuration.

In addition: the host of the own `base_url` now always counts as an allowed `?next=` target and no longer has to
be repeated in `trusted_redirect_hosts`. If you forgot that in single-host operation, the
absolute `next=` was silently discarded and you landed on `login_redirect` after login.

### Changed — `require_role()` accepts multiple roles, one of them suffices

Follow-up to the role check in forward auth: there, since the previous entry, you could say
`?roles=redaktion,lektorat`, but not in the app — `require_role()` took exactly one role,
for an OR you had to write your own dependency. The same question ("who gets through?")
thus meant something different depending on the operating mode, at the expense of the basic model
([ADR-3](backlog/ADR-3-in-app-instead-of-proxy.md)).

Now: `require_role("redaktion", "lektorat")` or `require_role(list_from_the_config)`, likewise
`require(role=[...])`. Anyone who requires **all** roles stacks two guards — `Depends` dependencies
all run anyway. The 403 message now names all the roles checked.

The call with one role remains unchanged. **The only breaking point:** `mfa` and `admin_implies`
have become keyword-only. A positional `require_role("editor", True)` used to mean
`mfa=True` and would now be a second role named `True` — this breaks loudly with an explanation
instead of silently checking something else.

### Added — roles in forward auth (`?roles=` / `X-TinySesam-Roles`)

`/auth/forward` was binary: signed in or not. Roles only travelled along as a `Remote-Groups` header,
which a reverse proxy cannot do anything with — `require_role` effectively existed only in in-app mode.

Now the proxy says what it requires: `GET /auth/forward?roles=redaktion,admin` or the header
`X-TinySesam-Roles`. One of the named roles suffices, `admin_implies_roles` applies as usual.
If it is missing, TinySesam answers **403** — not 401, which would send the signed-in user to the login and from
there back with the same missing role. The rejection appears as `forward_role_denied` in the
audit log; a 403 in the proxy log does not say who failed at what. Without the specification everything stays
as before. Multiple specifications are ANDed, so that a parameter appended by someone
can only tighten the check. Rationale and the rejected alternative (rule table in the Authelia style):
[ADR-5](backlog/ADR-5-roles-in-forward-auth.md).

### Added — `security_log`: the fail2ban jail works without manual effort

`deploy/fail2ban/tinysesam-jail.conf` pointed to `/var/log/tinysesam/security.log`, but nothing
wrote there — the wiring was a commented-out Python snippet in the jail file.
Anyone who adopted it got a jail that silently watched a file that never came into existence.
`TinySesamConfig(security_log="…")` now attaches the handler itself (idempotent, with timestamp
in the format fail2ban dates). A path that is not writable warns at startup — a log file is
no reason to shut down the sign-in.

### Added — `tinysesam passwd`: the way back without a mail server

With `local_accounts()`, "forgot password" and magic link are off (there is no mailer), and the
first-admin paths only apply as long as no admin exists. Anyone who lost their admin password had
no documented way back. New: `python -m tinysesam passwd --db auth.db admin` — offline on
the database file, ends the account's open sessions and writes an audit entry.
This does not contradict "no self-update"; the line there is *loading code*, not *maintaining
offline* ([ADR-2](backlog/ADR-2-no-self-update.md)).

### Added — `deploy/forward-auth/nginx-path.conf`

A second nginx example for the other common layout: one host, only individual paths
protected, static files and PHP behind it. It exposes three traps, all of which were
reproduced: `location ^~` switches off the regex locations (`.env` ends up being served from the protected
folder), `proxy_set_header Remote-User` does not reach PHP-FPM (it needs
`fastcgi_param HTTP_REMOTE_USER`), and the `Remote-*` headers must be cleared in the open
locations, otherwise a client simply sends them along itself.

### Added — backlog in the repo (`backlog/`)

Milestones, tasks and **architecture decisions (ADR)** now live as Markdown with
frontmatter under `backlog/` — one file per item, checked by the test suite
(`python3 scripts/_backlog.py list|check|index`).

GitHub Issues remain the inbox; whatever is accepted gets an entry here. The
advantage: a task closes **in the PR that completes it** — visible in the diff. And the
hygiene test reads the backlog too, which makes the difference for a public repo.

Four decisions already made have been added as ADRs: PyPI deferred until 1.0,
no self-update, protection in the app instead of at the proxy, no self-hosted runners.
Rejected decisions are not deleted, but get `status: verworfen` **and**
`superseded_by` — a guard enforces the reference.

`TODO.md` keeps the history of the completed versions and points to the backlog.

### Added — nonce-based Content Security Policy for the built-in pages

The built-in pages (login, account, TOTP setup, error) now deliver a **strict,
nonce-based CSP** — without `unsafe-inline`. A nonce is generated per response; it is centrally placed into
every `<script>`/`<style>` and into the `Content-Security-Policy` header. This became possible because the
pages were rebuilt **inline-free**: no more `onclick`/`onsubmit` (one delegated click listener
instead of inline handlers, `data-act` attributes), no `style=` attributes (moved out into classes). A
CSP nonce covers exactly `<script>`/`<style>` blocks — inline handlers and `style=` **not**, which is why
they had to go.

The switch is **`config.csp`**: `"strict"` (default), `"off"` (no header — e.g. when a proxy
or the app sets the CSP centrally) or a **custom policy** (a contained `{nonce}` is replaced per
response). A template override that returns a `Response` is left untouched — it sets its own
CSP; `ctx["nonce"]` is available to it.

Why this matters: anyone embedding TinySesam can now put their app under a strict CSP without
the login/account page breaking — it brings its own, matching CSP. Proven in the browser
(`test_browser.py`): under the strict CSP **no** `securitypolicyviolation` fires; with a deliberately
wrong nonce Chrome blocks every script/style (negative test). Functional test: `test_csp.py`.

### Changed — contradictory HTTPS configuration is rejected at build time

Two holes, both silent:

`https_mode` was **not validated at all**. Only `== "force"` is evaluated — anything else means
"no redirect". A typo (`"forse"`) therefore switched off the HTTPS enforcement without a word, without an error,
without a hint. Now only `off`/`warn`/`force` are allowed, as already with `login_identifier`.

`https_mode="force"` together with `cookie_secure=False` contradicts itself: the app redirects every
request to HTTPS and still hands out the session cookie without the `Secure` flag — a single HTTP request
is enough for it to travel in plaintext. This combination is rejected.
`cookie_secure=False` remains correct and allowed for local setups without a certificate.

Only **what the app says about its own behavior** is checked, not what it
claims about the outside world. A first version also fired on `base_url="https://…"` + `cookie_secure=False`. That
sounded like the same error, but was not: `base_url` is the public address from which SAML
and OIDC build their callbacks — it says nothing about the transport between browser and app. Four
of our own suites need exactly this combination (public HTTPS URL, `TestClient` on `http://`),
and a guard that fires wrongly four times in its own house will do so all the more for users. The
rule is therefore out again.

### Added — the cookie flags are now under supervision

The flags were right in the code, but no test pinned them down: `grep -rln "httponly" tests/`
came back empty. A refactor that drops `httponly=True` from the session cookie would have gone green through
the suite — an auth library that hands its session to any XSS without anything
turning red anywhere. `tests/test_cookies.py` nails that down: HttpOnly, Secure, SameSite,
Path, Max-Age, for each cookie individually, on the raw `Set-Cookie` header rather than on the client's
cookie jar (which swallows attributes and does not even store Secure cookies over `http://`).

The expectation is **per cookie**, not one rule for all. `tinysesam_csrf` must specifically
**not** be HttpOnly — double submit needs JS read access. A blanket "all cookies
HttpOnly" would have complained about precisely the right cookie, and anyone who then weakens the test
loses it for the cookies that matter. A cookie that is set and missing from the
expectation list counts as a violation: whoever introduces one has to explain its flags.

In the process it turned out that there are **three** CSRF setters. `issue_csrf()` — the public API for
third-party templates — is now checked too; if it were not, the third-party
integration would be the weakest point. The third setter sits in the admin panel and belongs to
`test_adminmount.py`; that is stated as a gap in the header of the suite, not silently passed over.

Parser and check rule come from the shared kit (`_kit/headers.py`, from repokit 0.7.0) — they
are not TinySesam-specific, and every app with cookies needs them. Here only the question remains of which
cookies exist and what each one must carry.

### Changed — the docs speak both languages throughout

The language switcher was patchwork. The README carried it centered in the header (current language bold,
the other as a link); `CONTRIBUTING` referred to the counterpart in italics, left-aligned; the
`CODE_OF_CONDUCT` existed in both languages but did not link them to each other at all.
Now `CODE_OF_CONDUCT` and `CONTRIBUTING` carry the same header as the README — centered
heading, centered switcher.

`SECURITY` existed only in German. The German version is now called `SECURITY.de.md`, next to it
stands `SECURITY.md` in English; both are connected via the same header. The in-app footer
links the file matching the display language, `tests/test_repo.py` enforces the pair. `CHANGELOG`
and `TODO` deliberately remained single-language German at the time (since T-29 they are English as well).

For polish: the README badges (tests, license, Python) are now right-aligned, and the
docs subpages carry the wizard icon right-aligned at the foot — the same image as the README
(250 px), small (60 px) on the subpages.

### Changed — image credit links directly to the author page

The Flaticon link in the README footer pointed to the search page. It now leads directly to the
author page (max.icons) and opens in a new tab; the format is aligned with the other
repos: `Icon: … PNG Image by … - flaticon.com`.

The translations now live under `i18n/` (`i18n/README.de.md`, `i18n/CODE_OF_CONDUCT.de.md`,
`i18n/CONTRIBUTING.de.md`, `i18n/SECURITY.de.md`), only the English versions remain in the root.
Reason: GitHub's health-file detector looks for `CODE_OF_CONDUCT`/`SECURITY`/… in root, `.github/` and
`docs/` and, with several hits, picks the alphabetically first — that is, `CODE_OF_CONDUCT.de.md` before
`.md`. The community profile thus showed the German version as "Other" instead of the English one as
Contributor Covenant. From `i18n/`, the detector sees only the English root files.
The in-app footer and `tests/test_repo.py` follow the new location; the language switcher remains.

The subpages now carry a standard Markdown heading instead of a centered HTML header.
For the *Contributor Covenant* something else matters more, though: GitHub's template matching tolerates **no**
foreign content in the file — not even at the end. The English `CODE_OF_CONDUCT.md` therefore stays
**pure** (only heading and template text), so that GitHub recognizes it as Contributor Covenant and
not as "Other". The remaining subpages (German CoC version, `CONTRIBUTING`, `SECURITY`, each
bilingual) carry the language switcher directly under the heading and the logo right-aligned at the
foot of the page — the same pattern in all our own repos.

The contact addresses (code of conduct, contributing, imprint) now uniformly go through
`tinysesam-github@ollornog.de` instead of `admin@`/`tinysesam@` — one repo-specific address per project.

### Changed — the test base is shared, no longer copied

The general hygiene checks, the blocklists and the residue check were in every
project as their own copy — and drifted apart. This suite knew seven forbidden names,
the sister project thirteen; the patterns for private networks had the exception for CIDR masks
in the docs in only one of the two. Same intent, different effect.

Now they live under `tests/_kit/` as a **checked-in, shared base**: the rules as pure
data (`hygiene_policy.json`), the checks as stdlib-only functions (`hygiene.py`). They are
generated, not written by hand.

Important for everyone who clones the project: **nothing is added that would have to be loaded.**
No pip package, no submodule, no network at test time. `tests/_kit/` is in every `git clone`,
every ZIP and every release tarball. If the guard that enforces "no private infrastructure"
itself came from the network, it would be the leak it is meant to prevent.

The check functions return lists of violations instead of raising. That is why this suite
keeps its `assert` style, while the sister project reports by collecting — the same code, two
idioms.

### Fixed — CI ignored `.ci-allow-dirty`

The residue check existed in five copies. The `pre-push` hook and `ci-local` read `.ci-allow-dirty`;
the two CI versions checked raw `git status --porcelain` and did not know the file. The
binding gate thus contradicted the local safety net — on the stricter side, which made the error
look harmless for a long time. Hook and CI now run the same file, `scripts/_residue_check.sh`.

### Fixed — the own name was on the blocklist

The unified name blocklist contained the GitHub owner. That is explicitly allowed, though:
repo URL, copyright line, imprint address and Pages address must be allowed to name it. In the
sister project this never showed up, because its identity masking happened to hit the URL lines;
here, with imprint and Pages URL, it fired immediately. The entry is removed. The actual
danger remains caught: a service subdomain still hits the subdomain pattern, the bare
domain does not.

### Added — community files

- **`CODE_OF_CONDUCT.md`** (+ German version): the Contributor Covenant 2.1, contact
  `admin@ollornog.de`. It applies to the people who open issues and PRs — not to the code.
- **`CONTRIBUTING.md`** (+ German version): ground rules (tests belong to the change,
  repeatable suite, security changes are not cosmetic, no private infrastructure,
  optional stays optional) and the feature-branch workflow.

Both appear on GitHub's *community profile checklist*; they had been missing.

### Added — documented standards are now enforced by machine

Four rules from a standards survey (with primary sources) are now checked by the hygiene suite itself:

- **Actions pinned by full commit SHA**, not by tag. GitHub calls the SHA "the only way to
  use an action as an immutable release" — a tag can be moved. The version appears as a
  comment behind it, and `.github/dependabot.yml` keeps it current so that the pin does not silently go stale.
- **`permissions:` at the top level of every workflow.** There is no safe default.
- **CHANGELOG categories from Keep a Changelog** (one language per repo).
- **`README.de.md` follows the heading structure of `README.md`** — GitHub picks the README by
  location, not by language, so a translation goes stale unnoticed.

Also enabled: private vulnerability reporting and Dependabot security updates.

### Fixed — the `pre-push` hook recommended the wrong command

When Docker was not reachable, the hook named `docker info` as the check and `git push --no-verify`
as the way out. But `docker info` answers three different causes the same way: the group `docker`
really is missing; the shell is older than the `usermod`, so the membership was long granted and
is only unknown to this process; or the daemon is not running. Anyone who concludes "the group
is missing" from the second case grants a root-equivalent right a second time, although `sg docker -c '…'`
helps immediately — and advice that leads to switching off the check is no safety net.

The hook now queries the group database (`id -nG "$benutzer"`) and the process credentials
(`id -nG`) separately and names, for each case, the command that fixes it. As a *functional test*
`docker info` remains right: there the only question is "can a container be started, yes or no".

### Added — generated artifacts must not be in the repo

`pip install -e .` rewrites `<paket>.egg-info/` on every run. If the directory is versioned,
every test run leaves a changed file behind, and the suite is no longer repeatable. The
error stays invisible for a long time: `PKG-INFO` changes only when metadata changes — version,
description, dependencies. Until then the tree is clean *by chance*. In a sister project
it survived six green runs this way and tipped over only at the version jump; no test suite found it.

`tests/test_repo.py` now forbids `*.egg-info`, `*.dist-info`, `build/`, `dist/`, `__pycache__`
and `*.pyc` under `git ls-files`. The `.gitignore` alone is not enough: it protects only what has not yet been
checked in.

## [0.14.0] — 2026-07-10

The project website, the demo frontend — and the last page that had not yet been translated.
No change to guards, sessions or sign-in paths; anyone who only embeds the library notices
from this release only the new `admin.*` keys in `messages.py`.

### Added — the admin panel speaks both languages
- **`/auth/admin` follows `cfg.lang`**, like the login, account and error pages. Previously
  `tinysesam/admin.py` had its German hard-coded in the template: `<html lang=de>`, the tabs
  "Benutzer / Sitzungen / Härtung / Audit", every field label, every confirmation prompt. A TinySesam
  configured for English showed its administrators a German panel.
- The panel builds its UI in the browser, so the texts travel along as JSON
  (`const L`) instead of being substituted into the template text. They come from the same
  table as all other pages (`messages.py`, prefix `admin.`) and can therefore be overridden
  like all the others — `auth.add_messages("fr", {"admin.tab.users": …})`.
  `new language` now means: one table, not a fork of the panel.
- **`admin.locale`** (`en-GB` / `de-DE`) controls `toLocaleString()` — otherwise English
  dates would appear in the German panel.
- Two safeguards: `json.dumps(..., ensure_ascii=False)`, so that "Härtung" also appears as
  "Härtung" in the UTF-8 page, and `<` is masked as `<` — a custom
  translation containing `</script>` would otherwise have ended the script block.
- `tests/test_i18n.py` now checks that **both tables carry the same keys** (170).
  A missing entry would silently fall back to English: the page looks translated, individual
  words are not. That is exactly how the panel went unnoticed as German. The browser test
  drives `?lang=` through the preview iframes down into the tab.

### Added — the demo page is now also available built
- **`demo.html` on the website.** GitHub Pages only serves files, no server process —
  the live demo could never run there, and a link to it was therefore missing. Now
  **`web/demo.py`** renders the three previews (login, account, admin panel) **at build time from the
  library itself** to `demo/*.html`; `demo.html` embeds them as before as locked
  iframes. They are the same pages as live, just already rendered.
  - It is built against an **in-memory database** (`db_path=":memory:"`): no temporary
    file, nothing to clean up, no account created. What the admin panel shows is the
    hard-coded sample data from `MOCK` — which it fetches via `fetch` from JSON
    files placed next to it, exactly as live from the dummy route.
  - Each panel is generated **once per language** (`login.de.html`, `admin.en.html`, …); the
    page shows the matching frame via `l-en`/`l-de` — the same language system as
    everywhere, no language file names in the URL.
  - **`web/demo.py` is the single source** for config, sample data, panel texts and
    frame CSS. `examples/showcase.py` uses it too, instead of duplicating it.
    Previously the same sentences and the same config were in two places — and drifted
    apart: the dummy API reported a hard-coded version `0.12.0`.
  - For this, `pages.yml` installs the library (`pip install .`) and rebuilds the site even
    when `tinysesam/**` changes — the panels are, after all, its image.

### Changed
- **The copy button sits in its own row in the code block**, top right, instead of
  floating above the code. Border and background now sit on `.cw` rather than on `.code`;
  `overflow-x` stays with the code, so that a long line does not scroll the button away with it.
- **The extras list has a uniform font size.** `code` shrinks globally to `.86em`,
  the description next to it does not — side by side that looked uneven. Both are now set to
  the smaller size, like the sentences above and below.
- **The live demo also starts in English.** `lang_of()` fell back to `"de"`, the website
  had long since stopped doing so.

### Fixed
- **The website was offline (404).** The build job was not to blame, but the target: the
  repo's Pages source was set to *"Deploy from a branch"* (`main`, path `/docs`). But `docs/`
  contains only `theme.css` and `wizard.png` — the pages are generated from `web/site.py` and
  uploaded as an artifact by `pages.yml`. Pages therefore served a folder without
  `index.html`. The same automatic build additionally occupied the deployment, which made
  `actions/deploy-pages` fail with *"in progress deployment"*. The workflow says so in its
  header comment: source must be **GitHub Actions**. No code fix, a setting:
  `gh api -X PUT repos/<owner>/<repo>/pages -f build_type=workflow`.

### Changed
- **English is the website default.** `LANG_JS` used to evaluate `navigator.language`,
  so a German browser got the German version unasked. Now `?lang=` takes precedence over
  cookie over `LANGS[0]` (= `en`); the active choice is kept in `ts_lang`. `tests/test_site.py`
  freezes this — the test explicitly forbids `navigator.language`.
- **The extras appear as a list**, no longer as running text with middle dots: `[argon2]`,
  `[oidc]`, `[saml]`, `[ldap]`, `[passkey]`, `[qr]`, `[redis]`, each on one line with its
  effect. They are now **data** (`extras` as a list of pairs, `extras_intro`/`extras_outro`), the
  layout exists once in the renderer. The grid sits on the `<ul>`, the `<li>` are
  `display:contents` — if it sat on the `li`, every row would be its own grid and the
  descriptions would not line up.

## [0.13.1] — 2026-07-10

### Fixed
- **The image was never built.** `${{ github.repository_owner }}` yields the spelling of the
  GitHub account; container registries require lowercase names, and `buildx` aborted with
  *"invalid tag …: repository name must be lowercase"*. The `release` job was green, only the
  image was missing — visible only in the job log. The owner is now lowercased beforehand,
  and a hygiene test forbids `repository_owner` in the `tags:` line.

## [0.13.0] — 2026-07-10

### Added — gateway as a container image
- **`Dockerfile`** for the OIDC forward-auth gateway. Multi-stage: the build stage installs
  `.[oidc]` **from the build context** (not from the network) into a venv, the runtime stage copies
  only this venv. Final image **without `pip` and without `git`**, runs as **non-root** (uid 1000),
  `HEALTHCHECK` on `/healthz`, data under `/data`.
  Only the `[oidc]` extra: `[all]` would pull in `python3-saml` and thus `libxmlsec1`, which would have to be
  compiled for arm64 under emulation — for an extra the gateway does not use.
- **`release.yml` builds and pushes the image** to `ghcr.io/ollornog/tinysesam:<tag>`, for
  `linux/amd64` and `linux/arm64`, and prints the **digest**. Deliberately **no `latest`**: a
  moving tag turns every restart into a gamble.
- **`GET /healthz`** in the gateway — without sign-in, reports status and running version. With
  `https_mode=force` it is exempt from the HTTPS redirect: the health check talks to the
  process from inside over HTTP, and a check that gets a redirect back checks nothing.

### Changed
- **`deploy/forward-auth/docker-compose.yml` uses the image** instead of installing at runtime.
  No more `pip install` at container start, no `command:`. Update via `docker compose pull`.
- The browser test lets Chrome choose its debug port itself and reads it from
  `DevToolsActivePort`. A port reserved in advance was a race: between closing the
  probe socket and starting Chrome, another process could take it —
  on a runner with parallel jobs not a thought experiment.

## [0.12.0] — 2026-07-10

### Removed — self-update (break of the public API)
- **`tinysesam/updater.py` is gone**, along with `self_update()`, `update_available()`, `latest_version()`
  and `pip_url()`. Likewise the manager methods `update_settings/set_update_setting/update_status/
  run_update/auto_update`, the panel routes `/api/update*`, the "Update" tab and the
  store settings `update_mode`/`update_pin`.
  **Reason:** the target version could be set freely via the admin panel. Anyone who takes over
  an admin session could switch back to an old version with a known vulnerability and thereby make the instance
  permanently vulnerable — in the very component that protects everything else. In a container
  a self-update is pointless anyway: the next restart discards it. No
  established auth project has such a button.
  **Replacement:** whoever installs determines the version — pinned Git tag or wheel from the release.
  `python -m tinysesam version` and the panel under "Härtung" show the running version.
  A hygiene test keeps the button out.
- **CLI slimmed down:** `python -m tinysesam version` stays, `check` and `update` are gone.

### Added — delivery
- **`.github/workflows/release.yml`** — a tag `vX.Y.Z` builds wheel + sdist, first checks that the
  tag matches the version in `pyproject.toml`, runs the suite and attaches the files together with
  `SHA256SUMS` to the GitHub release.
- **README: "Installation and updates"** (both languages) — the two operating modes, the pin for each
  mode and how to learn about a new version.
- **`deploy/forward-auth/docker-compose.yml` pins the version.** Previously a
  `pip install …@main` ran there at container start: every restart pulled the current main branch, two
  containers from the same file could run different versions, nothing started without network,
  and there was no rollback.

### Changed — hygiene
- **No more private infrastructure in the repo.** The dividing line is identity versus infrastructure:
  author, imprint, license and repo URL are allowed (and partly legally required) — service subdomains,
  internal hostnames, private IPs, container numbers, home directories, customer names and
  API token identifiers are not. `admin@example.de` is harmless, `paperless.example.de` reveals where a
  Paperless runs.
  The patterns are **generic**, the remaining proper names appear in the test only as a **SHA256 prefix**:
  a literal blocklist in a public repo would publish exactly what it is
  meant to protect. Eleven decoy lines prove that the guard works.
- Sample data of the showcase now use **RFC 5737 addresses** (`203.0.113.7`) instead of an
  invented address from a real private range. Such an address makes the own hygiene test
  fire and tempts you to weaken it.
- The showcase's dummy API still served `/api/update`, although the route no longer exists.
- **README:** the live demo is explicitly a **bundled sample frontend**, not
  part of the library and not a requirement.
- **`.githooks/pre-push` also works without `ci-local`.** The hook required a container wrapper
  that only the author's machine knows, and aborted for everyone else on feature branches.
  Now: native run as the default; only those who have set up `ci-local` must also have Docker running.
  The path to a private directory is gone.
- **`scripts/ci-status.sh` and `scripts/ci_status.py` removed** — a stopgap for machines without `gh`.
  With `gh` installed, `gh run watch --exit-status` does the same, knows the repo from the
  remote and, unlike the anonymous API route, also delivers the logs.
- The hygiene test additionally guards: no `self-hosted` runner in the workflows (in a
  public repo a fork PR would otherwise run on foreign hardware) and no `pip` call at runtime.

### Added — safeguards
- **`tests/test_browser.py`** — headless Chrome via the DevTools protocol against the running showcase:
  console errors, failing requests, body on every page, equal widths, icon sizes,
  `?lang=` switching, dark mode down into the preview iframes, empty form without a JSON wall and the
  login with simulated password autofill. Skipped without Chrome/`websockets`.
- **`tests/test_repo.py`** — versions consistent, required files present, no generated HTML, no
  secrets, no `print()` in the library, color values only in `theme.py`, every suite in the collective run.
- CI: new job **`browser`**, which additionally builds the website.
- **`scripts/check.sh`** — one gate before every push (suites + browser + hygiene + website build),
  run by the **`.githooks/pre-push`** hook (`git config core.hooksPath .githooks`).
  After the push the CI result is actively fetched (`gh run watch --exit-status`) — a push
  without feedback counts as not verified.
- `tests/run_all.py --no-browser` for intermediate runs; `tests/test_repo.py` now also guards that
  gate, hook and CI jobs exist and that both READMEs explain the tests.

### Changed — CI and local checking
- **`pre-push`: shellcheck directive repaired.** `# shellcheck disable=SC2053  -- Grund` is not a
  valid directive — the parser breaks on it (`SC1072/SC1073`) and **no longer checks the rest of the
  file**. The hook therefore counted as checked but was not. The reason is now on its own
  line above; shellcheck now reports the hook clean (0 findings).
- **`pre-push` also checks natively for residue.** The residue check is otherwise done only by `ci-local`,
  not by `check.sh` — so anyone pushing without a container did not get the repeatability check.
  The hook now compares `git status --porcelain` before and after the run and aborts if the
  suite left something behind. An already dirty working tree does not count as residue;
  exceptions go into `.ci-allow-dirty`, as with `ci-local`.
- **Browser test was flaky** — on cold CI runners Chrome sometimes started slower than the 10 s
  the test waited, and its output went to `DEVNULL`: the message was always
  "Chrome antwortet nicht", without a reason. Now 30 s (overridable via `CHROME_START_TIMEOUT`),
  Chrome's output is captured and printed on failure, and an already dead
  Chrome aborts **immediately** instead of waiting for the cap. The log file is cleaned up too.
- **Tests are repeatable** — `tests/run_all.py` gives every suite its **own throwaway directory**
  (`TMPDIR`, `HOME`, `XDG_*` point there, deleted afterwards). No state from one run can affect the
  next, no suite can disturb another.
- **New CI job `repeat`**: runs `scripts/check.sh` twice in a row and then checks
  that the tree is unchanged. A test that turns red on the second run is broken — not the code.
  Deliberately not in the `pre-push` hook, as it doubled the wait on every push.
  Local equivalent: `ci-local --full`.
- **Version matrix on `3.10 / 3.12 / 3.14`** (min + prod + max) instead of `3.10`–`3.13`. The old matrix
  left **3.14 untested**, although it has been the current stable version since October 2025. What is tested
  now are the edges that `requires-python` promises, plus the version that runs in production.
- **Prerelease separated:** new workflow `.github/workflows/nightly.yml` runs Python 3.15
  (`allow-prereleases`) nightly with `continue-on-error` — an RC bug no longer blocks a push.
- **Feature branches no longer trigger CI** (`on.push.branches: [main]` instead of `["**"]`).
  Full CI runs on the pull request and on `main`; in between the local container run checks.
  Escape hatch for WIP on `main`: `[skip ci]` in the commit message.
- **`.githooks/pre-push` uses the container if there is one.** If a `ci-local` is in the `PATH`,
  the suite runs there — the same toolchain as CI. Anyone who has set it up but whose Docker
  does not respond gets an **abort** on feature branches (no GitHub CI runs there, a
  silent fallback would be a hole in the net); on `main` the native run suffices, because CI follows.
  Without `ci-local` the suite simply runs natively — otherwise nobody but the author could push.

### Changed
- **Code blocks follow the theme** — previously they were dark in both themes, because `--code-bg` was
  a dark tone in the light set too. Now a light sheet on light paper, dark in the dark theme;
  the syntax colors are their own tokens (`--code-com/-key/-str`) in `docs/theme.css` and are
  contrast-checked for both backgrounds.
- **Copy button on every code block** (`web/ui.py: codeblock()`). What is copied is `innerText`, i.e. the
  plain command without markup. Where `navigator.clipboard` is missing — the showcase runs on the LAN over
  `http://`, hence without a secure context — an `execCommand` fallback kicks in.

### Fixed
- The **account preview** loaded via `fetch`, ran into the `401` and threw `TypeError: ks.map is not a
  function` into the console. `render_page("account", static=True)` loads nothing afterwards; in addition,
  `loadkeys`/`loadsess` now check whether a list came back at all. (Found by the new browser test.)
- Code blocks lacked `white-space:pre` — the multi-line usage block collapsed into **one** long
  line. Only noticed when the copy button was supposed to put it on the clipboard.

### Added
- **Imprint & privacy** (`legal.html`, `/legal` in the demo) — details per § 5 DDG, note on
  GitHub Pages as host (server logs, USA, EU-US Data Privacy Framework), what the browser stores
  (`ts_lang`, `ts-theme` — both requested, no tracking, no cookie banner) and the rights under
  Art. 15–21 GDPR. The own data lives in `OWNER` in `web/site.py`; unfilled placeholders
  are shown in red. Linked from the footer of every page.

### Changed — UI rebuilt
- **One language system, not a second one.** `?lang=xx` switches, the cookie `ts_lang` remembers — on the website
  as in the app. The language file names (`index.de.html`, `flows.de.html`) are gone without replacement: because
  GitHub Pages has no server, each file carries **both** languages and hides one via CSS.
  Four files become two, two mechanisms become one.
- **`web/ui.py`**: the complete page body in one place — header (title row + two nav rows in
  *one* container), footer, disclosure widget, switch pills, icons, CSS and JS. Website, demo **and**
  the built-in TinySesam pages use the same functions; `Nav` describes the app once,
  `Ctx` the request. `web/site.py` now contains only texts and page content.
- The only special case remains the home page: there the title area replaces the brand row.
- The GitHub/docs icons are as tall as the switch pills (22 px frame, 20 px symbol). For that,
  `nav.row a` has to leave out the padding via `:not(.ilink)` — otherwise it wins against `.ilink` (higher
  specificity), 4 px of content width remain and the symbol is squeezed into a line.

### Fixed
- **An empty login form produced a 422 JSON wall** instead of the page with an error message.
  Affected were login, PIN, TOTP, signup, resource PIN, magic link and password reset:
  all used `Form(...)`, whose validation errors FastAPI outputs as JSON. Now `Form("")` plus
  a custom check → 400 with "Bitte alle Felder ausfüllen."; the fields additionally carry `required`.
- The demo hint also appeared in the login **preview** on `/demo`, where it has no business being.
  `render_page("login", demo_hint=False)` suppresses it.
- **The admin panel never got `brand_head`** — which is why it stayed light in dark mode (the early
  theme script was missing). New placeholder `__BRANDHEAD__`.
- **The language switcher was dead on the website pages** (`flows.de.html`, `index.de.html`): it
  pointed to `…?lang=en`, but there the language is in the **file name** and overrides the parameter.
  Now it points to the other file. The demo pages (`/demo`, `/demo/flows`) keep using
  `?lang=`, because they have no language variants as files.
- **The built-in CSS bled onto the body of the host app.** `_CSS` styled bare
  `button`/`input`/`h1` selectors; as soon as `brand_header`/`brand_footer` were set, that wrecked
  the foreign navigation (pills became full-width buttons). Everything is now encapsulated
  under `.tsmain`, the admin panel under `.tsadmin`.
- **The demo login failed because of browser autofill.** The password field was prefilled with a saved
  password; anyone who typed only the username above it got "wrong credentials" (in the
  server log: `demo FAIL password`). Now: `autocomplete=new-password`, a script discards a
  prefilled password (retrying several times, but never after the user's own input), and the names in the
  demo hint are **buttons that fill the form**. Cross-checked in real Chrome via the DevTools protocol:
  autofill is discarded, click fills, login goes through, self-typed input stays.
- Showcase: the language/context middleware is pure ASGI. `BaseHTTPMiddleware` runs the app in
  its own task, where the `ContextVar` set there was no longer visible.
- **Sign-in failed with 403 if another page was loaded in between.**
  `render_page()` rolled a new CSRF token on *every* render and overwrote the cookie —
  making every open form (including a second tab or an error page) immediately
  invalid, without an error message. The token is now reused as long as the cookie exists;
  `render_page(..., request=request)` passes it through, new `auth.csrf_token(request)`.
  The protection remains just as sharp: wrong or missing token → 403.

### Changed
- **Demo hint is outside the login card** — it does not belong in the form. `_page(..., top=…)`
  and `_doc(..., top=…)` respectively render content above the card (body is now a centered column).

### Added
- **`brand_header` / `brand_footer`** — custom navigation and footer around **every** built-in page
  (login, PIN, TOTP, account, admin panel, error pages). String or `fn(auth) -> str` if the body
  depends on the request. The content sits centered in `.tsmain` in between; if the body raises an exception,
  it is silently omitted instead of dragging the page down with it.

### Changed (website & showcase)
- Order of the bars: **title/brand → nav2 → toolbar** (the narrow one with GitHub/docs on the left
  and the two switchers on the right). The divider sits under nav2; the fade-in on load now applies
  to all three bars and lives in `NAV_CSS` — previously it was missing entirely on the flow page.
- The example-pages disclosure widget no longer opens by itself when you are on one of these pages —
  it is only marked.
- Home page: under "Installation" there are now the **extras** and what they bring (`[oidc]`, `[saml]`,
  `[ldap]`, `[passkey]`, `[qr]`, `[redis]`, `[argon2]`) — you do not have to take `[all]`.
- Showcase: `stepup_methods=["totp", "pin"]` — the sensitive area asks for the PIN, and as soon as 2FA
  is set up, the one-time code is additionally available as a choice.
- **Third, narrow bar at the very top**: GitHub and docs as icon links on the left, the two
  switchers (language, light/dark) on the right. The brand bar below carries only the logo now; on the
  home page it is omitted, because the title area shows it.
- Identifier fields with `autocapitalize=none autocorrect=off spellcheck=false` — keyboards
  otherwise capitalized the username.
- **Language and light/dark as switch pills** in the first bar (instead of dropdown or button) —
  compact (18 px high); brand and title in the first bar are larger in return.
- **Profile disclosure widget** instead of an account button: icon + username, below that account, admin panel, sign out.
- Disclosure widgets now close on a click elsewhere and with `Escape` (`<details>` does not do this by itself).
- Footer: the divider sits at the content, not at the window edge — same width as the bars (`--nav-w`).
- Typography: noticeably more air before headings and around the second bar; headings larger
  (h1 50 px, section label 18 px, flow headings 31 px), section spacing 112 px; the bars use **one** font size (`--nav-fs`) instead of three.
- Dark theme (`docs/theme.css`): background, surfaces and dividers a touch lighter —
  pure near-black looked flat, the cards barely stood out.

## [0.11.0] — 2026-07-09

Large collective release: login identifier, PIN as an additional factor, first-admin bootstrap, demo mode,
bilingual website — plus the permission traps from the first production use.

### Security
- **`has_role()` granted admins every role.** This remains the default (`admin_implies_roles=True`),
  but can now be switched off — globally or per guard: `require_role("editor", admin_implies=False)`.
  Anyone who derives permissions solely from an IdP group should do so; otherwise every local admin
  is silently also "editor".
- **IdP groups are compared exactly** (`group_match="exact"`, new default). Previously a substring
  match applied — the key `admin` thus also matched a group `nicht-admin`. For LDAP
  the substring match stays active (whole `memberOf` DNs arrive there), otherwise via config/parameter.
- **First-admin token only if local admins are intended.** With `admin_enabled=False` (pure
  OIDC app without a panel) no token is generated or redeemed any more — previously one appeared in the
  log, although the app knew no local admin at all.
- Docs: **start uvicorn without `--proxy-headers`.** Otherwise uvicorn replaces `request.client.host` with
  the forwarded IP, `trusted_proxies` checks nothing and rate limit/lockout/fail2ban can be bypassed.

### Added
- **`auth.issue_csrf(response) -> str`** — set the CSRF cookie and get the token, for custom templates
  (Jinja & co.) that do not go through `render_page()`. No-op if CSRF is off.
- **`oidc_callback_path`** — the callback was hard-wired. At startup TinySesam now additionally
  logs the expected redirect URI, so that a typo is not first reported by the IdP.
- New suite `tests/test_authz_hardening.py`.

- **First admin without "first come, first served"** — two explicit paths, both effective only while there is
  no admin: `admin_identifiers=[…]` (allowlist on name/email, applies to **every**
  login method, including OIDC/SAML/LDAP) and a **one-time token** in the log →
  `GET /auth/claim-admin?token=…` (`admin_claim_ttl_min`, after which the route is 404).
- **Demo mode** (`demo_mode=True`) — creates `demo` + `demoadmin`, shows the credentials on the
  login page (and the PIN on the PIN page) and warns visibly. When switched off, **exactly
  these** accounts are deleted again (`seed_demo`/`purge_demo`, `store.delete_user`).
- Showcase: consistent language switching (`?lang=` + cookie) for demo pages **and** the
  built-in TinySesam pages (`cfg.lang` via middleware).
- **Login identifier selectable** — `login_identifier="username" | "email" | "both"` (default **`both`**).
  Password and PIN login go through `auth.find_user(...)`; the identifier field labels itself
  accordingly ("Benutzer" / "E-Mail" / "Benutzer oder E-Mail"). The timing protection against
  user enumeration (dummy hash) is retained in all modes.
- **Email as a full-fledged identifier** — `signup_require_email` (default **on**), format validation,
  canonical storage (trimmed/lowercase) and **uniqueness** via a partial UNIQUE index
  (`users(lower(email))`, accounts without an address remain allowed). `store.norm_email`/`valid_email`/`email_taken`.
- **Signup follows `login_identifier`:** in `"email"` mode the username field is dropped,
  the address is the identifier; otherwise as before. The admin panel may also omit the name there.
- Admin panel: email on creation (requirement follows the config) + its own column in the user table.
- **`brand_icon`** — favicon for **all** built-in pages from a single config value (login/PIN/TOTP/
  account/signup/magic/admin panel/error pages). Previously none of them had one.
- Showcase: **demo mailbox** (`/demo/postfach`) — the demo sends nothing, `set_mailer` stores the
  mails there. Login link and forgot-password can thus really be tried out.
- **PIN without login role** — `pin_login=False`: the PIN exists, but does **not** appear on the
  login page. It then serves only as an additional factor (`require(factors=[…, "pin"])`) or as step-up.
- **Step-up with PIN** — `stepup_methods=["pin"]` (empty = everything the user has: TOTP → PIN → password).
  `/auth/reauth` could previously do only TOTP or password; now PIN too, and `auth.stepup_options(user)`
  says what is an option for the respective user (fallback if the desired method is missing).
- **`/auth/pin` for signed-in users** — GET renders a real PIN page (previously: redirect to the login page),
  without a user field when a session is running; POST derives the identity from the session.
  New template `pin`, `auth.verify_user_pin` / `verify_user_password` check against a known identity.
- **Preset `TinySesamConfig.local_accounts(...)`** — username + password only, entirely without email
  (no magic link, no forgot-password, no confirmation). The signup form shows
  **no email field any more** if the app has no use for the address anyway.
- **Website bilingual and generated** — source `web/site.py` + `web/flows.py`, output
  `index.html` / `index.de.html` / `flows.html` / `flows.de.html` with a language switcher.
  `python -m web.build` builds them, the action `.github/workflows/pages.yml` deploys them on every
  push. The HTML files are **no longer in the repo** (only `theme.css` + `wizard.png`).
  *Needed once: Settings → Pages → Source = "GitHub Actions".*
- **Login flows as a diagram** — nine paths, bilingual, from one source. On the website, next to
  each one stands the config switch that turns it on; in the demo (`/demo/flows`) instead
  "active/off", read from the running config.
- **Header, second bar and footer from one source** (`web/site.py`) — the same on every page,
  in website and demo alike. `nav_top` = brand + tools (language switch, **dark-mode toggle**),
  `nav_sub` = pages + example-pages disclosure widget on the left, sign in/out or account/admin on the right,
  `footer(lang)` = one function. Language in the bar as an abbreviation (DE/EN), spelled out in the menu.
  The only special case remains the home page: `nav_top(brand_href=None)` omits the brand,
  because the title area shows it large.
- **Dark-mode toggle** — sets `data-theme` on `<html>` (which `docs/theme.css` already knows) and
  remembers the choice; an inline script in the `<head>` prevents the flash of the wrong theme.
  New suites `tests/test_pin_stepup.py`, `tests/test_site.py`.

### Fixed
- Showcase: the second bar did not fade in (the `rise` animation applied only to hero and sections).
- The open dropdown looked transparent: the animated sections form their own stacking contexts and
  painted over it. `nav.sub` now gets its own context (`position:relative;z-index:30`) and
  a background; the menu sits at `z-index:40`.
- Header, nav and footer now follow the page's content width via `--nav-w`
  (home page 720 px, otherwise 900 px) — previously they were 900 px wide everywhere.
- Showcase: the admin preview was regularly cut off at the bottom — its table arrives via `fetch`
  **after** the `load` event. The frame now re-measures via `ResizeObserver` (plus straggler timer).
- Showcase: on the flow page the first bar was **below** the second — the demo glued its
  bar behind `<body>`, the page brought its own nav. Both now come from `web/site.py`.
- `signup_verify_email` is now robust: confirmation on, but **no mailer** configured →
  clear error instead of silently waving it through; **no half-finished account** is created either.
  New suite `tests/test_identifier.py`.

### Added (showcase & design)
- **Showcase frontend** (`examples/showcase.py`): `/` is the project website (`docs/index.html`)
  **one to one**, supplemented with a demo button. `/demo` is the demo frontend — nav with logo and title,
  sign in/sign up, below that login, account and admin panel as a **read-only live preview**.
  The previews render the **real** building blocks (`auth.render_page(...)`, `admin.render_panel(...)`),
  so they are never stale; the admin preview runs against a read-only dummy API.
- `tinysesam.admin.render_panel(auth, base, warn="")` — public, so that the panel HTML is generated in exactly
  one place (panel and demo preview cannot drift apart).
- Showcase: second nav bar with the test pages; account and admin panel appear only when you are
  signed in or have admin rights. GitHub/docs buttons with icon.

### Changed
- **All built-in pages now style themselves via CSS variables** (new: `tinysesam/theme.py`).
  Login, account and admin panel each had their own hard-coded colors — a `brand_css` could not
  fully override them (account/panel stayed dark). One set of tokens now re-skins everything.
  Appearance of the defaults unchanged (dark theme).
- Website and showcase share the palette `docs/theme.css` (the website loads it via `<link>`,
  the app passes it on as `brand_css`).
- **README bilingual**: `README.md` (English, default) + `README.de.md` (German), with a language switcher.

### Fixed
- Showcase: "Sign in"/"Create account" seemed dead when signed in (`/auth/login` → `303 /`).
  The demo frontend now knows the login state and shows account/sign out instead.

## [0.10.0] — 2026-07-09

### Added
- **Central theming hook:** `brand_css` / `brand_head` re-skin ALL built-in pages
  (login/PIN/TOTP/reauth/magic/signup/account/admin panel) with one config value — no per-page rebuild.
- **Themed error pages:** `auth.install_error_pages(app)` — 403/404/429/500 as a branded HTML page
  for browsers, JSON for API clients; redirects (login/reauth/factor) remain redirects. `error` template
  replaceable via `set_template('error')`.
- Admin panel: **"Update now"** always available (not only when an update is detected).
- Showcase: fully branded example (a single `brand_css`) including 404/500 demo.

## [0.9.0] — 2026-07-09

### Added
- **Role/group management:** `available_roles` (known roles) → the admin panel offers them as
  **checkboxes** per user (fallback free text). `auth.apply_idp_groups(...)`.
- **IdP groups → local roles:** `oidc_group_role_map` / `saml_group_role_map` / `ldap_group_role_map`
  (substring match, target `__admin__` sets the admin flag). Set at login; mapped roles are
  synchronized, manual ones remain. Consistent `require_role(...)` authorization across all login paths.

### Fixed
- CI: the `[all]` job installs `libxmlsec1-dev` (SAML/xmlsec); test runner skips suites with
  missing extras (onelogin/ldap3/redis/xmlsec) instead of failing (minimal job green again).

## [0.8.0] — 2026-07-09

### Added
- **SAML 2.0 SP login** (extra `[saml]`, python3-saml) — `/auth/saml/login|acs|metadata`, signature-
  verified assertion (ACS exempt from CSRF), attributes→user, group gate, factor `saml`.
- **Presets** — `TinySesamConfig.active_directory(...)` (AD via LDAP, UPN or sAMAccountName bind)
  and `TinySesamConfig.entra_id(...)` (Azure AD/Entra via OIDC).
- README/website: problem-oriented pitch (login layer for self-built apps).

**Note:** Kerberos/NTLM/GSSAPI SSO is deliberately left out (LAN/domain-bound, heavy ops coupling,
redundant to OIDC/SAML for AD).

## [0.7.0] — 2026-07-08

### Added
- **i18n** — built-in texts in **English (new default)** and **German**; `config.lang`,
  `auth.t(key)`, `auth.add_messages(lang, {...})`. **Note:** the default is now English —
  German-speaking integrations set `lang="de"`.
- **CSRF protection** (double-submit cookie, `csrf_enabled`, default on) on all state-changing POSTs;
  built-in forms/JS handle it automatically, API-key requests are exempt.
- **Cross-process rate limit** via Redis (`redis_url`, extra `[redis]`) for multi-worker;
  `auth.set_rate_limiter()` for custom backends. Fallback in-memory, fail-open on Redis outage.
- Project **icon** + minimal **GitHub Pages website** (`docs/`).

## [0.6.0] — 2026-07-08

### Added
- **LDAP/lldap backend** (extra `[ldap]`) — password against directory bind (direct or search-then-bind),
  auto-create local user, optional group gate. Coexists with local passwords.
- **TOTP recovery codes** — one-time codes as a 2FA substitute (redeemable in the TOTP step, self-service regeneration).
- **Forgot password** — self-service reset by email (`password_reset_enabled`, uses magic link/mailer).
- **Manage own sessions** — `/auth/sessions` (masked) + "sign out others/everywhere"; on the account page.
- **Optional OIDC RP logout** (`oidc_rp_logout`) — sign out at the provider too (`end_session`).
- `auth.gc()` (DB housekeeping), `py.typed` (type info is shipped).

### Security
- Sessions are invalidated after a password change (self: except the current one; admin reset: all).
- Dummy-hash verify against **user enumeration** via timing (login & PIN).
- Invalid JSON body → **400** instead of 500. Test runner `tests/run_all.py` + CI (Py 3.10–3.13).

## [0.5.0] — 2026-07-08

Large feature expansion; everything **optional** (on/off via config), usable individually and combined,
frontend fully replaceable via a template registry. The classic path (one first factor +
TOTP if set up) remains unchanged.

### Added
- **Template override registry** (`auth.set_template(name, fn)`) — every page replaceable (string or response).
- **Remember me** — persistent vs. pure session cookie (`remember_me_enabled`, `session_ttl_transient_hours`).
- **Step-up / per-route MFA** — `auth.require(mfa=True)`, sudo freshness `stepup_max_age_sec`, `/auth/reauth`, `admin_require_mfa`.
- **Factor chains** (ordered) — global `login_chain` + per route `require(factors=[...], strict=...)`; e.g. OIDC→password.
- **Personal PIN** per user (`pin_enabled`), its own strict lockout, combinable with TOTP.
- **Shared resource secret** (PIN/passphrase, without an account) — `require_resource(name)`.
- **Magic link** (one-time login by email) + **mailer hook** (`set_mailer`) / SMTP.
- **Signup + invitation** — `allow_signup`, `signup_verify_email`, `signup_invite_only`, `create_invite`.
- Built-in **account page** `/auth/account` + self-service password change `/auth/password`.
- **Forward auth** (`/auth/forward` + `/auth/verify`) for reverse proxies; examples Caddy/nginx/Traefik.
- **OIDC gateway preset** — `TinySesamConfig.oidc_gateway(...)`, `python -m tinysesam.gateway`, docker-compose.
- **Test runner** `tests/run_all.py` + **GitHub Actions CI** (Py 3.10–3.13, full + minimal run).

### Changed
- Central **open-redirect protection** `safe_next` on all `?next=` targets; `cookie_domain` for subdomain SSO.
- Invalid JSON body → **400** instead of 500 (`TinySesam.json_body`).
- Store auto-migration (`session.mfa_at`/`remember`/`factors_done`), new module `mailer.py`.

## [0.4.0] — 2026-07-06
Admin panel as a standalone, freely mountable router (prefix/subdomain/port) + JSON-only API mode;
HTTPS modes `off`/`warn`/`force`.

## [0.3.0] — 2026-07-06
API keys + service/daemon accounts (hashed, expiry, role scope) + built-in admin panel.

## [0.2.0] — 2026-07-06
Hardening (brute-force lockout, rate limit, fail2ban log, audit, trusted proxy) + self-update from GitHub.

## [0.1.0] — 2026-07-06
Initial version: password + TOTP + passkey/WebAuthn + OIDC, server-side sessions, optional roles.
