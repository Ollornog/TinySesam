---
id: M-3
type: Milestone
title: "Tenants — one instance for many customers, each with its own accounts and sign-in"
status: erledigt
rank: 3
tags: [tenants, gateway, security, roadmap]
created: 2026-11-28
---
# M-3 — Tenants

**Done when (measured):** a hoster runs one TinySesam instance for many customers. Each tenant is found by its host
name, has its own database, accounts, administrators and sign-in choice; a hoster administrator manages tenants without
seeing their accounts; an application behind the gate receives the tenant as a signed value and can rely on it. An
acceptance test proves that no session, link, key, token or passkey of one tenant opens anything of another — as a
library and as a server alike — and a single-tenant installation runs exactly as before. Decision: [ADR-20](ADR-20-tenants-one-database-per-tenant-the-gate-as-the-source.md).

**Order in the roadmap:** after [M-2](M-2-shell-and-headless-every-ui-mode-local-idp-mixed-users.md), before
[M-4](M-4-trust-hardening-and-launch.md) (maintainer, 2026-11-28): the hardening and the independent review cover the
state that stays.

**Done 2026-11-29:** every task is done (sprints S1 to S3, closed by #490 and #500) and released as **0.33.0** — no
break for a single installation (schema 29 unchanged). The acceptance matrix (T-178) and the upgrade test from a real
release (T-195) are the measurement.

## Tasks

| Task | Title | SP |
|---|---|---|
| [T-170](T-170-tenant-core-hoster-database-and-the-store-of-a-ten.md) | Tenant core: hoster database and the store of a tenant chosen by host name | 8 |
| [T-171](T-171-a-key-per-tenant-for-secrets-at-rest-wrapped-by-th.md) | A key per tenant for secrets at rest, wrapped by the instance key | 5 |
| [T-172](T-172-hoster-api-and-hoster-methods-tenants-host-names-q.md) | Hoster API and hoster methods: tenants, host names, quotas, lifecycle | 8 |
| [T-173](T-173-hoster-administrators-and-the-hoster-panel.md) | Hoster administrators and the hoster panel | 5 |
| [T-174](T-174-sign-in-choice-per-tenant-within-what-the-hoster-a.md) | Sign-in choice per tenant within what the hoster allows | 8 |
| [T-175](T-175-isolation-by-construction-cookies-passkey-rp-id-li.md) | Isolation by construction: cookies, passkey RP ID, limits and OAuth issuer per tenant | 5 |
| [T-176](T-176-the-tenant-in-the-gate-ts-tenant-remote-tenant-and.md) | The tenant in the gate: ts_tenant, Remote-Tenant and the five gate clients | 8 |
| [T-177](T-177-tenant-lifecycle-stages-export-and-restore-of-one.md) | Tenant lifecycle stages, export and restore of one tenant | 5 |
| [T-178](T-178-acceptance-no-tenant-reaches-another-library-and-s.md) | Acceptance: no tenant reaches another, library and server | 8 |
| [T-84](T-84-token-mode-delivery-to-the-application.md) | token mode: deliver the gate token to the application (carries `ts_tenant`) | 5 |
| [T-108](T-108-stage-s12-optional-fully-headless-library-register-rese.md) | Fully headless library, also per tenant | 5 |
| [T-179](T-179-gateway-diagnose-knows-tenants.md) | gateway diagnose knows tenants | 1 |
| [T-180](T-180-hourly-housekeeping-without-opening-every-tenant.md) | Hourly housekeeping without opening every tenant | 2 |
| [T-181](T-181-api-surface-test-counts-an-added-response-header-a.md) | API surface test counts an added response header as additive | 2 |
| [B-23](B-23-keys-list-and-diagnose-say-the-approval-key-is-cre.md) | keys list and diagnose say the approval key is created at start | 1 |
| [B-22](B-22-role-removed-and-re-added-between-two-permission-c.md) | Role removed and re-added between two permission checks stays unnoticed | 2 |
| [T-164](T-164-api-keys-active-counts-expired-keys.md) | api_keys_active counts expired keys | 1 |
| [T-165](T-165-ending-a-program-on-the-action-page-renders-the-fu.md) | Ending a program on the action page renders the full account page | 1 |
| [T-146](T-146-triage-the-open-scorecard-alerts.md) | Triage the open Scorecard alerts | 2 |
| [T-137](T-137-declare-optional-imports-requests-and-websockets.md) | Declare the optional imports: requests in client.py, websockets in tools/oauth-e2e | 1 |
| [T-166](T-166-test-quickstart-runs-acceptance-sh-with-echo-1.md) | test_quickstart runs acceptance.sh with ECHO=1 | 1 |
| [T-184](T-184-lint-configuration-for-tests.md) | Lint configuration for tests | 1 |
| [T-182](T-182-headless-building-block-for-the-totp-confirmation.md) | Headless building block for the TOTP confirmation with throttle | 2 |
| [T-183](T-183-configurable-targets-for-the-totp-and-reset-pages.md) | Configurable targets for the TOTP and reset pages | 3 |
| [B-24](B-24-keys-reencrypt-skips-the-tenant-sign-in-setting-of.md) | keys reencrypt skips the tenant_sign_in setting of main | 1 |
| [B-25](B-25-a-tenant-administrator-can-raise-rate-limit-max-ab.md) | A tenant administrator can raise rate_limit_max above the shared address budget | 1 |
| [B-26](B-26-max-accounts-can-be-exceeded-by-concurrent-account.md) | max_accounts can be exceeded by concurrent account creation | 1 |
| [T-192](T-192-a-tenant-trusts-only-its-own-redirect-hosts.md) | A tenant trusts only its own redirect hosts | 2 |
| [T-195](T-195-upgrade-test-with-a-real-release-database.md) | Upgrade test with a real release database | 2 |
| [T-196](T-196-copy-probe-for-an-update-backup-and-key.md) | Copy probe for an update: backup and key | 1 |

Pulled in for S3 (maintainer, 2026-11-29): the two headless items of M-5 and the small bugs and hygiene items of M-7 — before the M-3 release instead of after 1.0. Added after S2 (2026-11-29): the three small tenant bugs B-24, B-25, B-26
found in S2; the larger follow-ups went to [M-4](M-4-trust-hardening-and-launch.md) (T-185, T-186) and
[M-7](M-7-after-1-0.md) (T-187 to T-191). Added in S3: T-192 (isolation of redirect hosts) and T-195/T-196 (upgrade
test and copy probe); its larger follow-ups went to M-4 (T-193, T-194, later T-201) and M-7 (T-197 to T-200).

Sums: see `dokutool offen`.
