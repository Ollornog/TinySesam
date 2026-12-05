---
id: M-4
type: Milestone
title: "Trust, hardening and launch — before TinySesam is promoted widely"
status: offen
rank: 2
tags: [security, hardening, supply-chain, launch, roadmap]
created: 2026-11-23
---
# M-4 — Trust, hardening and launch

**Done when (measured):**

- Server-side fuzzing: at least eight targets in `nightly`, a planted parser bug is found
  ([T-121](T-121-server-side-fuzzing.md)).
- A public threat model, every promise linked to a test ([T-122](T-122-public-threat-model.md)).
- An independent review report exists, every finding fixed or accepted with a reason
  ([T-123](T-123-independent-review-external-penetration-test-or-human.md)); until then the README says "hardened, not
  independently reviewed".
- Crypto inventory with a guard against unlisted cryptographic calls, measured TLS groups, algorithm agility test
  ([T-124](T-124-crypto-inventory-and-post-quantum-readiness.md)).
- Gateway image without Authlib and Pillow; pip-audit and the image scan show the smaller surface
  ([T-110](T-110-dependency-diet-joserfc-instead-of-authlib-jose-qr-as-s.md)).
- Then the launch plan runs ([T-30](T-30-launch-plan.md)).

**Order in the roadmap:** after [M-1](M-1-clean-baseline-and-modules-before-shell-and-headless.md) (the fuzz targets,
the inventory and the diet need the module cut) and after the core of
[M-2](M-2-shell-and-headless-every-ui-mode-local-idp-mixed-users.md); not on the critical path of M-2. 1.0
([M-5](M-5-api-stable-1-0.md)) may come before; the launch comes after this milestone.

**Order 2026-12-05:** rank 2, after [M-5](M-5-api-stable-1-0.md) (rank 1). Everything this milestone could build is
built: of the tasks below only [T-123](T-123-independent-review-external-penetration-test-or-human.md) (the review
itself — reviewer, budget and date lie with the PO; the own share is done) and [T-30](T-30-launch-plan.md) (the launch,
public actions with the PO, after T-123 and 1.0) are open. 1.0 does not wait for them.

## Tasks

| Task | Title | SP | Hours |
|---|---|---|---|
| [T-110](T-110-dependency-diet-joserfc-instead-of-authlib-jose-qr-as-s.md) | dependency diet | 5 | 8–12 |
| [T-121](T-121-server-side-fuzzing.md) | server-side fuzzing | 5 | 8–12 |
| [T-122](T-122-public-threat-model.md) | public threat model | 3 | 4–6 |
| [T-124](T-124-crypto-inventory-and-post-quantum-readiness.md) | crypto inventory and PQ readiness | 5 | 8–12 |
| [T-123](T-123-independent-review-external-penetration-test-or-human.md) | independent review (own share) | 3 | 6–10 |
| [T-30](T-30-launch-plan.md) | launch plan | 5 | 8–12 |
| [T-185](T-185-rotate-the-key-of-a-tenant.md) | rotate the key of a tenant | 3 | 4–6 |
| [T-186](T-186-rate-limit-for-the-hoster-api.md) | rate limit for the hoster API | 1 | 1–2 |
| [T-193](T-193-oauth-resources-per-tenant.md) | OAuth resources per tenant | 3 | 4–6 |
| [T-194](T-194-docker-acceptance-stack-with-two-tenants.md) | Docker acceptance stack with two tenants | 3 | 4–6 |
| [T-201](T-201-split-manager-py-before-it-grows-again.md) | split manager.py before it grows again | 2 | 2–3 |
| [T-156](T-156-administration-action-confirmed-by-passkey-or-prov.md) | administration action confirmed by passkey or provider sign-in | 5 | 8–12 |
| [T-202](T-202-gate-keys-served-on-every-tenant-host.md) | gate keys served on every tenant host | 2 | 2–3 |
| [T-203](T-203-tenant-without-alias-hosts-while-oauth-is-on.md) | tenant without alias hosts while OAuth is on | 2 | 2–3 |
| [T-204](T-204-several-processes-and-rotate-tenant-key-a-stale-ke.md) | several processes and tenant key rotation | 2 | 2–4 |
| [B-31](B-31-a-write-racing-a-rotation-elsewhere-may-name-the-retired.md) | a write racing a rotation names the retired key | 2 | 2–4 |
| [T-209](T-209-trust-this-browser-skip-the-second-factor-for-a-se.md) | trust this browser | 5 | 8–12 |
| [T-208](T-208-trusted-browser-bound-to-a-non-extractable-webcryp.md) | trusted browser bound to a WebCrypto key | 3 | 4–6 |
| [T-213](T-213-building-block-to-trust-a-browser-from-an-own-tot.md) | trust a browser from an own TOTP page | 2 | 2–4 |
| [T-212](T-212-trusted-browsers-on-the-headless-surface.md) | trusted browsers on the headless surface | 3 | 4–6 |
| [T-214](T-214-pepper-retirement-counts-trusted-browsers.md) | pepper retirement counts trusted browsers | 1 | 1–2 |
| [T-220](T-220-oidc-skip-a-provider-jwks-entry-joserfc-cannot-load.md) | skip a provider key set entry that cannot be loaded | 2 | 2–4 |
| [T-221](T-221-diagnose-reports-whether-outgoing-tls-offers-the-hybrid-group.md) | diagnose reports outgoing hybrid TLS | 1 | 1–2 |
| [T-215](T-215-fuzz-the-hoster-api-and-the-admin-panel-json.md) | fuzz the hoster API and the panel JSON API | 2 | 2–4 |
| [T-216](T-216-fuzz-the-escaping-of-the-script-rendered-pages.md) | fuzz the escaping of script-rendered pages | 3 | 4–6 |
| [T-223](T-223-fuzz-the-remaining-admin-panel-routes-and-the-account-pag.md) | fuzz the remaining panel routes and the account JSON | 3 | 4–6 |
| [T-224](T-224-account-json-links-carry-an-anchor-for-the-trusted-brows.md) | account.json links carry the trusted browsers anchor | 1 | 1–2 |
| [T-225](T-225-test-that-factor-secrets-never-come-from-the-ident.md) | test that factor secrets never come from the provider (ADR-7) | 1 | 1–2 |
| [T-226](T-226-number-the-fuzz-targets-uniquely.md) | number the fuzz targets uniquely | 1 | 1–2 |
| **Sum** | | see `dokutool offen` | |

**State 2026-12-05:** every task in the table is `erledigt` except T-123 and T-30 (checked file by file); the table
stays as the record of the milestone.

The external review itself takes calendar time outside the project. Estimates, not measured.
