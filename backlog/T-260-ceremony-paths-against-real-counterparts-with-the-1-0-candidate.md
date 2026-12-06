---
id: T-260
type: Task
title: "Ceremony paths against real counterparts again, with the 1.0 candidate (stage run of passkey, SAML, OIDC)"
status: erledigt
points: 3
milestone: M-5
tags: [e2e, passkey, oidc, saml, release]
created: 2026-12-05
---
# T-260 — Ceremony paths against real counterparts again, with the 1.0 candidate

**Story points:** 3 · **Estimate:** 4–6 h · **Milestone:** [M-5](M-5-api-stable-1-0.md)

M-5 asks that the ceremony paths (passkey, OIDC, SAML) "have run once against real counterparts". They did:
[T-1](T-1-e2e-against-real-idp.md) (2026-09-19) and [T-25](T-25-oidc-on-the-stage.md) (2026-10-07, all three green on a
freshly built stage, with the control run). That was 0.20.x. Since then the schema baseline, the module cut, the
breaking release 0.32.0, tenants and the trusted browser changed the code under all three ceremonies; the last real run
says nothing about the version that would become 1.0.

What is real and what is not (measured 2026-12-05):

| Path | Counterpart of the last stage run | Besides the stage |
|---|---|---|
| OIDC | a production OIDC provider, with a test group for the stage client | the OIDC gateway mode runs in production against a production OIDC provider (on 0.36.0) |
| SAML | a real SAML identity provider on the stage | CI only: a signing stand-in (`tests/_saml_idp.py`) and the image recipe (`tests/test_saml_image.py`) |
| Passkey | real `rp_id` and certificate, but a **virtual authenticator** over CDP | CI only: virtual authenticators over CDP — a real authenticator is [T-261](T-261-passkey-ceremony-with-a-real-authenticator.md) |

## Content
- Build the stage fresh from the deploy playbook (the stage is not permanent, see T-25) with the release candidate of
  1.0 (the head of `main` once [T-262](T-262-release-without-a-manual-step-the-tag-comes-from-the-automation.md) to
  [T-264](T-264-stability-promise-and-deprecation-policy-for-1-0.md) are in).
- Run `tests/e2e_stage.py`: passkey, SAML and OIDC green.
- Control runs: a wrong password at the identity provider and a credential the provider does not know turn red (exit
  1), not skipped.
- Tear the stage down. Whatever the run finds becomes a `B-` entry before 1.0.

## Acceptance
- One recorded run on a freshly built stage with the 1.0 candidate: `passkey: green · saml: green · oidc: green`, both
  control runs exit 1; the commit is named in this entry and in M-5.

## Result (2026-12-06)

Candidate `5c220d88` (head of the sprint branch with T-262 to T-264 in), on a freshly built stage:

- `tests/e2e_stage.py`: `passkey: green · saml: green · oidc: green`, exit 0.
- Control run SAML with a wrong password at the identity provider: exit 1. Control run OIDC with a wrong password at
  the provider: exit 1. Both red, not skipped.
- OIDC counterpart: a Keycloak in the stage's own stack (served on the stage's origin under `/idp`), password sign-in.
  `tests/e2e_stage.py` gained `STAGE_OIDC_USER`/`STAGE_OIDC_PW` for that (form like the SAML one, the provider is
  recognised by its URL prefix, a refused password stops the clicking and turns the part red); `STAGE_OIDC_CRED` for a
  passwordless provider stays.
- The stage's test client at the production OIDC provider of earlier runs was removed on 2026-11-10. Compatibility with
  that provider is shown by the OIDC gateway mode, which runs in production against it (0.36.x).
- SAML counterpart: the real SAML identity provider on the stage. Passkey: real `rp_id` and certificate, still a virtual
  authenticator over CDP — a real authenticator stays [T-261](T-261-passkey-ceremony-with-a-real-authenticator.md).
