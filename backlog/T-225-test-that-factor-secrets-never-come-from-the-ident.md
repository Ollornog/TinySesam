---
type: Task
title: Test that factor secrets never come from the identity provider (ADR-7)
status: erledigt
id: T-225
milestone: M-4
points: 1
created: '2026-12-02'
---
# T-225 — Test that factor secrets never come from the identity provider (ADR-7)

ADR-7 holds by construction but no test pins it. Add a test: an identity provider claim carrying a TOTP secret or a PIN (OIDC, SAML, LDAP attribute) is ignored; the account keeps its own factor state. Then move the statement from 'Gaps' to the promise table in docs/threat-model.md.

## Done (M-4 S4)

- `tests/test_factors_not_from_idp.py`: OIDC, SAML (real signed assertion), LDAP (stub answer and real ldap3 MOCK_SYNC);
  the factor tables of an account are compared row by row before and after the sign-in.
- Promise P46 in `docs/threat-model.md`; "Gaps" is empty.
- Mutation (a takeover built into each path): OIDC TOTP claim, OIDC PIN claim, SAML PIN attribute, LDAP TOTP key,
  LDAP attribute fetched by the client — 5 of 5 red.
