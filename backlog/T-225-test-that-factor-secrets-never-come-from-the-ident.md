---
type: Task
title: Test that factor secrets never come from the identity provider (ADR-7)
status: offen
id: T-225
milestone: M-4
points: 1
created: '2026-12-02'
---
# T-225 — Test that factor secrets never come from the identity provider (ADR-7)

ADR-7 holds by construction but no test pins it. Add a test: an identity provider claim carrying a TOTP secret or a PIN (OIDC, SAML, LDAP attribute) is ignored; the account keeps its own factor state. Then move the statement from 'Gaps' to the promise table in docs/threat-model.md.
