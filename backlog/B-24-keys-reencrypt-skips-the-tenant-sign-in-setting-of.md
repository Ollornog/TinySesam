---
type: Bug
title: keys reencrypt skips the tenant_sign_in setting of main
status: offen
id: B-24
milestone: M-3
created: '2026-11-29'
---
# B-24 — keys reencrypt skips the tenant_sign_in setting of main

**Story points:** 1 · found in M-3 S2 (T-174)

The provider secret of the sign-in choice of a tenant is encrypted with the tenant key. For `main` that is the instance key, but `keys reencrypt` does not walk the setting `tenant_sign_in`. After a rotation and retiring the old key the provider secret of `main` can no longer be read. Acceptance: rotate, reencrypt, retire — the OIDC/LDAP secret of `main` still decrypts; mutation proves the test.
