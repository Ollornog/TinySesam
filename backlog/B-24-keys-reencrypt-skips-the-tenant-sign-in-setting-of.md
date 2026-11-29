---
type: Bug
title: keys reencrypt skips the tenant_sign_in setting of main
status: erledigt
id: B-24
milestone: M-3
created: '2026-11-29'
---
# B-24 — keys reencrypt skips the tenant_sign_in setting of main

**Story points:** 1 · found in M-3 S2 (T-174)

The provider secret of the sign-in choice of a tenant is encrypted with the tenant key. For `main` that is the instance key, but `keys reencrypt` does not walk the setting `tenant_sign_in`. After a rotation and retiring the old key the provider secret of `main` can no longer be read. Acceptance: rotate, reencrypt, retire — the OIDC/LDAP secret of `main` still decrypts; mutation proves the test.

## Done (M-3 S3)

- `Store.reencrypt` (and so `tinysesam keys reencrypt`) rewrites the provider secrets of the setting `tenant_sign_in`
  (`_tenant_sign_in.reencrypt`; a choice changed meanwhile stays — read again just before the write, through the
  shared read path of settings); `--tenant <id>` names the context's tenant, `--db`
  is `main`.
- `ciphertext_counts` (what `keys list` shows and `keys retire --purpose vault` refuses on) and
  `ciphertext_kid_queries` (the restore check of a tenant backup, T-177) read the secrets inside the setting through
  SQLite's JSON functions — one list of places (`Store._ciphertext_places`).
- Acceptance: `tests/test_tenant_guards.py` (rotate, retire refused, reencrypt, retire, `main` starts and decrypts).

Decisions:

- **Counting, not only rewriting:** without the count `keys retire` would still have removed the key the secret needed
  had someone skipped `reencrypt`; with it the retire refuses as for every column.
