---
type: Task
title: "OIDC: skip a provider JWKS entry joserfc cannot load instead of failing the whole key set"
status: offen
points: 2
id: T-220
milestone: M-4
created: '2026-12-02'
---
# T-220 — OIDC: skip a provider JWKS entry joserfc cannot load instead of failing the whole key set

**Story points:** 2 · found in M-4 S2 (T-124, measured with joserfc 1.8.0)

`OIDCClient._jwkset` hands the provider's whole JWKS to `joserfc.jwk.KeySet.import_key_set`. joserfc 1.8.0 skips an
entry of an unknown key type (`AKP`, ML-DSA, RFC 9964 — joserfc issue #104 is fixed), but an `OKP` or `EC` entry with
a curve it does not know (e.g. a misspelt or future `crv`) raises `KeyError`, and a malformed entry raises
`ValueError` — the import fails as a whole, and with it every sign-in at that provider until the provider removes the
entry. The gate clients skip such an entry and keep the others (spec/gate-client.md §4.3); the OIDC client should do
the same.

Import entry by entry, skip (and log once, by `kid` and `kty`/`crv`) what joserfc refuses, keep the rest; a set with no
usable entry stays an error. Test with the mixed sets of `tests/test_crypto_agility.py` plus an unknown `crv`.

Done when: a provider set with one unloadable entry still verifies an ID token signed with another key of the set;
a set with none usable still refuses.
