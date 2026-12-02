---
type: Task
title: "OIDC: skip a provider JWKS entry joserfc cannot load instead of failing the whole key set"
status: erledigt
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

## Result (2026-12-02)

- `tinysesam/oidc.py` `_import_jwks`: the whole import first; when joserfc refuses it, entry by entry — a refused entry
  is skipped and logged (kid, kty, crv, the error class), the rest is the key set. No usable key (also `{"keys": []}`
  from a 200, which used to be cached) and a document without a `keys` list are a `ConfigError`, not cached.
- `tests/test_oidc_jwks.py` section 14 through the real `exchange()`: RS256 and ES256 sign-ins succeed next to an unknown
  `crv`, an unknown EC curve and a broken RSA entry; the skipped kids are logged; a token under a skipped kid is
  refused; no usable key → error, not cached. Mutation (the plain `KeySet.import_key_set` back): red.
- Gate clients (Go, Rust, JS, PHP) and the Python gate client: no such problem — they check `kty`/`crv` per entry
  before decoding (spec/gate-client.md §4.3). New vector `skip-crv-unknown` (`crv` `Ed9999`) green in all of them.
- Services (T-60/ADR-13) register one public JWK each, checked at pairing (only OKP/Ed25519, EC/P-256) — no foreign key
  set is loaded there. The approval and gate key sets are TinySesam's own, read by the gate clients.
