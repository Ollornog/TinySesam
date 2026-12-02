---
id: T-124
type: Task
title: "Crypto inventory and post-quantum readiness (harvest now, decrypt later)"
status: erledigt
points: 5
milestone: M-4
blocked_by: [T-112]
tags: [security, crypto, pq]
created: 2026-11-23
---
# T-124 — Crypto inventory and post-quantum readiness (harvest now, decrypt later)

**Story points:** 5 · **Estimate:** 8–12 h (not measured) · **Milestone:** [M-4](M-4-trust-hardening-and-launch.md)

Know every place that uses cryptography and keep the algorithms exchangeable, so the move to post-quantum
algorithms is a configuration change, not a rewrite.

## Content
- Inventory: every key, signature, MAC, hash and cipher in the core, the gate and approval tokens, the vault, the
  OAuth server and the clients — algorithm, key size, where the key lives, how it rotates (ADR-12).
- Transport: measure which TLS groups the shipped templates and the gateway image offer (hybrid X25519MLKEM768 in
  Caddy and Go; OpenSSL 3.5 or later in the image for outgoing connections).
- Agility: `alg` and `kid` exchangeable for every signed token (gate, approval, OAuth); a test that a second
  algorithm can be added without a format break.
- A plan (not a build) for ML-DSA in JOSE once the IETF drafts are final; passkeys are watched, not changed.

## Acceptance
- `docs/crypto.md` with the inventory; a test fails when a new cryptographic call appears outside the inventory;
  measured TLS groups recorded; the agility test green.

## Result (2026-12-02)

- [`docs/crypto.md`](../docs/crypto.md): 9 key entries, 22 use entries (vault, gate/approval/service/OIDC/SAML/passkey/
  trusted-browser signatures, digests, passwords, TOTP, TLS, the four clients), 97 call sites; quantum risk per entry;
  deadlines of NIST IR 8547 (final 2026-10-27) and BSI TR-02102-1 (2026-01).
- `tests/test_crypto_inventory.py`: red on a call outside the list (self-probes for Python, JavaScript in the package,
  Go, Rust, TypeScript, PHP) and on a template that lists TLS groups without X25519MLKEM768; mutation: a planted
  `hashlib.md5` and a `curves x25519 secp256r1` line each turn it red.
- Measured: quickstart Caddy 2.11.9 → X25519MLKEM768 (Go 1.27.4 and OpenSSL 3.5.9 clients; X25519-only still
  connects); the gateway image's httpx/urllib (OpenSSL 3.5.9) offer X25519MLKEM768 first and negotiate it; library
  mode on OpenSSL 3.0.16 offers no hybrid group. `tests/test_quickstart.py` checks the group in the stack (mutation with
  `curves`: red).
- `tests/test_crypto_agility.py` green; JWKS vectors `next-alg-ec`, `next-alg-akp` green in Python, Go, JS, PHP, Rust.
- Follow-ups: [T-220](T-220-oidc-skip-a-provider-jwks-entry-joserfc-cannot-load.md) (2 SP),
  [T-221](T-221-diagnose-reports-whether-outgoing-tls-offers-the-hybrid-group.md) (1 SP),
  [T-222](T-222-hybrid-post-quantum-signatures-for-tinysesam-s-own-tokens.md) (8 SP, waits for upstream).
