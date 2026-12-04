---
type: Task
title: "Hybrid post-quantum signatures for TinySesam's own tokens (gate, approval, service keys)"
status: offen
points: 8
id: T-222
milestone: M-7
created: '2026-12-02'
---
# T-222 — Hybrid post-quantum signatures for TinySesam's own tokens (gate, approval, service keys)

**Story points:** 8 (estimate; depends on the libraries then) · from T-124 · **waits for upstream** · checked 2026-12-04: draft-ietf-jose-pq-composite-sigs-07 is still a working group draft, not an RFC

The plan of docs/crypto.md ("Plan: post-quantum signatures"): the gate token, the approval confirmation and the service
keys move to a composite ML-DSA + classical signature (BSI TR-02102-1: post-quantum signatures only hybrid), never pure
ML-DSA. Deadlines: classical signatures deprecated after 2030 (NIST IR 8547), recommended until the end of 2035 (BSI).

Starts when all of these hold: draft-ietf-jose-pq-composite-sigs is an RFC; joserfc signs and verifies it; the gate
clients' libraries (Go, Rust, WebCrypto, libsodium or a successor) and caddy-jwt at the proxy verify it.

Then: a signing purpose with a composite key (`keys.SIGNING`), `alg` from the key in `gate.issue` and
`approval_token.issue`, the new `alg` in every allow-list, spec/gate-client.md and the vectors, the four clients, the
token size limit (an ML-DSA-65 signature is 3309 bytes, the client limit is 4096 bytes), and the rollout: publish the
key, update the clients, then sign with it.
