---
type: Bug
title: 'client-rust: curve25519-dalek 5.0.0 hits RUSTSEC-2026-0620, sha2 0.11.2 is yanked'
status: erledigt
id: B-28
milestone: M-7
created: '2026-12-01'
---
# B-28 — client-rust: curve25519-dalek 5.0.0 hits RUSTSEC-2026-0620, sha2 0.11.2 is yanked

**Story points:** 1 · found 2026-12-01 (main red, client-rust run 46647911335)

cargo audit in the client-rust job fails on main: curve25519-dalek 5.0.0 has RUSTSEC-2026-0620 (scalar multiplication bug in the AVX-512 backend, patched in >=5.1.0) and sha2 0.11.2 is yanked. Raise both in clients/rust/Cargo.lock (Dependabot may already carry it), check the client's signature tests still pass, main green again.
