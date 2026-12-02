---
type: Bug
title: A write racing a rotation in another process may name the retired tenant key
status: erledigt
points: 2
id: B-31
milestone: M-4
created: '2026-12-02'
---
# B-31 — A write racing a rotation in another process may name the retired tenant key

**Story points:** 2 · found in M-4 S2 (T-204)

T-204 lets a process read the tenant's key generation before it seals a value. A process that read the number just
before another one rotated, and committed after that rotation had counted the old key's values in `retire`, stored a
value under a key that was then removed from the hoster database: unreadable for everyone afterwards — silent data
loss (a lost TOTP setup, a provider token).

## Done (2026-12-02, M-4 S2)

**The writer checks again after its commit and repairs** (the coordinator's second way, without locks across files).
The vault records per thread the key generation and keyring a value was sealed with; `Store._writing` asks it after
every write (`Vault.settle`). When the generation moved in between, the old key is still in memory: every value of
the tenant's file that names no key of the current keyring is written again with the active key
(`_tenant_base.KeyWatch.repair`, `reencrypt_file` on a connection of its own, compare-and-swap per row).

Why it closes the window: a `retire` whose count missed the value ran before the commit — and `add_key` before it
raised the generation, so the check after the commit sees it moved. A count after the commit sees the value and keeps
the old key (`kept`). Why not the lock variant: the value is sealed before the store takes its write lock (the
ciphertext is an argument of the SQL), so the check would have to move into every write path; and `retire` would hold
the tenant file's write lock while it writes the hoster database.

Costs: one more number read per write that sealed a value; the repair only after a rotation that raced a write.
`KeyWatch` replaces T-204's reloader function (the same reads, now as one object with the tenant's file path).

Proof: `tests/test_tenant_key_rotation.py` makes the window deterministic — a hook on B's read of the generation runs
A's whole `rotate_tenant_key` (rotate, reencrypt, count, retire: `kept == []`) before B seals and commits; afterwards no
value names the retired key and A and B read it. Mutation: the repair skipped in `Vault.settle` — the value names the
retired key, red.
