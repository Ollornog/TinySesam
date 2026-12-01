---
type: Task
title: Rotate the key of a tenant
status: erledigt
points: 3
id: T-185
milestone: M-4
created: '2026-11-29'
---
# T-185 — Rotate the key of a tenant

**Story points:** 3 · found in M-3 S2 (T-177)

Each tenant has its own envelope key wrapped by the instance key; `keys rotate --tenant` refuses today. Add rotation of a tenant key with reencrypt of the tenant's secrets and retiring the old key, library and command line. `main` keeps the instance key and its rotation path.

## Done (2026-12-01, M-4 S1)

- Library: `Tenants.rotate_tenant_key(tenant_id, *, actor="")` (tier B, `library:` like `export_tenant`): new key at
  position 0, the old one behind it (rewrapped at its new position — the position is in the wrapping's context),
  `Store.reencrypt` over the tenant's file with the tenant's context (columns and the sign-in setting, B-24), then the
  previous keys nothing names are retired. Under `_opening` with the tenant dropped: refused while in use, requests
  wait. `main` refused (`reserved`).
- Command line: `keys rotate|retire --purpose vault --tenant` (`_tenant_files.key_command`) — the instance key's steps
  with a restart and `keys reencrypt --tenant` in between; `retire` counts the values of the file
  (`ciphertext_count_queries`) and refuses while one still names the key. `--tenant main` points to `--db`.
- A tenant's vault re-reads its keyring from the hoster database on an unknown key ID (`_tenant_base.reloader`, at most
  once per second), as `keys.reloader` does for the instance key file.
- Proof: `tests/test_tenant_key_rotation.py` (every secret of the file under the new key and readable, also after a
  new start; the pepper keeps its material; other tenants and `main` unchanged; in use and `main` refused; CLI steps
  with refusal before reencrypt and the re-read of a running service).
