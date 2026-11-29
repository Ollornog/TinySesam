---
type: Bug
title: A tenant administrator can raise rate_limit_max above the shared address budget
status: erledigt
id: B-25
milestone: M-3
created: '2026-11-29'
---
# B-25 — A tenant administrator can raise rate_limit_max above the shared address budget

**Story points:** 1 · found in M-3 S2 (T-175)

The sign-in budget per address is shared across all tenants (`rate_limit_max` of the instance). A tenant administrator can still set a higher `rate_limit_max` for the own tenant. Cap the shared address limiter at the instance value. Acceptance: tenant sets a higher value, the shared budget still refuses at the instance value.

## Done (M-3 S3)

- `_rate_ok` takes the shared per-address budget as `min(tenant's rate_limit_max, instance's)` and always the
  instance's `rate_limit_window_sec`; the instance's values are `main`'s hardening settings, read read-only from its
  file (`Tenants._instance_budget`, carried by `_TenantLimiter.instance_budget`).
- Found while measuring: `_rate_ok` chose the shared limiter with `or`, and an in-memory limiter without keys is
  falsy — the first address check of a fresh instance counted in the tenant's own namespace (one attempt more).
  Now `is None`.
- Acceptance: `tests/test_tenant_guards.py` (a tenant's 1000 refused at the instance's 4, its own 1-second window
  does not reopen the bucket, a tenant's 3 applies).

Decisions:

- **Cap, not refuse:** the tenant administrator's value stays settable (it still applies when stricter); the panel needs
  no new rule. The window is never the tenant's: the Redis limiter keys a bucket by its window, so another window would
  be another bucket.
