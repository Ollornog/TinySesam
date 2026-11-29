---
type: Bug
title: A tenant administrator can raise rate_limit_max above the shared address budget
status: offen
id: B-25
milestone: M-3
created: '2026-11-29'
---
# B-25 — A tenant administrator can raise rate_limit_max above the shared address budget

**Story points:** 1 · found in M-3 S2 (T-175)

The sign-in budget per address is shared across all tenants (`rate_limit_max` of the instance). A tenant administrator can still set a higher `rate_limit_max` for the own tenant. Cap the shared address limiter at the instance value. Acceptance: tenant sets a higher value, the shared budget still refuses at the instance value.
