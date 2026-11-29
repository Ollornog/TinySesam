---
type: Bug
title: Role removed and re-added between two permission checks stays unnoticed
status: erledigt
points: 2
id: B-22
milestone: M-3
created: '2026-11-28'
---
# B-22 — Role removed and re-added between two permission checks stays unnoticed

**Story points:** 2

Limit of B-20: _known_roles notices a removed role only when a permission is checked. If a role is removed and re-added with no check in between, its old assignments stay active. Fix: compare the role set in validate() or on configuration reload. Acceptance: test removes and re-adds a role without a check in between and the assignment is suspended.

## Done (M-3 S3)

- `TinySesamConfig.__setattr__`: setting a role field (`available_roles`, `signup_default_roles`, the three group maps,
  `oidc_clients`, `admin_delegates`, the top bar links, `apps`) tells every instance built from the configuration
  (weakly held, `_watch`), which looks at the roles at once (`_roles_seen_check` → `_known_roles`): a role that left
  suspends its assignments then. `validate()` takes the same look, for a list changed in place.
- Acceptance: `tests/test_admin_permissions.py` (f) B-22 — removed and re-added by two assignments with no check in
  between; removed in place, `validate()`, appended, `validate()`; assigned anew, held again; a closed instance
  does not reach for its database. Mutations: 4, 4 red.

Decisions:

- **The configuration tells its instances** instead of comparing in `router()`: a running instance may never build a
  router again, and the change is seen at the moment it happens.
- **A list changed in place is seen at `validate()`** — the documented step after any runtime change of the
  configuration; nothing can observe an in-place change without it.
