---
id: T-266
type: Task
title: The rejection log line of a name binding still points to federation_bind_existing for accounts it cannot bind
status: erledigt
points: 1
milestone: M-5
tags: [federation, saml, ldap, logging]
created: 2026-12-06
---
# T-266 — The rejection log line of a name binding names only the fitting way

**Story points:** 1 · **Milestone:** [M-5](M-5-api-stable-1-0.md) · follows [B-32](B-32-a-local-account-is-bound-to-a-saml-or-ldap-identity-by-its-name.md)

Since B-32 the rejection of a name binding (`_name_binding_permitted` in `tinysesam/_manager_ldap.py`) ends its log
line with `auth.federation_bind_existing(source)`. For the reasons `local_sign_in` and `privileged_account` that hint
does not help: `federation_bind_existing` refuses those accounts too. Only `federation_unbind` lifts them.

## Done when
- The line names, per reason, only the way that works (`federation_unbind` for `local_sign_in` and
  `privileged_account`; the existing hint stays for the reasons it fits).
- A test holds the text per reason; a mutation (hint back for the two reasons) turns it red.
