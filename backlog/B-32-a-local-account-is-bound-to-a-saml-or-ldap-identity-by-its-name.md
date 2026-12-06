---
id: B-32
type: Bug
title: A local account with its own password, passkey or administrator right was bound to a SAML or LDAP identity by its name
status: erledigt
points: 3
milestone: M-5
severity: high
tags: [security, saml, ldap, federation, account-takeover]
created: '2026-12-06'
---
# B-32 — A local account was bound to a SAML or LDAP identity by its name

**Story points:** 3 · **Severity:** high (account takeover up to the administrator right; precondition: control of a name
at the configured SAML identity provider or in the LDAP directory, within the binding window) · found in the stage run
of [T-260](T-260-ceremony-paths-against-real-counterparts-with-the-1-0-candidate.md)

**Affected:** 0.20.0 to 0.36.1 (F-11 introduced case 4, "bind a still unbound account by its name"; in 0.20.x without a
limit, since 0.21.0 within `federation_name_binding_days`, default 30). Before 0.20.0 LDAP and SAML mapped by the
name altogether (the unprotected state F-11 closed).

## How it showed

On the stage's first start (fresh database, candidate `5c220d88`) the security log said "SAML: 1 account(s) without a
binding to an identifier of the source (of which 0 without a local password). Until … the next sign-in binds them via
the name". The one account was the local `admin`, created by `create_user` with a password just before.

## Repro (before the fix)

Fresh database, SAML on (the suites' test identity provider `tests/_saml_idp.py`, really signed assertions through
`POST /auth/saml/acs`), `create_user("admin", password=…, is_admin=True)`, then one round through the identity provider
with the NameID `admin`:
**Expected:** refused, the local administrator untouched.
**Actual:** 303, the account bound to the NameID, `/auth/me` = `admin` with `is_admin`.

The same for a local account with a password and no right, and for an administrator without own credentials.
LDAP: a directory entry `admin` with ANOTHER password than the local one bound the local administrator the same way
(the login route asks the directory after the local password did not match). OIDC: not affected — `preferred_username`
`admin` got an account `admin2`; OIDC never binds by the name, and its pre-creation binding by a verified address
(`_precreated_by_mail`) already refuses accounts with credentials, administrators and owners.

Exploit in one sentence: whoever controls a name at the configured SAML identity provider (self-registration, or an
administrator there) or in the LDAP directory took over the local account of the same name within the window — the
local administrator of a fresh installation included.

## Cause

Case 4 of `_resolve_foreign_identity` asks one door, `_rebinding_reason`. It knew self-chosen names (G2-N), names from
another source, the deadline (G1) and the holder's own unlinking (T-99) — not whether the account already has a holder
here. `federation_bind_existing` reported accounts with a local password only, with exactly that reason ("their name may
belong to a different person than the entry in the directory"), but the sign-in path bound them. The deadline is no
protection on a new installation: it runs from the first start with the source enabled, and each account has its own
from its creation.

## Fix

`_rebinding_reason` refuses, in the one decision for sign-in and existing-account binding:
- `local_sign_in` — the account has its own local password or passkey (`_has_local_sign_in`);
- `privileged_account` — the account carries the administrator, owner or service right.

The source's own origin placeholder is exempt (the source mapped the account itself before). `federation_unbind` lifts
both, as it lifts the other reasons: the operator's explicit step. A pre-created account without own credentials and
rights (also one with roles) keeps binding — that is pre-creation. `federation_bind_existing` keeps reporting accounts
with a local password under `local_password`; an administrator now lands in `refused` with `privileged_account`. The
startup line counts only the accounts the next sign-in could really bind and stays silent when there are none (the
local administrator of a fresh installation no longer shows up as "binds via the name").

Upgrade note: an installation that switches local accounts over to LDAP or SAML no longer gets them bound at the first
sign-in. The sign-in is refused; the security log line names `auth.federation_unbind(source, user_id)`, which opens the
account for the next sign-in.

## Tests

`tests/test_federation_legacy.py`, section "B-32": SAML with a local password, an administrator with and without a
password, a passkey-only account, a service account (all refused with the reason in the audit line); a pre-created
account with a role still binds; `federation_unbind` opens; LDAP with another directory password refused, the local
password still works; OIDC gets its own account; `federation_bind_existing` refuses the administrator and reports the
password; the startup line of a fresh installation is silent; through the real ACS with the test identity provider. The
operator-renamed account with a local password ("olaf") now proves the refusal and the explicit binding afterwards.

Mutation (each restored from a saved copy): without `local_sign_in` 6 checks red, without `privileged_account` 3, the
startup line counting every unbound account 2, the `local_password` report bucket gone 3, the placeholder exemption gone
1.
