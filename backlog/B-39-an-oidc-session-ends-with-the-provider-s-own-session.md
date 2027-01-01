---
type: Bug
title: An OIDC session ends with the provider's own session
status: erledigt
id: B-39
milestone: M-5
points: 5
created: '2027-01-01'
---
# B-39 — An OIDC session ends with the provider's own session

Found in operation: behind Pocket ID (v3) a gateway session with `session_ttl_hours=720` and `session_ttl_sliding` ended about an hour after the sign-in, and the provider asked for the passkey again. Cause: TinySesam asked for `openid profile email groups` without `offline_access`. Pocket ID (like Keycloak) binds such a grant to its browser session (`validateGrantSession`, and the expiry alarm revokes the grants of an ended session); its "session duration" (60 minutes in the installation, fixed from the sign-in, "remember this device" only drops the idle timeout) ran out, the next refresh exchange got `400 invalid_grant`, and TinySesam read it as a revocation (`oidc_revoked reason=invalid_grant`). Fix: `oidc_offline_access` (default on) adds `offline_access` to every client's authorization request when the re-check is on and the provider lists the scope in `scopes_supported`; revocation (blocked, deleted, group withdrawn, sign out everywhere) still ends the session. `tests/test_oidc_offline_access.py` reproduces the hour against a provider stand-in with Pocket ID's rules; red on 0.40.0.
