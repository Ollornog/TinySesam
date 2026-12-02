---
type: Task
title: 'Trust this browser: skip the second factor for a set number of days'
status: offen
points: 5
id: T-209
milestone: M-4
created: '2026-12-02'
---
# T-209 — Trust this browser: skip the second factor for a set number of days

**Story points:** 5 · PO 2026-12-02 · optional, off by default · T-208 binds it to a WebCrypto key

Many providers offer "don't ask again on this computer" (Google, Microsoft Entra up to 365 days, Okta, Auth0 30 days): a cookie in the browser, the password stays required, only the second factor is skipped for a period.

- Switch `mfa_remember_days` (0 = off, the default); after a successful second factor the form offers "trust this browser for N days".
- The cookie carries a random token; the database keeps only a peppered digest bound to account and expiry.
- Never a replacement for a fresh confirmation: `_require_fresh` (new access, administration actions, T-156) still asks for the real factor.
- Switchable off for administrators (role levels) and per tenant.
- Account page lists the trusted browsers with revoke; all trust ends on password change, factor reset, "sign out everywhere", lock by an administrator.
- Own security event "second factor skipped by trusted browser" (log atom, fail2ban unaffected).

Done when: tests for every end of trust, mutation proof for the digest check and the expiry, browser test of the checkbox and the account page list (strict CSP), docs in both READMEs and OPERATIONS.
