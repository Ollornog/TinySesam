---
id: T-241
type: Task
title: "Browser test for related origin requests over TLS"
status: erledigt
points: 3
milestone: M-7
tags: [passkeys, tests]
created: '2026-12-04'
---
# T-241 — Browser test for related origin requests over TLS

**Story points:** 3 · found in [T-191](T-191-related-origin-requests-for-alias-hosts-of-a-forei.md)

T-191 is proven by subject tests: the document, the configuration check and a passkey ceremony signed as a browser
signs it from the related origin. A real browser was not driven: Chrome fetches `/.well-known/webauthn` only over
https and refuses WebAuthn on a page with a certificate error, and the browser suites serve plain http. A suite with
a throwaway CA (its certificate trusted by Chrome through `--ignore-certificate-errors-spki-list` or a test profile),
two host names mapped to 127.0.0.1 and a CDP virtual authenticator would show the whole path: the alias page calls
`navigator.credentials.get` with the primary RP ID, Chrome fetches the document and the sign-in succeeds — and fails
for an alias the document does not list.
