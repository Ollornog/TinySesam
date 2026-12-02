---
type: Task
title: Trusted browser bound to a non-extractable WebCrypto key
status: offen
points: 3
blocked_by: [T-209]
id: T-208
milestone: M-4
created: '2026-12-02'
---
# T-208 — Trusted browser bound to a non-extractable WebCrypto key

**Story points:** 3 · PO 2026-12-02 · builds on [T-209](T-209-trust-this-browser-skip-the-second-factor-for-a-se.md)

A copied trust cookie alone should not skip the second factor. The browser creates a non-extractable WebCrypto key pair when trust is granted (private key stays in IndexedDB, not exportable), TinySesam stores the public key with the trust row and asks for a signature over a fresh challenge at the next sign-in. Without a valid signature the trust does not count. Browsers without WebCrypto fall back to the cookie-only trust only if the operator allows it. Strict CSP: the script carries the nonce. Compare with Device Bound Session Credentials (Chrome) and say in the docs why this is not a replacement.

Done when: a copied cookie without the key gets the second factor asked (test), signature replay refused (challenge single use), mutation proof, browser test.
