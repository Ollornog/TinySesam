---
type: Task
title: "diagnose: report whether outgoing TLS offers the hybrid post-quantum group"
status: offen
points: 1
id: T-221
milestone: M-4
created: '2026-12-02'
---
# T-221 — diagnose: report whether outgoing TLS offers the hybrid post-quantum group

**Story points:** 1 · found in M-4 S2 (T-124, docs/crypto.md "Transport")

The gateway image offers X25519MLKEM768 on its outgoing connections (Python 3.15, OpenSSL 3.5, measured). In library
mode TinySesam uses the OpenSSL of the platform's Python: with OpenSSL 3.0 (measured: Python 3.13.5 / OpenSSL 3.0.16)
the connections to the provider, the mail server and LDAP are classical only — recordable today, decryptable later
(HNDL). Nothing tells the operator.

`tinysesam diagnose` gets one line: the `ssl` module's OpenSSL version and whether its default context offers
X25519MLKEM768 (OpenSSL ≥ 3.5; Python ≥ 3.15 can ask `SSLContext.get_groups()`), as a note, not an error.

Done when: diagnose names the OpenSSL version and says "hybrid post-quantum key exchange: offered / not offered"; a
test covers both answers.
