---
type: Task
title: "diagnose: report whether outgoing TLS offers the hybrid post-quantum group"
status: erledigt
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

## Result (2026-12-02)

- `tinysesam/_diagnose.py`: `_tls_offer()` lets the default context write its ClientHello into an `ssl.MemoryBIO` and
  reads supported groups and key shares from it (`_client_hello_groups`) — works on every Python, no network, no file;
  the report's environment section names the OpenSSL and "offered with a key share" / "offered, without a key share" /
  "not offered (needs OpenSSL 3.5 or later)".
- `tests/test_diagnose.py`: the parser on built ClientHellos with and without 0x11EC, the three wordings, this Python's
  own line in the report, OpenSSL < 3.5 never "offered"; mutations (the supported_groups type changed, the condition
  negated) turn it red. `tests/test_quickstart.py`: the gateway image reports "offered with a key share".
- Measured: Python 3.13.5 / OpenSSL 3.0.16 → not offered; the gateway image (Python 3.15.2 / OpenSSL 3.5.9) → offered
  with a key share.
