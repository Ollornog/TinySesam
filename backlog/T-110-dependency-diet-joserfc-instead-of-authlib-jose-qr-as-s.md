---
id: T-110
type: Task
title: "Dependency diet: joserfc instead of authlib.jose, QR as SVG without Pillow, SAML as its own image variant"
status: erledigt
points: 5
milestone: M-4
blocked_by: [T-112]
tags: [dependencies, supply-chain]
created: 2026-11-23
---
# T-110 — Dependency diet: joserfc instead of authlib.jose, QR as SVG without Pillow, SAML as its own image variant

**Story points:** 5 · **Estimate:** 8–12 h (from the concept, not measured) · **Milestone:** [M-4](M-4-trust-hardening-and-launch.md)

Cheap supply-chain gains found by the Python-versus-Go analysis ([ADR-15](ADR-15-python-core-stays-clients-stay-thin-no-go-rewrite.md)); independent of the stages.

## Content
- Replace `authlib.jose` by `joserfc` (already a dependency of `[services]`). Check that the ID token validation keeps every rule: fixed algorithm, `exp` required, `azp`.
- Draw the QR code as SVG through `qrcode` without Pillow (drops a large C library).
- ~~SAML only in its own image variant~~ — moved to T-97 (see below).

## Acceptance
- Gateway image without Authlib and Pillow, all tests green, pip-audit and image scan show the smaller surface; mutation proof for the token rules.

## Roadmap (2026-11-23)

Moved to [M-4](M-4-trust-hardening-and-launch.md) (later, not on the critical path). The SAML image variant is part of
[T-97](T-97-stage-s1-the-server-can-do-everything-toml-configuratio.md) (the server builds both images); this entry
keeps joserfc and the QR code without Pillow.

## Result (2026-12-02)

- `tinysesam/oidc.py` checks ID tokens with joserfc: `_registry()` (the fixed asymmetric list, `HS*`/`none` refused
  at construction) and `_verify()` (signature, `iss`, `aud`, `exp` required, `iat`/`nbf`, 60 s tolerance); `azp` and
  the nonce stay with `_check_audience` and `exchange`. authlib is no longer used anywhere — `[oidc]`, `[gateway]` and
  `[all]` name `joserfc>=1.7.6`, the gateway lock list drops authlib.
- `tinysesam/totp.py` draws the QR as SVG from qrcode's matrix (`qr_svg`, `qr_data_uri`), `[qr]` = `qrcode>=7`.
- Mutation proof per rule in `tests/test_oidc_jwks.py` (sections 4, 7, 10, 11, 13): algorithm list, symmetric guard,
  `exp`, `iss`, `aud` (in `_verify` and the floor), `azp`, nonce, tolerance (0 and unbounded), lenient header check —
  each removed rule turns its line red.
- Gateway image: 25 → 24 Python distributions, pip-audit 0 → 0, Grype 59 → 59 (all in the base: Debian libraries and
  the interpreter, none in a Python package). Pillow was never in the image (`[gateway]` has no QR).
