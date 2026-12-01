---
type: Bug
title: 'test_tenant_acceptance depends on time: the kept code of the kit expires before own() redeems it'
status: erledigt
id: B-29
milestone: M-7
created: '2026-12-01'
---
# B-29 — test_tenant_acceptance depends on time: the kept code of the kit expires before own() redeems it

**Story points:** 2 · from wiki todo @1165e9 (2026-12-01)

tests/test_tenant_acceptance.py builds Kit.kept_code during set-up; own() redeems it only after the sweep of all routes. On a slow runner the 60 s code lifetime runs out first and the test fails. It blocks the uv pin raise in ci-infra (#423). Fix: create the code right before it is redeemed, or let the kit set the clock; no longer lifetime as the fix. Proof: mutation with a short lifetime turns the old test red, the new one stays green.
