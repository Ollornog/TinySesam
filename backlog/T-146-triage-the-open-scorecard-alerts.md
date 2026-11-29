---
id: T-146
type: Task
title: "Triage the open Scorecard alerts"
status: erledigt
points: 2
milestone: M-3
tags: [ci, scorecard]
created: 2026-11-28
---
# T-146 — Triage the open Scorecard alerts

**Story points:** 2 · **Estimate:** 2–4 h · **Milestone:** [M-7](M-7-after-1-0.md)

15 Scorecard alerts are open in code scanning: 11 × Pinned-Dependencies (workflows, Dockerfile), one each for
Code-Review, Fuzzing, Vulnerabilities and CII-Best-Practices. The hygiene test guards nine achieved criteria.

## Content
- Fix the Pinned-Dependencies findings that are real; record the others with a reason (or a backlog entry) instead of
  leaving them open.

## Acceptance
- No open Scorecard alert without a fix or a recorded reason.

## Done (M-3 S3)

- Vulnerabilities: Go's `x/crypto` v0.59.0 in `deploy/forward-auth/caddy-gate` (GO-2026-5932; govulncheck clean
  afterwards); go-jose v4 was already v4.1.6. go-jose v3 has no fixed version (Caddy's internal PKI, not called).
- The other 14 alerts recorded with their reason in `.github/codeql/accepted.md` ("Accepted Scorecard alerts") and
  dismissed through the API after the merge: 11 × Pinned-Dependencies (the tree under test in CI, the local package
  in the Dockerfile, the SBOM install of the built wheel — the shipped image and the audit tools are hash-pinned),
  Fuzzing (T-121), Code-Review (one maintainer; T-123), CII-Best-Practices (T-30), Vulnerabilities (go-jose v3).
- `tests/test_repo.py` checks the Scorecard rows like the CodeQL rows. Mutation (the check without Scorecard rule
  names): 1, 1 red.

Decision: **one table for every code-scanning alert dismissed by hand**, CodeQL and Scorecard alike.
