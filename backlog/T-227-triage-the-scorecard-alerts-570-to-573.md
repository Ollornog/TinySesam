---
type: Task
title: Triage the Scorecard alerts 570 to 573
status: offen
id: T-227
milestone: M-7
points: 1
created: '2026-12-02'
---
# T-227 — Triage the Scorecard alerts 570 to 573

OpenSSF Scorecard raised four alerts on 2026-12-01: PinnedDependenciesID at .github/workflows/ci.yml (two installs) and deploy/saml-server/Dockerfile, and SASTID (not every commit checked by a SAST tool). Fix in code where it holds, else dismiss with reason and record in .github/codeql/accepted.md, as in T-146.
