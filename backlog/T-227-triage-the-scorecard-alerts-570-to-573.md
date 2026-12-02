---
type: Task
title: Triage the Scorecard alerts 570 to 573
status: erledigt
id: T-227
milestone: M-7
points: 1
created: '2026-12-02'
---
# T-227 — Triage the Scorecard alerts 570 to 573

OpenSSF Scorecard raised four alerts on 2026-12-01: PinnedDependenciesID at .github/workflows/ci.yml (two installs) and deploy/saml-server/Dockerfile, and SASTID (not every commit checked by a SAST tool). Fix in code where it holds, else dismiss with reason and record in .github/codeql/accepted.md, as in T-146.

## Done (M-4 S4)

Scan of 2026-12-01 (commit aa1652d); every alert dismissed as "won't fix" with its reason and recorded in
`.github/codeql/accepted.md` ("Accepted Scorecard alerts"):

- 570 `deploy/saml-server/Dockerfile:30`: the recipe of an operator's own SAML image installs the version the operator
  names; a hash lock would bind it to one release. The published image stays hash-locked.
- 571 `ci.yml:206` (today 235) and 572 `ci.yml:311` (today 353): the tree under test in the browser job and in the SAML
  recipe's step, as 368.
- 573 SAST (15 of 30 commits): the sprint lane's CodeQL run (T-139) uploads nothing, so the code scanning app's check
  run Scorecard counts is missing on sprint pull requests (measured: #561 has only the Actions jobs, #558 into main
  also `github-advanced-security / CodeQL`). The closing pull request analyses every sprint commit.
