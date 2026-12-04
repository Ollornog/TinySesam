---
type: Task
title: 'CI: the xmlsec system package step survives a runner without Ubuntu archives or a flaky mirror'
status: offen
id: T-258
points: 2
milestone: M-7
created: '2026-12-04'
---
# T-258 — CI: the xmlsec system package step survives a runner without Ubuntu archives or a flaky mirror

**Story points:** 2 · from the pipeline register (review 2026-12-04)

Seen twice in the pipeline register (2026-11-24 PR #351 run 45309642091: `apt-get update` listed only a third-party package source, no Ubuntu archives — exit 100; 2026-11-29 PR #503 run 46241767322: fetching libxmlsec1 from the Ubuntu security archive failed). The step "System package for SAML (xmlsec)" in ci.yml, nightly.yml and release.yml already sets `Acquire::Retries=3` and a timeout, which does not cover a runner whose sources list lacks the Ubuntu archives. Make the step retry the whole `update` + `install` a bounded number of times and, when the archives are missing, say so loudly (name the cause in the log) instead of a bare exit 100 — or take the package from a pinned image. No retry of a red run, no `|| true`. Done when a simulated missing archive (mutation: empty sources list) is reported with its cause and a transient fetch error is survived.
