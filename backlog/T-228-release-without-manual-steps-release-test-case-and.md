---
type: Task
title: 'Release without manual steps: release test case and artifact checks as jobs'
status: erledigt
id: T-228
milestone: M-5
points: 5
created: '2026-12-02'
---
# T-228 — Release without manual steps: release test case and artifact checks as jobs

Release 0.34.0 still needed manual steps by the maintainer: the release test case (databases made by the previous release opened with HEAD, single and with tenants, plus the refusal without the instance key) and the artifact checks (SHA256SUMS, attestations of wheel, sdist and both images, image digests per platform, no latest tag, PyPI version, Go module on the proxy). Make both jobs of the release pipeline (the test case before the tag, the checks after publishing), red when one fails, with self-probes. Done when a release needs only the merge of the release pull request; M-5 records it.
