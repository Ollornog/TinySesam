---
type: Task
title: Sprint lane skips gate-caddy even for changes under deploy/ and the Docker suites
status: erledigt
points: 2
id: T-205
milestone: M-7
created: '2026-12-02'
---
# T-205 — Sprint lane skips gate-caddy even for changes under deploy/ and the Docker suites

**Story points:** 2 · found in M-4 S1 (T-194)

The fast lane of the sprint branch skips the job `gate-caddy` (Docker suites `test_quickstart`, `test_proxies`, `test_saml_image`) also for pull requests that change `deploy/` or those suites, so the container acceptance first runs in the closing pull request. Run `gate-caddy` in the sprint lane when such paths change; prove it with a probe pull request.
