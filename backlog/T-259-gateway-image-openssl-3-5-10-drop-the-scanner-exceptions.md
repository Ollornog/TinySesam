---
id: T-259
type: Task
title: "Gateway image on OpenSSL 3.5.10 — drop the nine scanner exceptions before 2026-12-19"
status: erledigt
points: 2
milestone: M-7
tags: [supply-chain, images, deadline]
created: 2026-12-05
---
# T-259 — Gateway image on OpenSSL 3.5.10 — drop the nine scanner exceptions before 2026-12-19

**Story points:** 2 · **Estimate:** 2–4 h · **Deadline:** 2026-12-19 · **Milestone:** [M-7](M-7-after-1-0.md)

The gateway image carries `libssl3t64` 3.5.9-1~deb13u1 from the pinned distroless runtime base and the python slim
build stage. The image scan (`release.yml`, job `image-probe`) reports nine High findings, fixed in Debian
3.5.10-1~deb13u1. `.grype.yaml` accepts them with nine rules, each `until 2026-12-19` (#633); on 2026-12-05 no newer
upstream digest carried the fix. After the date the scan turns red again. M-7 asks for "no expired scanner exception".
The Caddy gate image needs no rule (rebuilt in 0.36.1). Precedent: [T-118](T-118-grype-exception-libc6-expires.md).

## Content
- Bump the pinned digests of the distroless and python slim bases as soon as rebuilt images carry 3.5.10 (Dependabot's
  digest bump, or by hand when the upstream digest exists before Dependabot's next run).
- Remove the nine rules from `.grype.yaml` and the time-boxed entry from the CHANGELOG's security section.
- Cut a patch release with the rebuilt gateway image (rollout of consumers is not part of this entry).
- If the bases are still not rebuilt shortly before 2026-12-19: a new, dated decision by the maintainer, never a
  silent extension of the date.

## Acceptance
- `image-probe` green on the gateway image without any rule in `.grype.yaml`; `scripts/_grype_exceptions.py
  --report` reports nothing left over.
- A patch release whose gateway image carries `libssl3t64` 3.5.10 or newer (measured in the image, not assumed).
