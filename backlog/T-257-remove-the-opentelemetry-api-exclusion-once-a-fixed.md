---
id: T-257
type: Task
title: Remove the opentelemetry-api exclusion once a fixed release exists
status: erledigt
points: 1
milestone: M-7
tags: [dependencies]
created: 2026-12-04
---
# T-257 — Remove the opentelemetry-api exclusion once a fixed release exists

**Story points:** 1 · **Milestone:** [M-7](M-7-after-1-0.md)

On 2026-12-04 opentelemetry-api 1.46.0 broke every FastAPI 0.165.x app: FastAPI calls `get_logger("fastapi", …,
schema_url=…)` with three positional arguments, 1.46.0 takes one — a `TypeError` on every request. The CI was red in
every job that installs afresh; so was any new installation of TinySesam. `pyproject.toml` and
`deploy/gateway/requirements.in` exclude the release (`opentelemetry-api>=1.45.2,!=1.46.0`, with entries in
`.github/abhaengigkeiten.json`; `tests/test_repo.py` keeps both equal, demands the floor and keeps the image's pin off
the excluded release; `tests/test_packaging.py` holds the floor 1.45.2).

**Keep the floor when the exclusion goes.** The first form, the exclusion alone (#620), let the audit's lowest allowed
resolution (`floor`) pick opentelemetry-api 1.0.0 — CVE-2026-114603 (fixed in 1.45.1) and CVE-2026-126360 (fixed in
1.45.2); the closing PR of S8 was red on it. The declaration stays `opentelemetry-api>=1.45.2` for as long as the floor
resolution would otherwise choose a vulnerable version (FastAPI's own floor `>=1.44.0` would); drop it altogether only
when FastAPI's floor is safe on its own.

Remove the exclusion (`,!=1.46.0` in both files; the CHANGELOG says so) when a FastAPI or an opentelemetry-api
release fixes it. Check: in a fresh environment with the newest FastAPI and the newest opentelemetry-api (without the
exclusion), a hello-world FastAPI app answers `200` through the `TestClient`; then the full suite. No upstream issue
from this repository.

## Done (2026-12-04)

opentelemetry-api 1.46.1 (released 2026-12-04) fixes the break. `,!=1.46.0` removed from `pyproject.toml` and
`deploy/gateway/requirements.in`; the floor `>=1.45.2` stays in both (the guard in `tests/test_repo.py` keeps them equal
and still accepts an exclusion only next to a floor). Evidence: fresh environment with FastAPI 0.165.1 and
opentelemetry-api 1.46.1, no exclusion → hello world `200` through the `TestClient`; the audit's newest (1.46.1) and floor
(1.45.2) resolutions → pip-audit finds nothing; full suite green.
