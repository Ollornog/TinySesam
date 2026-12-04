---
id: T-257
type: Task
title: Remove the opentelemetry-api exclusion once a fixed release exists
status: offen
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
`deploy/gateway/requirements.in` exclude the release (`opentelemetry-api!=1.46.0`, with entries in
`.github/abhaengigkeiten.json`; `tests/test_repo.py` keeps both exclusions equal and the image's pin off it).

Remove the exclusion (both files, both allow entries, the CHANGELOG says so) when a FastAPI or an opentelemetry-api
release fixes it. Check: in a fresh environment with the newest FastAPI and the newest opentelemetry-api (without the
exclusion), a hello-world FastAPI app answers `200` through the `TestClient`; then the full suite. No upstream issue
from this repository.
