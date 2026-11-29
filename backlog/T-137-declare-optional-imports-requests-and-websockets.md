---
id: T-137
type: Task
title: "Declare the optional imports: requests in client.py, websockets in tools/oauth-e2e"
status: erledigt
points: 1
milestone: M-3
tags: [dependencies, packaging]
created: 2026-11-27
---
# T-137 — Declare the optional imports

**Story points:** 1 · **Estimate:** 1–2 h · **Milestone:** [M-7](M-7-after-1-0.md)

The unused-dependency check notes two imports without a declaration: `requests` in `tinysesam/client.py` (optional,
imported only when used) and `websockets` in `tools/oauth-e2e`. Today they are notes, not findings.

## Content
- `requests` as an extra (or a documented optional import with the exception and its reason in
  `.github/abhaengigkeiten.json`); `websockets` declared for the tool.

## Acceptance
- The check lists neither import as a note any more.

## Done (M-3 S3)

- Extra `client = ["requests>=2.32"]` (`ServiceClient.requests_auth()`), extra `oauth-e2e = ["websockets>=15",
  "uvicorn>=0.30"]` for `tools/oauth-e2e`; the tool's README installs `.[all,oauth-e2e]`; `tests/e2e_stage.py`
  protects its `websockets` import (the hygiene check of extras imports).
- `scripts/_abhaengigkeiten.py --nur python`: neither `requests` nor `websockets` is noted any more, 0 open.

Decision: **named after the tool, not `e2e`** — the check reads an extra called `e2e` as a dev group and would still
note the import in `tools/` as "dev dependency in app code". `requests` stays out of `[all]`: the client speaks
through the standard library and `httpx`.
