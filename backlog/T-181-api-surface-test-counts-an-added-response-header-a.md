---
type: Task
title: API surface test counts an added response header as additive
status: erledigt
points: 2
id: T-181
milestone: M-3
created: '2026-11-28'
---
# T-181 — API surface test counts an added response header as additive

**Story points:** 2 · follow-up of M-3 S1

The surface test reports a new response header on an http.forward entry as BREAK (seen with X-TinySesam-Gate-Token in T-84). An added header is additive; a removed or renamed one breaks. Acceptance: self-probes for added (no break) and removed (break).

## Done (M-3 S3)

- `tests/test_api_surface.py`: `only_added_headers` — a forward scenario (`http.forward`) whose status and every
  header and `Name: value` part of before are still there, with headers added, is an extension; a removed, renamed or
  changed header or another status stays a break. Only for `http.forward`.
- Self-probes `self_check_forward_headers`: added header, added part → extension; removed, renamed, other status,
  changed value → break; the same change outside `http.forward` → break. Mutations: 2, 2 red.

Decision: **only the forward answers** — they are what a proxy copies; other string entries keep the strict rule.
