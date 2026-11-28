---
type: Task
title: API surface test counts an added response header as additive
status: offen
points: 2
id: T-181
milestone: M-3
created: '2026-11-28'
---
# T-181 — API surface test counts an added response header as additive

**Story points:** 2 · follow-up of M-3 S1

The surface test reports a new response header on an http.forward entry as BREAK (seen with X-TinySesam-Gate-Token in T-84). An added header is additive; a removed or renamed one breaks. Acceptance: self-probes for added (no break) and removed (break).
