---
type: Task
title: Signed header mode in the Python, Rust, JS/TS and PHP gate clients
status: offen
id: T-270
milestone: M-7
points: 8
created: '2026-12-29'
---
# T-270 — Signed header mode in the Python, Rust, JS/TS and PHP gate clients

ADR-21 brought the identity token and signed header mode (spec/gate-client.md section 4a); the Go client has it (T-269). The Python client (tinysesam.gate_client), Rust, JS/TS and PHP list spec/vectors/identity.json as not implemented in their runners. Each gets the mode and runs the vectors; optionally the gate token as a second source for the fast path of Caddyfile.gate (with the same header comparison).
