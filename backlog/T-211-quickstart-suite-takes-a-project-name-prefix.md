---
type: Task
title: Quickstart suite takes a compose project name prefix
status: erledigt
points: 1
id: T-211
milestone: M-7
created: '2026-12-02'
---
# T-211 — Quickstart suite takes a compose project name prefix

**Story points:** 1 · found in M-4 S2 (T-202)

`tests/test_quickstart.py` names its compose projects `tsqs-<mode>-<pid>`; a caller cannot choose a prefix of its own.
Running it locally next to other stacks on the same Docker host (agents use own project names), the names should be
the caller's. Take an optional prefix from the environment (default `tsqs`), keep the label `tinysesam.test=quickstart`
and the clean-up check per project.
