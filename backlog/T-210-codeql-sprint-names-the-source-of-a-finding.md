---
type: Task
title: CodeQL sprint lane names the source of a finding
status: erledigt
points: 1
id: T-210
milestone: M-7
created: '2026-12-02'
---
# T-210 — CodeQL sprint lane names the source of a finding

**Story points:** 1 · found in M-4 S2 (T-203)

`scripts/_codeql_sprint.py` prints rule, file, line and message of a new finding, but not its `relatedLocations` (the
source of a taint flow). In T-203 a `py/clear-text-logging-sensitive-data` finding could only be explained with the
CodeQL CLI run locally: the source was the call itself — CodeQL's heuristics count what a function whose name contains
`auth` (`oauth_*`) returns as a password. Print the related locations with the finding, and add the pitfall to the
"Pitfalls" of `AGENTS.md` (a function whose result is logged carries no `auth`, `pass…`, `secret` in its name).
