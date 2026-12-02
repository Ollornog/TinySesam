---
type: Task
title: Pepper retirement counts the trusted browsers
status: erledigt
points: 1
id: T-214
milestone: M-4
created: '2026-12-02'
---
# T-214 — Pepper retirement counts the trusted browsers

**Story points:** 1 · found in M-4 S2 (T-209)

A trusted browser's digest is made with the OAuth pepper (`token_digest(…, "trusted")`). `tinysesam keys retire
--purpose oauth-pepper` counts what a retirement ends (`tokens_live_before`: one-time tokens, API keys; sessions), but
not the trusted browsers — after it they silently ask for the code again. Count them in the retire warning (and in
`keys list`), say it in OPERATIONS.

Done when: the retire warning names the trusted browsers made before the retirement; test.
