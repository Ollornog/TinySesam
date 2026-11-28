---
type: Task
title: Headless building block for the TOTP confirmation with throttle
status: offen
points: 2
id: T-182
milestone: M-5
created: '2026-11-28'
---
# T-182 — Headless building block for the TOTP confirmation with throttle

**Story points:** 2 · follow-up of M-3 S1

T-108 made registration, reset and setup headless; confirming a new TOTP factor still goes through the JSON endpoint /auth/totp/setup. Add a library method that confirms through the sign-in building blocks (throttle, count, lock, log) and the fresh-confirmation bolt. Acceptance: the Ex2 headless variant enrols TOTP without TinySesam rendering a page; mutation without throttle goes red.
