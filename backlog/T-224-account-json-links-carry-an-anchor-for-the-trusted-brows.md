---
id: T-224
type: Task
title: "account.json links carry an anchor for the trusted browsers section"
status: erledigt
points: 1
milestone: M-4
tags: [frontend, account-page]
created: 2026-12-02
---
# T-224 — account.json links carry an anchor for the trusted browsers section

**Story points:** 1

`links` in `account.json` gets an entry `#trusted`, so that an application can link straight to the trusted browsers
section of the account page.

## Acceptance
- `account.json` lists the anchor under `links`; the section carries the matching `id`.
- A test pins the link and the id; API and docs name it.
