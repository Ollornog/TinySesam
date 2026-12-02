---
id: T-216
type: Task
title: "Fuzz the escaping of the script-rendered pages (account page, admin panel)"
status: erledigt
points: 3
milestone: M-4
tags: [security, fuzzing, frontend]
created: 2026-12-02
---
# T-216 — Fuzz the escaping of the script-rendered pages (account page, admin panel)

**Story points:** 3 · **Estimate:** 4–6 h · **Milestone:** [M-4](M-4-trust-hardening-and-launch.md)

Follow-up of T-121: the target `templates` parses the server's HTML and finds every element or attribute that comes
out of a value. The account page and the admin panel build most of their rows in the browser from JSON (`textContent`
or a template string); a value that reaches `innerHTML` there is invisible to a server-side parser.

## Content
- Store values with the markers of `tests/_fuzz.py` (`MARKERS`) through the APIs (display name, API key names, passkey
  labels, device names, approval fields), open the pages in headless Chrome (the browser suites' harness) and look for
  an element or attribute named `zq…` in the live DOM, plus no console error.
- A fixed set of inputs in the browser suite (Chrome is slow for many rounds), a seed per finding.

## Acceptance
- Account page and panel checked with every marker in every field they render; a planted `innerHTML` turns it red.
