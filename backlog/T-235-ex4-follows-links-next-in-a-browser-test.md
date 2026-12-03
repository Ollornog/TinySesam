---
id: T-235
type: Task
title: "Ex4 follows links.next of the administration data in a browser test"
status: erledigt
points: 1
milestone: M-7
tags: [tests, headless]
created: '2026-12-03'
---
# T-235 — Ex4 follows links.next of the administration data in a browser test

**Story points:** 1 · follow-up of [T-167](T-167-admin-overview-fewer-queries-and-paging.md) and
[T-168](T-168-ex4-uses-the-js-client-helpers-of-t-158-and-t-161.md) (M-4 S4)

Ex4's settings page reads the administration data page by page (`links.next`, T-167), but
`tests/test_headless_browser.py` has fewer accounts than one page (100), so the second page is never fetched in a
browser. `tests/test_admin_overview_queries.py` walks the pages through the route only. Give the suite more than one
page (accounts made in the store, or a lower page size reached through the data's `limit`) and assert that the
administration section shows an account of the second page — with a mutation that stops after the first page.
