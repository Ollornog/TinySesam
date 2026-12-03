---
id: T-233
type: Task
title: "The other browser suites switch accounts through Page.switch_account"
status: erledigt
points: 2
milestone: M-7
tags: [tests, browser]
created: '2026-12-03'
---
# T-233 — The other browser suites switch accounts through Page.switch_account

**Story points:** 2 · follow-up of [T-145](T-145-panel-browser-tests-account-switch-race-and-cdp-helper.md) (M-4 S4)

T-145 moved `tests/test_browser.py` and part C of `tests/test_shell_browser.py` onto `Page.switch_account` of
`tests/_cdp.py` (leave the page, then change the cookies). The other browser suites still clear and set cookies under
an open page: `tests/test_escaping_browser.py` (four switches between two accounts in a loop),
`tests/test_hybrid_browser.py`, `tests/test_headless_browser.py` (five `clearBrowserCookies`),
`tests/test_hoster_panel_browser.py` and the remaining switches of `tests/test_shell_browser.py` (parts A and B,
domain cookies of `.example.test`). Move each onto `switch_account` (it takes keyword dicts with `domain`/`path` too)
and drop the suites' own `answer()` copies for `Page.answer`.

Acceptance: no `Network.clearBrowserCookies`/`setCookie`/`deleteCookies` left outside `tests/_cdp.py` (a hygiene line
with a self-probe), every suite green five times in a row.
