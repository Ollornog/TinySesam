---
type: Task
title: test_shell_browser.py on the shared tests/_browser_stack.py
status: erledigt
points: 1
id: T-153
milestone: M-7
created: '2026-11-28'
---
# T-153 — test_shell_browser.py on the shared tests/_browser_stack.py

**Story points:** 1

T-104 introduced `tests/_browser_stack.py`; `tests/test_shell_browser.py` still holds its own copy of the proxy. Move it over.

Done 2026-11-28: `tests/test_shell_browser.py` takes `serve`, `view`, `clean`, `shot`, `SIZES` and `ForwardProxy` from `tests/_browser_stack.py`; `ForwardProxy` takes a tuple of application host names (Ex1 on a host with a frame and one without, B-21).
