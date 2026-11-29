---
type: Task
title: Split manager.py before it grows again
status: offen
id: T-201
milestone: M-7
created: '2026-11-29'
---
# T-201 — Split manager.py before it grows again

**Story points:** 2 · found in M-3 S3

`tinysesam/manager.py` is at 1,495 of 1,500 lines (`tests/test_store_parts.py`). Move a group of methods into a `_manager_<part>.py` building block before the next feature needs room.
