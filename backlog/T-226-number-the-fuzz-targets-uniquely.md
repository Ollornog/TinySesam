---
type: Task
title: Number the fuzz targets uniquely
status: offen
id: T-226
milestone: M-4
points: 1
created: '2026-12-02'
---
# T-226 — Number the fuzz targets uniquely

Fuzz target numbers 12 and 13 appear twice, in tests/test_fuzz_text.py and tests/test_fuzz_admin.py. Number them uniquely across all fuzz files, keep finding references in tests/test_fuzz_findings.py consistent, and let a check catch a duplicate number.
