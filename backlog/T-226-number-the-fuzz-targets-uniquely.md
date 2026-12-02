---
type: Task
title: Number the fuzz targets uniquely
status: erledigt
id: T-226
milestone: M-4
points: 1
created: '2026-12-02'
---
# T-226 — Number the fuzz targets uniquely

Fuzz target numbers 12 and 13 appear twice, in tests/test_fuzz_text.py and tests/test_fuzz_admin.py. Number them uniquely across all fuzz files, keep finding references in tests/test_fuzz_findings.py consistent, and let a check catch a duplicate number.

## Done (M-4 S4)

- `tests/test_fuzz_admin.py`: `hoster_api` 14, `panel_api` 15, `account_api` 16 (docstring and section headings);
  the findings name targets by name, so their references stay as they were.
- The numbering check at the end of `tests/test_fuzz_findings.py` (`numbering_problems`), eight self-probes.
- Mutation: the admin suite back at 12 → red (duplicate, heading, gap); each of the seven rules of the check switched
  off in turn → its self-probe red (7 of 7).
