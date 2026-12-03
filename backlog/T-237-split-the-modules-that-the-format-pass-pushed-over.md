---
type: Task
title: Split the modules that the format pass pushed over the old size limits
status: erledigt
id: T-237
points: 8
milestone: M-7
created: '2026-12-03'
---
# T-237 — Split the modules that the format pass pushed over the old size limits

**Story points:** 8 (estimated 5; the CodeQL import cycles and the base module of the gate client added 3)

The ruff format pass (T-231) made `tinysesam/` about 14 % longer in lines. `templates.py` (2361), `gate_client.py` (2086), `router.py` (2077), `manager.py` (1782) and `store.py` (1746) went over the module limits of M-1 (2000 lines, 1500 for `manager.py` and `store.py`); T-231 raised the limits to 2500/2000 in `tests/test_store_parts.py`, CONTRIBUTING and AGENTS.md instead of splitting. Split along existing seams (modular design: one building block per function) and bring the limits back down. Acceptance: limits back at 2000/1500 (in formatted lines), no module over them, public surface unchanged.
