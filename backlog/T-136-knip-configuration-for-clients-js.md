---
id: T-136
type: Task
title: "knip configuration for clients/js, so the unused-dependency check covers it"
status: erledigt
points: 2
milestone: M-7
tags: [ci, dependencies, clients]
created: 2026-11-27
---
# T-136 — knip configuration for clients/js

**Story points:** 2 · **Estimate:** 2–3 h · **Milestone:** [M-7](M-7-after-1-0.md)

The unused-dependency check of the shared kit (0.73.0) reports `clients/js/package.json: NOT checked — no knip
config`. Without a configuration with the entry files knip would guess.

## Content
- `clients/js/knip.json` with the entry files of the gate client; the check runs it in the `audit` workflow.

## Acceptance
- `scripts/_abhaengigkeiten.py` checks `clients/js` and reports it clean; a probe dependency that nothing imports turns
  it red.

## Done (M-4 S4)

- `clients/js/knip.json`: entry files `src/index.ts`, `src/node.ts` (the two exports), the tests, `test/dist-smoke.mjs`
  and the examples. knip 6.48.0 (the kit's pin) reports nothing.
- Measured: without `node_modules` knip cannot map the script's `biome ci` to `@biomejs/biome` and reports it unused —
  so `audit.yml` runs `npm ci --ignore-scripts` in `clients/js` (Node from `actions/setup-node`, as in `ci.yml`) before
  `scripts/_abhaengigkeiten.py`.
- Probe: `left-pad` added to the devDependencies → `clients/js/package.json: left-pad — declared, never used`, red
  (also a runtime dependency `is-odd` through knip directly); restored from a saved copy.
- `tests/test_repo.py` `knip_problems`: a knip config beside every tracked `package.json`, and the install before the
  check; three self-probes, each rule switched off in turn → red.
