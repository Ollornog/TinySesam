---
type: Task
title: Shard the minimal job so the sprint lane stays fast
status: erledigt
id: T-247
points: 2
milestone: M-7
created: '2026-12-04'
---
# T-247 — Shard the minimal job so the sprint lane stays fast

**Story points:** 2 · found in [T-246](T-246-sprint-lane-runs-mypy-the-minimal-install-and-the.md)

Since T-246 a sprint pull request with code runs `minimal` (core install, mypy, the fuzz suites' short run). Measured
on #607: `minimal` took 9 min 25 s, the whole `tests` workflow 9 min 48 s — before, the sprint lane took 3.5 min
(`repeat`) to 6 min (with the browser leg `pages`). The job is now the lane's longest leg. Split `minimal` into two or
three legs of a matrix (by suite, as `browser-suite` does since T-107), with an aggregate so the protection names one
check; keep `tests/test_ci_aggregate.py`'s guard on its install (`[test]` and `mypy`). Done when the sprint lane of a
code pull request is back near 6 minutes and a mutation of each of the three kinds is still red there.

## Done

- `tests/run_all.py --shard K/N`: leg K of N, the suites dealt out in turn in the order of `LONG_FIRST` (extended with
  the suites measured slow in the core install on 2026-12-04, longest first), so the legs together run every suite
  exactly once and the long ones spread; a broken value exits 2, never a full run. `tests/test_runner.py` section L.
- `ci.yml`: the matrix `minimal-suite` (`shard: [1, 2, 3]`, `minimal (K/3)`) and the aggregate `minimal` (the required
  check, the script of `browser` with the answer of `classify-code`). `tests/test_ci_aggregate.py`: `minimal_problems`
  with seven self-probes; the guard on the install (`[test]` and `mypy`) now reads `minimal-suite`.
- Measured before (sprint lane, code PRs): `minimal` 398 s (#614, workflow 6 min 50 s), 557 s (the PR of T-245,
  9 min 29 s), 616 s and cancelled at its 10-minute limit (#618, T-248 — the reason this PR went first).
- Measured after (#619 @ `df4ae1a8`, run 47391417774): the legs took 225, 219 and 234 s, the whole `tests` workflow
  6 min 25 s — now bounded by `browser (pages)` (369 s), no longer by `minimal`.
- Proof in the sprint lane after the merge (throwaway drafts #621–#623, closed, branches deleted): a mypy error
  (`tests/test_types.py` red in `minimal (3/3)`), a library signature the fuzz stand-in does not follow
  (`tests/test_fuzz_http.py` red in `minimal (3/3)`), an extra imported by the core (`import joserfc` in `store.py`:
  red in all three legs, 56 of 70 suites in leg 1) — each turned the required check `minimal` red.
- Mutations of `run_all.py` (each red in `tests/test_runner.py`): every leg takes leg 1's suites; `0/3` accepted;
  `--shard` read but not applied.
