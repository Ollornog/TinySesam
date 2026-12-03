"""Hourly housekeeping without opening every tenant (T-180).

What it proves, with 1,000 tenants and `open_max` 50 after a restart:
- one run cleans every tenant used since the last run and, of the others, at most `ceil(N / SWEEP_RUNS)` — the ones
  cleaned longest ago — and opens only those it needs (an open tenant is not opened again);
- the tenants requests are using keep their place: after the run they are still open, the tenants opened for the run
  are the first to close, and the set never grows above `open_max`;
- a day of hourly runs reaches every tenant, and a tenant cleaned within the day is not opened again until it is due
  or used; an archived tenant is never cleaned; one tenant's failure does not stop the others.
"""

from __future__ import annotations

import math
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tinysesam import Tenants, TinySesam, TinySesamConfig  # noqa: E402
from tinysesam import tenants as T  # noqa: E402

N = 1000
OPEN_MAX = 50


def ok(name):
    print(f"  ✓ {name}")


def config(folder):
    return TinySesamConfig(
        db_path=os.path.join(folder, "main.db"),
        base_url="https://auth.example.com",
        passkey_enabled=False,
        lang="en",
        tenants={"hoster_db": os.path.join(folder, "hoster.db"), "open_max": OPEN_MAX},
    )


D = tempfile.mkdtemp()
first = Tenants(config(D))
for i in range(N):
    first.create_tenant(f"t{i:04d}", [f"t{i:04d}.example.com"])
first.set_tenant_state("t0999", "archived")
first.close()

# After a restart: nothing used yet, nothing cleaned yet.
tenants = Tenants(config(D))
built: list = []
cleaned: list = []
real_build, real_gc = tenants._build, TinySesam.gc


def counting_build(tenant_id, create=False):
    built.append(tenant_id)
    return real_build(tenant_id, create)


def recording_gc(self, *a, **kw):
    cleaned.append(self.__dict__.get("_tenant"))
    if self.__dict__.get("_tenant") == "t0500":
        raise RuntimeError("probe failure")
    return real_gc(self, *a, **kw)


tenants._build = counting_build
TinySesam.gc = recording_gc
active = [f"t{i:04d}" for i in range(10, 20)]
for tid in active:
    with tenants.open(tid):
        pass
assert built == active, built
built.clear()
in_service = N - 1 + 1  # 999 customer tenants in service (one archived) + main
per_run = math.ceil(in_service / T.SWEEP_RUNS)

NOW = 1_800_000_000.0
tenants._gc_all(now=NOW)
due = set(cleaned)
assert set(active) <= due, "a tenant in use was not cleaned"
assert len(due) == len(active) + per_run, (len(due), per_run)
assert not set(built) & set(active), "a tenant in use was opened again"
assert len(built) == per_run - ("main" in due and "main" not in built), (len(built), per_run)
assert len(tenants._cache) <= OPEN_MAX and set(active) <= set(tenants._cache), sorted(tenants._cache)
ok(
    f"one run after a restart: the {len(active)} tenants in use plus {per_run} of the others ({len(built)} opened), "
    f"the tenants in use stay open, at most {OPEN_MAX} open"
)

for hour in range(1, T.SWEEP_RUNS):
    built.clear()
    tenants._gc_all(now=NOW + hour * 3600)
    assert len(built) <= per_run, (hour, len(built))
assert set(cleaned) >= {f"t{i:04d}" for i in range(N - 1)} | {"main"}, "a day of runs missed a tenant"
assert "t0999" not in cleaned, "an archived tenant was cleaned"
assert cleaned.count("t0500") >= 1 and cleaned.count("t0501") >= 1, "a failure stopped the run"
ok(
    f"a day of {T.SWEEP_RUNS} hourly runs reaches every tenant in service, never more than {per_run} opened per run; "
    "the archived one never; a failing tenant stops nobody"
)

cleaned.clear()
built.clear()
with tenants.open("t0001"):
    pass
built.clear()
run = tenants._gc_all(now=NOW + T.SWEEP_RUNS * 3600 - 1)
# t0500 failed every time, so it is due again in every run — the next round retries it.
assert cleaned == ["t0001", "t0500"] and built == ["t0500"], (cleaned, built)
assert run == {"cleaned": ["t0001"], "failed": ["t0500"]}, run
ok(
    "within the day only a tenant used since the last run is cleaned (it was open, not opened again) and the one whose "
    "housekeeping failed (retried every run)"
)

# The public hook (T-198): a library installation with its own scheduler calls `Tenants.gc()` — the same run.
cleaned.clear()
with tenants.open("t0002"):
    pass
run = tenants.gc()
assert set(run) == {"cleaned", "failed"} and "t0002" in run["cleaned"], run
assert run["failed"] == ["t0500"] and sorted(cleaned) == sorted(run["cleaned"] + run["failed"]), (run, cleaned)
ok("Tenants.gc() (T-198): the public hourly run — the tenants cleaned and the ones that failed, by ID")

TinySesam.gc = real_gc
tenants.close()
print("test_tenant_housekeeping: all green")
