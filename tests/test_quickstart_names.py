"""The names of the quickstart suite's compose projects (T-211) — without Docker.

`tests/test_quickstart.py` takes a prefix for its project names from TINYSESAM_QUICKSTART_PROJECT_PREFIX (default
`tsqs`), so that a run next to other stacks on the same Docker host does not meet theirs. Checked here:
  (a) the name: default, own prefix, mode and PID in it, two modes and two PIDs give four names
  (b) a prefix Compose would refuse (upper case, space, slash, leading '-') is an error, not a silent fallback; an
      empty value is the default
  (c) the suite uses the helper and keeps its label and its clean-up check per project
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _quickstart_names as names  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

assert names.project_name({}, "ip", 42) == "tsqs-ip-42", names.project_name({}, "ip", 42)
assert names.project_name({names.ENV: "agent7"}, "internal", 9) == "agent7-internal-9"
assert (
    names.project_name({names.ENV: ""}, "ip", 1) == "tsqs-ip-1"
    and names.project_name({names.ENV: "  "}, "ip", 1) == "tsqs-ip-1"
)
four = {names.project_name({names.ENV: "p"}, m, pid) for m in ("ip", "internal") for pid in (1, 2)}
assert len(four) == 4, four
print("  ✓ name: default tsqs, own prefix, mode and PID tell the projects apart")

for bad in ("Agent", "a b", "a/b", "-x", "_x", "a.b", "ä"):
    try:
        names.project_name({names.ENV: bad}, "ip", 1)
    except ValueError as e:
        assert names.ENV in str(e), e
    else:
        raise AssertionError(f"the prefix {bad!r} was taken")
assert names.prefix({names.ENV: "a-b_c9"}) == "a-b_c9"
print("  ✓ a prefix Compose refuses is an error, not a fallback")

suite = (ROOT / "tests/test_quickstart.py").read_text(encoding="utf-8")
assert "_quickstart_names.project_name(os.environ, mode, os.getpid())" in suite, "the suite builds its names itself"
assert (
    'LABEL = "tinysesam.test=quickstart"' in suite and suite.count("com.docker.compose.project={stack.project}") == 2
), "label and the clean-up check per project must stay"
assert "tsqs-" not in suite, "a name with a fixed prefix is left in the suite"
print("  ✓ the suite takes its names from the helper; label and clean-up check per project stay")
print("test_quickstart_names: all green")
