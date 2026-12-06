"""Tier A against the release tags — the M-5 done line, compared in CI (T-263).

`tests/test_api_surface.py` compares the live surface with the committed baseline `tests/api_surface.json`, and
`--update` rewrites that baseline. A tier-A break accepted with `--update` was visible only to whoever read the diff.
This suite reads the baseline **at the latest release tag** and **at HEAD** (the checked-out file) and reports every
tier-A entry of the tag that

* went away (removed or renamed),
* changed in a way `assess()` of the surface guard calls a break (a signature, a value, a lost parameter or key), or
* dropped below tier A.

An extension (a parameter appended with a default, a gained key, a new entry, a promotion) is no finding.

A finding is allowed only in a version that may break: `pyproject.toml` carries a new major above the tag (from 1.0),
before 1.0 a new minor (semver: `0.y` breaks with `y`). Before 1.0 the finding says which clock it resets — M-5 asks
for two minor releases without a tier-A change. Every other finding is red.

**No skip.** Without a release tag reachable from HEAD (a shallow clone, a checkout without tags) the suite fails and
names the cause: in CI the job needs `fetch-depth: 0` (`.github/workflows/ci.yml`, jobs `full` and `minimal`).

The suite also prints the M-5 clock: the release tags back from HEAD, step by step, until the first tier-A finding
between two tags (informational — a released break cannot be undone, it only restarts the count).

    python tests/test_api_surface_tags.py
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_api_surface import assess, measurement  # the same notion of a break as the surface guard

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STORAGE = "tests/api_surface.json"

#: A release tag: `v<major>.<minor>.<patch>`, nothing else (no pre-release, no other prefix). Case-sensitive on purpose.
RELEASE_TAG = re.compile(r"v(\d+)\.(\d+)\.(\d+)")

#: The first release whose baseline carries tiers (0.22.0, M-5): the clock is not counted before it.
FIRST_TIERED = (0, 22, 0)

#: M-5's done line: the latest two minor releases show no tier-A change against their predecessor.
MINORS_NEEDED = 2

failures = []


def ok(name):
    print(f"  ✓ {name}")


def fail(name, detail=""):
    failures.append(name)
    print(f"  FEHL {name}" + (f"\n       {detail}" if detail else ""))


def check(condition, name, detail=""):
    if condition:
        ok(name)
    else:
        fail(name, detail)


class TagError(Exception):
    """The tags needed for the comparison are not in this clone."""


def version_of(tag: str) -> "tuple | None":
    """`v0.36.1` → (0, 36, 1); anything that is not a release tag → None."""
    m = RELEASE_TAG.fullmatch(tag)
    return tuple(int(x) for x in m.groups()) if m else None


def release_tags(names) -> list:
    """The release tags among `names`, oldest first (by version, not by name)."""
    return sorted((t for t in names if version_of(t)), key=version_of)


def _git(root: str, *args) -> str:
    r = subprocess.run(["git", "-C", root, *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise TagError(f"git {' '.join(args)} failed: {r.stderr.strip() or r.returncode}")
    return r.stdout


def tags_reachable(root: str = ROOT) -> list:
    """The release tags reachable from HEAD, oldest first — or `TagError` with the cause.

    Reachable, not merely present: a branch is compared with the release it is built on, not with a later one it does
    not contain yet (whose additions would read as removals).
    """
    tags = release_tags(_git(root, "tag", "--merged", "HEAD").split())
    if tags:
        return tags
    shallow = _git(root, "rev-parse", "--is-shallow-repository").strip() == "true"
    cause = (
        "this clone is shallow"
        if shallow
        else "no tag of the form vX.Y.Z is reachable from HEAD (a checkout without tags?)"
    )
    raise TagError(
        f"no release tag to compare tier A with: {cause}. Fetch the history with its tags "
        "(`git fetch --tags --unshallow`; in CI `actions/checkout` with `fetch-depth: 0`) — this suite does not skip."
    )


def baseline_at(root: str, ref: str) -> dict:
    """`tests/api_surface.json` as committed at `ref`."""
    return json.loads(_git(root, "show", f"{ref}:{STORAGE}"))


def tier_a_findings(old: dict, new: dict) -> tuple:
    """(findings, extensions) for the tier-A entries of `old` (a baseline) against `new` (a later baseline).

    Only what `old` promised in tier A is compared: a new entry, a promotion and a tier-B or -C change are no finding.
    """
    promised, kept, dropped = {}, {}, []
    for area, entries in old.items():
        if not isinstance(entries, dict):  # form before 0.22.0: no tiers, nothing promised
            continue
        names = {n for n, e in entries.items() if isinstance(e, dict) and e.get("tier") == "A"}
        if not names:
            continue
        promised[area] = {n: entries[n] for n in names}
        later = new.get(area, {})
        later = later if isinstance(later, dict) else {n: {} for n in later}
        kept[area] = {n: later[n] for n in names if n in later}
        for n in sorted(names & set(later)):
            tier = later[n].get("tier") if isinstance(later[n], dict) else None
            if tier != "A":
                dropped.append(f"[A] {area}.{n} dropped to tier {tier or 'none'}")
    breaks, extensions = assess(measurement(promised), measurement(kept))
    return [f"[A] {b}" for b in breaks] + dropped, extensions


def project_version(root: str = ROOT) -> tuple:
    with open(os.path.join(root, "pyproject.toml"), "rb") as fh:
        text = tomllib.load(fh)["project"]["version"]
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", text)
    if not m:
        raise ValueError(f"pyproject.toml: version {text!r} is not X.Y.Z")
    return tuple(int(x) for x in m.groups())


def may_break(tag_version: tuple, version: tuple) -> bool:
    """Does `version` (pyproject.toml) announce a breaking release above `tag_version`? From 1.0 a new major, before
    1.0 a new minor (semver: in `0.y` the minor is the breaking digit)."""
    if version[0] >= 1:
        return version[0] > tag_version[0]
    return version[0] == tag_version[0] and version[1] > tag_version[1]


def clock(steps) -> tuple:
    """The M-5 clock from `steps` = [(older, newer, findings), …], newest step first: (unbroken steps, the step that
    broke or None). Counts the minor releases among the unbroken steps' newer ends."""
    unbroken = []
    for older, newer, findings in steps:
        if findings:
            return unbroken, (older, newer, findings)
        unbroken.append((older, newer))
    return unbroken, None


def minors_in(unbroken) -> int:
    """How many minor releases (X.Y.0) the unbroken steps reach as their newer end."""
    return sum(1 for _older, newer in unbroken if (v := version_of(newer)) and v[2] == 0)


# ---------- self-probe on synthetic baselines ----------
SYNTH = {
    "TinySesam": {
        "login": {"sig": "(self, request, user, *, next='') -> 'LoginResult'", "tier": "A"},
        "keep": {"sig": "(self, a) -> 'bool'", "tier": "A"},
        "helper": {"sig": "(self, x) -> 'str'", "tier": "B"},
    },
    "TinySesam.constants": {"SECURITY_EVENTS": {"value": "('a', 'b')", "tier": "A"}},
    "http.routes": {"GET /auth/forward": {"keys": ["rd", "next"], "tier": "A"}},
    "http.contract": {"X-TinySesam-User": {"tier": "A"}},
}


def _variant(change) -> dict:
    new = json.loads(json.dumps(SYNTH))
    change(new)
    return new


def self_probe() -> None:
    same = tier_a_findings(SYNTH, SYNTH)
    check(same == ([], []), "self-probe: an unchanged baseline has no finding", repr(same))

    def remove(n):
        del n["TinySesam"]["login"]

    f, _ = tier_a_findings(SYNTH, _variant(remove))
    check(any("TinySesam.login is gone" in x for x in f), "self-probe: a removed tier-A method is a finding", repr(f))

    def rename_param(n):
        n["TinySesam"]["login"]["sig"] = "(self, request, account, *, next='') -> 'LoginResult'"

    f, _ = tier_a_findings(SYNTH, _variant(rename_param))
    check(any("TinySesam.login" in x for x in f), "self-probe: a signature break of tier A is a finding", repr(f))

    def no_star(n):
        n["TinySesam"]["login"]["sig"] = "(self, request, user, next='') -> 'LoginResult'"

    f, _ = tier_a_findings(SYNTH, _variant(no_star))
    check(any("TinySesam.login" in x for x in f), "self-probe: a removed keyword-only mark is a finding", repr(f))

    def extend(n):
        n["TinySesam"]["login"]["sig"] = "(self, request, user, *, next='', trust=False) -> 'LoginResult'"
        n["http.routes"]["GET /auth/forward"]["keys"] = ["rd", "next", "x"]
        n["TinySesam"]["new"] = {"sig": "(self) -> 'None'", "tier": "A"}
        n["TinySesam.constants"]["SECURITY_EVENTS"]["value"] = "('a', 'b', 'c')"

    f, e = tier_a_findings(SYNTH, _variant(extend))
    check(
        f == [] and len(e) == 3,
        "self-probe: extensions (appended parameter, gained key, grown constant) and a new entry are no finding",
        repr((f, e)),
    )

    def downgrade(n):
        n["TinySesam"]["keep"]["tier"] = "B"

    f, _ = tier_a_findings(SYNTH, _variant(downgrade))
    check(f == ["[A] TinySesam.keep dropped to tier B"], "self-probe: tier A dropped to B is a finding", repr(f))

    def lose_key(n):
        n["http.routes"]["GET /auth/forward"]["keys"] = ["rd"]
        del n["http.contract"]["X-TinySesam-User"]
        n["TinySesam.constants"]["SECURITY_EVENTS"]["value"] = "('a',)"

    f, _ = tier_a_findings(SYNTH, _variant(lose_key))
    check(
        len(f) == 3
        and any("lost next" in x for x in f)
        and any("X-TinySesam-User" in x for x in f)
        and any("SECURITY_EVENTS" in x for x in f),
        "self-probe: a lost route parameter, a removed atom and a changed constant are findings",
        repr(f),
    )

    def tier_b(n):
        del n["TinySesam"]["helper"]

    check(tier_a_findings(SYNTH, _variant(tier_b)) == ([], []), "self-probe: a tier-B removal is no finding here")

    names = ["v0.9.0", "v0.10.0", "v0.10.1", "v1.0.0rc1", "V0.99.0", "release-1", "v0.10.1-hotfix", "x0.50.0"]
    check(
        release_tags(names) == ["v0.9.0", "v0.10.0", "v0.10.1"],
        "self-probe: release tags by version, pre-releases and other names ignored",
        repr(release_tags(names)),
    )

    allowed = [
        ((0, 36, 1), (0, 36, 1), False),
        ((0, 36, 1), (0, 37, 0), True),
        ((0, 36, 1), (1, 0, 0), True),
        ((1, 2, 0), (1, 3, 0), False),
        ((1, 2, 0), (2, 0, 0), True),
        ((1, 2, 0), (1, 2, 0), False),
    ]
    wrong = [(t, v) for t, v, want in allowed if may_break(t, v) != want]
    check(
        not wrong,
        "self-probe: a break is allowed only in a breaking version (new major; before 1.0 new minor)",
        repr(wrong),
    )

    steps = [
        ("v0.36.1", "HEAD", []),
        ("v0.36.0", "v0.36.1", []),
        ("v0.35.0", "v0.36.0", []),
        ("v0.34.0", "v0.35.0", []),
        ("v0.33.0", "v0.34.0", ["[A] x is gone"]),
        ("v0.32.0", "v0.33.0", []),
    ]
    unbroken, broke = clock(steps)
    check(
        len(unbroken) == 4 and broke[1] == "v0.34.0" and minors_in(unbroken) == 2,
        "self-probe: the clock stops at the first tier-A finding and counts the minor releases",
        repr((unbroken, broke)),
    )

    # No skip: a clone without a release tag fails with the cause.
    with tempfile.TemporaryDirectory() as tmp:
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid"}
        env |= {"GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
        for args in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "x"], ["tag", "v1.0.0rc1"]):
            subprocess.run(["git", "-C", tmp, *args], check=True, env=env, capture_output=True)
        try:
            tags_reachable(tmp)
            check(False, "self-probe: a clone without a release tag fails instead of skipping", "no TagError")
        except TagError as e:
            check(
                "fetch-depth: 0" in str(e) and "does not skip" in str(e),
                "self-probe: a clone without a release tag fails with the cause instead of skipping",
                str(e),
            )


def main() -> int:
    print("Tier A against the release tags (T-263)")
    self_probe()

    try:
        tags = tags_reachable()
    except TagError as e:
        fail("release tags reachable from HEAD", str(e))
        return 1
    latest = tags[-1]
    with open(os.path.join(ROOT, STORAGE), encoding="utf-8") as fh:
        head = json.load(fh)

    findings, extensions = tier_a_findings(baseline_at(ROOT, latest), head)
    tag_version, version = version_of(latest), project_version()
    if not findings:
        ok(
            f"tier A at HEAD against {latest}: no removal, no break, no downgrade"
            + (f" ({len(extensions)} extension(s))" if extensions else "")
        )
    elif may_break(tag_version, version):
        ok(
            f"tier A at HEAD against {latest}: {len(findings)} finding(s), allowed — pyproject.toml carries "
            f"{'.'.join(map(str, version))}, a breaking version above the tag"
        )
        for line in findings:
            print(f"       {line}")
    else:
        resets = (
            " Before 1.0 it resets the M-5 clock (two minor releases without a tier-A change, "
            "backlog/M-5-api-stable-1-0.md); it may land only with a new minor in pyproject.toml."
            if version[0] < 1
            else " From 1.0 tier A breaks only in a new major version (raise the major in pyproject.toml)."
        )
        fail(
            f"tier A at HEAD against {latest}: {len(findings)} finding(s)",
            "\n       ".join(findings) + "\n      " + resets,
        )

    # The M-5 clock: back through the tags until the first tier-A finding (informational).
    tiered = [t for t in tags if version_of(t) >= FIRST_TIERED]
    steps, newer, newer_file = [], "HEAD", head
    for older in reversed(tiered):
        older_file = baseline_at(ROOT, older)
        steps.append((older, newer, tier_a_findings(older_file, newer_file)[0]))
        if steps[-1][2]:
            break
        newer, newer_file = older, older_file
    unbroken, broke = clock(steps)
    since = unbroken[-1][0] if unbroken else latest
    print(
        f"  · M-5 clock: tier A unchanged since {since} — {minors_in(unbroken)} minor release(s) "
        f"(the done line asks for {MINORS_NEEDED}), {len(unbroken)} step(s) compared up to HEAD"
    )
    if broke:
        first = [f.split(":", 1)[0] for f in broke[2]]
        print(f"    last tier-A change {broke[0]}→{broke[1]}: " + ", ".join(first))

    print(f"\n{len(failures)} failure(s)" if failures else "\nall green")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
