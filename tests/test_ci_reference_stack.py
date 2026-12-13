"""The step "Accept the reference stack" of ci.yml (job `gate-caddy`) skips the OWN image at the right moments.

The compose example names `ghcr.io/<owner>/tinysesam:v<version>`. That image only exists once the release run of the
tag `v<version>` has pushed it. Three situations, measured here against the SHIPPED step (it is cut out of ci.yml and run with
a throwaway `origin`, a fake `docker` and `docker compose`):

 (1) tag unset (release PR): the own image is skipped, everything else is pulled.
 (2) tag set and pointing at the commit under test (the push run for the merge commit meets the release run
     that is still building the image — main was red after every release, 0.25.2 and 0.25.3): skipped as well.
 (3) tag set at an OLDER commit (every later commit): the own image must be pullable, so it is pulled — a missing
     image then turns the step red. Lightweight and annotated tags behave the same.
 (4) pull request on the freshly tagged main (since 2026-11-13): the PR tests its merge commit, the tag sits at the PR's
     base (PR_BASE from the event) — skipped like (2). Dependabot opened #212/#213 minutes after release 0.25.4, both red
     with "tinysesam:v0.25.4: not found".
 (5) pull request whose base is NOT the tagged commit: pulled as in (3).
 (6) only a tag that merely STARTS with the version exists (v9.9.90 for 9.9.9): GitHub's `git/matching-refs` matches by
     prefix, so the step must pick the exact ref — the tag counts as unset, as in (1).
 (7) the API call fails (since 2026-12-13 the step asks `gh api` with the job token; the anonymous `git ls-remote`
     before got HTTP 403 once): the step stops red instead of treating the tag as unset.

The tag is read through `gh api`; a fake `gh` answers `git/matching-refs` and `git/tags/<sha>` from the throwaway origin
and applies the step's `--jq` filter with `jq`.

Mutations (each turns a case red): comparison with HEAD removed -> (2); empty-tag test removed -> (1); peeled ref not read -> (2, annotated);
always skipping -> (3); never skipping -> (1); PR_BASE comparison removed -> (4); PR_BASE compared without its value -> (5);
exact-ref `select` removed -> (6); API failure swallowed -> (7).
"""

import os
import re
import shutil
import stat
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CI = os.path.join(ROOT, ".github", "workflows", "ci.yml")
STEP = "Accept the reference stack (docker-compose)"
VERSION = "9.9.9"
OWN = f"ghcr.io/ollornog/tinysesam:v{VERSION}"
OTHER = "caddy:2.11.4@sha256:" + "0" * 64
REPO = "Ollornog/TinySesam"

# Stand-in for `gh api` against the throwaway origin, with GitHub's semantics: `git/matching-refs` matches by prefix,
# `git/tags/<sha>` names the tagged object. The step's `--jq` filter runs through the real `jq`.
FAKE_GH = r"""#!/usr/bin/env python3
import json, os, subprocess, sys

args = sys.argv[1:]
if os.environ.get("FAKE_GH_FAIL"):
    sys.stderr.write("gh: HTTP 403\n")
    sys.exit(1)
assert args[0] == "api" and args[2] == "--jq", args
path, expr = args[1], args[3]
origin = os.environ["FAKE_ORIGIN"]
base = "repos/" + os.environ["GITHUB_REPOSITORY"] + "/git/"


def git(*a):
    return subprocess.run(["git", "-C", origin, *a], check=True, text=True, stdout=subprocess.PIPE).stdout


if path.startswith(base + "matching-refs/"):
    prefix = "refs/" + path[len(base + "matching-refs/"):]
    data = []
    for line in git("for-each-ref", "--format=%(refname) %(objecttype) %(objectname)", "refs/tags").split("\n"):
        if line:
            ref, kind, sha = line.split()
            if ref.startswith(prefix):
                data.append({"ref": ref, "object": {"type": kind, "sha": sha}})
elif path.startswith(base + "tags/"):
    data = {"object": {"sha": git("rev-parse", path.rsplit("/", 1)[1] + "^{commit}").strip()}}
else:
    sys.exit("fake gh: unexpected path " + path)
out = subprocess.run(["jq", "-r", expr], input=json.dumps(data), check=True, text=True, stdout=subprocess.PIPE)
sys.stdout.write(out.stdout)
"""


def ok(name):
    print(f"  ✓ {name}")


def step_script():
    """The `run:` block of the step, as the runner would execute it."""
    with open(CI, encoding="utf-8") as fh:
        lines = fh.read().split("\n")
    start = next(i for i, ln in enumerate(lines) if ln.strip() == f"- name: {STEP}")
    assert lines[start + 1].strip() == "run: |", lines[start + 1]
    body = []
    for ln in lines[start + 2 :]:
        if ln.strip() and not ln.startswith(" " * 10):
            break
        body.append(ln[10:] if ln.strip() else "")
    return "\n".join(body) + "\n"


def sh(args, cwd, env=None, check=True):
    return subprocess.run(
        args, cwd=cwd, env=env, check=check, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )


def run_step(tag, annotated, tag_at_head, pr_base=None, prefix_tag=False, gh_fails=False):
    """Run the step in a fresh clone; return (exit code, list of `docker pull` arguments).

    pr_base: None (push run), "tagged" (PR_BASE = the tagged commit) or "head" (PR_BASE = HEAD, i.e. not the tag).
    prefix_tag: also a tag v<version>0 on an older commit. gh_fails: every `gh` call fails."""
    tmp = tempfile.mkdtemp(prefix="refstack-")
    try:
        origin = os.path.join(tmp, "origin.git")
        work = os.path.join(tmp, "work")
        sh(["git", "init", "-q", "--bare", origin], tmp)
        sh(["git", "init", "-q", work], tmp)
        git = [
            "git",
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
        ]
        os.makedirs(os.path.join(work, "deploy", "forward-auth"))
        with open(os.path.join(work, "pyproject.toml"), "w") as fh:
            fh.write(f'[project]\nname = "x"\nversion = "{VERSION}"\n')
        with open(os.path.join(work, "deploy", "forward-auth", "Caddyfile"), "w") as fh:
            fh.write(":80\n")
        with open(os.path.join(work, "deploy", "forward-auth", "docker-compose.yml"), "w") as fh:
            fh.write("services: {}\n")
        sh(git + ["add", "-A"], work)
        sh(git + ["commit", "-q", "-m", "release"], work)
        if tag != "unset":
            if tag_at_head is False:
                sh(git + ["commit", "-q", "--allow-empty", "-m", "later"], work)
                tagged = "HEAD~1"
            else:
                tagged = "HEAD"
            cmd = git + ["tag"] + (["-a", "-m", "v"] if annotated else []) + [f"v{VERSION}", tagged]
            sh(cmd, work)
        if prefix_tag:
            sh(git + ["commit", "-q", "--allow-empty", "-m", "after"], work)
            sh(git + ["tag", f"v{VERSION}0", "HEAD~1"], work)
        sh(["git", "remote", "add", "origin", origin], work)
        sh(git + ["push", "-q", "origin", "HEAD:refs/heads/main", "--tags"], work)

        bin_dir = os.path.join(tmp, "bin")
        os.makedirs(bin_dir)
        log = os.path.join(tmp, "pulls.log")
        fake = (
            "#!/bin/sh\n"
            'if [ "$1" = compose ]; then\n'
            '  case "$*" in\n'
            '    *"config --images"*) printf "%s\\n%s\\n" "' + OWN + '" "' + OTHER + '" ;;\n'
            "  esac\n"
            "  exit 0\n"
            "fi\n"
            'if [ "$1" = pull ]; then echo "$3" >> "' + log + '"; [ "$3" = "' + OWN + '" ] && exit 1; exit 0; fi\n'
            "exit 0\n"
        )
        # `docker pull` of the own image fails (manifest unknown), as in the registry before the release run ends.
        with open(os.path.join(bin_dir, "docker"), "w") as fh:
            fh.write(fake)
        os.chmod(os.path.join(bin_dir, "docker"), os.stat(os.path.join(bin_dir, "docker")).st_mode | stat.S_IXUSR)
        with open(os.path.join(bin_dir, "gh"), "w") as fh:
            fh.write(FAKE_GH)
        os.chmod(os.path.join(bin_dir, "gh"), os.stat(os.path.join(bin_dir, "gh")).st_mode | stat.S_IXUSR)
        env = dict(
            os.environ,
            PATH=bin_dir + os.pathsep + os.environ["PATH"],
            GITHUB_REPOSITORY_OWNER="Ollornog",
            GITHUB_REPOSITORY=REPO,
            FAKE_ORIGIN=origin,
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_SYSTEM=os.devnull,
        )
        env.pop("PR_BASE", None)
        env.pop("FAKE_GH_FAIL", None)
        if gh_fails:
            env["FAKE_GH_FAIL"] = "1"
        if pr_base is not None:
            ref = "HEAD~1" if pr_base == "tagged" else "HEAD"
            env["PR_BASE"] = sh(["git", "rev-parse", ref], work).stdout.strip()
        script = os.path.join(tmp, "step.sh")
        with open(script, "w") as fh:
            fh.write(step_script())
        res = sh(["bash", "-e", script], work, env=env, check=False)
        pulls = []
        if os.path.exists(log):
            with open(log) as fh:
                pulls = fh.read().split()
        return res.returncode, pulls, res.stdout
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    assert re.search(r"tag_commit=", step_script()), "the step no longer reads the commit of the tag"

    rc, pulls, out = run_step("unset", False, True)
    assert rc == 0 and OWN not in pulls, (rc, pulls, out)
    assert OTHER in pulls, "the other images must still be pulled"
    ok("tag unset: own image skipped, the others pulled")

    for annotated in (False, True):
        kind = "annotated" if annotated else "lightweight"
        rc, pulls, out = run_step("set", annotated, True)
        assert rc == 0 and OWN not in pulls, (kind, rc, pulls, out)
        assert OTHER in pulls
        ok(f"{kind} tag at the commit under test: own image skipped (release run still building)")

        rc, pulls, out = run_step("set", annotated, False)
        assert rc != 0 and OWN in pulls, (kind, rc, pulls, out)
        ok(f"{kind} tag at an older commit: own image is pulled, a missing image turns the step red")

        rc, pulls, out = run_step("set", annotated, False, pr_base="tagged")
        assert rc == 0 and OWN not in pulls and OTHER in pulls, (kind, rc, pulls, out)
        ok(f"{kind} tag at the base of a pull request: own image skipped (release run still building)")

        rc, pulls, out = run_step("set", annotated, False, pr_base="head")
        assert rc != 0 and OWN in pulls, (kind, rc, pulls, out)
        ok(f"{kind} tag older than the base of a pull request: own image is pulled")

    rc, pulls, out = run_step("unset", False, True, prefix_tag=True)
    assert rc == 0 and OWN not in pulls and OTHER in pulls, (rc, pulls, out)
    ok("only a tag starting with the version (v9.9.90): counts as unset, own image skipped")

    rc, pulls, out = run_step("set", False, True, gh_fails=True)
    assert rc != 0 and not pulls, (rc, pulls, out)
    ok("API call fails: the step stops red before any pull")
    print("Reference stack step OK")


if __name__ == "__main__":
    main()
