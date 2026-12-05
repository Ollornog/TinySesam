"""T-258: `scripts/_install_xmlsec.sh` — the CI step "System package for SAML (xmlsec)" — survives a flaky archive and
names a runner without Ubuntu archives.

The inline `apt-get update && apt-get install` it replaced failed twice: once on a runner whose sources list held only a
third-party source (a bare exit 100), once on a transient fetch error. The script runs here against stand-ins for
`apt-get` and `sudo` on PATH and a sources directory of its own (`APT_SOURCES_DIR`), never against the real apt:

  a  no Ubuntu archive in the sources        the cause in the log, exit != 0, apt-get never called (a retry cannot help)
  b  the first install fails, the second not exit 0 after two tries of update + install
  c  every try fails                          exit != 0 after ATTEMPTS tries, with a message that says so

plus the detection on its own (one-line and deb822 format, commented out, disabled, a vendor source, a PPA and a
container engine's repository under a path ending in `ubuntu`) and a guard that no workflow carries the inline apt-get for xmlsec any more. Needs `bash`; skips
without it.
"""

import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "_install_xmlsec.sh"
STEP = "System package for SAML (xmlsec)"

if shutil.which("bash") is None:
    print("SKIP test_install_xmlsec: no bash")
    sys.exit(0)

# The apt-get stand-in: logs every call; `install` fails while its counter is below FAKE_INSTALL_FAILS.
FAKE_APT = """#!/usr/bin/env bash
echo "apt-get $*" >> "$FAKE_LOG"
case " $* " in
  *" install "*)
    n=$(cat "$FAKE_COUNT" 2>/dev/null || echo 0)
    echo $((n + 1)) > "$FAKE_COUNT"
    if [ "$n" -lt "${FAKE_INSTALL_FAILS:-0}" ]; then
      echo "E: Failed to fetch libxmlsec1 (stand-in)" >&2
      exit 100
    fi ;;
esac
exit 0
"""
FAKE_SUDO = '#!/usr/bin/env bash\nexec "$@"\n'

LIST_ARCHIVE = "deb http://archive.example.com/ubuntu/ noble main restricted\n"
SOURCES_ARCHIVE = (
    "Types: deb\nURIs: http://mirror.example.com/ubuntu/\nSuites: noble noble-updates\n"
    "Components: main restricted universe multiverse\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n"
)
ENGINE = "Types: deb\nURIs: https://engine.example.com/linux/ubuntu\nSuites: noble\nComponents: stable\n"
VENDOR = "deb [arch=amd64 signed-by=/usr/share/keyrings/vendor.gpg] https://vendor.example.com/ubuntu/24.04/prod noble main\n"


def run(sources: dict[str, str], *, fails: int = 0, attempts: int = 3) -> tuple[subprocess.CompletedProcess, list[str]]:
    """Runs the script against `sources` (relative path → text) with the stand-ins; returns the result and the calls."""
    with tempfile.TemporaryDirectory() as tmp:
        t = pathlib.Path(tmp)
        bindir, apt = t / "bin", t / "apt"
        bindir.mkdir()
        (apt / "sources.list.d").mkdir(parents=True)
        for rel, text in sources.items():
            (apt / rel).write_text(text)
        for name, body in (("apt-get", FAKE_APT), ("sudo", FAKE_SUDO)):
            (bindir / name).write_text(body)
            (bindir / name).chmod(0o755)
        env = {
            "PATH": f"{bindir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "LC_ALL": "C",
            "APT_SOURCES_DIR": str(apt),
            "ATTEMPTS": str(attempts),
            "RETRY_PAUSE_S": "0",
            "FAKE_LOG": str(t / "calls"),
            "FAKE_COUNT": str(t / "count"),
            "FAKE_INSTALL_FAILS": str(fails),
        }
        res = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=60)
        calls_file = t / "calls"
        calls = calls_file.read_text().splitlines() if calls_file.exists() else []
    return res, calls


# ---------- a: no Ubuntu archive → the cause, no apt-get at all ----------
for label, sources in (
    ("empty sources list", {"sources.list": ""}),
    ("no sources files at all", {}),
    ("only a vendor source with ubuntu inside its path", {"sources.list.d/vendor.list": VENDOR}),
    ("archive commented out", {"sources.list": "# " + LIST_ARCHIVE, "sources.list.d/vendor.list": VENDOR}),
    ("only deb-src", {"sources.list": LIST_ARCHIVE.replace("deb ", "deb-src ", 1)}),
    ("deb822 archive disabled", {"sources.list.d/ubuntu.sources": SOURCES_ARCHIVE + "Enabled: no\n"}),
    (
        "a PPA under a path ending in ubuntu",
        {"sources.list.d/ppa.list": "deb http://ppa.example.com/x/ppa/ubuntu noble main\n"},
    ),
    ("deb822 engine repository", {"sources.list.d/e.sources": ENGINE}),
):
    res, calls = run(sources)
    assert res.returncode != 0, f"a ({label}): exit 0 without an Ubuntu archive\n{res.stdout}{res.stderr}"
    assert "::error title=No Ubuntu archives::" in res.stderr and "contain no Ubuntu archive" in res.stderr, (
        f"a ({label}): the cause is not named\n{res.stdout}{res.stderr}"
    )
    assert calls == [], f"a ({label}): apt-get was called although a retry cannot help: {calls}"
print("  a: a sources list without Ubuntu archives is named as the cause, apt-get is not called (8 variants)")

# ---------- detection: the formats that do count ----------
for label, sources in (
    ("one-line", {"sources.list": LIST_ARCHIVE}),
    ("one-line, own component only", {"sources.list.d/m.list": "deb http://m.example.com/x noble universe\n"}),
    (
        "one-line, options and ports",
        {"sources.list": "deb [arch=arm64] http://p.example.com/ubuntu-ports noble multiverse\n"},
    ),
    ("deb822", {"sources.list.d/ubuntu.sources": SOURCES_ARCHIVE}),
    (
        "deb822 after a disabled stanza",
        {"sources.list.d/u.sources": SOURCES_ARCHIVE + "Enabled: no\n\n" + SOURCES_ARCHIVE},
    ),
):
    res, calls = run(sources)
    assert res.returncode == 0, f"detection ({label}): an Ubuntu archive is not recognised\n{res.stdout}{res.stderr}"
    assert len(calls) == 2, f"detection ({label}): expected one update and one install, got {calls}"
print("  the detection recognises Ubuntu's own components in one-line and deb822 entries (5 variants)")

# ---------- b: a transient failure is survived ----------
res, calls = run({"sources.list.d/ubuntu.sources": SOURCES_ARCHIVE}, fails=1)
assert res.returncode == 0, f"b: a single failed install is not survived\n{res.stdout}{res.stderr}"
assert ["install" if " install " in c else c.split()[-1] for c in calls] == [
    "update",
    "install",
    "update",
    "install",
], f"b: update and install are not retried together: {calls}"
assert all("install -y libxmlsec1-dev pkg-config" in c for c in calls if " install " in c), calls
assert "attempt 1 of 3" in res.stdout and "::warning::" in res.stdout, f"b: the retry is not logged\n{res.stdout}"
print("  b: the first install fails, update + install run again and the step is green")

# ---------- c: every try fails ----------
res, calls = run({"sources.list.d/ubuntu.sources": SOURCES_ARCHIVE}, fails=99, attempts=3)
assert res.returncode != 0, "c: exit 0 although every try failed"
assert sum(" install " in c for c in calls) == 3, f"c: not exactly three tries: {calls}"
assert "::error title=apt-get failed::" in res.stderr and "failed 3 times in a row" in res.stderr, (
    f"c: no clear message after the last try\n{res.stderr}"
)
print("  c: every try fails — red after three tries, with a message naming the count")

# ---------- guard: no workflow carries the inline apt-get for xmlsec ----------
INLINE = re.compile(r"apt-get\b[^\n]*\blibxmlsec1")


def inline_hits(text: str) -> list[int]:
    """Line numbers that call apt-get for libxmlsec1 directly."""
    return [
        n for n, line in enumerate(text.split("\n"), 1) if INLINE.search(line) and not line.lstrip().startswith("#")
    ]


# Self-probe: the old line is caught, the script call and a comment are not.
_old = "        run: sudo apt-get -o Acquire::Retries=3 update && sudo apt-get install -y libxmlsec1-dev pkg-config\n"
assert inline_hits(_old) == [1]
assert (
    inline_hits("        run: scripts/_install_xmlsec.sh\n      # apt-get for libxmlsec1 lives in the script\n") == []
)

hits, steps = [], 0
for wf in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
    text = wf.read_text(encoding="utf-8")
    hits += [f"{wf.name}:{n}" for n in inline_hits(text)]
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if line.strip() in (f"- name: {STEP}", f'- name: "{STEP}"'):
            steps += 1
            body = "\n".join(lines[i + 1 : i + 3])
            assert "scripts/_install_xmlsec.sh" in body, f"{wf.name}:{i + 1}: step {STEP!r} does not run the script"
        elif "scripts/_install_xmlsec.sh" in line and "- name:" not in line:
            steps += line.strip().startswith("scripts/_install_xmlsec.sh")  # inside a `run: |` block (release.yml)
assert not hits, "inline apt-get for xmlsec in a workflow (use scripts/_install_xmlsec.sh, T-258):\n  " + "\n  ".join(
    hits
)
assert steps >= 4, (
    f"only {steps} places run scripts/_install_xmlsec.sh — ci.yml (2), nightly.yml and release.yml expected"
)
print(f"  no workflow calls apt-get for libxmlsec1 directly; {steps} places run the script")

print("OK test_install_xmlsec")
