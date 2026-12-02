"""No committed binaries: native executables and big files stay out of the repo (kit 0.84.0).

Cause (UnderDoc #204): a 6 MB Go binary sat in the repo root and the hygiene "no build artifacts" was green, because that
check only looks at names (egg-info, dist, ...). A binary has no honest place in git: it cannot be reviewed, it bloats
every clone for good, and it hides what actually runs.

Two findings, both over `git ls-files` (tracked files only, symlinks skipped):
  1. Magic: ELF, Mach-O (also fat/universal), PE (`MZ` plus the `PE\\0\\0` signature at the header offset). A shell script
     or a text file that merely starts with "MZ" is not hit. Java `.class` (also `cafebabe`) is not a native binary.
  2. Size: a file over GRENZE_MIB MiB.
Allowlist: `.github/binaer-ausnahmen.txt`, one line per file `<path> <reason>`; a reason is mandatory, `#` starts a comment,
an entry for a path that is no longer tracked is reported, so the list cannot rot (an existing file that is no hit is
quiet). The path is everything up to the first space; the reason may contain spaces. Measured over all repos under ~/GitHub before it was switched on (2026-12-02): no magic hit; over 5 MiB only
five PDFs of manufacturer documentation in one repo.

stdlib-only; loaded by `manifest.pruefe` in every repo (like automerge and wiederholung), so no repo has to wire it.
"""
from __future__ import annotations

import os
import struct
import subprocess

AUSNAHMEN = ".github/binaer-ausnahmen.txt"
GRENZE_MIB = 5
MACHO = {b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"}
JAVA_AB = 45   # `cafebabe` + a number >= 45 is a Java class (major version); below it is a fat Mach-O (architecture count)


def _tracked(root: str) -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout
    return [p.decode("utf-8", "surrogateescape") for p in out.split(b"\0") if p]


def magie(kopf: bytes, lies_ab=None) -> str | None:
    """'ELF' | 'Mach-O' | 'PE' | None for the first bytes of a file. `lies_ab(offset, n)` reads further for the PE check."""
    if kopf[:4] == b"\x7fELF":
        return "ELF"
    if kopf[:4] in MACHO:
        return "Mach-O"
    if kopf[:4] == b"\xca\xfe\xba\xbe" and len(kopf) >= 8 and struct.unpack(">I", kopf[4:8])[0] < JAVA_AB:
        return "Mach-O (fat)"
    if kopf[:2] == b"MZ" and len(kopf) >= 64 and lies_ab is not None:
        offset = struct.unpack("<I", kopf[60:64])[0]
        if lies_ab(offset, 4) == b"PE\0\0":
            return "PE"
    return None


def _ausnahmen(root: str) -> tuple[dict[str, str], list[str]]:
    pfad = os.path.join(root, AUSNAHMEN)
    erlaubt: dict[str, str] = {}
    fehler: list[str] = []
    if not os.path.isfile(pfad):
        return erlaubt, fehler
    with open(pfad, encoding="utf-8") as fh:
        for nr, zeile in enumerate(fh, 1):
            zeile = zeile.strip()
            if not zeile or zeile.startswith("#"):
                continue
            datei, _, grund = zeile.partition(" ")
            if not grund.strip():
                fehler.append(f"{AUSNAHMEN} line {nr}: `{datei}` has no reason (`<path> <reason>`)")
                continue
            erlaubt[datei] = grund.strip()
    return erlaubt, fehler


def befunde(root: str) -> tuple[list[str], int]:
    """(findings, number of files looked at) without the allowlist applied: 'path: ELF' / 'path: 6.1 MiB'."""
    treffer: list[str] = []
    gesehen = 0
    for rel in _tracked(root):
        voll = os.path.join(root, rel)
        if os.path.islink(voll) or not os.path.isfile(voll):
            continue
        gesehen += 1
        groesse = os.path.getsize(voll)
        grund = []
        try:
            with open(voll, "rb") as fh:
                kopf = fh.read(64)

                def lies_ab(offset: int, n: int) -> bytes:
                    fh.seek(offset)
                    return fh.read(n)

                art = magie(kopf, lies_ab)
        except OSError:
            continue
        if art:
            grund.append(art)
        if groesse > GRENZE_MIB * 1024 * 1024:
            grund.append(f"{groesse / 1048576:.1f} MiB > {GRENZE_MIB} MiB")
        if grund:
            treffer.append(f"{rel}: {', '.join(grund)}")
    return treffer, gesehen


def pruefe(root: str) -> list[str]:
    erlaubt, fehler = _ausnahmen(root)
    treffer, _ = befunde(root)
    getroffen = set()
    for t in treffer:
        rel = t.split(": ", 1)[0]
        if rel in erlaubt:
            getroffen.add(rel)
            continue
        fehler.append(f"{t} — committed binary or big file; keep it out of git (build it in CI, use a release asset), "
                      f"or list it with a reason in {AUSNAHMEN}")
    # Only a path that is no longer tracked is stale. A listed file that exists but is no hit (a PDF just under the
    # limit, a binary replaced by text) is harmless and stays quiet: a limit is a line, and a repo that lists a file
    # next to it must not turn red for that (kit 0.84.0).
    verfolgt = set(_tracked(root))
    for rel in sorted(set(erlaubt) - getroffen):
        if rel not in verfolgt:
            fehler.append(f"{AUSNAHMEN}: `{rel}` is listed but no longer tracked — remove the line")
    return fehler
