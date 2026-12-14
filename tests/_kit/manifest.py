"""Does the vendored test base deviate from the manifest?

This file is copied here by `repokit sync` — do not edit by hand.

WHY IT LIVES IN THE KIT SINCE 2026-09-22: The check existed only as `repokit check`,
i.e. as a command on the development machine. It was wired in exactly ONE repo, there behind
`command -v repokit` — and the runner image has no repokit, so it always fell into the
skip branch there. A test that never runs is no test: the measured consequence was
that the same backlog error was fixed twice, the second time by hand in the
vendored copy of a public repo, directly on `main`. That is exactly what the
manifest is meant to warn about.

As a stdlib-only module in the kit the check runs everywhere with the suite — also on
`ubuntu-latest`, where there is neither repokit nor the source tree — and is thus covered by the
required checks. `repokit check` loads the same file; there is only this one
version, so drift between tool and kit is not possible.

The manifest stays a tripwire, not a lock: whoever changes the kit files can
rewrite `MANIFEST.sha256` in the same commit. At least they then do it visibly.
"""
from __future__ import annotations

import hashlib
import os
import re

# Stage 3 (M-1): case count per check. Loaded individually by path (that is how `repokit` itself loads
# `manifest.py`) there is no package and thus no counting — then everything stays as before.
try:
    from .faelle import mit_fallzahl, zaehle_fall
except ImportError:  # pragma: no cover — only when loading without a package
    def mit_fallzahl(name, fn):
        return fn

    def zaehle_fall(n=1):
        return None

# Paths relative to the repo root — `repokit sync` writes both.
MANIFEST = "tests/_kit/MANIFEST.sha256"
KIT_VERSION = "tests/_kit/KIT_VERSION"


# Since kit 0.89.0: the files this kit copies into public repos name no private infrastructure. The names stand here
# only as checksums (sha256 of the lower-case word, first 16 hex digits, like `private_namen_sha256_16` in the policy), so
# this file does not carry the names it forbids. Cause (repokit #7d0a9e): comments naming a private repo and its issue
# numbers sat in the auto-merge template and reached every public repo.
NEUTRAL_NAMEN_SHA256_16 = frozenset({
    "aed60ed62059370a",
    "e4b97dcd03181d18",
    "ad2015263f339bff",
    "b9309bd8bb5a6dd1",
})
# A word inside a dotted or underscored identifier (`tower.height`, `fleet_x`, `a.tower`) is a code or i18n key, no name.
_WORT = re.compile(r"(?<![\w.])[a-z][a-z0-9-]{2,}(?!\w|\.(?!(?:md|ya?ml|json|py|sh|txt)\b)[a-z0-9_])")


def _worte(zeile: str) -> set[str]:
    """Words of a line plus their hyphen parts and their singular form."""
    kandidaten: set[str] = set()
    for w in _WORT.findall(zeile.lower()):
        for t in {w, *w.split("-")}:
            kandidaten.add(t)
            if t.endswith("s"):
                kandidaten.add(t[:-1])
    return kandidaten


# Since kit 0.90.0 the check also reads the repo's OWN tracked files of a public repo (`neutral_befunde(..., eigen=True)`).
# There one of the names is also an ordinary English noun (a radio mast in demo data, a Rust crate in a lock file), so
# since kit 0.91.0 it only counts in the forms that mean our machine (the owner-handle compound is in the policy list): after an
# article or preposition ("the X", "auf dem X"), as a compound ("X-Kontext"), as a line-opening label ("# X;", "X:",
# "(X)") and inside a home path ("~/.../x"). Lock files list dependency names and are skipped.
_MEHRDEUTIG_SHA256_16 = "ad2015263f339bff"
_W = "T[o]wer"
_MEHRDEUTIG_FORMEN = (
    ("after article/preposition", re.compile(
        r"(?i:\b(?:auf|von|vom|im|am|an|dem|den|der|on|the|our|my|unserem|unseren|unser|meinem)\s+(?:dem\s+)?)" + _W + r"(?!\w)")),
    ("compound", re.compile(r"(?<![\w.])" + _W + r"-[A-Za-zÄÖÜäöü]")),
    ("line label", re.compile(r"^\s*(?:[#/*>;-]+\s*)?" + _W + r"\s*[;:,]|\(" + _W + r"\)")),
    ("home path", re.compile(r"~/\S*[Tt][o]wer")),
)
_MEHRDEUTIG_GROSS = re.compile("|".join(f"(?:{r.pattern})" for _, r in _MEHRDEUTIG_FORMEN))
_LOCKDATEIEN = frozenset({"Cargo.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.sum", "uv.lock",
                          "poetry.lock", "composer.lock", "Gemfile.lock", "Pipfile.lock"})


def neutral_befunde(root: str, rels: list[str], eigen: bool = False) -> list[str]:
    """`<file>:<line>: ...` for every line of `rels` (relative to `root`) that has a forbidden name.

    `eigen=True` is the mode for the repo's own files (see above): lock files are skipped, the ambiguous noun needs a capital."""
    treffer: list[str] = []
    namen = NEUTRAL_NAMEN_SHA256_16 - {_MEHRDEUTIG_SHA256_16} if eigen else NEUTRAL_NAMEN_SHA256_16
    for rel in rels:
        voll = os.path.join(root, rel)
        if not os.path.isfile(voll) or (eigen and os.path.basename(rel) in _LOCKDATEIEN):
            continue
        try:
            with open(voll, encoding="utf-8") as fh:
                zeilen = fh.read().split("\n")
        except (UnicodeDecodeError, OSError):
            continue           # binary: not text, nothing to read
        zaehle_fall(len(zeilen))
        for nr, zeile in enumerate(zeilen, 1):
            if (eigen and _MEHRDEUTIG_GROSS.search(zeile)) or any(
                    hashlib.sha256(w.encode()).hexdigest()[:16] in namen for w in sorted(_worte(zeile))):
                treffer.append(f"{rel}:{nr}: names private infrastructure (public repos name none)")
    return treffer


def oeffentlich(root: str) -> bool:
    """A repo is public when no workflow of it runs on `runs-on: self-hosted` (the same marker the auto-merge template uses)."""
    wf = os.path.join(root, ".github", "workflows")
    if not os.path.isdir(wf):
        return True
    eigener = re.compile(r"^\s*runs-on:\s*(?:\[\s*)?[\"']?self-hosted(?![\w-])"
                         r"|^\s*runs-on:\s*\n\s*-\s*[\"']?self-hosted(?![\w-])", re.M)
    for name in sorted(os.listdir(wf)):
        if name.endswith((".yml", ".yaml")):
            try:
                with open(os.path.join(wf, name), encoding="utf-8") as fh:
                    if eigener.search(fh.read()):
                        return False
            except (OSError, UnicodeDecodeError):
                continue
    return True


def sha256(pfad: str) -> str:
    h = hashlib.sha256()
    with open(pfad, "rb") as fh:
        for block in iter(lambda: fh.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def pruefe(root: str) -> list[str]:
    """List of deviations; empty means "the copy is unchanged".

    Like every kit check it does not raise but returns violations — so it fits
    `assert not …` just as well as a collecting `r.check(…)`.
    """
    pfad = os.path.join(root, MANIFEST)
    if not os.path.exists(pfad):
        # Not synced is no success. An empty result would mean "all good" here,
        # although nothing was checked at all.
        return ["MANIFEST.sha256 is missing — never synced?"]
    abweichungen: list[str] = []
    manifest_rels: list[str] = []
    with open(pfad, encoding="utf-8") as fh:
        for nr, zeile in enumerate(fh, 1):
            zeile = zeile.strip()
            if not zeile or zeile.startswith("#"):
                continue
            if "  " not in zeile:
                # A broken line must not slip through silently: otherwise
                # a typo in the manifest would take exactly the file out of the check
                # that matters (2026-09-22).
                abweichungen.append(f"MANIFEST.sha256 line {nr}: unreadable")
                continue
            erwartet, rel = zeile.split("  ", 1)
            manifest_rels.append(rel)
            zaehle_fall()
            voll = os.path.join(root, rel)
            if not os.path.exists(voll):
                abweichungen.append(f"{rel}: missing")
            elif sha256(voll) != erwartet:
                abweichungen.append(f"{rel}: changed")
    # Since kit 0.30.0 the Dependabot auto-merge is part of the kit (template + check, PO 2026-10-11).
    # It hangs HERE because every repo already runs this check in its suite — without its own
    # wiring, which would be forgotten in one of ten repos.
    abweichungen.extend(_automerge(root))
    # Since kit 0.59.0 the nightly repeat run (PO 2026-11-23), here for the same reason: opt-in, but once a repo has
    # it, a hand edit or a CI workflow without `workflow_call` must turn the repo's own suite red.
    abweichungen.extend(_wiederholung(root))
    # Since kit 0.84.0: no committed binaries (ELF/Mach-O/PE, files over 5 MiB), here for the same reason.
    abweichungen.extend(_binaerdateien(root))
    # Since kit 0.89.0: the kit files name no private infrastructure.
    abweichungen.extend(neutral_befunde(root, manifest_rels))
    # Since kit 0.99.0: what a kit file needs of its siblings is there.
    abweichungen.extend(_abhaengigkeiten(root, manifest_rels))
    return abweichungen


# Since kit 0.99.0: which kit files a kit file needs at run time. A consumer that copies single files (the secret watcher
# of a host takes `hygiene.py`, the dashboard image a list of files) must take the files it needs along: `hygiene.py`
# imports `faelle.py` since 0.22.0 and a copy without it failed at start. Found by looking: an
# import of a sibling (`from .x import`, `from _kit.x import`, `from . import x`) or a string that is the name of a
# sibling file (`"faelle.py"` in a path load, `"hygiene_policy.json"`). Too many are better than one missing.
def abhaengigkeiten(kit_verz: str) -> dict[str, list[str]]:
    """File name -> the other files of the same folder it needs, sorted; only files with at least one need are keys."""
    import ast
    namen = {n for n in os.listdir(kit_verz) if os.path.isfile(os.path.join(kit_verz, n))}
    paket = os.path.basename(os.path.normpath(kit_verz))
    aus: dict[str, list[str]] = {}
    for name in sorted(n for n in namen if n.endswith(".py")):
        try:
            with open(os.path.join(kit_verz, name), encoding="utf-8") as fh:
                baum = ast.parse(fh.read())
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        gebraucht: set[str] = set()
        for k in ast.walk(baum):
            if isinstance(k, ast.ImportFrom):
                mod = k.module or ""
                if k.level == 1 and not mod or k.level == 0 and mod == paket:
                    gebraucht.update(f"{a.name}.py" for a in k.names)             # from . import x / from _kit import x
                elif k.level == 1:
                    gebraucht.add(f"{mod.split('.')[0]}.py")                       # from .x import y
                elif mod.startswith(f"{paket}."):
                    gebraucht.add(f"{mod.split('.')[1]}.py")                       # from _kit.x import y
            elif isinstance(k, ast.Import):
                gebraucht.update(f"{a.name.split('.')[1]}.py" for a in k.names if a.name.startswith(f"{paket}."))
            elif isinstance(k, ast.Constant) and isinstance(k.value, str) and k.value in namen:
                gebraucht.add(k.value)
        gebraucht.discard(name)
        if gebraucht:
            aus[name] = sorted(gebraucht)
    return aus


def mitzunehmen(kit_verz: str, dateien: list[str]) -> list[str]:
    """`dateien` plus everything they need, transitively (sorted). A file the folder does not have stays in the list: the
    caller sees it missing instead of the need vanishing."""
    dep = abhaengigkeiten(kit_verz)
    ergebnis: set[str] = set()
    offen = list(dateien)
    while offen:
        d = offen.pop()
        if d in ergebnis:
            continue
        ergebnis.add(d)
        offen.extend(dep.get(d, []))
    return sorted(ergebnis)


def _abhaengigkeiten(root: str, manifest_rels: list[str]) -> list[str]:
    """Every file a kit file of the manifest needs is there and in the manifest (a sync that dropped `faelle.py` while
    `hygiene.py` stayed would otherwise fail only at run time)."""
    kit_verz = os.path.join(root, "tests", "_kit")
    if not os.path.isdir(kit_verz):
        return []
    liste = {os.path.basename(r) for r in manifest_rels if os.path.dirname(r) == "tests/_kit"}
    befunde: list[str] = []
    for datei, braucht in abhaengigkeiten(kit_verz).items():
        if datei not in liste:
            continue
        zaehle_fall()
        for b in braucht:
            fehlt = not os.path.exists(os.path.join(kit_verz, b))
            if fehlt or b not in liste:
                befunde.append(f"tests/_kit/{datei}: needs {b}, which is {'missing' if fehlt else 'not in the manifest'}")
    return befunde


def _binaerdateien(root: str) -> list[str]:
    pfad = os.path.join(root, "tests", "_kit", "binaerdateien.py")
    if not os.path.exists(pfad):
        return []              # kit before 0.84.0
    if not os.path.exists(os.path.join(root, ".git")):
        return []              # a source tarball without git: no tracked files to look at
    import importlib.util
    spec = importlib.util.spec_from_file_location("_kit_binaerdateien_aus_dem_repo", pfad)
    modul = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modul)
    zaehle_fall(max(1, modul.befunde(root)[1]))
    return modul.pruefe(root)


def _wiederholung(root: str) -> list[str]:
    pfad = os.path.join(root, "tests", "_kit", "wiederholung.py")
    if not os.path.exists(pfad):
        return []              # kit before 0.59.0
    import importlib.util
    spec = importlib.util.spec_from_file_location("_kit_wiederholung_aus_dem_repo", pfad)
    modul = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modul)
    if hasattr(modul, "warnungen"):    # since 0.60.0: no failure, but not silent either
        import sys
        for w in modul.warnungen(root):
            print(f"WARNING (nightly-repeat): {w}", file=sys.stderr)
    return modul.pruefe(root)


def _automerge(root: str) -> list[str]:
    pfad = os.path.join(root, "tests", "_kit", "automerge.py")
    if not os.path.exists(pfad):
        return []              # kit before 0.30.0 — the version check reports that, not this one
    import importlib.util
    spec = importlib.util.spec_from_file_location("_kit_automerge_aus_dem_repo", pfad)
    modul = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modul)
    if hasattr(modul, "pin_warnungen"):    # since 0.65.0: a differing own pin is no failure, but not silent either
        import sys
        for w in modul.pin_warnungen(root):
            print(f"WARNING (auto-merge): {w}", file=sys.stderr)
    return modul.pruefe(root)


def version(root: str) -> str | None:
    """Which kit version does the repo carry? `None` if it was never synced."""
    pfad = os.path.join(root, KIT_VERSION)
    if not os.path.exists(pfad):
        return None
    with open(pfad, encoding="utf-8") as fh:
        return fh.read().strip() or None


# Every check of this module counts its cases (M-1, stage 3) — evaluation: hygiene.pruefe_etwas_gesehen.
pruefe = mit_fallzahl("manifest.pruefe", pruefe)
