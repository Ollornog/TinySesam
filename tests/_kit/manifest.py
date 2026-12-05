"""Weicht die gevendorte Testbasis vom Manifest ab?

Diese Datei wird von `repokit sync` hierher kopiert — nicht von Hand ändern.

WARUM SIE SEIT 2026-09-22 IM KIT LIEGT: Die Prüfung gab es nur als `repokit check`,
also als Kommando auf dem Entwicklungsrechner. Verdrahtet war sie in genau EINEM Repo, dort hinter
`command -v repokit` — und das Runner-Abbild kennt kein repokit, also fiel sie dort
immer in den skip-Zweig. Ein Test, der nie läuft, ist kein Test: gemessene Folge war,
dass derselbe Backlog-Fehler zweimal behoben wurde, das zweite Mal von Hand in der
gevendorten Kopie eines öffentlichen Repos, direkt auf `main`. Genau davor soll das
Manifest warnen.

Als stdlib-only Modul im Kit läuft die Prüfung überall mit der Suite — auch auf
`ubuntu-latest`, wo es weder repokit noch den Quellbaum gibt — und ist damit von den
Required Checks gedeckt. `repokit check` lädt dieselbe Datei; es gibt nur diese eine
Fassung, Drift zwischen Werkzeug und Kit ist so nicht möglich.

Das Manifest bleibt ein Stolperdraht, kein Schloss: wer die Kit-Dateien ändert, kann
`MANIFEST.sha256` im selben Commit neu schreiben. Er tut es dann wenigstens sichtbar.
"""
from __future__ import annotations

import hashlib
import os
import re

# Stufe 3 (M-1): Fallzahl je Prüfung. Einzeln per Pfad geladen (so lädt `repokit` selbst
# `manifest.py`) gibt es kein Paket und damit keine Zählung — dann bleibt alles wie vorher.
try:
    from .faelle import mit_fallzahl, zaehle_fall
except ImportError:  # pragma: no cover — nur beim Laden ohne Paket
    def mit_fallzahl(name, fn):
        return fn

    def zaehle_fall(n=1):
        return None

# Pfade relativ zur Repo-Wurzel — beide schreibt `repokit sync`.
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
    """Liste der Abweichungen; leer heißt „die Kopie ist unverändert".

    Wie jede Kit-Prüfung wirft sie nicht, sondern gibt Verstöße zurück — passt damit
    in `assert not …` genauso wie in ein sammelndes `r.check(…)`.
    """
    pfad = os.path.join(root, MANIFEST)
    if not os.path.exists(pfad):
        # Nicht gesynct ist kein Erfolg. Ein leeres Ergebnis hieße hier „alles gut",
        # obwohl gar nichts geprüft wurde.
        return ["MANIFEST.sha256 fehlt — nie gesynct?"]
    abweichungen: list[str] = []
    manifest_rels: list[str] = []
    with open(pfad, encoding="utf-8") as fh:
        for nr, zeile in enumerate(fh, 1):
            zeile = zeile.strip()
            if not zeile or zeile.startswith("#"):
                continue
            if "  " not in zeile:
                # Eine kaputte Zeile darf nicht stillschweigend durchrutschen: sonst
                # nähme ein Tippfehler im Manifest genau die Datei aus der Prüfung,
                # um die es geht (2026-09-22).
                abweichungen.append(f"MANIFEST.sha256 Zeile {nr}: unlesbar")
                continue
            erwartet, rel = zeile.split("  ", 1)
            manifest_rels.append(rel)
            zaehle_fall()
            voll = os.path.join(root, rel)
            if not os.path.exists(voll):
                abweichungen.append(f"{rel}: fehlt")
            elif sha256(voll) != erwartet:
                abweichungen.append(f"{rel}: geändert")
    # Seit Kit 0.30.0 gehört der Dependabot-Auto-Merge zum Kit (Vorlage + Prüfung, PO 2026-10-11).
    # Er hängt HIER, weil jedes Repo diese Prüfung schon in seiner Suite fährt — ohne eigene
    # Verdrahtung, die in einem von zehn Repos vergessen würde.
    abweichungen.extend(_automerge(root))
    # Since kit 0.59.0 the nightly repeat run (PO 2026-11-23), here for the same reason: opt-in, but once a repo has
    # it, a hand edit or a CI workflow without `workflow_call` must turn the repo's own suite red.
    abweichungen.extend(_wiederholung(root))
    # Since kit 0.84.0: no committed binaries (ELF/Mach-O/PE, files over 5 MiB), here for the same reason.
    abweichungen.extend(_binaerdateien(root))
    # Since kit 0.89.0: the kit files name no private infrastructure.
    abweichungen.extend(neutral_befunde(root, manifest_rels))
    return abweichungen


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
        return []              # Kit vor 0.30.0 — das meldet die Versionsprüfung, nicht diese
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
    """Welchen Kit-Stand trägt das Repo? `None`, wenn nie gesynct wurde."""
    pfad = os.path.join(root, KIT_VERSION)
    if not os.path.exists(pfad):
        return None
    with open(pfad, encoding="utf-8") as fh:
        return fh.read().strip() or None


# Jede Prüfung dieses Moduls zählt ihre Fälle (M-1, Stufe 3) — Auswertung: hygiene.pruefe_etwas_gesehen.
pruefe = mit_fallzahl("manifest.pruefe", pruefe)
