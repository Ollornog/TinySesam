"""Backlog checks — stdlib-only, offline, without starting a process.

A repo's backlog lives as Markdown with frontmatter under `backlog/` in the repo root.

**Why not `docs/`:** In some repos that is where the GitHub Pages site sits (`docs/` as the
publish directory). The backlog does not belong in the published website — and a
test that watches the content of `docs/` would otherwise trip over it. Noticed in the
TinySesam pilot 2026-07-23.
This module reads it and returns **lists of violations** — it does not raise and
prints nothing. Just like `hygiene.py`: so every suite can use its own idiom
(`assert not fn()` or `report.check(...)`).

Why no YAML parser: the kit is stdlib-only, so that `scripts/check.sh` runs without network
and without dependencies. The frontmatter schema here is deliberately so narrow that
a 40-line parser suffices — key/value and flat lists, nothing else.

Schema (see backlog/README-KONVENTION.md in the target repo; the status values are literal German tokens):

    ---
    id: T-012                  # required, unique, prefix matching the type
    type: Task                 # required: Milestone | Task | Decision | Bug
    title: Short sentence      # required
    status: offen              # required: offen | in-arbeit | erledigt | verworfen
    milestone: M2              # for Task/Bug: which milestone it contributes to
    blocked_by: [T-011]        # optional
    superseded_by: ADR-7       # required for rejected (verworfen) decisions
    tags: [auth, cookies]
    created: 2026-07-23
    ---
"""
from __future__ import annotations

import os
import re


# Stage 3 (M-1): case count per check. Loaded individually by path (that is how `repokit` itself loads
# `manifest.py`) there is no package and thus no counting — then everything stays as before.
try:
    from .hygiene import LEER_IST_AUSSAGE, mit_fallzahl, zaehle_fall
except ImportError:  # pragma: no cover — only when loading without a package
    LEER_IST_AUSSAGE: set = set()

    def mit_fallzahl(name, fn):
        return fn

    def zaehle_fall(n=1):
        return None

# `zeilen_wie_grep` instead of `splitlines()` — U+2028 would otherwise shift every line number
# (register 2026-09-23). One source, not two versions of the same split.
from . import hygiene

BACKLOG_DIR = "backlog"

TYPEN = {"Milestone", "Task", "Decision", "Bug"}
PRAEFIX = {"Milestone": "M", "Task": "T", "Decision": "ADR", "Bug": "B"}
STATUS = {"offen", "in-arbeit", "erledigt", "verworfen"}
PFLICHT = ("id", "type", "title", "status")

_FM = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n?", re.DOTALL)
_ID = re.compile(r"\A(M|T|ADR|B)-\d{1,4}\Z")


def _skalar(wert: str):
    """'[a, b]' -> ['a','b'] · '"x"' -> 'x' · otherwise the trimmed text."""
    wert = wert.strip()
    if wert.startswith("[") and wert.endswith("]"):
        inner = wert[1:-1].strip()
        return [t.strip().strip("\"'") for t in inner.split(",") if t.strip()] if inner else []
    if len(wert) >= 2 and wert[0] == wert[-1] and wert[0] in "\"'":
        return wert[1:-1]
    return wert


def frontmatter(text: str) -> tuple[dict, str]:
    """-> (fields, body). Without frontmatter: ({}, text)."""
    m = _FM.match(text)
    if not m:
        return {}, text
    felder: dict = {}
    roh: dict[str, list[str]] = {}
    block: dict[str, str] = {}
    letzter = None
    for zeile in hygiene.zeilen_wie_grep(m.group(1)):
        if not zeile.strip() or zeile.lstrip().startswith("#"):
            continue
        if zeile[:1] in " \t":
            # Continuation of a wrapped value (YAML dumpers wrap at ~80 characters):
            # only append if the key before already had a value or a block indicator.
            # Nested YAML (empty value + indentation) stays out.
            if letzter is not None and (roh[letzter] or letzter in block):
                roh[letzter].append(zeile.strip())
            continue
        if ":" not in zeile:
            letzter = None
            continue
        k, _, v = zeile.partition(":")
        k, v = k.strip(), v.strip()
        letzter = k
        if v[:1] in (">", "|") and v.strip(">|+-") == "" and len(v) <= 2:
            block[k] = v[0]
            roh[k] = []
        else:
            roh[k] = [v] if v else []
    for k, teile in roh.items():
        if k in block:
            felder[k] = ("\n" if block[k] == "|" else " ").join(teile)
            continue
        wert = " ".join(teile)
        if len(wert) >= 2 and wert[0] == wert[-1] == "'":
            felder[k] = wert[1:-1].replace("''", "'")
        else:
            felder[k] = _skalar(wert)
    return felder, text[m.end():]


def lade(root: str = ".") -> list[dict]:
    """All backlog entries as dicts (fields + '_datei' + '_rumpf')."""
    verz = os.path.join(root, BACKLOG_DIR)
    eintraege: list[dict] = []
    if not os.path.isdir(verz):
        return eintraege
    for name in sorted(os.listdir(verz)):
        if not name.endswith(".md") or name.startswith("README"):
            continue
        pfad = os.path.join(verz, name)
        with open(pfad, encoding="utf-8") as fh:
            text = fh.read()
        felder, rumpf = frontmatter(text)
        felder["_datei"] = os.path.join(BACKLOG_DIR, name)
        felder["_rumpf"] = rumpf
        eintraege.append(felder)
    return eintraege


def pruefe_backlog(root: str = ".") -> list[str]:
    """All structure checks. Empty list = clean."""
    eintraege = lade(root)
    zaehle_fall(len(eintraege))
    if not eintraege:
        return []
    fehler: list[str] = []
    ids: dict[str, str] = {}

    for e in eintraege:
        d = e["_datei"]
        for feld in PFLICHT:
            if not e.get(feld):
                fehler.append(f"{d}: required field '{feld}' is missing")
        typ, ident, status = e.get("type"), e.get("id"), e.get("status")

        if typ and typ not in TYPEN:
            fehler.append(f"{d}: type '{typ}' unknown (allowed: {sorted(TYPEN)})")
        if status and status not in STATUS:
            fehler.append(f"{d}: status '{status}' unknown (allowed: {sorted(STATUS)})")
        if ident:
            if not _ID.match(str(ident)):
                fehler.append(f"{d}: id '{ident}' does not follow the pattern M-1 / T-12 / ADR-3 / B-7")
            elif ident in ids:
                fehler.append(f"{d}: id '{ident}' already taken in {ids[ident]}")
            else:
                ids[ident] = d
            if typ in PRAEFIX and not str(ident).startswith(PRAEFIX[typ] + "-"):
                fehler.append(f"{d}: id '{ident}' does not fit type '{typ}' "
                              f"(expected prefix '{PRAEFIX[typ]}-')")
        # the file name carries the id -> sorted in the directory and recognizable without opening
        if ident and not os.path.basename(d).startswith(str(ident) + "-"):
            fehler.append(f"{d}: file name should start with '{ident}-'")

    bekannt = set(ids)
    for e in eintraege:
        d, typ, status = e["_datei"], e.get("type"), e.get("status")
        for feld in ("milestone", "blocked_by", "superseded_by", "supersedes"):
            werte = e.get(feld) or []
            for w in ([werte] if isinstance(werte, str) else werte):
                if w and w not in bekannt:
                    fehler.append(f"{d}: {feld} refers to unknown id '{w}'")
        # A rejected decision without a successor is a dead end: the reader
        # sees that it no longer applies, but not what applies instead.
        if typ == "Decision" and status == "verworfen" and not e.get("superseded_by"):
            fehler.append(f"{d}: rejected Decision needs 'superseded_by' "
                          "(otherwise nobody knows what applies instead)")
        if typ in ("Task", "Bug") and not e.get("milestone"):
            fehler.append(f"{d}: {typ} without 'milestone' — which milestone does it contribute to?")

    return fehler


def pruefe_keine_zyklen(root: str = ".") -> list[str]:
    """`blocked_by` must not form a cycle — otherwise nothing can be started any more."""
    eintraege = lade(root)
    zaehle_fall(len(eintraege))
    kanten = {}
    for e in eintraege:
        b = e.get("blocked_by") or []
        kanten[e.get("id")] = [b] if isinstance(b, str) else list(b)
    fehler, gesehen = [], set()

    def lauf(knoten, pfad):
        if knoten in pfad:
            kreis = " -> ".join(pfad[pfad.index(knoten):] + [knoten])
            fehler.append(f"blocked_by forms a cycle: {kreis}")
            return
        if knoten in gesehen:
            return
        gesehen.add(knoten)
        for n in kanten.get(knoten, []):
            lauf(n, pfad + [knoten])

    for k in list(kanten):
        lauf(k, [])
    return sorted(set(fehler))


def offene_gegen_erledigten_milestone(root: str = ".") -> list[str]:
    """A milestone counts as done, but its tasks do not — one of the two lies."""
    eintraege = lade(root)
    ms_status = {e["id"]: e.get("status") for e in eintraege if e.get("type") == "Milestone" and e.get("id")}
    fehler = []
    for e in eintraege:
        if e.get("type") in ("Task", "Bug") and e.get("status") in ("offen", "in-arbeit"):
            m = e.get("milestone")
            if m and ms_status.get(m) == "erledigt":
                fehler.append(f"{e['_datei']}: {e.get('status')}, but milestone {m} is set to 'erledigt'")
    return fehler


def pruefe_backlog_vorhanden(root: str = ".") -> list[str]:
    """Is there a `backlog/` directory at all?

    WHY (2026-09-23, reported from a customer repo, measured in three places):
    `lade()` returns an empty list when the directory is missing, and all checks
    on it consequently report **nothing**. The caller sees a green tick for a
    check that did not look at a single element.

    In repokit itself this green tick stood for eight releases: `scripts/check.sh` called
    `alle_pruefungen(".")`, and there was no `backlog/` here at all.

        *A check that has seen zero cases is red — not green.*

    The same rule as the lock test in ci-infra and the residue check since 0.20.1:
    "nothing measurable" is not "all in order". It was missing where a check runs over
    an EMPTY SET — and an empty set is always free of errors.

    ⚠️ MISSING is not EMPTY. A directory without entries is fine (fresh repo,
    everything worked off) — `test_leerer_backlog_ist_sauber` covers that. Only the
    MISSING is reported: `repokit sync` ships `backlog/README-KONVENTION.md`, so every
    synced repo has the directory. If it is missing, someone removed it or never synced.
    """
    verz = os.path.join(root, BACKLOG_DIR)
    zaehle_fall()
    if os.path.isdir(verz):
        return []
    return [f"{BACKLOG_DIR}/ is missing — every backlog check then runs over an empty "
            f"set and consequently reports nothing. That is a green tick for a "
            f"check that looked at no element. `repokit sync` creates the directory "
            f"with the convention; whoever deliberately does not want it does not call the backlog checks."]


def alle_pruefungen(root: str = ".") -> list[str]:
    fehlt = pruefe_backlog_vorhanden(root)
    if fehlt:
        # Without the directory the three following checks are silent by construction —
        # calling them anyway would only create the impression that something was checked.
        return fehlt
    return (pruefe_backlog(root)
            + pruefe_keine_zyklen(root)
            + offene_gegen_erledigten_milestone(root))


# An EMPTY backlog/ is a true statement ("no open items"), not a not-seeing — the
# decision from T-1, proven by `test_leerer_backlog_ist_sauber`. A MISSING one is reported by
# `pruefe_backlog_vorhanden` itself.
LEER_IST_AUSSAGE.update({"backlog.pruefe_backlog", "backlog.pruefe_keine_zyklen"})

# Every check of this module counts its cases (M-1, stage 3) — evaluation: hygiene.pruefe_etwas_gesehen.
pruefe_backlog = mit_fallzahl("backlog.pruefe_backlog", pruefe_backlog)
pruefe_keine_zyklen = mit_fallzahl("backlog.pruefe_keine_zyklen", pruefe_keine_zyklen)
pruefe_backlog_vorhanden = mit_fallzahl("backlog.pruefe_backlog_vorhanden", pruefe_backlog_vorhanden)
