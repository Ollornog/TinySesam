"""The Dependabot auto-merge workflow of a repo: a thin caller of the reusable workflow, built and checked here.

This file is copied here by `repokit sync`; do not edit it by hand.

WHY (since 0.96.0, PO 2026-12-05/12-08, todo @d14c7e): up to 0.95 the whole auto-merge logic (about 1 500 lines) was
rendered into every repo. Each kit release meant a sync PR in every repo, and a sync that changed a workflow could not
be pushed by the guard (no workflow permission). Now the logic lives in the public repository
`Ollornog/repokit-workflows` (`auto-merge.yml`, `on: workflow_call`), and every repo carries a caller of about
60 lines, pinned to a commit SHA. Dependabot raises that SHA; the reusable workflow never merges its own bump (a human
does, once the checks are green).

Free per repo is the block between "per repo: start" and "per repo: end" (inputs of the reusable workflow):

    required_workflows   workflows (file names) whose jobs count as verification
    auto_ecosystems      ecosystems a required check really verifies
    post_merge_verified  actions verified only by a post-merge workflow on the default branch
    action_pin_jobs      action pins without action.yml (never run), each verified by a required job that reads the pin:
                         `<owner/repo>=<workflow>:<job>`, space separated (repokit-workflows since #3)
    docs_pr              optional "off": no docs fast lane
    docs_language        optional "de": the docs fast lane accepts German docs
    app_pr               optional release | pin, with release_files, image_paths, pin_prefix, pin_attachments,
                         pin_lines, pin_fragments, pin_copies
    pin_copies           copies a pin PR may carry, each equal to its source at the new inventory pin:
                         `<copy>=<owner/repo>:<path>@<key>`, a companion file `<file>=@<key>`; the key one of
                         `pin_lines` (repokit-workflows since v1.4.0)

Everything else `rendere()` derives from the repo: the trigger (`workflows:` = the `name:` of the required workflows),
the runner (self-hosted if another workflow runs there, else ubuntu-latest), the post-merge workflows (every workflow a
push to the default branch starts), the weekly rebuild cron (repos with own images). `pruefe()` rebuilds the caller
with the values and the pin from the file and compares.

The conditions without which the caller silently goes wrong:
  - A required workflow runs on `pull_request` WITHOUT a path filter. Otherwise some PRs never get a run, and the merge
    waits forever (a skip is no green).
  - Every post-merge workflow knows `workflow_dispatch`, otherwise the post-merge run cannot start it.
  - With `app_pr: "release"`, `release_files` cover every file the release PR changes (version files, CHANGELOG and
    what `versionsbefehl` writes, measured in a throwaway copy) — otherwise the green release PR waits for a human.

Migration: a workflow from the old template (block "je Repo: Anfang/Ende" with env lines) is converted: the entries
are renamed (AUTO_OEKO -> auto_ecosystems, ...), `DOKU_PR: "aus"` becomes `docs_pr: "off"`.

stdlib-only: no YAML parser. Only the head (`on:`) and `name:` are read.
"""
from __future__ import annotations

import hashlib
import json
import datetime
import os
import re
import shutil
import subprocess
import sys
import tempfile

WORKFLOW = ".github/workflows/dependabot-auto-merge.yml"
# `.yml.in`, not `.yml`: with placeholders the template is no valid YAML.
VORLAGE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vorlage_dependabot_auto_merge.yml.in")
# The repository of the reusable workflows and the pin a new caller starts with. Dependabot raises the pin in every
# repo; `rendere` keeps the pin a caller already has, so this value only matters for a first build. Raise it with every
# release of repokit-workflows that adds an input (EINTRAG_AB); `tests/test_automerge.py` holds it at least there.
ZENTRAL_REPO = "Ollornog/repokit-workflows"
ZENTRAL_PIN = "a6113100f22c115ce93b6636be949a487e08e3bf  # v1.4.0"
# `uses: Ollornog/repokit-workflows/.github/workflows/<file>@<40 hex>  # vX.Y.Z` — the exact form Dependabot writes.
ZENTRAL_ZEILE = re.compile(r"^\s*uses:\s*" + re.escape(ZENTRAL_REPO) + r"/\.github/workflows/([\w.-]+\.yml)"
                           r"@([0-9a-f]{40}  # v\d+\.\d+\.\d+)\s*$", re.M)
ANFANG = "      # --- per repo: start\n"
ENDE = "      # --- per repo: end\n"
ALT_ANFANG = "          # --- je Repo: Anfang\n"
ALT_ENDE = "          # --- je Repo: Ende\n"
STANDARDZWEIGE = ("main", "master")
# Entries of the block per repo (inputs of auto-merge.yml) and the names of the old template they replace.
EINTRAEGE = {
    "required_workflows": "PFLICHT_WORKFLOWS", "auto_ecosystems": "AUTO_OEKO",
    "post_merge_verified": "NACH_MERGE_ABGENOMMEN", "action_pin_jobs": "ACTION_PIN_JOBS", "docs_pr": "DOKU_PR", "docs_language": "DOKU_SPRACHE",
    "app_pr": "APP_PR", "release_files": "RELEASE_DATEIEN", "image_paths": "ABBILD_PFADE",
    "pin_prefix": "PIN_PRAEFIX", "pin_attachments": "PIN_ANHAENGE", "pin_lines": "PIN_ZEILEN",
    "pin_fragments": "PIN_FRAGMENTE", "pin_copies": "PIN_KOPIEN",
}
# Entries the reusable workflow knows only from a release on: a caller pinned below it fails every run ("input not
# defined"), and `rendere` keeps the pin a caller has — so the kit reports it instead of writing it.
EINTRAG_AB = {"action_pin_jobs": (1, 1, 0), "pin_copies": (1, 4, 0)}
# Old entries nobody reads any more: dropped by the migration. PIN_0X_MINOR_FREI: since 0.94.0 a 0.x minor alone holds
# no pin PR.
VERALTET = ("PIN_0X_MINOR_FREI",)


def _zeilen(text: str) -> list[str]:
    """Zeilen nur an \\n — wie grep und Editor zählen (nicht splitlines(), das auch an U+2028 trennt)."""
    z = [t.rstrip("\r") for t in text.split("\n")]
    return z[:-1] if z and z[-1] == "" else z


def _lies(pfad: str) -> str | None:
    try:
        with open(pfad, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


def _workflows(root: str) -> dict[str, str]:
    """Dateiname -> Inhalt, ohne den Auto-Merge selbst."""
    verz = os.path.join(root, ".github", "workflows")
    aus: dict[str, str] = {}
    if not os.path.isdir(verz):
        return aus
    for name in sorted(os.listdir(verz)):
        if name.endswith((".yml", ".yaml")) and name != os.path.basename(WORKFLOW):
            text = _lies(os.path.join(verz, name))
            if text is not None:
                aus[name] = text
    return aus


def _name(text: str) -> str | None:
    m = re.search(r"^name:\s*(.+?)\s*$", text, re.M)
    if not m:
        return None
    return re.sub(r"\s+#.*$", "", m.group(1)).strip().strip("\"'")


def ausloeser(text: str) -> dict[str, list[str]]:
    """Die Auslöser aus dem `on:`-Kopf: Ereignis -> Zeilen seines Blocks (ohne Kommentare).

    `on: push` und `on: [push, pull_request]` ergeben Ereignisse ohne Zeilen.
    """
    zeilen = _zeilen(text)
    for i, z in enumerate(zeilen):
        m = re.match(r"^(?:on|\"on\"|'on'):\s*(.*?)\s*(?:#.*)?$", z)
        if not m:
            continue
        rest = m.group(1)
        if rest.startswith("["):
            return {e.strip(): [] for e in rest.strip("[]").split(",") if e.strip()}
        if rest:
            return {rest: []}
        aus: dict[str, list[str]] = {}
        aktuell = None
        for z2 in zeilen[i + 1:]:
            if not z2.strip() or z2.lstrip().startswith("#"):
                continue
            if not z2.startswith(" "):
                break
            tiefe = len(z2) - len(z2.lstrip())
            inhalt = re.sub(r"\s+#.*$", "", z2.strip())
            if tiefe == 2:
                aktuell = inhalt.split(":", 1)[0].strip()
                aus[aktuell] = []
                rest2 = inhalt.split(":", 1)[1].strip() if ":" in inhalt else ""
                if rest2 and rest2 not in ("", "{}", "null"):
                    aus[aktuell].append(rest2)
            elif aktuell is not None:
                aus[aktuell].append(inhalt)
        return aus
    return {}


def laeuft_auf_standardzweig(text: str) -> bool:
    """Startet ein Push auf main/master diesen Workflow?"""
    push = ausloeser(text).get("push")
    if push is None:
        return False
    block = " ".join(push)
    if "branches" in block:
        return any(re.search(rf"(?<![\w/-]){z}(?![\w/-])", block) for z in STANDARDZWEIGE)
    # Nur `tags:` (oder `tags-ignore:`) heißt: kein Zweig-Push.
    return not re.search(r"\btags(-ignore)?\s*:", block)


def _dependabot_actions_bloecke(text: str, oekos: tuple[str, ...] = ("github-actions",)) -> list[tuple[int, list[str]]]:
    """(Zeilennummer, Zeilen) je `updates:`-Eintrag mit `package-ecosystem: github-actions` (or one of `oekos`).

    Die Einträge sind die Listenpunkte direkt unter `updates:` (gleicher Einzug wie der erste); ein Eintrag
    reicht bis zum nächsten Punkt dieses Einzugs oder bis zur ersten Zeile mit kleinerem Einzug.
    """
    zeilen = _zeilen(text)
    try:
        kopf = next(i for i, z in enumerate(zeilen) if re.match(r"^updates\s*:\s*(?:#.*)?$", z))
    except StopIteration:
        return []
    starts: list[int] = []
    einzug = None
    ende = len(zeilen)
    for i in range(kopf + 1, len(zeilen)):
        z = zeilen[i]
        if not z.strip() or z.lstrip().startswith("#"):
            continue
        tiefe = len(z) - len(z.lstrip())
        if einzug is None:
            if not z.lstrip().startswith("- "):
                return []
            einzug = tiefe
        if tiefe < einzug or (tiefe == einzug and not z.lstrip().startswith("- ")):
            ende = i
            break
        if tiefe == einzug:
            starts.append(i)
    bloecke = []
    for n, st in enumerate(starts):
        block = zeilen[st:(starts[n + 1] if n + 1 < len(starts) else ende)]
        if any((m := re.match(r"^\s*(?:-\s+)?package-ecosystem:\s*[\"']?([\w-]+)[\"']?\s*(?:#.*)?$", z))
               and m.group(1) in oekos for z in block):
            bloecke.append((st + 1, block))
    return bloecke


def _ignoriert(block: list[str], action: str) -> bool:
    """Ignoriert dieser Dependabot-Eintrag `action` VOLLSTÄNDIG (ohne versions/update-types)?"""
    for i, z in enumerate(block):
        m = re.match(r"^(\s*)-\s+dependency-name:\s*[\"']?([^\"'\s#]+)[\"']?\s*(?:#.*)?$", z)
        if not m or m.group(2) != action:
            continue
        einzug = len(m.group(1))
        for z2 in block[i + 1:]:
            if not z2.strip() or z2.lstrip().startswith("#"):
                continue
            tiefe = len(z2) - len(z2.lstrip())
            if tiefe <= einzug:
                break
            if re.match(r"^\s*(versions|update-types)\s*:", z2):
                return False
        return True
    return False


def pruefe_dependabot(root: str) -> list[str]:
    """Dependabot findings of the caller (since 0.96.0) plus the own-package rule (0.95.0).

    Every `github-actions` entry must exclude the reusable workflows from the cooldown (`cooldown: exclude:` with
    `Ollornog/*` or the repository itself, PO 2026-12-05): with the default cooldown of three days the first bump of a
    new release comes days late, measured in the spike. And no entry may ignore `actions/create-github-app-token` any
    more: up to 0.95 the kit template owned that pin; now the repo's own workflows (release.yml) own it, and an ignore
    would let it age silently.
    """
    text = _lies(os.path.join(root, ".github", "dependabot.yml"))
    if text is None:
        return []
    fehler = _eigene_befunde(root)[0]
    for nr, block in _dependabot_actions_bloecke(text):
        if _ignoriert(block, APP_TOKEN_ACTION):
            fehler.append(f".github/dependabot.yml:{nr}: github-actions ignores {APP_TOKEN_ACTION} — since kit 0.96.0 "
                          f"the repo's own workflows own that pin; remove the ignore entry")
        if not _cooldown_ausgenommen(block):
            fehler.append(f".github/dependabot.yml:{nr}: github-actions has no `cooldown: exclude: [\"Ollornog/*\"]` — "
                          f"the bump of {ZENTRAL_REPO} would wait three days")
    return fehler


def _cooldown_ausgenommen(block: list[str]) -> bool:
    """Does this entry exclude `Ollornog/*` (or the reusable workflow repository) from its cooldown?"""
    text = "\n".join(z.split("#", 1)[0] for z in block)
    m = re.search(r"^(\s*)cooldown:\s*\n((?:\1\s+.*\n?)+)", text, re.M)
    if not m:
        return False
    rumpf = m.group(2)
    eintraege: list[str] = []
    liste = re.search(r"^\s*exclude:\s*\[(.*?)\]", rumpf, re.M)
    if liste:
        eintraege = [e.strip().strip("\"'") for e in liste.group(1).split(",")]
    else:
        unter = re.search(r"^(\s*)exclude:\s*\n((?:\1\s+-.*\n?)+)", rumpf, re.M)
        if unter:
            eintraege = [e.strip().lstrip("-").strip().strip("\"'") for e in unter.group(2).split("\n") if e.strip()]
    return any(e in ("Ollornog/*", ZENTRAL_REPO, "*") for e in eintraege)


# `runs-on: self-hosted` oder `runs-on: [self-hosted, …]` (Block-Liste `- self-hosted` ebenso) — Kommentare zählen nicht.
EIGENER_RUNNER = re.compile(r"^\s*runs-on:\s*(?:\[\s*)?[\"']?self-hosted(?![\w-])|^\s*runs-on:\s*\n\s*-\s*[\"']?self-hosted(?![\w-])", re.M)


def runner(wfs: dict[str, str]) -> str:
    """`runs-on` der Vorlage (seit 0.51.0): `self-hosted`, wenn ein anderer Workflow des Repos auf eigenen Runnern
    läuft (dann ist es privat — öffentliche Repos laufen nie dort, ci-policy), sonst `ubuntu-latest`.

    Abgeleitet statt eingetragen: Ein neuer Wert im Block je Repo käme nur mit Handarbeit in jedes Repo, und ein
    vergessener Eintrag kostete still GitHub-Minuten.
    """
    return "self-hosted" if any(EIGENER_RUNNER.search(t) for t in wfs.values()) else "ubuntu-latest"


def nachlauf(root: str) -> list[str]:
    return [n for n, t in _workflows(root).items() if laeuft_auf_standardzweig(t)]


def zentral_ruf(root: str, datei: str, alt: str | None) -> str:
    """The `uses:` target of a reusable workflow `datei` for this repo.

    In the repository of the reusable workflows itself: `./.github/workflows/<datei>` (the same commit decides). Else the
    pin of the existing caller if it has the exact form (Dependabot raises it, a sync must not lower it), else the kit
    default `ZENTRAL_PIN`.
    """
    eigen = _lies(os.path.join(root, ".github", "workflows", datei))
    if eigen is not None and re.search(r"^  workflow_call:", eigen, re.M):
        return f"./.github/workflows/{datei}"
    for m in ZENTRAL_ZEILE.finditer(alt or ""):
        if m.group(1) == datei:
            return f"{ZENTRAL_REPO}/.github/workflows/{datei}@{m.group(2)}"
    return f"{ZENTRAL_REPO}/.github/workflows/{datei}@{ZENTRAL_PIN}"


def rendere(root: str, je_repo: str, alt: str | None = None) -> tuple[str, list[str]]:
    """Build the caller for this repo. `je_repo` is the free block (`with:` lines), `alt` the existing caller (its pin
    is kept).

    Returns (text, problems); problems are conditions without which the caller silently goes wrong.
    """
    probleme: list[str] = []
    vorlage = _lies(VORLAGE)
    if vorlage is None:
        return "", [f"template missing: {VORLAGE}"]
    wfs = _workflows(root)
    for z in _zeilen(je_repo):
        m = re.match(r"^\s*([a-z_]+):", z)
        if z.strip() and not z.strip().startswith("#") and (not m or m.group(1) not in EINTRAEGE):
            probleme.append(f"unknown entry in the block per repo: `{z.strip()}`")
    pflicht = (_wert(je_repo, "required_workflows") or "").split()
    if not pflicht:
        probleme.append("required_workflows missing or empty")
    if _wert(je_repo, "auto_ecosystems") is None:
        probleme.append("auto_ecosystems missing")
    namen = []
    for wf in pflicht:
        text = wfs.get(wf)
        if text is None:
            probleme.append(f"required workflow {wf} does not exist")
            continue
        n = _name(text)
        if not n:
            probleme.append(f"{wf}: no `name:` — `workflow_run` needs it")
            continue
        namen.append(n)
        pr = ausloeser(text).get("pull_request")
        if pr is None:
            probleme.append(f"{wf} does not run on `pull_request` — it verifies no PR")
        elif re.search(r"\bpaths(-ignore)?\s*:", " ".join(pr)):
            probleme.append(f"{wf}: `pull_request` with a path filter — some PRs would never get a run")
    probleme += release_automatik(root, je_repo, wfs)
    probleme += release_stufe(wfs.get("release.yml"), _schema(root))
    doku = _wert(je_repo, "docs_pr")
    if doku is not None and doku != "off":
        probleme.append(f'docs_pr "{doku}": only "off" (switch off) — without the entry the docs fast lane is on')
    sprache = _wert(je_repo, "docs_language")
    if sprache is not None and sprache != "de":
        probleme.append(f'docs_language "{sprache}": only "de" (German docs allowed) — without the entry docs are English')
    probleme += action_pin_jobs(root, je_repo, wfs)
    nach = nachlauf(root)
    # Verified after the merge: every such action must stand in a workflow the post-merge run starts on the default
    # branch — otherwise it would verify nothing, and its update would merge unchecked. (Tag workflows do not count.)
    for action in (_wert(je_repo, "post_merge_verified") or "").split():
        muster = re.compile(r"uses:\s*" + re.escape(action) + r"(/[^@\s]*)?@")
        if not any(muster.search(wfs[wf]) for wf in nach):
            probleme.append(f"post_merge_verified: {action} runs in no post-merge workflow "
                            f"({', '.join(nach) or 'none'}) — after the merge it would verify nothing")
    for wf in nach:
        if "workflow_dispatch" not in ausloeser(wfs[wf]):
            probleme.append(f"{wf} runs on the default branch but knows no `workflow_dispatch` "
                            f"— the post-merge run cannot start it")
    workflows = "[" + ", ".join(f'"{n}"' for n in namen) + "]"
    text = (vorlage.replace("@@WORKFLOWS@@", workflows)
            .replace("@@JE_REPO@@\n", je_repo if je_repo.endswith("\n") or not je_repo else je_repo + "\n")
            .replace("@@NACHLAUF@@", " ".join(nach))
            .replace("@@RUNNER@@", runner(wfs))
            .replace("@@NEUBAU_CRON@@\n", neubau_cron(root, je_repo))
            .replace("@@ZENTRAL@@", zentral_ruf(root, "auto-merge.yml", alt)))
    if "@@ZENTRAL_PIN@@" in text:
        probleme.append("the kit has no default pin of the reusable workflow yet (ZENTRAL_PIN)")
    probleme += eintraege_zum_pin(je_repo, zentral_ruf(root, "auto-merge.yml", alt))
    return text, probleme


def pin_version(ruf: str) -> tuple[int, ...] | None:
    """The version of a `uses:` target `<repo>/.github/workflows/<file>@<sha>  # vX.Y.Z`; None for a local call."""
    m = re.search(r"@[0-9a-f]{40}  # v(\d+)\.(\d+)\.(\d+)$", ruf)
    return tuple(int(x) for x in m.groups()) if m else None


def eintraege_zum_pin(je_repo: str, ruf: str) -> list[str]:
    """Every entry of the block must be known to the pinned release of the reusable workflow (EINTRAG_AB)."""
    version = pin_version(ruf)
    if version is None:
        return []
    probleme = []
    for name, ab in EINTRAG_AB.items():
        if _wert(je_repo, name) is not None and version < ab:
            probleme.append(f"{name} needs {ZENTRAL_REPO} v{'.'.join(map(str, ab))} or newer, the caller is pinned to "
                            f"v{'.'.join(map(str, version))} — every run would fail; merge the Dependabot bump first")
    return probleme


def jobs(text: str) -> set[str]:
    """Display names of the jobs of a workflow as the API reports them: the `name:` of the job, else its id. (A name
    with an expression is kept as written; no entry of `action_pin_jobs` can match it, which is right: the run
    reports the rendered name.)"""
    namen: set[str] = set()
    im_jobs, aktuell, einzug = False, None, None
    for z in _zeilen(text):
        roh = z.rstrip("\n")
        if not roh.strip() or roh.lstrip().startswith("#"):
            continue
        tiefe = len(roh) - len(roh.lstrip())
        if tiefe == 0:
            im_jobs = bool(re.match(r"^jobs\s*:\s*(#.*)?$", roh))
            aktuell = None
            continue
        if not im_jobs:
            continue
        if einzug is None:
            einzug = tiefe
        if tiefe == einzug:
            if aktuell:
                namen.add(aktuell)
            m = re.match(r"^\s*([A-Za-z0-9_-]+)\s*:", roh)
            aktuell = m.group(1) if m else None
        elif aktuell and tiefe == einzug + 2 and (m := re.match(r"^\s*name\s*:\s*(.+?)\s*(#.*)?$", roh)):
            namen.add(m.group(1).strip("\"'"))
            aktuell = None
    if aktuell:
        namen.add(aktuell)
    return namen


def _gepinnte_actions(root: str) -> set[str]:
    """Actions pinned as `uses: <owner/repo>[/path]@<40 hex>` in an `action.yml`/`action.yaml` below a directory of a
    github-actions entry of `.github/dependabot.yml` — the pins Dependabot raises there."""
    text = _lies(os.path.join(root, ".github", "dependabot.yml")) or ""
    verz: set[str] = set()
    for _, block in _dependabot_actions_bloecke(text):
        verz.update(_dependabot_verzeichnisse(block))
    aus: set[str] = set()
    for d in verz:
        basis = os.path.join(root, d.strip("/").replace("*", "")) if d.strip("/") else root
        for wurzel, unter, namen in os.walk(basis):
            unter[:] = [u for u in unter if u not in (".git", "node_modules")]
            for n in namen:
                if n not in ("action.yml", "action.yaml"):
                    continue
                for m in re.finditer(r"^\s*(?:-\s+)?uses:\s*[\"']?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:/[^@\s\"']*)?@[0-9a-f]{40}\b",
                                     _lies(os.path.join(wurzel, n)) or "", re.M):
                    aus.add(m.group(1))
    return aus


def action_pin_jobs(root: str, je_repo: str, wfs: dict[str, str]) -> list[str]:
    """Every entry `<owner/repo>=<workflow>:<job>` of `action_pin_jobs` must be able to verify: the workflow is a
    required one, the job exists there under that name (what the reusable workflow compares with the run's jobs), and
    the action is really pinned in an `action.yml` Dependabot raises. Otherwise the auto-merge waits for a job that
    never runs, or the entry verifies a pin nobody has."""
    wert = _wert(je_repo, "action_pin_jobs")
    if wert is None:
        return []
    probleme: list[str] = []
    pflicht = set((_wert(je_repo, "required_workflows") or "").split())
    gepinnt = _gepinnte_actions(root)
    gesehen: set[str] = set()
    for e in wert.split():
        m = re.fullmatch(r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)=([A-Za-z0-9._-]+\.ya?ml):([A-Za-z0-9._-]+)", e)
        if not m:
            probleme.append(f"action_pin_jobs: {e!r} is not of the form <owner/repo>=<workflow>:<job>")
            continue
        action, wf, job = m.groups()
        if action in gesehen:
            probleme.append(f"action_pin_jobs: {action} twice")
        gesehen.add(action)
        if wf not in pflicht:
            probleme.append(f"action_pin_jobs: {wf} is no required workflow — its job verifies nothing")
        elif wf in wfs and job not in jobs(wfs[wf]):
            probleme.append(f"action_pin_jobs: {wf} has no job {job!r} (name: or id) — the auto-merge would wait for it")
        if action not in gepinnt:
            probleme.append(f"action_pin_jobs: {action} is pinned in no action.yml of a github-actions entry of "
                            ".github/dependabot.yml — the entry verifies nothing")
    return probleme


WOCHENTAGE = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]


def neubau_zeit(abbild: str) -> tuple[int, int, int]:
    """(weekday 1–5, hour 6–13 UTC, minute) of the weekly rebuild check, spread by the image name (stable in every
    working tree, unlike the folder name): Monday to Friday, 07:00–14:59 Berlin in winter, 08:00–15:59 in summer."""
    # sha256, not crc32: for the fleet's image names (same prefix) crc32 put four of seven repos on the same Friday.
    c = int.from_bytes(hashlib.sha256(abbild.encode("utf-8")).digest()[:8], "big")
    return 1 + c % 5, 6 + (c // 5) % 8, (c // 40) % 60


def neubau_cron(root: str, je_repo: str) -> str:
    """The weekly cron entry (with its time comment) for a repo with release automation and own images, else ""."""
    if _wert(je_repo, "app_pr") != "release":
        return ""
    try:
        konfig = json.loads(_lies(os.path.join(root, ".github", "release-automatik.json")) or "{}")
    except ValueError:
        return ""
    abbilder = konfig.get("abbilder") or [] if isinstance(konfig, dict) else []
    if not abbilder or not isinstance(abbilder[0], str):
        return ""
    tag, stunde, minute = neubau_zeit(abbilder[0])
    return (f"    # Weekly rebuild check: {WOCHENTAGE[tag]} {stunde:02d}:{minute:02d} UTC = {stunde + 1:02d}:{minute:02d} "
            f"Europe/Berlin in winter, {stunde + 2:02d}:{minute:02d} in summer (spread by the image name).\n"
            f'    - cron: "{minute} {stunde} * * {tag}"\n')


def _wert(je_repo: str, name: str) -> str | None:
    m = re.search(rf'^\s*{name}:\s*"([^"]*)"', je_repo, re.M)
    return m.group(1) if m else None


def release_automatik(root: str, je_repo: str, wfs: dict[str, str]) -> list[str]:
    """Conditions of the release automation without which it would silently do nothing.

    `app_pr: "release"` and `image_paths` need a `release.yml` whose `workflow_dispatch` knows the inputs `automatik` and
    `version` (else the dispatch after the merge fails), the config `.github/release-automatik.json` and
    `scripts/_release_automatik.py`. `app_pr: "pin"` needs `pin_prefix` (registry/owner/), else the diff check would
    accept every line or none. `pin_attachments` only with `app_pr: "pin"`, each entry `<owner/repo>=<folder>:<file|*>`.
    """
    probleme: list[str] = []
    art = _wert(je_repo, "app_pr")
    abbild = _wert(je_repo, "image_paths")
    if art not in (None, "release", "pin"):
        probleme.append(f'app_pr "{art}": release or pin')
    if abbild is not None and art != "release":
        probleme.append('image_paths without app_pr: "release" — nobody would accept the release PR of the automation')
    if abbild is not None and not abbild.split():
        probleme.append("image_paths is empty")
    if art == "release":
        if not (_wert(je_repo, "release_files") or "").split():
            probleme.append('app_pr: "release" without release_files — the release PR could change no file')
        rel = wfs.get("release.yml")
        if rel is None:
            probleme.append('app_pr: "release" without .github/workflows/release.yml')
        else:
            block = " ".join(ausloeser(rel).get("workflow_dispatch", []))
            for eingabe in ("automatik", "version"):
                if not re.search(rf"(^|\s){eingabe}:", block):
                    probleme.append(f"release.yml: workflow_dispatch without input `{eingabe}` — the dispatch of the "
                                    "release automation would fail")
        for pfad in (".github/release-automatik.json", "scripts/_release_automatik.py"):
            if not os.path.exists(os.path.join(root, pfad)):
                probleme.append(f'app_pr: "release" without {pfad}')
        probleme += release_dateien_deckung(root, (_wert(je_repo, "release_files") or "").split())
    if art == "pin":
        praefix = _wert(je_repo, "pin_prefix") or ""
        if not re.fullmatch(r"[a-z0-9.-]+/[a-z0-9._-]+/", praefix):
            probleme.append(f'app_pr: "pin" without a valid pin_prefix (registry/owner/, is "{praefix}")')
    anhaenge = _wert(je_repo, "pin_attachments")
    if anhaenge is not None:
        if art != "pin":
            probleme.append('pin_attachments without app_pr: "pin" — nobody would accept the pin PR')
        if not anhaenge.split():
            probleme.append("pin_attachments is empty")
        for e in anhaenge.split():
            m = re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+=([A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*)"
                             r":(\*|[A-Za-z0-9._-]+)", e)
            if not m:
                probleme.append(f"pin_attachments: {e!r} is not of the form <owner/repo>=<folder>:<file|*>")
    probleme += pin_kopien(je_repo, art)
    return probleme


# --- pin_copies: a pin PR may carry copies of files of the pinned source (repokit-workflows v1.4.0, todo @9000d6)
# WHY: The LinuxTools pin bot lifts the inventory pin of the melder and, in the same PR, the FC's test copy of
# melder.py (the FC CI cannot read the private source). The reusable workflow accepts such a copy only if its blob
# equals <owner/repo>:<path> at the new pin; its `valid_inputs` refuses a malformed value for EVERY run of the caller.
# The kit checks the same rules at sync time, so a wrong value is red in the repo's own CI and not in the auto-merge.
KOPIE = re.compile(r"([A-Za-z0-9_][A-Za-z0-9._/-]*)=[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+:[A-Za-z0-9_][A-Za-z0-9._/-]*"
                   r"@([A-Za-z_][A-Za-z0-9_]*)")
BEGLEITER = re.compile(r"([A-Za-z0-9_][A-Za-z0-9._/-]*)=@([A-Za-z_][A-Za-z0-9_]*)")


def pin_kopien(je_repo: str, art: str | None) -> list[str]:
    """`pin_copies` as `valid_inputs` of auto-merge.yml takes it: every entry `<copy>=<owner/repo>:<path>@<key>` or
    `<file>=@<key>` (companion), no `..`, only with `app_pr: "pin"`, the key one of `pin_lines`, no file of `pin_lines`,
    every file once, a companion only beside a copy of its key."""
    wert = _wert(je_repo, "pin_copies")
    if wert is None:
        return []
    probleme: list[str] = []
    if not wert.split():
        probleme.append("pin_copies is empty")
    if wert.split() and art != "pin":
        probleme.append('pin_copies without app_pr: "pin" — nobody would accept the pin PR')
    zeilen = (_wert(je_repo, "pin_lines") or "").split()
    schluessel = {e.split("=", 1)[1] for e in zeilen if "=" in e}
    zeilen_dateien = {e.split("=", 1)[0] for e in zeilen}
    kopien: set[str] = set()
    begleiter: list[tuple[str, str]] = []
    dateien: set[str] = set()
    for e in wert.split():
        m = KOPIE.fullmatch(e) or BEGLEITER.fullmatch(e)
        if not m or ".." in e:
            probleme.append(f"pin_copies: {e!r} is not of the form <copy>=<owner/repo>:<path>@<key> or <file>=@<key>")
            continue
        datei, key = m.group(1), m.group(2)
        if m.re is KOPIE:
            kopien.add(key)
        else:
            begleiter.append((datei, key))
        if key not in schluessel:
            probleme.append(f"pin_copies: {key} is no key of pin_lines — the auto-merge refuses every run")
        if datei in zeilen_dateien:
            probleme.append(f"pin_copies: {datei} is a file of pin_lines")
        if datei in dateien:
            probleme.append(f"pin_copies: {datei} twice")
        dateien.add(datei)
    for datei, key in begleiter:
        if key not in kopien:
            probleme.append(f"pin_copies: the companion {datei} of {key} has no copy of {key}")
    return probleme


# --- release_files cover what the release PR changes (todo @56d89a, S16)
#
# WHY: The auto-merge takes the app's release PR only if it changes nothing beyond `release_files` (exact paths). In
# TinySesam the repo's own version tool (`versionsbefehl`) learned to bump one more file, `release_files` did not, and
# the green release PR v0.38.1 waited for a human ("release PR changes more than RELEASE_FILES"). A list written by
# hand next to a tool that decides for itself drifts silently. So the check measures instead of trusting: it runs the
# version command in a throwaway copy of the repo and compares the changed paths with `release_files`.

def _git_env() -> dict[str, str]:
    """The environment without inherited git variables (pre-push sets GIT_DIR) and without tokens — the probe must
    neither write into the real repository nor reach the network with credentials."""
    return {k: v for k, v in os.environ.items()
            if not k.startswith("GIT_") and k not in ("GH_TOKEN", "GITHUB_TOKEN")}


def _repo_dateien(root: str) -> list[str]:
    """Files of the working tree: tracked plus untracked-but-not-ignored (git), else every file outside `.git`."""
    r = subprocess.run(["git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                       capture_output=True, check=False, env=_git_env())
    if r.returncode == 0:
        return [p for p in r.stdout.decode("utf-8", "surrogateescape").split("\0")
                if p and os.path.lexists(os.path.join(root, p))]
    dateien = []
    for verz, unter, namen in os.walk(root):
        unter[:] = [u for u in unter if u != ".git"]
        dateien += [os.path.relpath(os.path.join(verz, n), root) for n in namen]
    return dateien


def _fingerabdruck(pfad: str) -> str:
    if os.path.islink(pfad):
        return "link:" + os.readlink(pfad)
    with open(pfad, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _probe_version(root: str, konfig: dict) -> str:
    """A version the release automation could cut next: patch + 1 (semver) or today (datum)."""
    if konfig.get("schema") == "datum":
        return datetime.date.today().strftime("%Y.%m.%d")
    for vd in konfig.get("versionsdateien") or []:
        text = _lies(os.path.join(root, vd.get("datei", ""))) or ""
        m = re.search(vd.get("muster", r"(?!)"), text, re.M)
        if m and re.fullmatch(r"\d+\.\d+\.\d+", m.group("v")):
            a, b, c = (int(x) for x in m.group("v").split("."))
            return f"{a}.{b}.{c + 1}"
    return "0.0.1"


def versionsbefehl_probe(root: str, konfig: dict) -> tuple[set[str], str | None]:
    """Run `versionsbefehl` in a throwaway copy; returns (changed pre-existing files, error or None).

    Like `_release_automatik.py vorbereiten`: `{version}` replaced, a `.py` first argument run with this Python, and
    only files that existed before count (the release PR takes `git status --untracked-files=no`)."""
    argv0 = konfig.get("versionsbefehl") or []
    if not isinstance(argv0, list) or not all(isinstance(a, str) for a in argv0) or not argv0:
        return set(), "versionsbefehl is not a non-empty list of strings"
    version = _probe_version(root, konfig)
    argv = [a.replace("{version}", version) for a in argv0]
    if argv[0].endswith(".py"):
        argv = [sys.executable] + argv
    kopie = tempfile.mkdtemp(prefix="repokit-release-probe-")
    try:
        vorher: dict[str, str] = {}
        for rel in _repo_dateien(root):
            ziel = os.path.join(kopie, rel)
            os.makedirs(os.path.dirname(ziel), exist_ok=True)
            quelle = os.path.join(root, rel)
            if os.path.isdir(quelle) and not os.path.islink(quelle):
                continue   # a submodule entry: nothing the version command writes
            shutil.copy2(quelle, ziel, follow_symlinks=False)
            vorher[rel] = _fingerabdruck(ziel)
        try:
            r = subprocess.run(argv, cwd=kopie, capture_output=True, text=True, check=False, timeout=300,
                               env=_git_env())
        except (OSError, subprocess.TimeoutExpired) as e:
            return set(), f"{' '.join(argv0)} did not run: {e}"
        if r.returncode != 0:
            rest = (r.stderr or r.stdout).strip().split("\n")[-3:]
            return set(), f"{' '.join(argv0)} with {version} exited {r.returncode}: {' | '.join(rest)}"
        geaendert = {rel for rel, fp in vorher.items()
                     if not os.path.lexists(os.path.join(kopie, rel)) or _fingerabdruck(os.path.join(kopie, rel)) != fp}
        return geaendert, None
    finally:
        shutil.rmtree(kopie, ignore_errors=True)


def release_dateien_deckung(root: str, release_files: list[str]) -> list[str]:
    """`release_files` must hold every file the release PR of the automation changes: the `versionsdateien`, the
    `changelog.datei` and what `versionsbefehl` writes (measured by a probe in a throwaway copy)."""
    text = _lies(os.path.join(root, ".github", "release-automatik.json"))
    if text is None or not release_files:
        return []   # reported above (missing config / empty release_files)
    try:
        konfig = json.loads(text)
    except ValueError as e:
        return [f".github/release-automatik.json is no valid JSON ({e}) — the release automation cannot run"]
    if not isinstance(konfig, dict):
        return [".github/release-automatik.json is no JSON object — the release automation cannot run"]
    soll = {vd["datei"] for vd in konfig.get("versionsdateien") or [] if isinstance(vd, dict) and vd.get("datei")}
    cl = konfig.get("changelog")
    if isinstance(cl, dict) and cl.get("datei"):
        soll.add(cl["datei"])
    probleme = []
    if konfig.get("versionsbefehl"):
        geaendert, fehler = versionsbefehl_probe(root, konfig)
        if fehler:
            probleme.append(f"release_files: probe of versionsbefehl failed — {fehler}")
        soll |= geaendert
    fehlt = sorted(soll - set(release_files))
    if fehlt:
        probleme.append(f"release_files misses {' '.join(fehlt)} — the release PR of the automation changes it, and "
                        "the auto-merge would refuse the green PR (\"release PR changes more than RELEASE_FILES\")")
    return probleme


# A call that can run `vorbereiten`: the literal step or the step from a variable (`"$SCHRITT"`, the usual form).
_AUFRUF_VORBEREITEN = re.compile(r"_release_automatik\.py['\"]?\s+(?:vorbereiten\b|\"?\$\{?[A-Za-z_][A-Za-z0-9_]*\}?\"?)")
_EINGABEN_AUTOMATIK = re.compile(r"\$\{\{[^}]*\binputs\.(?:automatik|stufe|version)\b")


def _ohne_kommentar(z: str) -> str:
    return re.sub(r"(^|\s)#.*$", "", z)


def _schema(root: str) -> str | None:
    """`schema` from `.github/release-automatik.json` (None without a readable file)."""
    try:
        return json.loads(_lies(os.path.join(root, ".github", "release-automatik.json")) or "{}").get("schema")
    except (ValueError, AttributeError):
        return None


def release_stufe(rel: str | None, schema: str | None = None) -> list[str]:
    """Kit 0.81.0: a release.yml that can run `vorbereiten` must offer minor/major (since 0.80.0) the safe way.

    - `workflow_dispatch` input `stufe`: `type: choice`, options exactly patch/minor/major, `default: patch` (the
      automation dispatches without `stufe`, so any other default would make every automatic release a minor);
    - every call of `_release_automatik.py` that can be `vorbereiten` passes `--stufe "$VAR"` and `--version "$VAR"`;
    - the automation inputs reach `run:` only through `env:` — `${{ inputs.stufe }}` inside a `run:` block is an
      injection (a dispatch input is free text for anyone with write access, `choice` is enforced only in the UI).
    Without such a call nothing is demanded (repos without release automation). With `schema: datum` the first two
    points are not demanded either: that schema knows only patch (`vorbereiten` refuses any other level), a `stufe`
    input would offer choices that always fail. The `env:` rule still holds there.
    """
    if rel is None:
        return []
    zeilen = [_ohne_kommentar(z).rstrip() for z in _zeilen(rel)]
    aufrufe = [z for z in zeilen if _AUFRUF_VORBEREITEN.search(z)]
    if not aufrufe:
        return []
    probleme: list[str] = []
    block = " ".join(ausloeser(rel).get("workflow_dispatch", []))
    nur_patch = schema == "datum"
    stufe: list[str] | None = None
    if not nur_patch and re.search(r"(^|\s)stufe:", block):
        for i, z in enumerate(zeilen):
            m = re.match(r"^(\s+)stufe:\s*$", z)
            if not m:
                continue
            stufe = []
            for z2 in zeilen[i + 1:]:
                if not z2.strip():
                    continue
                if len(z2) - len(z2.lstrip()) <= len(m.group(1)):
                    break
                stufe.append(z2.strip())
            break
    if stufe is None and not nur_patch:
        probleme.append("release.yml: `vorbereiten` without workflow_dispatch input `stufe` (choice patch|minor|major, "
                        "default patch) — minor and major releases (kit 0.80.0) cannot be triggered")
    elif stufe is not None:
        text = " ".join(stufe)
        optionen = re.findall(r"(?:^|\s)-\s*['\"]?([a-z]+)['\"]?", text)
        m = re.search(r"options:\s*\[([^\]]*)\]", text)
        if m:
            optionen = [o.strip().strip("'\"") for o in m.group(1).split(",") if o.strip()]
        if not re.search(r"(^|\s)type:\s*choice\b", text):
            probleme.append("release.yml: input `stufe` is not `type: choice`")
        if sorted(optionen) != ["major", "minor", "patch"]:
            probleme.append(f"release.yml: input `stufe` options {optionen}: exactly patch, minor, major")
        if not re.search(r"(^|\s)default:\s*['\"]?patch['\"]?(\s|$)", text):
            probleme.append("release.yml: input `stufe` without `default: patch` — the automation dispatches without "
                            "`stufe` and must stay a patch")
    for z in ([] if nur_patch else aufrufe):
        for schalter in ("stufe", "version"):
            if not re.search(rf"--{schalter}[ =]\"?\$\{{?[A-Za-z_]", z):
                probleme.append(f"release.yml: `{z.strip()}` does not pass `--{schalter} \"$…\"` (from `env:`)")
    im_run = None
    for z in zeilen:
        tiefe = len(z) - len(z.lstrip())
        if im_run is not None and z.strip() and tiefe <= im_run:
            im_run = None
        m = re.match(r"^(\s*)(?:-\s+)?run:\s*(.*)$", z)
        if m:
            if m.group(2).strip() in ("|", ">", "|-", ">-", "|+", ">+"):
                im_run = len(m.group(1))
                continue
            if _EINGABEN_AUTOMATIK.search(m.group(2)):
                probleme.append(f"release.yml: `{z.strip()}` puts a dispatch input into `run:` — pass it via `env:`")
            continue
        if im_run is not None and _EINGABEN_AUTOMATIK.search(z):
            probleme.append(f"release.yml: `{z.strip()}` puts a dispatch input into `run:` — pass it via `env:`")
    return probleme


APP_TOKEN_ACTION = "actions/create-github-app-token"


def app_token_pins(wfs: dict[str, str]) -> list[str]:
    """Every workflow with the app token action pins it by SHA with a version comment (0.49.1; findings).

    Dependabot does not raise this action in a target repo (the template owns the pin, `pruefe_dependabot`), so a tag
    (`@v3`) or a pin without comment would never be noticed. All workflows are checked (release.yml, image.yml, …), not
    only the auto-merge workflow, which `rendere` keeps line-equal to the template anyway.

    Since 0.65.0 a SHA pin that merely differs from the template's pin is no finding here but a warning
    (`pin_warnungen`): `repokit sync` must not touch a repo's own workflows (the repokit guard may push exactly the two
    kit-rendered workflows, PO 2026-11-24), so with the strict check every kit release that raised the pin turned the
    sync PR of every repo with a release.yml red (kit 0.64.0, v3.3.0 → v3.4.0).
    """
    probleme: list[str] = []
    for name, text in sorted(wfs.items()):
        if name == os.path.basename(WORKFLOW):
            continue
        for z in _zeilen(text):
            if z.lstrip().startswith("#"):
                continue
            m = re.match(r"^\s*(?:-\s+)?uses:\s*" + re.escape(APP_TOKEN_ACTION) + r"(@\S*)?(.*)$", z)
            if not m:
                continue
            ist = f"{APP_TOKEN_ACTION}{m.group(1) or ''}{m.group(2)}".rstrip()
            if not re.fullmatch(re.escape(APP_TOKEN_ACTION) + r"@[0-9a-f]{40}  # v\d\S*", ist):
                probleme.append(f"{name}: `{ist}` ist kein SHA-Pin mit Versionskommentar (`@<40 Hex>  # vX.Y.Z`)")
    return probleme


# Own packages in Dependabot (since 0.95.0, todo @2bfc5d): a release of an own library (TinySesam) reached the apps only
# with the next Dependabot run of a monthly pip/uv entry, and inside the catch-all group it waited for every other bump
# of that group (one red neighbour held it). Rule for every `pip`/`uv` entry whose directory names an own package in a
# manifest (requirements*.in/.txt, pyproject.toml) and does not ignore it:
#   - the interval is weekly or daily — monthly is a finding (measured 2026-12-08 over all repos: none monthly);
#   - the own packages have a group of their own, ahead of the catch-all `["*"]` (Dependabot puts an update into the
#     first group it matches) — missing it is a warning: three repos (all weekly) still bundle it into `klein`.
# The rest of the entry stays as it is.
EIGENE_PAKETE = ("tinysesam",)


def _eigene_pakete_in(root: str, verz: str) -> list[str]:
    """Own packages named outside comments in the manifests of `verz` (repo path, "/" = root), not recursive."""
    ordner = os.path.join(root, verz.strip("/"))
    try:
        namen = sorted(os.listdir(ordner))
    except OSError:
        return []
    gefunden: set[str] = set()
    for name in namen:
        if not (re.fullmatch(r"requirements[\w.-]*\.(?:in|txt)", name) or name == "pyproject.toml"):
            continue
        # The project's own name (`name = "tinysesam"` in its pyproject.toml) is no dependency.
        text = "\n".join(z for z in (_lies(os.path.join(ordner, name)) or "").split("\n")
                         if not re.match(r"^\s*name\s*=", z))
        for paket in EIGENE_PAKETE:
            if re.search(rf"(?im)^[^#\n]*?(?<![\w.-]){re.escape(paket)}(?![\w.-])", text):
                gefunden.add(paket)
    return sorted(gefunden)


def _dependabot_verzeichnisse(block: list[str]) -> list[str]:
    aus: list[str] = []
    liste = False
    for z in block:
        z = z.split("#", 1)[0].rstrip()
        if liste:
            if m := re.match(r"^\s+-\s*[\"']?([^\"'\s]+)", z):
                aus.append(m.group(1))
                continue
            liste = False
        if m := re.match(r"^\s*(?:-\s+)?directory:\s*[\"']?([^\"'\s]+)", z):
            aus.append(m.group(1))
        elif m := re.match(r"^\s*directories:\s*\[(.*)\]\s*$", z):
            aus.extend(d.strip().strip("\"'") for d in m.group(1).split(",") if d.strip())
        elif re.match(r"^\s*directories:\s*$", z):
            liste = True
    return aus


def _gruppen_muster(block: list[str]) -> list[tuple[str, list[str]]]:
    """(group, patterns) in file order. Inline lists only (`patterns: ["a", "b"]`) — the form every repo uses."""
    aus: list[tuple[str, list[str]]] = []
    einzug = None
    for z in block:
        if not z.strip() or z.lstrip().startswith("#"):
            continue
        tiefe = len(z) - len(z.lstrip())
        if re.match(r"^\s*groups:\s*(?:#.*)?$", z):
            einzug = tiefe
            continue
        if einzug is None:
            continue
        if tiefe <= einzug:
            einzug = None
            continue
        if m := re.match(r"^\s*([\w-]+):\s*(?:#.*)?$", z):
            aus.append((m.group(1), []))
        elif (m := re.match(r"^\s*patterns:\s*\[(.*)\]", z)) and aus:
            aus[-1][1].extend(p.strip().strip("\"'") for p in m.group(1).split(",") if p.strip())
    return aus


def _eigene_befunde(root: str) -> tuple[list[str], list[str]]:
    """(findings, warnings) of the own-package rule above."""
    text = _lies(os.path.join(root, ".github", "dependabot.yml"))
    if text is None:
        return [], []
    befunde, warnungen = [], []
    for nr, block in _dependabot_actions_bloecke(text, ("pip", "uv")):
        eigene = sorted({p for v in _dependabot_verzeichnisse(block) for p in _eigene_pakete_in(root, v)
                         if not _ignoriert(block, p)})
        if not eigene:
            continue
        intervall = next((m.group(1) for z in block if (m := re.match(r"^\s*interval:\s*[\"']?(\w+)", z))), "")
        if intervall not in ("daily", "weekly"):
            befunde.append(f".github/dependabot.yml:{nr}: names own packages ({', '.join(eigene)}) with interval "
                           f"`{intervall or 'missing'}` — `weekly` (or `daily`): a release of an own library must not "
                           f"wait a month")
        gruppen = _gruppen_muster(block)
        alle = next((i for i, (_, m) in enumerate(gruppen) if "*" in m), len(gruppen))
        for paket in eigene:
            if not any(paket in m for _, m in gruppen[:alle]):
                warnungen.append(f".github/dependabot.yml:{nr}: own package {paket} has no group of its own ahead of "
                                 f"the catch-all — e.g. `eigene: {{patterns: [\"{paket}\"]}}` first under `groups:`, so "
                                 f"its bump does not wait for the rest of the group")
    return befunde, warnungen


# uv entries name PyPI as their only index (todo @c562f6, trap dependabot-core#12260). Dependabot builds the index list
# for the hash lookup of `uv pip compile --generate-hashes` from EVERY job credential; the always-present git_source
# credential becomes a blank URL, and hashin dies with `unknown url type: '/pypi/<name>/json'` — only when a new release
# ships fewer files than the old one, so single packages fail at random (measured in four repos, December 2026). The
# fix per repo: a top-level `registries: pypi` (python-index, https://pypi.org/simple,
# `replaces-base: true`) and `registries: [pypi]` in every uv entry. A warning, never a failure: dependabot.yml belongs
# to the repo, and a sync PR must not turn red on it.
# REMOVE once the upstream fix (dependabot-core PR #16945) is released: this block, `_uv_registry_warnungen` and its call
# in `pin_warnungen` — the one place to undo; the repos then drop their `registries` lines.
UV_REGISTRY = "pypi"


def _registries_oben(text: str) -> dict[str, list[str]]:
    """Top-level `registries:` of dependabot.yml: name -> its lines (comments dropped)."""
    aus: dict[str, list[str]] = {}
    drin = False
    name = None
    for z in _zeilen(text):
        z = z.split("#", 1)[0].rstrip()
        if not z.strip():
            continue
        if not z.startswith((" ", "\t")):
            drin = bool(re.match(r"^registries\s*:\s*$", z))
            name = None
            continue
        if not drin:
            continue
        if m := re.match(r"^  ([\w-]+)\s*:\s*$", z):
            name = m.group(1)
            aus[name] = []
        elif name:
            aus[name].append(z.strip())
    return aus


def _uv_registry_warnungen(root: str) -> list[str]:
    """Warnings of the uv index rule above: every uv entry names `registries: [pypi]`, and `pypi` is defined at the top
    as the one Python index."""
    text = _lies(os.path.join(root, ".github", "dependabot.yml"))
    if text is None:
        return []
    warnungen: list[str] = []
    uv = _dependabot_actions_bloecke(text, ("uv",))
    for nr, block in uv:
        namen: list[str] = []
        for z in block:
            z = z.split("#", 1)[0]
            if m := re.match(r"^\s*registries:\s*\[(.*)\]\s*$", z):
                namen = [n.strip().strip("\"'") for n in m.group(1).split(",") if n.strip()]
        if UV_REGISTRY not in namen:
            warnungen.append(f".github/dependabot.yml:{nr}: uv entry without `registries: [{UV_REGISTRY}]` — Dependabot "
                             f"then mixes a blank git index into the hash lookup and fails at random "
                             f"(dependabot-core#12260); add the line and the top-level registry `{UV_REGISTRY}`")
    if uv:
        reg = _registries_oben(text).get(UV_REGISTRY)
        soll = ("type: python-index", "url: https://pypi.org/simple", "replaces-base: true")
        if reg is None or any(s not in [r.replace('"', "").replace("'", "") for r in reg] for s in soll):
            warnungen.append(f".github/dependabot.yml: top-level `registries: {UV_REGISTRY}` is missing or incomplete "
                             f"— needs {', '.join(f'`{s}`' for s in soll)}, so PyPI is the only index of the uv entries")
    return warnungen


def pin_warnungen(root: str) -> list[str]:
    """Warnings, never a failure: the own-package rule (0.95.0) and the uv index rule (@c562f6). Since 0.96.0 the kit
    raises no action pins in a repo's own workflows any more (the template has none); Dependabot raises them."""
    return _eigene_befunde(root)[1] + _uv_registry_warnungen(root)


def migriere(alt_block: str) -> str:
    """The block of the old template (env lines `          NAME: "value"  # comment`) as `with:` lines of the caller.

    Renamed per EINTRAEGE, `DOKU_PR: "aus"` becomes `docs_pr: "off"`, obsolete entries are dropped, comment lines keep
    their text. An unknown name stays as it is, and `rendere` reports it.
    """
    alt_zu_neu = {v: k for k, v in EINTRAEGE.items()}
    aus: list[str] = []
    for z in _zeilen(alt_block):
        s = z.strip()
        if not s:
            continue
        if s.startswith("#"):
            aus.append(f"      {s}\n")
            continue
        m = re.match(r"^([A-Z0-9_]+):\s*(.*)$", s)
        if not m:
            aus.append(f"      {s}\n")
            continue
        name, rest = m.group(1), m.group(2)
        if name in VERALTET:
            continue
        neu = alt_zu_neu.get(name, name)
        if neu == "docs_pr":
            rest = re.sub(r'^"aus"', '"off"', rest)
        aus.append(f"      {neu}: {rest}\n")
    return "".join(aus)


def je_repo_block(text: str) -> str | None:
    """The block per repo of a caller; for a workflow from the old template the migrated block."""
    if ANFANG in text and ENDE in text:
        return text.split(ANFANG, 1)[1].split(ENDE, 1)[0]
    if ALT_ANFANG in text and ALT_ENDE in text:
        return migriere(text.split(ALT_ANFANG, 1)[1].split(ALT_ENDE, 1)[0])
    return None


def pruefe(root: str) -> list[str]:
    """Deviations of the caller from the template; empty means it matches.

    Without the workflow that is a finding, not a success: a repo with Dependabot but without auto-merge leaves every PR
    lying.
    """
    text = _lies(os.path.join(root, WORKFLOW))
    dependabot = pruefe_dependabot(root)
    app_pins = [f".github/workflows/{p}" for p in app_token_pins(_workflows(root))]
    if text is None:
        if os.path.exists(os.path.join(root, ".github", "dependabot.yml")):
            return [f"{WORKFLOW} missing — Dependabot PRs would lie (`repokit automerge` builds it)"] + app_pins
        return app_pins
    if ANFANG not in text or ENDE not in text:
        if ALT_ANFANG in text:
            return [f"{WORKFLOW}: still the full workflow of kit 0.95 or older — `repokit sync` writes the caller of "
                    f"{ZENTRAL_REPO}"] + dependabot + app_pins
        return [f"{WORKFLOW}: block \"per repo: start/end\" missing — not built from the template"] + app_pins
    soll, probleme = rendere(root, je_repo_block(text) or "", text)
    fehler = [f"{WORKFLOW}: {p}" for p in probleme] + dependabot + app_pins
    if text != soll:
        ist_z, soll_z = _zeilen(text), _zeilen(soll)
        for nr, (a, b) in enumerate(zip(ist_z, soll_z), 1):
            if a != b:
                fehler.append(f"{WORKFLOW}:{nr}: differs from the template — is `{a.strip()}`, "
                              f"should be `{b.strip()}` (`repokit automerge` rebuilds it)")
                break
        else:
            fehler.append(f"{WORKFLOW}: length differs from the template ({len(ist_z)} instead of "
                          f"{len(soll_z)} lines)")
    return fehler
