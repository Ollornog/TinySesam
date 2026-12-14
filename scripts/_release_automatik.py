#!/usr/bin/env python3
"""Release automation for own images — patch release after a Dependabot merge and pin PR in the target repo.

This file is copied here by `repokit sync` — do not edit by hand.

WHY (PO 2026-11-15, "yes, for all"): A Dependabot merge that changes an app's image (base image, lock list,
go.mod) landed on `main`, but nobody cut a release, and the pin in the target repo (the fleet's compose) waited for
manual work. Security fixes thus never reached operation on their own. The chain:

    Dependabot merge (auto-merge sees: paths of the image touched)
      → release.yml per workflow_dispatch, `automatik=vorbereiten`: this script bumps the patch version and the
        CHANGELOG and opens the PR `release/v<version>` with the app token
      → required checks green → auto-merge (author is the app, only the files from `RELEASE_DATEIEN`)
      → release.yml per workflow_dispatch, `automatik=taggen`: this script checks the state and sets the tag
      → the tag run of release.yml builds the image, then `fc-pin`: pin PR `pin/<repo>` in the target repo (ONE per source repo,
        carried forward; with PIN_ANHAENGE `pin/<repo>-<tag>`, older ones are closed — since 0.58.0). Right of way
        (since 0.95.0): a pin PR whose CI may still run is not superseded; the new state is stacked on it as
        `pin/<repo>-<tag>` and merges after it (see `vortritt_waehlen`).
      → there startup probe and auto-merge (pin lines only), then the fleet's converge.

Why a release PR instead of a direct commit: Public repos require required checks on `main`; a direct
push of the version change would be rejected. The PR passes the same checks as any other.

Configuration per repo: `.github/release-automatik.json` (the keys are literal German tokens)

    {
      "schema": "semver" | "datum",            # v1.2.3 → v1.2.4 | vYYYY.MM.DD (Europe/Berlin), same day .1, .2 …
      "versionsdateien": [{"datei": "pyproject.toml", "muster": "^version = \\"(?P<v>[^\\"]+)\\"$"}],   # semver only;
                                               # "alle": true = every match (at least one, all equal) is bumped
      "changelog": {"datei": "CHANGELOG.md", "form": "keepachangelog" | "datum", "sprache": "de" | "en",
                    "kopf": "## [{version}] - {datum}",   # kopf optional, defaults see KOPF
                    "erlaubt": ["Fixed", "Security", "Dependencies"]} | null,   # erlaubt optional, see below
      "versionsbefehl": ["scripts/_release.py", "{version}"],   # optional: the repo's own tool sets the version
      "pruefbefehl": ["scripts/_release.py", "--check"],        # optional: before the tag, rc != 0 → no tag
      "abbilder": ["<registry>/<owner>/<name>"],  # what the tag run publishes; fc-pin bumps exactly these pins
      "dockerfiles": {"<registry>/<owner>/<name>": "app/Dockerfile"}   # optional (0.64.0): Dockerfile per image
    }

Protection against wrong patch releases (since 0.55.0): `vorbereiten` cuts only a patch. If [Unreleased] holds
something new (`### Added`, `### Changed` …) or list entries without a category, it refuses (since 0.65.0 as a green halt, rc 0 with a message plus job summary; until 0.64 rc 1): that is a
minor and belongs to a human. The categories from `changelog.erlaubt` are allowed (names compared case-insensitively;
a suffix after ` — ` on the heading does not count); default per language: en Fixed, Security,
Dependencies · de Behoben, Sicherheit, Abhängigkeiten. `["*"]` switches the check off. Applies to `keepachangelog`.
A summary without a category (running text before the first `###` heading, since 0.93.0) is allowed and moves
into the release section.

Minor and major (since 0.80.0): `vorbereiten --stufe minor|major --version X.Y.Z` cuts them the same way (PR from the app
→ auto-merge → `taggen`), semver only and only with explicit approval: `--version` must be exactly the computed version
(X.Y+1.0 or X+1.0.0 from the last tag), and the trigger (GITHUB_ACTOR) is not a bot. The category check
under [Unreleased] is dropped (a human decided); the content moves under the new version. The inputs `stufe` and
`version` are passed through by the repo's `release.yml`; the automation itself never calls with a level, patch stays fully automatic.

Calls (GH_TOKEN = app token; GITHUB_REPOSITORY as in Actions):

    _release_automatik.py vorbereiten                       # version + CHANGELOG, PR release/v<version>
    _release_automatik.py vorbereiten --stufe minor|major --version X.Y.Z   # minor/major, only with explicit approval
    _release_automatik.py taggen --version X                # check the state of main, set tag v<X>
    _release_automatik.py fc-pin --tag vX --ziel OWNER/REPO # resolve digests, pin PR in the target repo
    _release_automatik.py naechste                          # only print what `vorbereiten` would cut
    _release_automatik.py neubau                            # weekly rebuild check (kit 0.64.0), see below

Release attachments in the pin PR (since 0.48.0, PO 2026-11-15): If a release delivers, besides the image, files the target repo
keeps next to the compose (paperlaiss: scripts and buttons with SHA256SUMS), `fc-pin` takes them along if the repo variable
`PIN_ANHAENGE` (environment of the tag run) names them — space-separated `<folder>:<file>` or `<folder>:*` (all
files of the SHA256SUMS and itself). The folder must already exist in the target. `fc-pin` loads SHA256SUMS and attachments from the
release of the tag, checks every hash and writes only what differs (file mode stays). The target's auto-merge
(`PIN_ANHAENGE` in the per-repo block) checks the same against the release. Without the variable everything stays as before.
The release is read with `QUELLE_TOKEN` (workflow token of the app repo), otherwise with GH_TOKEN.

Weekly rebuild (kit 0.64.0, PO 2026-11-23): the dependabot auto-merge workflow (template) runs `neubau` once a week on a
clone of the default branch, read-only. Reasons for a patch release, per image in `abbilder`, against the image of the
last release tag: (a) no external FROM of the image's Dockerfile is the base of the released image any more (its layers
are no prefix of the released image's layers — the base tag moved, or a base bump was merged without a release), or
(b) grype (pinned image, GRYPE_IMAGE) finds a fixable finding of severity High or above (`.grype.yaml` exceptions count).
With a reason it writes `reason=…` to GITHUB_OUTPUT and the workflow dispatches `vorbereiten`; without one nothing
happens. The Dockerfile: `dockerfiles` in the config (image → path), else `Dockerfile` in the root, else the only one.

stdlib-only. Externally only `git`, `gh` and `docker buildx imagetools inspect` (fc-pin); `neubau` reads images only via
grype (findings and layers from its JSON) and fetches grype via `gh release download` — no Docker daemon, no
registry name in this file.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

KONFIG = ".github/release-automatik.json"
# Login of the app bot that opens the PRs. The auto-merge checks exactly it (template, APP_LOGIN).
APP_LOGIN = "ollornog-auto-merge[bot]"
SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
DATUM = re.compile(r"^(20\d\d)\.([01]\d)\.([0-3]\d)(?:\.(\d+))?$")
UNVEROEFFENTLICHT = re.compile(r"^## \[(Unreleased|Unveröffentlicht)\][ \t]*$", re.M)
# Pin line of a compose: `image: <abbild>:<tag>@sha256:<64 hex>` — only images pinned this way are bumped by fc-pin.
PIN = r"^(?P<vor>\s*image:\s*)(?P<abbild>{abbild}):(?P<tag>[A-Za-z0-9._-]+)@(?P<digest>sha256:[0-9a-f]{{64}})(?P<nach>\s*(?:#.*)?)$"


class Fehler(Exception):
    """A state in which the automation must not act (message for humans, run red)."""


class Halt(Fehler):
    """By design nothing to do, a human decides (since 0.65.0): a notice and a summary, the run stays green.

    WHY: [Unreleased] with Added/Changed is a minor — no patch release, the release is cut by a human. Up to 0.64 that
    ended red after every Dependabot merge in such a repo, and ci-wache reported "main red — release" for a state that is
    intended (TinySesam, UnderDoc, paperlaiss, PWM-Control, DashMyBoard). Not silent either: the notice names what waits.
    """


# ── pure functions (tested in repokit tests/test_release_automatik.py) ────────────────────────────────────────────────────

def lade_konfig(root: str) -> dict:
    try:
        with open(os.path.join(root, KONFIG), encoding="utf-8") as fh:
            k = json.load(fh)
    except OSError as e:
        raise Fehler(f"{KONFIG} is missing — without it there is no release automation") from e
    if k.get("schema") not in ("semver", "datum"):
        raise Fehler(f"{KONFIG}: schema must be semver or datum")
    if k["schema"] == "semver" and not k.get("versionsdateien"):
        raise Fehler(f"{KONFIG}: semver needs versionsdateien")
    for a in k.get("abbilder") or []:
        if not re.fullmatch(r"[a-z0-9.-]+/[a-z0-9._-]+/[a-z0-9._/-]+", a):
            raise Fehler(f"{KONFIG}: image {a!r} not in the form registry/owner/name")
    df = k.get("dockerfiles")
    if df is not None and (not isinstance(df, dict) or any(
            a not in (k.get("abbilder") or []) or not isinstance(p, str) or not p or p.startswith("/") or ".." in p.split("/")
            for a, p in df.items())):
        raise Fehler(f"{KONFIG}: dockerfiles must be image (from abbilder) → relative path")
    return k


def version_in(text: str, muster: str, alle: bool = False) -> str:
    """The version `muster` (group `v`) matches — exactly once, or with `alle` at least once and equal everywhere
    (example pins in README and compose that the repo's suite ties to the current version)."""
    treffer = list(re.finditer(muster, text, re.M))
    if not treffer or (len(treffer) != 1 and not alle):
        raise Fehler(f"Pattern {muster!r} matches {len(treffer)} time(s) instead of " + ("at least once" if alle else "exactly once"))
    werte = {t.group("v") for t in treffer}
    if len(werte) != 1:
        raise Fehler(f"Pattern {muster!r} matches different versions {sorted(werte)}")
    return werte.pop()


def setze_version(text: str, muster: str, neu: str, alle: bool = False) -> str:
    version_in(text, muster, alle)
    for m in reversed(list(re.finditer(muster, text, re.M))):
        a, b = m.span("v")
        text = text[:a] + neu + text[b:]
    return text


def _sv(v: str) -> tuple[int, int, int]:
    m = SEMVER.match(v)
    if not m:
        raise Fehler(f"{v!r} is not a version X.Y.Z")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


STUFEN = ("patch", "minor", "major")


def naechste_version(schema: str, quelltext: str | None, tags: list[str], heute: datetime.date, stufe: str = "patch") -> str:
    """The version of the next release (without `v`); default patch.

    `stufe` minor/major (since 0.80.0, semver only): X.Y+1.0 or X+1.0.0 from the last tag. The schema datum has no
    levels.

    semver: patch +1 from the last tag. If the source already holds a NEWER version than the last tag, a release
    is in preparation — then the automation stands down (it would overtake it otherwise). Likewise without any tag: the first
    release is cut by a human.
    datum: vYYYY.MM.DD, if the tag exists already, .1, .2 …
    """
    if stufe not in STUFEN:
        raise Fehler(f"stufe {stufe!r}: {', '.join(STUFEN)}")
    if schema == "datum":
        if stufe != "patch":
            raise Fehler(f"stufe {stufe}: the schema datum knows only patch")
        basis = heute.strftime("%Y.%m.%d")
        if f"v{basis}" not in tags:
            return basis
        n = 1
        while f"v{basis}.{n}" in tags:
            n += 1
        return f"{basis}.{n}"
    versionen = sorted((_sv(t[1:]) for t in tags if t.startswith("v") and SEMVER.match(t[1:])), reverse=True)
    if not versionen:
        raise Fehler("no release tag v<X.Y.Z> — the first release is cut by a human")
    letzte = versionen[0]
    if quelltext is not None and _sv(quelltext) > letzte:
        raise Fehler(f"Version in the source {quelltext} is newer than the last tag v{'.'.join(map(str, letzte))} — "
                     "a release is in preparation, the automation stands down")
    if stufe == "major":
        return f"{letzte[0] + 1}.0.0"
    if stufe == "minor":
        return f"{letzte[0]}.{letzte[1] + 1}.0"
    return f"{letzte[0]}.{letzte[1]}.{letzte[2] + 1}"


_TEXTE = {
    # titel: heading of the form datum; kategorie: section in keepachangelog — a category that the repos' Keep-a-Changelog
    # checks know (DashMyBoard requires it), not freely invented. The "de" texts are output for German-language changelogs.
    "de": {"titel": "Abhängigkeiten", "kategorie": "Geändert", "kopf": "Patch-Release der Release-Automatik nach Dependabot-Merges:",
           "leer": "Patch-Release der Release-Automatik (Abbild neu gebaut)."},
    "en": {"titel": "Dependencies", "kategorie": "Changed", "kopf": "Patch release cut by the release automation after Dependabot merges:",
           "leer": "Patch release cut by the release automation (image rebuilt)."},
}


# Header line of the new section per form (overridable with changelog.kopf; placeholders {version} {datum} {titel}).
KOPF = {"keepachangelog": "## [{version}] — {datum}", "datum": "## {datum} — {titel} (v{version})"}


ERLAUBT = {"de": ["Behoben", "Sicherheit", "Abhängigkeiten"], "en": ["Fixed", "Security", "Dependencies"]}


def unreleased_unerlaubt(text: str, erlaubt: list[str]) -> list[str]:
    """Categories under [Unreleased] that must not go into a patch release (empty = all fine). A summary
    (running text before the first category heading) is allowed and moves into the release section. List entries
    without a category heading count as `(ohne Kategorie)`: an entry belongs under a category, otherwise it cannot
    be said whether it is a patch. `*` in `erlaubt` switches the check off."""
    if "*" in erlaubt:
        return []
    m = UNVEROEFFENTLICHT.search(text)
    if not m:
        return []
    rest = text[m.end():]
    n = re.search(r"^## ", rest, re.M)
    block = rest[:n.start()] if n else rest
    ok = {e.casefold() for e in erlaubt}
    schlecht: list[str] = []
    lose = False
    in_kategorie = False
    for zeile in block.splitlines():
        h = re.match(r"^### (.+?)\s*$", zeile)
        if h:
            in_kategorie = True
            name = re.split(r"\s+[—–-]\s+", h.group(1), maxsplit=1)[0].strip()
            if name.casefold() not in ok and name not in schlecht:
                schlecht.append(name)
        elif not in_kategorie and re.match(r"^\s*(?:[-*+]|\d+[.)])\s", zeile):
            lose = True
    return (["(ohne Kategorie)"] if lose else []) + schlecht


def changelog_eintragen(text: str, form: str, sprache: str, version: str, datum: str, eintraege: list[str],
                        kopf: str | None = None, stufe: str = "patch") -> str:
    """Put the new release's section into the CHANGELOG.

    keepachangelog: What stands under [Unreleased]/[Unveröffentlicht] belongs to this release (it is on main) — it
    moves under the new version, an empty [Unreleased] stays above. Without that heading the section goes before the
    first version. datum: a section `## YYYY-MM-DD — …` before the first `## `.
    """
    t = _TEXTE.get(sprache)
    if t is None:
        raise Fehler(f"sprache {sprache!r}: de or en")
    liste = "".join(f"- {e}\n" for e in eintraege)
    rumpf = f"{t['kopf']}\n\n{liste}" if eintraege else f"{t['leer']}\n"
    if form not in KOPF:
        raise Fehler(f"changelog.form {form!r}: keepachangelog or datum")
    # Minor/major (0.80.0): the section is what a human wrote under [Unreleased]; without Dependabot entries the "image
    # rebuilt" category would be a false statement, so it stays out.
    kat = "" if stufe != "patch" and not eintraege and form == "keepachangelog" else f"### {t['kategorie']}\n\n{rumpf}"
    zeile = (kopf or KOPF[form]).format(version=version, datum=datum, titel=t["titel"])
    if not zeile.startswith("## ") or "\n" in zeile:
        raise Fehler(f"changelog.kopf {kopf!r}: one line, starts with `## `")
    if form == "keepachangelog":
        # If the repo's tool has already closed the section ([Unreleased] → [version]), the entry goes in there.
        da = re.search(rf"^## \[{re.escape(version)}\][^\n]*\n", text, re.M)
        if da:
            neu = text[:da.end()] + (f"\n{kat}" if kat else "") + text[da.end():]
            if not UNVEROEFFENTLICHT.search(neu):
                # The tool renamed [Unreleased] instead of leaving an empty one: without the heading later
                # entries land in the published section (TinySesam v0.26.3/v0.27.1). An empty one goes above.
                label = "Unveröffentlicht" if sprache == "de" else "Unreleased"
                neu = neu[:da.start()] + f"## [{label}]\n\n" + neu[da.start():]
            return neu
        m = UNVEROEFFENTLICHT.search(text)
        neu_kopf = f"{zeile}\n\n"
        if m:
            rest = text[m.end():]
            n = re.search(r"^## ", rest, re.M)
            offen = (rest[:n.start()] if n else rest).strip("\n")
            danach = rest[n.start():] if n else ""
            abschnitt = neu_kopf + (offen + "\n\n" if offen else "") + (kat + "\n" if kat else "")
            return text[:m.end()] + "\n\n" + abschnitt + danach
        n = re.search(r"^## ", text, re.M)
        if not n:
            raise Fehler("CHANGELOG without a `## ` section — where the entry belongs is unclear")
        return text[:n.start()] + neu_kopf + (kat + "\n" if kat else "") + text[n.start():]
    n = re.search(r"^## ", text, re.M)
    if not n:
        raise Fehler("CHANGELOG without a `## ` section — where the entry belongs is unclear")
    return text[:n.start()] + f"{zeile}\n\n{rumpf}\n" + text[n.start():]


def pin_ersetzen(text: str, abbild: str, tag: str, digest: str) -> tuple[str, int]:
    """Bump every pinned line of `abbild` to `tag@digest`. Returns (text, number of changed lines)."""
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise Fehler(f"Digest {digest!r} not in the form sha256:<64 hex>")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", tag):
        raise Fehler(f"Tag {tag!r} not allowed")
    muster = re.compile(PIN.format(abbild=re.escape(abbild)))
    zeilen, n = text.split("\n"), 0
    for i, z in enumerate(zeilen):
        m = muster.match(z)
        if m and (m.group("tag"), m.group("digest")) != (tag, digest):
            zeilen[i] = f"{m.group('vor')}{abbild}:{tag}@{digest}{m.group('nach')}"
            n += 1
    return "\n".join(zeilen), n


def zweigname(art: str, *teile: str) -> str:
    name = "-".join(teile)
    if not re.fullmatch(r"[A-Za-z0-9._-]+", name):
        raise Fehler(f"Branch name {art}/{name} not allowed")
    return f"{art}/{name}"


NAME = re.compile(r"[A-Za-z0-9._-]+")
# Every part begins with a letter, digit, _ or - — ".", ".." and ".git" do not pass this way.
ORDNER = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*")
SUMMEN = "SHA256SUMS"


def anhang_regeln(text: str) -> list[tuple[str, str]]:
    """Read `PIN_ANHAENGE`: space-separated `<folder>:<file>` or `<folder>:*`. Empty means no attachments."""
    regeln = []
    for teil in (text or "").split():
        ordner, _, datei = teil.rpartition(":")
        if not ORDNER.fullmatch(ordner) or not (datei == "*" or NAME.fullmatch(datei)):
            raise Fehler(f"PIN_ANHAENGE: {teil!r} not in the form <ordner>:<datei> or <ordner>:*")
        regeln.append((ordner, datei))
    return regeln


def summen_lesen(text: str) -> dict[str, str]:
    """SHA256SUMS (`<64 hex>  <name>`, binary marker `*` allowed) → {name: hash}. Flat names only, none twice."""
    aus: dict[str, str] = {}
    for z in text.splitlines():
        if not z.strip():
            continue
        m = re.fullmatch(r"([0-9a-f]{64}) [ *]([A-Za-z0-9._-]+)", z)
        if not m or m.group(2) in aus or m.group(2) == SUMMEN:
            raise Fehler(f"{SUMMEN}: line {z!r} not allowed")
        aus[m.group(2)] = m.group(1)
    if not aus:
        raise Fehler(f"{SUMMEN} is empty")
    return aus


def anhang_soll(regeln: list[tuple[str, str]], summen: dict[str, str], summen_hash: str) -> dict[str, tuple[str, str]]:
    """Target path → (name in the release, expected hash). `*` means all files of the SHA256SUMS and itself."""
    soll: dict[str, tuple[str, str]] = {}
    for ordner, datei in regeln:
        if datei == "*":
            namen = sorted(summen) + [SUMMEN]
        elif datei == SUMMEN or datei in summen:
            namen = [datei]
        else:
            raise Fehler(f"PIN_ANHAENGE: {datei} is not in the {SUMMEN} of the release")
        for n in namen:
            soll[f"{ordner}/{n}"] = (n, summen_hash if n == SUMMEN else summen[n])
    return soll


def git_blob_sha(inhalt: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(inhalt) + inhalt).hexdigest()


# ── weekly rebuild (kit 0.64.0) — pure functions ───────────────────────────────────────────────────────────────────────
# PO 2026-11-23: an app image is rebuilt once a week only when there is a reason: (a) the base image of the Dockerfile is
# no longer the base of the last released image, or (b) grype finds a fixable finding of severity High or above in the
# released image. Without a reason nothing happens — every release opens a pin PR in the fleet repo.

SCHWERE = ["Negligible", "Low", "Medium", "High", "Critical"]


def _datum_schluessel(v: str) -> tuple[int, int, int, int]:
    m = DATUM.match(v)
    if not m:
        raise Fehler(f"{v!r} is not a date version")
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4) or 0)


def letzter_release_tag(schema: str, tags: list[str]) -> str | None:
    """The newest release tag `v…` of the schema (semver: highest X.Y.Z; datum: latest date and suffix), or None."""
    passend = [t for t in tags if t.startswith("v") and (SEMVER if schema == "semver" else DATUM).match(t[1:])]
    if not passend:
        return None
    return max(passend, key=lambda t: _sv(t[1:]) if schema == "semver" else _datum_schluessel(t[1:]))


def basis_kandidaten(dockerfile: str) -> tuple[list[str], str | None]:
    """External images named by FROM lines (deduplicated, in order) and the base of the final stage.

    The final base is the last FROM, followed through stage names to an external image; "scratch" if it ends there.
    `--platform=…` is dropped; `$NAME`/`${NAME}` is replaced by an `ARG NAME=default` before the first FROM. A reference
    that still holds a `$` cannot be resolved and is left out (the final base is then None).
    """
    args: dict[str, str] = {}
    stufen: dict[str, str] = {}
    extern: list[str] = []
    letzte: str | None = None
    erster_from = False
    text = re.sub(r"\\\n", " ", dockerfile)
    for zeile in text.split("\n"):
        z = zeile.strip()
        if not erster_from:
            a = re.match(r"(?i)^ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(\S+)\s*$", z)
            if a:
                args[a.group(1)] = a.group(2).strip("\"'")
                continue
        m = re.match(r"(?i)^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?\s*$", z)
        if not m:
            continue
        erster_from = True
        bild = re.sub(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", lambda x: args.get(x.group(1), x.group(0)), m.group(1))
        if "$" in bild:
            ziel = None
        elif bild.lower() in stufen:
            ziel = stufen[bild.lower()]
        elif bild.lower() == "scratch":
            ziel = "scratch"
        else:
            ziel = bild
            if bild not in extern:
                extern.append(bild)
        if m.group(2):
            stufen[m.group(2).lower()] = ziel
        letzte = ziel
    return extern, letzte


def basis_unveraendert(release_schichten: list[str], kandidaten: dict[str, list[str]]) -> str | None:
    """The candidate whose layers (rootfs diff_ids) are a non-empty prefix of the released image's — that image is still
    the base. None: no FROM of the Dockerfile is the base of the released image any more."""
    for ref, schichten in kandidaten.items():
        if schichten and release_schichten[:len(schichten)] == schichten:
            return ref
    return None


def behebbare_treffer(grype_json: str, schwelle: str = "High") -> list[str]:
    """Findings of a grype JSON report with a fix (fix.state "fixed" and a version) at `schwelle` or above, one line each
    (`<id> <severity> <package> <version> → <fix>`), sorted and without duplicates. Ignored matches (`.grype.yaml`) are
    not in `matches` and do not count."""
    try:
        bericht = json.loads(grype_json)
    except ValueError as e:
        raise Fehler(f"grype: no JSON output ({e})") from e
    if not isinstance(bericht, dict) or not isinstance(bericht.get("matches"), list):
        raise Fehler("grype: report without `matches` — unknown format, no verdict")
    return sorted({f["zeile"] for f in _behebbare(bericht, schwelle)})


def behebbare_funde(grype_json: str, schwelle: str = "High") -> list[dict]:
    """Like `behebbare_treffer`, one dict per finding: id, schwere, paket, version, fix, pfade (locations in the image),
    zeile (the line of `behebbare_treffer`). For the image audit (kit 0.72.0), whose exceptions name a path prefix."""
    try:
        bericht = json.loads(grype_json)
    except ValueError as e:
        raise Fehler(f"grype: no JSON output ({e})") from e
    if not isinstance(bericht, dict) or not isinstance(bericht.get("matches"), list):
        raise Fehler("grype: report without `matches` — unknown format, no verdict")
    return _behebbare(bericht, schwelle)


def _behebbare(bericht: dict, schwelle: str) -> list[dict]:
    grenze = SCHWERE.index(schwelle)
    aus: list[dict] = []
    for t in bericht["matches"]:
        v = t.get("vulnerability") or {}
        fix = v.get("fix") or {}
        schwere = v.get("severity", "")
        if schwere not in SCHWERE or SCHWERE.index(schwere) < grenze:
            continue
        if fix.get("state") != "fixed" or not fix.get("versions"):
            continue
        a = t.get("artifact") or {}
        pfade = sorted({str(o.get("path")) for o in a.get("locations") or [] if isinstance(o, dict) and o.get("path")})
        zeile = f"{v.get('id', '?')} {schwere} {a.get('name', '?')} {a.get('version', '?')} → {', '.join(fix['versions'])}"
        aus.append({"id": str(v.get("id", "?")), "schwere": schwere, "paket": a.get("name", "?"),
                    "version": a.get("version", "?"), "fix": list(fix["versions"]), "pfade": pfade, "zeile": zeile})
    return aus


def dockerfile_fuer(abbild: str, konfig: dict, dateien: list[str]) -> str | None:
    """The Dockerfile of `abbild`: `dockerfiles` in the config (image → path), else `Dockerfile` in the root, else the
    only tracked file named `Dockerfile`. None if that is not clear."""
    nach_konfig = (konfig.get("dockerfiles") or {}).get(abbild)
    if nach_konfig:
        return nach_konfig
    if "Dockerfile" in dateien:
        return "Dockerfile"
    alle = [d for d in dateien if d.rsplit("/", 1)[-1] == "Dockerfile"]
    return alle[0] if len(alle) == 1 else None


# ── to the outside: git, gh, docker ─────────────────────────────────────────────────────────────────────────────────────

def _lauf(argv: list[str], eingabe: str | None = None, cwd: str | None = None, env: dict[str, str] | None = None) -> str:
    r = subprocess.run(argv, input=eingabe, capture_output=True, text=True, check=False, cwd=cwd, env=env)
    if r.returncode != 0:
        raise Fehler(f"{' '.join(argv[:4])} … rc={r.returncode}: {r.stderr.strip()[:500]}")
    return r.stdout


def _quelle_env() -> dict[str, str]:
    env = dict(os.environ)
    if env.get("QUELLE_TOKEN"):
        env["GH_TOKEN"] = env["QUELLE_TOKEN"]
    return env


def gh_quelle(pfad: str) -> object:
    """Read in the own repo (release) with QUELLE_TOKEN — the tag run's app token applies only to the target."""
    r = subprocess.run(["gh", "api", "-X", "GET", pfad], capture_output=True, text=True, check=False, env=_quelle_env())
    if r.returncode != 0:
        raise Fehler(f"gh api GET {pfad} … rc={r.returncode}: {r.stderr.strip()[:500]}")
    return json.loads(r.stdout)


def gh_roh(pfad: str) -> bytes:
    """A release attachment as bytes (Accept: application/octet-stream)."""
    r = subprocess.run(["gh", "api", "-X", "GET", pfad, "-H", "Accept: application/octet-stream"], capture_output=True,
                       check=False, env=_quelle_env())
    if r.returncode != 0:
        raise Fehler(f"gh api GET {pfad} … rc={r.returncode}: {r.stderr.decode(errors='replace').strip()[:500]}")
    return r.stdout


def gh(pfad: str, methode: str = "GET", daten: dict | None = None) -> object:
    argv = ["gh", "api", "-X", methode, pfad]
    if daten is not None:
        argv += ["--input", "-"]
    aus = _lauf(argv, json.dumps(daten) if daten is not None else None)
    return json.loads(aus) if aus.strip() else None


def _baum_mit(repo: str, kopf: str, dateien: dict[str, str | bytes], modi: dict[str, str] | None) -> str:
    """New tree: the tree of `kopf` plus `dateien` (text as utf-8 blob, bytes as base64). Returns the tree SHA."""
    baum = gh(f"repos/{repo}/git/commits/{kopf}")["tree"]["sha"]
    eintraege = []
    for pfad, inhalt in sorted(dateien.items()):
        if isinstance(inhalt, bytes):
            daten = {"content": base64.b64encode(inhalt).decode("ascii"), "encoding": "base64"}
        else:
            daten = {"content": inhalt, "encoding": "utf-8"}
        blob = gh(f"repos/{repo}/git/blobs", "POST", daten)["sha"]
        eintraege.append({"path": pfad, "mode": (modi or {}).get(pfad, "100644"), "type": "blob", "sha": blob})
    return gh(f"repos/{repo}/git/trees", "POST", {"base_tree": baum, "tree": eintraege})["sha"]


def pr_oeffnen(repo: str, basis: str, zweig: str, dateien: dict[str, str | bytes], titel: str, text: str,
               modi: dict[str, str] | None = None) -> str:
    """One commit with `dateien` (path → content) on `basis`, as branch `zweig`, and a PR. Returns the PR URL.

    Text goes as a utf-8 blob, bytes (release attachments) as base64; `modi` keeps the file mode (default 100644).

    Via the Git data API: author and committer is the token (the app), the commit is signed by GitHub. The auto-merge
    checks exactly that (all commits from the app bot). If the branch already exists with an open PR, it stays (repeat run).
    """
    offen = gh(f"repos/{repo}/pulls?state=open&head={repo.split('/')[0]}:{zweig}")
    if offen:
        return offen[0]["html_url"]
    kopf = gh(f"repos/{repo}/git/ref/heads/{basis}")["object"]["sha"]
    neu_baum = _baum_mit(repo, kopf, dateien, modi)
    commit = gh(f"repos/{repo}/git/commits", "POST", {"message": titel, "tree": neu_baum, "parents": [kopf]})["sha"]
    try:
        gh(f"repos/{repo}/git/refs", "POST", {"ref": f"refs/heads/{zweig}", "sha": commit})
    except Fehler:
        # Branch of an aborted run without a PR: point it at the new commit (it belongs to the automation).
        gh(f"repos/{repo}/git/refs/heads/{zweig}", "PATCH", {"sha": commit, "force": True})
    pr = gh(f"repos/{repo}/pulls", "POST", {"title": titel, "head": zweig, "base": basis, "body": text})
    return pr["html_url"]


# Right of way (since 0.95.0, todo "rolling pin PR starves"): paperlaiss v0.18…v0.22 came every 35–60 min, the fleet
# repo's pin PR CI takes about 90 min, and every release closed the PR before it — five PRs, none merged during the
# burst. A pin PR that is not a draft, sits as ONE commit on the base and was written less than VORTRITT_STUNDEN ago is
# now left alone; the new state is stacked on its head (`pin/<repo>-<tag>`, one commit on top) and the auto-merge of the
# target lets the stacked PR wait while the PR below is open, young and not red (template, `stapel_unter`). Older than
# that (stuck, red, forgotten) it is superseded as before — the stacked PR never waits forever.
VORTRITT_STUNDEN = 6


def vortritt_waehlen(kandidaten: list[dict], jetzt: datetime.datetime, stunden: int = VORTRITT_STUNDEN) -> dict | None:
    """The open pin PR of a source repo that keeps its place, or None.

    `kandidaten`: {"pr": <PR object>, "vor": <ahead_by of base...head>, "datum": <ISO committer date of the head>}.
    It qualifies when it is no draft (a draft is held for a human; a new release supersedes it as before), sits as
    exactly one commit on the base (a stacked PR waits itself and has no right of way) and its head is younger than
    `stunden`. An unreadable date never qualifies. Several: the lowest number, the one furthest along."""
    passend = []
    for k in kandidaten:
        pr = k.get("pr") or {}
        if pr.get("draft") or k.get("vor") != 1:
            continue
        try:
            datum = datetime.datetime.fromisoformat(str(k.get("datum") or "").replace("Z", "+00:00"))
        except ValueError:
            continue
        if datum.tzinfo is None or not datetime.timedelta(0) <= jetzt - datum < datetime.timedelta(hours=stunden):
            continue
        passend.append(pr)
    return min(passend, key=lambda p: p.get("number", 0)) if passend else None


def pin_pr_der_quelle(pr: dict, repo: str, name: str, aktuell: str = "") -> bool:
    """A pin PR of the app for source repo `name` in `repo` (no fork, title `<name>: pin …`), other than `aktuell`."""
    return ((pr.get("user") or {}).get("login") == APP_LOGIN and (pr.get("head") or {}).get("repo", {}).get("full_name") == repo
            and alter_pin_zweig((pr.get("head") or {}).get("ref", ""), name, aktuell)
            and pr.get("title", "").startswith(f"{name}: pin "))


def alter_pin_zweig(ref: str, name: str, aktuell: str) -> bool:
    """Is `ref` another pin branch of the same source repo — the fixed `pin/<name>` or one of the pattern up to
    0.57.0, `pin/<name>-<tag>` with tag `v…` or `main-…`? `pin/app-agg` is no branch of `app` (no tag start)."""
    if ref == aktuell:
        return False
    return ref == f"pin/{name}" or bool(re.fullmatch(rf"pin/{re.escape(name)}-(?:v|main-)[A-Za-z0-9._-]+", ref))


def _vortritt(ziel: str, basis: str, name: str) -> dict | None:
    """The pin PR of source `name` in `ziel` with right of way (`vortritt_waehlen`), read per API: one compare per open
    pin PR of that source (ahead of the base, date of its head)."""
    kandidaten = []
    for pr in _offene_prs(ziel):
        if not pin_pr_der_quelle(pr, ziel, name) or pr.get("draft"):
            continue
        # A PR whose head branch is gone can never merge: stacking on it would only add a second PR that waits for it
        # (such a PR sat four days). No right of way; the cleanup of `pin_pr_fortschreiben` closes it.
        # `git/ref/heads/<x>` is exact: a branch that is not there is a 404, also when others start with its name.
        try:
            gh(f"repos/{ziel}/git/ref/heads/{pr['head']['ref']}")
            da = True
        except Fehler:
            da = False
        if not da:
            print(f"Pin PR #{pr['number']} ({pr['head']['ref']}) has no branch any more — no right of way")
            continue
        v = gh(f"repos/{ziel}/compare/{basis}...{pr['head']['sha']}") or {}
        commits = v.get("commits") or []
        datum = ((commits[-1].get("commit") or {}).get("committer") or {}).get("date", "") if commits else ""
        kandidaten.append({"pr": pr, "vor": v.get("ahead_by"), "datum": datum})
    return vortritt_waehlen(kandidaten, datetime.datetime.now(datetime.timezone.utc))


def gh_seiten(pfad: str) -> list[dict]:
    """All pages of a list endpoint (100 per page)."""
    aus: list[dict] = []
    seite = 1
    trenner = "&" if "?" in pfad else "?"
    while True:
        teil = gh(f"{pfad}{trenner}per_page=100&page={seite}") or []
        aus += teil
        if len(teil) < 100:
            return aus
        seite += 1


def _offene_prs(repo: str) -> list[dict]:
    return gh_seiten(f"repos/{repo}/pulls?state=open")


def pin_pr_fortschreiben(repo: str, basis: str, zweig: str, name: str, dateien: dict[str, str | bytes], titel: str,
                         text: str, modi: dict[str, str] | None = None, unter: dict | None = None) -> str:
    """The one pin PR of a source repo (since 0.58.0): `zweig` is rebuilt on the head of `basis` on every run
    (one commit, always at main's state — this needs a fast-forward merge in the target), an open PR for it gets the title
    and text of the new state, otherwise one is opened. Then it closes the other open pin PRs of the same
    source repo (see `alter_pin_zweig`) with a pointer and deletes their branches. Returns the PR URL.

    `unter` (since 0.95.0): the pin PR with right of way. The commit then sits on its head instead of the base (a stacked
    PR) and that PR stays open.

    Force-with-lease via the API, which has no compare on write: the branch is overwritten only if
    (1) all its commits since `basis` come from the app — a human who put something on top does not lose it
    silently —, (2) an open PR points at exactly the head that was read and (3) the branch still stands there
    immediately before writing. Otherwise an error (run red, nothing overwritten). The remaining window between (3) and the write is
    one API round.
    """
    eigner = repo.split("/")[0]
    offen = (gh(f"repos/{repo}/pulls?state=open&head={eigner}:{zweig}") or [None])[0]
    kopf = unter["head"]["sha"] if unter else gh(f"repos/{repo}/git/ref/heads/{basis}")["object"]["sha"]
    try:
        gelesen = gh(f"repos/{repo}/git/ref/heads/{zweig}")["object"]["sha"]
    except Fehler:
        gelesen = None   # branch does not exist (404): create it; if someone creates it in between, POST fails loudly.
    neu_baum = _baum_mit(repo, kopf, dateien, modi)
    if gelesen is None:
        if offen:
            # Orphaned PR (since 0.98.0): nothing is overwritten (the branch is gone), so there is nothing to protect. A PR without
            # a branch can never merge (it sat for days and every run of the source went red). Close it with a pointer, open anew.
            gh(f"repos/{repo}/issues/{offen['number']}/comments", "POST", {"body":
               f"The branch `{zweig}` of this PR is gone, so it cannot merge. The release automation closes it and opens a "
               f"new pin PR for the current state."})
            gh(f"repos/{repo}/pulls/{offen['number']}", "PATCH", {"state": "closed"})
            print(f"Orphaned pin PR #{offen['number']} ({zweig}, branch missing) closed — opening a new one")
            offen = None
        commit = gh(f"repos/{repo}/git/commits", "POST", {"message": titel, "tree": neu_baum, "parents": [kopf]})["sha"]
        gh(f"repos/{repo}/git/refs", "POST", {"ref": f"refs/heads/{zweig}", "sha": commit})
    else:
        if offen and offen["head"]["sha"] != gelesen:
            raise Fehler(f"{zweig}: PR #{offen.get('number')} points at {offen['head']['sha'][:12]}, the branch at "
                         f"{gelesen[:12]} — moved by someone else, nothing overwritten")
        fremde = sorted({(c.get("author") or {}).get("login") or "(unknown)"
                         for c in gh(f"repos/{repo}/compare/{basis}...{gelesen}").get("commits") or []} - {APP_LOGIN})
        if fremde:
            raise Fehler(f"{zweig}: commits by {', '.join(fremde)} on the branch — moved by someone else, nothing overwritten. "
                         "Check and close the PR (or delete the branch); the next run rebuilds it.")
        alt = gh(f"repos/{repo}/git/commits/{gelesen}")
        if alt["tree"]["sha"] == neu_baum and [p["sha"] for p in alt.get("parents") or []] == [kopf]:
            print(f"{zweig} is already at this state — branch unchanged")
        else:
            commit = gh(f"repos/{repo}/git/commits", "POST", {"message": titel, "tree": neu_baum, "parents": [kopf]})["sha"]
            jetzt = gh(f"repos/{repo}/git/ref/heads/{zweig}")["object"]["sha"]
            if jetzt != gelesen:
                raise Fehler(f"{zweig}: moved from {gelesen[:12]} to {jetzt[:12]} during the run — nothing overwritten")
            gh(f"repos/{repo}/git/refs/heads/{zweig}", "PATCH", {"sha": commit, "force": True})
    if offen:
        gh(f"repos/{repo}/pulls/{offen['number']}", "PATCH", {"title": titel, "body": text})
        url = offen["html_url"]
    else:
        url = gh(f"repos/{repo}/pulls", "POST", {"title": titel, "head": zweig, "base": basis, "body": text})["html_url"]
    for pr in _offene_prs(repo):
        ref = pr["head"]["ref"]
        if not pin_pr_der_quelle(pr, repo, name, zweig) or (unter and pr.get("number") == unter.get("number")):
            continue
        weil = (f"it is stacked on #{unter['number']}, which keeps its place while its checks run" if unter else
                f"the release automation keeps one rolling pin PR per source repo (branch `{zweig}`), rebuilt on "
                f"`{basis}` for each new state")
        gh(f"repos/{repo}/issues/{pr['number']}/comments", "POST", {"body":
           f"Superseded by {url}: {weil}. Closing this one."})
        gh(f"repos/{repo}/pulls/{pr['number']}", "PATCH", {"state": "closed"})
        try:
            gh(f"repos/{repo}/git/refs/heads/{ref}", "DELETE")
        except Fehler as e:
            print(f"::warning::PR #{pr['number']} closed, branch {ref} not deleted: {e}")
        print(f"Old pin PR #{pr['number']} ({ref}) closed")
    return url


def _tags(root: str) -> list[str]:
    return [t for t in _lauf(["git", "-C", root, "tag", "--list", "v*"]).split() if t]


def _heute() -> datetime.date:
    from zoneinfo import ZoneInfo
    return datetime.datetime.now(ZoneInfo("Europe/Berlin")).date()


def _dependabot_seit(root: str, tag: str | None) -> list[str]:
    bereich = f"{tag}..HEAD" if tag else "HEAD"
    aus = _lauf(["git", "-C", root, "log", bereich, "--no-merges", "--author=dependabot", "--format=%s"])
    return [z.strip().replace("`", "'") for z in aus.splitlines() if z.strip()]


def _letzter_tag(root: str) -> str | None:
    aus = _lauf(["git", "-C", root, "describe", "--tags", "--abbrev=0", "--match", "v*"]) if _tags(root) else ""
    return aus.strip() or None


def vorbereiten(root: str, repo: str, basis: str, trocken: bool = False, stufe: str = "patch", freigabe: str = "") -> str:
    """Release PR `release/v<version>`. Patch: fully automatic (Dependabot merge, rebuild). Minor/major (0.80.0): only with
    explicit approval — `freigabe` is the target version a human names, which must match the computed one
    exactly (typos and a wrong level fail), and the caller is no bot (the automation itself never calls
    with a level). The PR comes from the app as with a patch, so `taggen` accepts it."""
    k = lade_konfig(root)
    dateien: dict[str, str] = {}
    quelltext = None
    if k["schema"] == "semver":
        vd = k["versionsdateien"][0]
        with open(os.path.join(root, vd["datei"]), encoding="utf-8") as fh:
            quelltext = version_in(fh.read(), vd["muster"], vd.get("alle", False))
    version = naechste_version(k["schema"], quelltext, _tags(root), _heute(), stufe)
    if trocken:
        return version
    if stufe != "patch":
        if os.environ.get("GITHUB_ACTOR", "").endswith("[bot]"):
            raise Fehler(f"stufe {stufe}: only a human triggers a minor or major release, not {os.environ['GITHUB_ACTOR']}")
        if freigabe.removeprefix("v") != version:
            raise Fehler(f"stufe {stufe}: approval missing or does not match — the release would be v{version}, "
                         f"the input `version` must be exactly {version} (was {freigabe!r})")
    cl0 = k.get("changelog")
    if cl0 and cl0.get("form") == "keepachangelog" and stufe == "patch":
        with open(os.path.join(root, cl0["datei"]), encoding="utf-8") as fh:
            erlaubt = cl0.get("erlaubt") or ERLAUBT.get(cl0.get("sprache", "en"), ERLAUBT["en"])
            schlecht = unreleased_unerlaubt(fh.read(), erlaubt)
        if schlecht:
            raise Halt(f"{cl0['datei']}: under [Unreleased] there is {', '.join(schlecht)} — that is no patch release "
                         f"(allowed: {', '.join(erlaubt)}; changelog.erlaubt). No release PR; a human cuts the release.")
    if k.get("versionsbefehl"):
        # The repo has its own tool that sets the version everywhere (TinySesam: scripts/_release.py) — it is
        # used instead of rebuilding its places here. What it changes goes into the PR (the auto-merge's diff check
        # keeps that to RELEASE_DATEIEN).
        argv = [a.replace("{version}", version) for a in k["versionsbefehl"]]
        if argv and argv[0].endswith(".py"):
            argv = [sys.executable] + argv
        _lauf(argv, cwd=root)
        for zeile in _lauf(["git", "-C", root, "status", "--porcelain", "--untracked-files=no"]).splitlines():
            pfad = zeile[3:].strip()
            with open(os.path.join(root, pfad), encoding="utf-8") as fh:
                dateien[pfad] = fh.read()
    if k["schema"] == "semver":
        for vd in k["versionsdateien"]:
            # Several patterns for the same file build on each other (README: git tag and image tag).
            if vd["datei"] not in dateien:
                with open(os.path.join(root, vd["datei"]), encoding="utf-8") as fh:
                    dateien[vd["datei"]] = fh.read()
            dateien[vd["datei"]] = setze_version(dateien[vd["datei"]], vd["muster"], version, vd.get("alle", False))
    cl = k.get("changelog")
    if cl:
        alt = dateien.get(cl["datei"])
        if alt is None:
            with open(os.path.join(root, cl["datei"]), encoding="utf-8") as fh:
                alt = fh.read()
        dateien[cl["datei"]] = changelog_eintragen(alt, cl["form"], cl.get("sprache", "en"), version,
                                                   _heute().isoformat(), _dependabot_seit(root, _letzter_tag(root)),
                                                   cl.get("kopf"), stufe)
    if not dateien:
        raise Fehler("nothing to change (neither version file nor CHANGELOG) — a release PR would be empty")
    url = pr_oeffnen(repo, basis, zweigname("release", f"v{version}"), dateien, f"Release v{version}",
                     (f"Patch release v{version}, cut by the release automation after a Dependabot merge that changes the "
                      "image." if stufe == "patch" else
                      f"{stufe.capitalize()} release v{version}, cut by the release automation on explicit approval "
                      f"(input `stufe={stufe}`, `version={version}`).")
                     + " Only version files and the changelog change; the auto-merge checks that. After the merge "
                     "the tag follows, and the tag run publishes the image.")
    print(f"Release PR v{version}: {url}")
    return version


def taggen(root: str, repo: str, version: str) -> None:
    """Tag v<version> on the head of main — only if it is the merge of exactly this release PR of the app."""
    k = lade_konfig(root)
    kopf = _lauf(["git", "-C", root, "rev-parse", "HEAD"]).strip()
    if not version:
        # Triggered by hand (workflow_dispatch without a version): the version is in the branch of the release PR whose merge the
        # head is. No such PR → fail loudly, never guess.
        prs = gh(f"repos/{repo}/commits/{kopf}/pulls")
        zweige = sorted({p["head"]["ref"][len("release/v"):] for p in prs or []
                         if p.get("merged_at") and p["head"]["ref"].startswith("release/v") and p["user"]["login"] == APP_LOGIN})
        if not zweige:
            print(f"No version given, and the head {kopf[:12]} is not the merge of a release PR of the app — nothing to do")
            return
        if len(zweige) != 1:
            raise Fehler(f"No version given, and the head {kopf[:12]} is the merge of several release PRs: {', '.join(zweige)}")
        version = zweige[0]
    if not (SEMVER.match(version) if k["schema"] == "semver" else DATUM.match(version)):
        raise Fehler(f"Version {version!r} does not fit the schema {k['schema']}")
    tag = f"v{version}"
    if tag in _tags(root):
        print(f"Tag {tag} already exists — nothing to do")
        return
    prs = gh(f"repos/{repo}/commits/{kopf}/pulls")
    passend = [p for p in prs or [] if p.get("merged_at") and p["head"]["ref"] == f"release/{tag}"
               and p["user"]["login"] == APP_LOGIN]
    if not passend:
        raise Fehler(f"Head {kopf[:12]} is not the merge of the app's release PR release/{tag} — no tag")
    for vd in k.get("versionsdateien") or []:
        with open(os.path.join(root, vd["datei"]), encoding="utf-8") as fh:
            if version_in(fh.read(), vd["muster"], vd.get("alle", False)) != version:
                raise Fehler(f"{vd['datei']} does not carry {version} — no tag")
    if k.get("pruefbefehl"):
        argv = list(k["pruefbefehl"])
        if argv and argv[0].endswith(".py"):
            argv = [sys.executable] + argv
        _lauf(argv, cwd=root)   # rc != 0 → Fehler, kein Tag
    gh(f"repos/{repo}/git/refs", "POST", {"ref": f"refs/tags/{tag}", "sha": kopf})
    print(f"Tag {tag} set on {kopf[:12]}")


def digest_von(abbild: str, tag: str) -> str:
    aus = _lauf(["docker", "buildx", "imagetools", "inspect", f"{abbild}:{tag}", "--format", "{{json .Manifest}}"])
    d = json.loads(aus).get("digest", "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", d):
        raise Fehler(f"{abbild}:{tag}: no digest from the registry ({d!r})")
    return d


PLATTFORM = "linux/amd64"
GRYPE_PIN = re.compile(r"anchore/grype:v([0-9]+\.[0-9]+\.[0-9]+)@sha256:[0-9a-f]{64}")


def grype_holen(bild: str, ziel: str) -> str:
    """The grype program of the pinned version (GRYPE_IMAGE `anchore/grype:v<version>@sha256:…`, raised by Dependabot in
    repokit) from anchore's GitHub release of that version, checked against the release's checksums file. Through `gh`
    (no Docker daemon, no registry host in this file). Returns the path."""
    import platform
    import tarfile
    m = GRYPE_PIN.fullmatch(bild)
    if not m:
        raise Fehler(f"GRYPE_IMAGE {bild!r}: anchore/grype:v<version>@sha256:<digest> expected")
    version = m.group(1)
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine().lower())
    if arch is None:
        raise Fehler(f"grype: no build for {platform.machine()}")
    archiv, summen = f"grype_{version}_linux_{arch}.tar.gz", f"grype_{version}_checksums.txt"
    _lauf(["gh", "release", "download", f"v{version}", "--repo", "anchore/grype", "--dir", ziel,
           "--pattern", archiv, "--pattern", summen])
    with open(os.path.join(ziel, summen), encoding="utf-8") as fh:
        soll = [z.split()[0] for z in fh if z.split()[1:] == [archiv]]
    with open(os.path.join(ziel, archiv), "rb") as fh:
        ist = hashlib.sha256(fh.read()).hexdigest()
    if len(soll) != 1 or soll[0] != ist:
        raise Fehler(f"grype {version}: {archiv} does not match {summen}")
    pfad = os.path.join(ziel, "grype")
    with tarfile.open(os.path.join(ziel, archiv), "r:gz") as tar:
        eintrag = tar.getmember("grype")
        if not eintrag.isfile():
            raise Fehler(f"grype {version}: no program in the archive")
        # Owner only (0o700, CodeQL py/overly-permissive-file): the runner user runs it, nobody else needs to read or
        # run the program. Created with that mode (no window with umask rights) and set again (umask cannot widen it).
        fd = os.open(pfad, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o700)
        with tar.extractfile(eintrag) as quelle, os.fdopen(fd, "wb") as aus:
            aus.write(quelle.read())
            os.fchmod(aus.fileno(), 0o700)
    return pfad


def schichten_aus(grype_json: str) -> list[str]:
    """The rootfs diff_ids of the scanned image from a grype JSON report (source.target.config, else its layers)."""
    try:
        ziel = json.loads(grype_json)["source"]["target"]
        if ziel.get("config"):
            return list(json.loads(base64.b64decode(ziel["config"]))["rootfs"]["diff_ids"])
        return [s["digest"] for s in ziel["layers"]]
    except (ValueError, KeyError, TypeError) as e:
        raise Fehler(f"grype: report without layers of the image ({e})") from e


def _grype(ref: str, root: str, grype: str, eigene: set[str]) -> str:
    """grype over `ref` in the registry (linux/amd64), JSON on stdout. For the registries of the repo's own images
    (`eigene`) grype gets REGISTRY_TOKEN in its environment (GRYPE_REGISTRY_AUTH_* — the value never stands on a command
    line); every other registry is read anonymously. The repo's `.grype.yaml` (exceptions) counts."""
    env = dict(os.environ)
    host = ref.split("/", 1)[0]
    if env.get("REGISTRY_TOKEN") and host in eigene:
        env.update(GRYPE_REGISTRY_AUTH_AUTHORITY=host, GRYPE_REGISTRY_AUTH_PASSWORD=env["REGISTRY_TOKEN"],
                   GRYPE_REGISTRY_AUTH_USERNAME=env.get("REGISTRY_USER") or "token")
    argv = [grype, f"registry:{ref}", "--platform", PLATTFORM, "-o", "json"]
    if os.path.exists(os.path.join(root, ".grype.yaml")):
        argv += ["-c", os.path.join(root, ".grype.yaml")]
    return _lauf(argv, env=env)


def _getrackt(root: str) -> list[str]:
    return [z for z in _lauf(["git", "-C", root, "ls-files"]).split("\n") if z]


def _ausgabe(schluessel: str, wert: str) -> None:
    pfad = os.environ.get("GITHUB_OUTPUT")
    if pfad:
        with open(pfad, "a", encoding="utf-8") as fh:
            fh.write(f"{schluessel}={wert}\n")


def _zusammenfassung(text: str) -> None:
    """Append to the job summary. A summary that cannot be written is a warning, never silent and never the verdict."""
    pfad = os.environ.get("GITHUB_STEP_SUMMARY")
    if pfad:
        try:
            with open(pfad, "a", encoding="utf-8") as fh:
                fh.write(text)
        except OSError as e:
            print(f"::warning::job summary not written ({pfad}): {e}", file=sys.stderr)


def neubau(root: str, repo: str) -> list[str]:
    """Weekly rebuild check: the reasons for a patch release of the own image(s), empty = nothing to do.

    Writes `reason=<short>` to GITHUB_OUTPUT only when there is a reason (the workflow then dispatches `vorbereiten`) and
    a section to the job summary in every case. Red (Fehler) when the released image or grype cannot be read: a check
    that saw nothing is no "no reason".
    """
    k = lade_konfig(root)
    abbilder = k.get("abbilder") or []
    if not abbilder:
        _zusammenfassung("### Weekly rebuild\n\nNo own image (`abbilder` in .github/release-automatik.json is empty).\n")
        return []
    offen = [p["head"]["ref"] for p in _offene_prs(repo)
             if p.get("user", {}).get("login") == APP_LOGIN and p["head"]["ref"].startswith("release/")]
    if offen:
        _zusammenfassung(f"### Weekly rebuild\n\nA release PR of the automation is open ({', '.join(offen)}): nothing to do.\n")
        return []
    tags = [t["name"] for t in gh_seiten(f"repos/{repo}/tags")]
    tag = letzter_release_tag(k["schema"], tags)
    if tag is None:
        _zusammenfassung("### Weekly rebuild\n\nNo release tag yet: the first release is cut by a human.\n")
        return []
    dateien = _getrackt(root)
    werkbank = tempfile.mkdtemp(prefix="neubau-")
    try:
        return _neubau_pruefen(root, k, tag, abbilder, dateien, werkbank)
    finally:
        shutil.rmtree(werkbank, ignore_errors=True)


def _neubau_pruefen(root: str, k: dict, tag: str, abbilder: list[str], dateien: list[str], werkbank: str) -> list[str]:
    zeilen: list[str] = []
    gruende: list[str] = []
    grype = os.environ.get("GRYPE_BIN") or grype_holen(os.environ.get("GRYPE_IMAGE", ""), werkbank)
    eigene = {a.split("/", 1)[0] for a in abbilder}
    for abbild in abbilder:
        ref = f"{abbild}:{tag}"
        bericht = _grype(ref, root, grype, eigene)
        release = schichten_aus(bericht)
        if not release:
            raise Fehler(f"{ref}: no layers — the published image is not readable")
        df = dockerfile_fuer(abbild, k, dateien)
        if df is None:
            zeilen.append(f"- `{ref}` base: not checked — no single Dockerfile; name it in `dockerfiles` of the config")
        else:
            with open(os.path.join(root, df), encoding="utf-8") as fh:
                extern, final = basis_kandidaten(fh.read())
            kandidaten: dict[str, list[str]] = {}
            for kand in extern:
                try:
                    kandidaten[kand] = schichten_aus(_grype(kand, root, grype, eigene))
                except Fehler as e:
                    zeilen.append(f"- `{kand}` ({df}) not readable: {e}")
            treffer = basis_unveraendert(release, kandidaten)
            if treffer:
                zeilen.append(f"- `{ref}` base unchanged: `{treffer}` ({df})")
            elif final == "scratch":
                zeilen.append(f"- `{ref}` base: final stage is `FROM scratch` — nothing to compare")
            elif final is None:
                zeilen.append(f"- `{ref}` base: final FROM of {df} not resolvable — not checked")
            else:
                g = f"{abbild}: base image changed (`{final}` in {df} is not the base of `{ref}`)"
                gruende.append(g)
                zeilen.append(f"- {g}")
        funde = behebbare_treffer(bericht)
        if funde:
            g = f"{abbild}: grype finds {len(funde)} fixable High/Critical in `{ref}`"
            gruende.append(g)
            zeilen.append(f"- {g}:")
            zeilen += [f"  - {f}" for f in funde[:20]] + ([f"  - … {len(funde) - 20} more"] if len(funde) > 20 else [])
        else:
            zeilen.append(f"- `{ref}`: grype finds nothing fixable at High or above")
    urteil = ("**Reason for a patch release** — `vorbereiten` follows." if gruende
              else "**No reason** — no release, no pin PR.")
    _zusammenfassung(f"### Weekly rebuild (last release {tag})\n\n{urteil}\n\n" + "\n".join(zeilen) + "\n")
    print("\n".join(zeilen))
    if gruende:
        _ausgabe("reason", "; ".join(gruende).replace("\n", " ")[:900])
    return gruende


# ── image audit in the PR CI (kit 0.72.0) ─────────────────────────────────────────────────────────────────────────────
# Todo @8fc1e1 (S2 2026-11-27, PO "only dependencies that are used, checked at build time"): the weekly rebuild sees a
# finding only in a released image; a Dependabot PR on a base image or a new package reached main unchecked. Taken over
# from a private repo's job `image-probe` (scripts/abbild-audit.sh, since 2026-10-15): after the build in the PR CI grype
# scans the fresh image. Red: a finding WITH a fix at High or above that no valid exception covers. Exceptions live in
# a text file with reason and expiry (grype's own `.grype.yaml` has no expiry; it still counts, as in `neubau`):
#
#     <vulnerability id>  <path prefix in the image>  <valid until YYYY-MM-DD>  <reason>
#
# A line without reason, with a bad date, expired or more than 90 days ahead is red; an exception that covers no
# finding any more is a notice (remove it). Warning, never red: the final stage is not slim (distroless, static,
# alpine, slim, scratch, chainguard, wolfi, busybox) and the Dockerfile gives no reason (`# runtime-base: <reason>`).

AUSNAHME_TAGE = 90
# grype source schemes; anything else is a local docker image (`name:tag`, whose `:` is no scheme).
GRYPE_QUELLE = re.compile(r"^(docker|docker-archive|oci-archive|oci-dir|registry|podman|dir|file|sbom):")
SCHLANK = re.compile(r"(?i)(distroless|/static|static-debian|alpine|-slim|slim-|:slim|scratch|chainguard|wolfi|busybox)")
SCHLANK_GRUND = re.compile(r"(?im)^\s*#\s*runtime-base:\s*\S")


def ausnahmen_lesen(text: str, heute: datetime.date) -> tuple[list[dict], list[str]]:
    """Exception lines of the image audit: (rules, errors). Comment and empty lines are skipped. A rule is
    {id, praefix, bis, grund, zeile}; every broken line is an error (red), never silently skipped."""
    regeln: list[dict] = []
    fehler: list[str] = []
    for nr, roh in enumerate(text.splitlines(), 1):
        z = roh.strip()
        if not z or z.startswith("#"):
            continue
        teile = z.split(None, 3)
        if len(teile) < 4 or not teile[3].strip():
            fehler.append(f"line {nr}: expected `<id> <path prefix> <YYYY-MM-DD> <reason>`: {z}")
            continue
        vid, praefix, datum, grund = teile
        try:
            bis = datetime.date.fromisoformat(datum) if re.fullmatch(r"\d{4}-\d{2}-\d{2}", datum) else None
        except ValueError:
            bis = None
        if bis is None:
            fehler.append(f"line {nr}: {datum!r} is no date YYYY-MM-DD")
            continue
        if bis < heute:
            fehler.append(f"line {nr}: exception for {vid} expired on {bis} — fix it or give a new reason")
            continue
        if bis > heute + datetime.timedelta(days=AUSNAHME_TAGE):
            fehler.append(f"line {nr}: exception for {vid} runs until {bis}, more than {AUSNAHME_TAGE} days ahead")
            continue
        if not praefix.startswith("/"):
            fehler.append(f"line {nr}: path prefix {praefix!r} must start with /")
            continue
        regeln.append({"id": vid, "praefix": praefix, "bis": bis, "grund": grund.strip(), "zeile": nr})
    return regeln, fehler


def abbild_urteil(funde: list[dict], regeln: list[dict]) -> tuple[list[dict], set[int]]:
    """(findings no rule covers, line numbers of the rules that covered something). A rule covers a finding when the id
    matches and EVERY location of the finding starts with its prefix (a finding without location is never covered)."""
    offen: list[dict] = []
    genutzt: set[int] = set()
    for f in funde:
        treffer = [r for r in regeln
                   if r["id"] == f["id"] and f["pfade"] and all(p.startswith(r["praefix"]) for p in f["pfade"])]
        if treffer:
            genutzt.update(r["zeile"] for r in treffer)
        else:
            offen.append(f)
    return offen, genutzt


def laufzeit_schlank(dockerfile: str) -> tuple[bool, str]:
    """Is the final stage slim, or does the Dockerfile give a reason? (ok, description)."""
    _extern, final = basis_kandidaten(dockerfile)
    if SCHLANK_GRUND.search(dockerfile):
        return True, f"final base `{final}`, reason given (`# runtime-base:`)"
    if final is None:
        return False, "final FROM not resolvable"
    if final == "scratch" or SCHLANK.search(final):
        return True, f"final base `{final}` is slim"
    return False, f"final base `{final}` is not slim (distroless/static/alpine/slim) and no `# runtime-base: <reason>`"


# `uses: <owner>/repokit-workflows/.github/workflows/<file>@<40 hex>` — the callers of the central workflows, whose
# commit also carries the grype pin (`grype.Dockerfile`, raised by Dependabot in that repository).
ZENTRAL_AUFRUF = re.compile(r"^\s*(?:-\s+)?uses:\s*([A-Za-z0-9_.-]+/repokit-workflows)/\.github/workflows/[\w.-]+\.ya?ml"
                            r"@([0-9a-f]{40})\b", re.M)


def grype_pin_aus_zentral(text: str) -> str:
    """The `FROM anchore/grype:v…@sha256:…` line of the central `grype.Dockerfile`, "" if there is none."""
    for zeile in text.splitlines():
        m = re.match(r"^FROM\s+(\S+)\s*$", zeile.strip())
        if m and GRYPE_PIN.fullmatch(m.group(1)):
            return m.group(1)
    return ""


def grype_pin_aus_kit(root: str) -> str:
    """The pinned grype image for the image audit: `grype.Dockerfile` of the central workflow repository at the commit
    the repo's own callers pin (`uses: <owner>/repokit-workflows/…@<sha>` in `.github/workflows/`), read per `gh`.
    Since kit 0.96.0 the pin no longer rides in `tests/_kit/grype.Dockerfile` (the sync removes it). Callers that pin
    different commits: the newest grype wins. "" without such a caller; an unreadable pin is an error, never "".
    """
    verz = os.path.join(root, ".github", "workflows")
    stellen: set[tuple[str, str]] = set()
    if os.path.isdir(verz):
        for name in sorted(os.listdir(verz)):
            if name.endswith((".yml", ".yaml")):
                with open(os.path.join(verz, name), encoding="utf-8") as fh:
                    stellen.update(ZENTRAL_AUFRUF.findall(fh.read()))
    pins: list[str] = []
    for repo, sha in sorted(stellen):
        text = _lauf(["gh", "api", f"repos/{repo}/contents/grype.Dockerfile?ref={sha}", "-H", "Accept: application/vnd.github.raw"])
        pin = grype_pin_aus_zentral(text)
        if not pin:
            raise Fehler(f"{repo}@{sha[:12]}: grype.Dockerfile has no `FROM anchore/grype:v<version>@sha256:<digest>` line")
        pins.append(pin)
    return max(pins, key=lambda p: tuple(int(x) for x in GRYPE_PIN.fullmatch(p).group(1).split("."))) if pins else ""


def abbild_pruefen(root: str, quellen: list[str], schwelle: str, ausnahmen: str, dockerfiles: list[str],
                   heute: datetime.date | None = None) -> int:
    """The image audit: 0 = nothing open, 1 = open findings or broken exceptions. Fehler (rc 1 in main) when grype or a
    report cannot be read — a scan that saw nothing is no "0 findings"."""
    heute = heute or _heute()
    zeilen: list[str] = []
    rot = False
    regeln: list[dict] = []
    pfad = os.path.join(root, ausnahmen)
    if os.path.exists(pfad):
        with open(pfad, encoding="utf-8") as fh:
            regeln, kaputt = ausnahmen_lesen(fh.read(), heute)
        for k in kaputt:
            print(f"::error file={ausnahmen}::{k}", file=sys.stderr)
            zeilen.append(f"- exceptions {ausnahmen}: {k}")
        rot = rot or bool(kaputt)
    for df in dockerfiles:
        with open(os.path.join(root, df), encoding="utf-8") as fh:
            ok, text = laufzeit_schlank(fh.read())
        zeilen.append(f"- runtime {df}: {text}")
        if not ok:
            print(f"::warning file={df}::{text}")
    werkbank = tempfile.mkdtemp(prefix="abbild-")
    genutzt: set[int] = set()
    try:
        grype = os.environ.get("GRYPE_BIN")
        if not grype:
            bild = os.environ.get("GRYPE_IMAGE") or grype_pin_aus_kit(root)
            if not bild:
                raise Fehler("no grype pin: set GRYPE_BIN or GRYPE_IMAGE, or call the central workflows by commit "
                             "(`uses: <owner>/repokit-workflows/…@<sha>` in .github/workflows/) — its grype.Dockerfile is the pin")
            grype = grype_holen(bild, werkbank)
        for quelle in quellen:
            ref = quelle if GRYPE_QUELLE.match(quelle) else f"docker:{quelle}"
            argv = [grype, ref, "-o", "json"]
            if os.path.exists(os.path.join(root, ".grype.yaml")):
                argv += ["-c", os.path.join(root, ".grype.yaml")]
            funde = behebbare_funde(_lauf(argv), schwelle)
            offen, g = abbild_urteil(funde, regeln)
            genutzt |= g
            if offen:
                rot = True
                zeilen.append(f"- `{quelle}`: {len(offen)} fixable finding(s) at {schwelle} or above without exception:")
                for f in sorted(offen, key=lambda x: x["zeile"])[:30]:
                    zeilen.append(f"  - {f['zeile']} ({', '.join(f['pfade']) or 'no location'})")
                    print(f"::error::{quelle}: {f['zeile']}", file=sys.stderr)
            else:
                zeilen.append(f"- `{quelle}`: nothing fixable at {schwelle} or above"
                              + (f" ({len(funde)} covered by exceptions)" if funde else ""))
    finally:
        shutil.rmtree(werkbank, ignore_errors=True)
    for r in regeln:
        if r["zeile"] not in genutzt:
            zeilen.append(f"- exception line {r['zeile']} ({r['id']} {r['praefix']}) covers no finding — remove it")
            print(f"::notice file={ausnahmen}::exception line {r['zeile']} ({r['id']}) covers no finding — remove it")
    urteil = "**Red** — fix the image or add a dated exception." if rot else "**Green**"
    _zusammenfassung(f"### Image audit (grype)\n\n{urteil}\n\n" + "\n".join(zeilen) + "\n")
    print("\n".join(zeilen))
    return 1 if rot else 0


def anhaenge(repo: str, tag: str, ziel: str, basis: str, regeln: list[tuple[str, str]]) -> tuple[dict[str, bytes], dict[str, str]]:
    """Release attachments for the pin PR: (path → bytes only for differing files, path → mode of the existing file).

    Every attachment must carry the hash from the release's SHA256SUMS, otherwise an error (no PR). Every folder must exist
    in the target — a typo in PIN_ANHAENGE should fail loudly, not silently create a new folder.
    """
    if not tag.startswith("v"):
        raise Fehler(f"PIN_ANHAENGE: attachments exist only for a release tag v…, not for {tag}")
    release = gh_quelle(f"repos/{repo}/releases/tags/{tag}")
    if release.get("draft") or release.get("tag_name") != tag:
        raise Fehler(f"Release {tag} of {repo} is missing or a draft")
    ids = {a["name"]: a["id"] for a in release.get("assets") or []}
    if SUMMEN not in ids:
        raise Fehler(f"Release {tag} of {repo} has no {SUMMEN}")
    summen_roh = gh_roh(f"repos/{repo}/releases/assets/{ids[SUMMEN]}")
    summen = summen_lesen(summen_roh.decode("utf-8"))
    soll = anhang_soll(regeln, summen, hashlib.sha256(summen_roh).hexdigest())
    baum = gh(f"repos/{ziel}/git/trees/{basis}?recursive=1")
    if baum.get("truncated"):
        raise Fehler(f"Tree of {ziel} truncated — attachments cannot be compared reliably")
    im_ziel = {e["path"]: e for e in baum.get("tree") or [] if e.get("type") == "blob"}
    ordner_da = {e["path"] for e in baum.get("tree") or [] if e.get("type") == "tree"}
    for ordner, _ in regeln:
        if ordner not in ordner_da:
            raise Fehler(f"PIN_ANHAENGE: folder {ordner} is missing in {ziel}")
    inhalte: dict[str, bytes] = {}
    for name in sorted({n for n, _ in soll.values()}):
        if name == SUMMEN:
            inhalte[name] = summen_roh
            continue
        if name not in ids:
            raise Fehler(f"Release {tag}: {name} is in the {SUMMEN}, but is no attachment")
        inhalte[name] = gh_roh(f"repos/{repo}/releases/assets/{ids[name]}")
        if hashlib.sha256(inhalte[name]).hexdigest() != summen[name]:
            raise Fehler(f"Release {tag}: {name} does not match the {SUMMEN} — no pin PR")
    neu: dict[str, bytes] = {}
    modi: dict[str, str] = {}
    for pfad, (name, _) in sorted(soll.items()):
        alt = im_ziel.get(pfad)
        if alt and alt.get("sha") == git_blob_sha(inhalte[name]):
            continue
        neu[pfad] = inhalte[name]
        if alt:
            modi[pfad] = alt.get("mode", "100644")
    return neu, modi


def fc_pin(root: str, repo: str, tag: str, ziel: str, digests: dict[str, str] | None = None,
           anhang_text: str | None = None) -> str | None:
    """Pin PR in the target repo: every compose file of a stack folder of the target repo (<ordner>/<name>/compose.yaml) that pins an image of this release — and, with
    PIN_ANHAENGE, the release attachments that differ in the target."""
    k = lade_konfig(root)
    regeln = anhang_regeln(os.environ.get("PIN_ANHAENGE", "") if anhang_text is None else anhang_text)
    abbilder = k.get("abbilder") or []
    if not abbilder:
        raise Fehler(f"{KONFIG}: no abbilder — fc-pin does not know what to bump")
    digests = digests or {a: digest_von(a, tag) for a in abbilder}
    basis = gh(f"repos/{ziel}")["default_branch"]
    name = repo.split("/")[-1].lower()
    unter = _vortritt(ziel, basis, name)
    # With right of way the new state is computed against the head of that PR — what it changes stays, what this
    # release changes again comes on top (also an asset that this release sets back to the base's content).
    lese = unter["head"]["sha"] if unter else basis
    geaendert: dict[str, str] = {}
    for eintrag in gh(f"repos/{ziel}/contents/stacks?ref={lese}") or []:
        if eintrag.get("type") != "dir":
            continue
        pfad = f"stacks/{eintrag['name']}/compose.yaml"
        try:
            datei = gh(f"repos/{ziel}/contents/{pfad}?ref={lese}")
        except Fehler:
            continue
        text = base64.b64decode(datei["content"]).decode("utf-8")
        neu, summe = text, 0
        for a in abbilder:
            neu, n = pin_ersetzen(neu, a, tag, digests[a])
            summe += n
        if summe:
            geaendert[pfad] = neu
    if not geaendert:
        if unter:
            print(f"Pin-PR #{unter['number']} ({unter.get('title', '')}) already pins {tag} — no further pin PR")
            return unter.get("html_url")
        print(f"No stack in {ziel} pins {', '.join(abbilder)} differently from {tag} — no pin PR")
        return None
    modi: dict[str, str] = {}
    anhang_dateien: dict[str, bytes] = {}
    if regeln:
        anhang_dateien, modi = anhaenge(repo, tag, ziel, lese, regeln)
    zeilen = "\n".join(f"- `{a}:{tag}@{digests[a]}`" for a in abbilder)
    hinweis = "Only pin lines change; the auto-merge checks that."
    if regeln:
        hinweis = (f"Release assets: {', '.join(sorted(anhang_dateien)) or 'unchanged'} — each checked against the "
                   f"{SUMMEN} of release {tag}; the auto-merge checks pin lines and assets against that release.")
    # One fixed branch per source repo (since 0.58.0). With attachments the tag stays in the name: the target's auto-merge reads
    # source and release of the attachments from `pin/<repo>-<tag>` (template, anhang_quelle) — even then there is ONE open PR.
    # Stacked (since 0.95.0): always with the tag — `pin/<repo>` may be the branch below, and the target's auto-merge
    # reads the source from `pin/<repo>-<tag>` (pin_quelle) either way.
    zweig = zweigname("pin", name, tag) if regeln or unter else zweigname("pin", name)
    if unter:
        stapel = (f"Stacked on #{unter['number']} ({unter.get('title', '')}): that PR keeps its place while its checks run, "
                  f"this one carries its commit plus {tag} and merges after it — the auto-merge waits for #{unter['number']} "
                  f"while it is open, younger than {VORTRITT_STUNDEN} h and not red. A newer state replaces this PR.")
    else:
        stapel = f"Rolling PR: each new state of {repo} rebuilds `{zweig}` on `{basis}` and updates this PR."
    url = pin_pr_fortschreiben(ziel, basis, zweig, name, {**geaendert, **anhang_dateien}, f"{name}: pin {tag}",
                               f"Pin from the release run of {repo} {tag} (release automation):\n\n{zeilen}\n\n"
                               f"Files: {', '.join(sorted(geaendert))}. {hinweis}\n\n{stapel}",
                               modi, unter)
    print(f"Pin-PR: {url}")
    return url


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="_release_automatik.py")
    p.add_argument("schritt", choices=["vorbereiten", "taggen", "fc-pin", "naechste", "neubau", "abbild-pruefen"])
    # abbild-pruefen (kit 0.72.0): grype sources of freshly built images (`name:tag` = local docker image).
    p.add_argument("quellen", nargs="*")
    p.add_argument("--schwelle", "--threshold", dest="schwelle", choices=["High", "Critical"], default="High")
    p.add_argument("--ausnahmen", "--exceptions", dest="ausnahmen", default=".github/abbild-ausnahmen.txt")
    p.add_argument("--dockerfile", action="append", default=[])
    p.add_argument("--version", default="")
    # vorbereiten/naechste: patch (default, fully automatic) | minor | major (0.80.0, only with --version = target version).
    p.add_argument("--stufe", "--level", dest="stufe", choices=STUFEN, default="patch")
    p.add_argument("--tag", default="")
    # --target: the same option in English — repos with an English guard over their workflows (TinySesam) call it this way.
    p.add_argument("--ziel", "--target", dest="ziel", default="")
    p.add_argument("--root", default=os.getcwd())
    p.add_argument("--basis", default="main")
    a = p.parse_intermixed_args(argv)   # images may stand after the options (abbild-pruefen)
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    try:
        if a.schritt == "abbild-pruefen":
            if not a.quellen:
                raise Fehler("abbild-pruefen: no image given")
            return abbild_pruefen(a.root, a.quellen, a.schwelle, a.ausnahmen, a.dockerfile)
        if a.quellen:
            raise Fehler(f"{a.schritt}: unexpected arguments {a.quellen}")
        if a.schritt == "naechste":
            print(vorbereiten(a.root, repo, a.basis, trocken=True, stufe=a.stufe))
            return 0
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            raise Fehler("GITHUB_REPOSITORY is missing or not allowed")
        if a.schritt == "vorbereiten":
            vorbereiten(a.root, repo, a.basis, stufe=a.stufe, freigabe=a.version)
        elif a.schritt == "taggen":
            taggen(a.root, repo, a.version)
        elif a.schritt == "neubau":
            neubau(a.root, repo)
        else:
            if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", a.ziel):
                raise Fehler("--ziel OWNER/REPO is missing or not allowed")
            # A release tag (v…) or the tag of an image per state on main (UnderDoc: main-<sha>, since 0.47.2).
            if not re.fullmatch(r"(v|main-)[A-Za-z0-9._-]+", a.tag):
                raise Fehler("--tag v… or main-… is missing or not allowed")
            fc_pin(a.root, repo, a.tag, a.ziel)
    except Halt as e:
        print(f"::notice::{e}")
        _zusammenfassung(f"### Release automation skipped (a human cuts this release)\n\n{e}\n")
        return 0
    except Fehler as e:
        print(f"::error::{e}", file=sys.stderr)
        _zusammenfassung(f"### Release automation stopped\n\n{e}\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
