#!/usr/bin/env python3
"""Text check — dead links, dead anchors, optionally frontmatter in Markdown (repokit T-16, kit 0.35.0).

    python3 tests/_kit/textpruefung.py [--wurzel DIR] [--frontmatter KEY,…] [FILE …]
    python3 tests/_kit/textpruefung.py --selbsttest

Without FILE: all *.md under the root (without .git, node_modules, .venv*). Exit 0 clean · 1 findings · 2 nothing checked
(a check over zero files is no green).

WHY (PO 2026-10-15): Text and doc changes now run only their own check instead of the whole pipeline. Until then the
kit checked texts only with hygiene.py (infrastructure, secrets, third-party resources); nobody saw dead links and anchors.
This building block is the core of the text fast lane (`scripts/_nur_text.sh`): In text mode hygiene.py
and it run, nothing else. It knows nothing about any infrastructure and needs no repo — root and path list come as
arguments, so a wiki tool (dokutool lint) can call it as well. stdlib only.

What is checked, per Markdown file (code — fenced, indented, inline — does not count; a quoted example is
no reference):
  * relative links `[x](path)` and images `![x](path)`: the target exists and lies inside the root. External
    targets (`http:`, `mailto:` …) it does not check — no network.
  * anchors `#frag` and `file.md#frag`: the target page has the heading (GitHub slug, duplicates with -1, -2 …) or an
    `<a id|name="frag">`.
  * frontmatter: if there is one at the start (`---`), it must be closed, every top-level line `key: value`, and an
    unquoted value with `: ` is a finding (YAML reads it as a mapping). With --frontmatter every file must carry
    one, with exactly these required keys.
Not checked (deliberately): reference links `[x][ref]`, HTML `href`, wikilinks.

Origin: code masking, slug and anchors taken over from dokutool (LinuxTools, `bin/dokutool.py`, as of 2026-10-15),
so that wiki and repos give the same answer.
"""
from __future__ import annotations

import os
import re
import sys
import urllib.parse

FENCE_RE = re.compile(r"^(\s*)(`{3,}|~{3,})(.*)$")
INLINE_CODE_RE = re.compile(r"(`+)(.+?)\1")
LISTENPUNKT_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s")
MD_LINK_RE = re.compile(r"\[([^\]]*)\]\(\s*<?([^)\s>]+?)>?(?:\s+\"[^\"]*\")?\s*\)")
HEADING_RE = re.compile(r"^ {0,3}(#{1,6})[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$")
ANKER_TAG_RE = re.compile(r"<a\s[^>]*?\b(?:id|name)\s*=\s*[\"']([^\"']+)[\"']", re.I)
SCHEMA_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
AUSLASSEN = {".git", "node_modules", "__pycache__"}


def zeilen_ohne_code(text: str):
    """(line, is_code) per line: fenced code (``` / ~~~, also indented) and indented code (4 spaces
    after a blank line, outside a list)."""
    in_fence, zeichen, laenge = False, "", 0
    nach_leer, in_liste = True, False
    for zeile in text.split("\n"):
        m = FENCE_RE.match(zeile)
        if in_fence:
            if m and m.group(2)[0] == zeichen and len(m.group(2)) >= laenge and not m.group(3).strip():
                in_fence = False
            yield zeile, True
            continue
        if m:
            in_fence, zeichen, laenge = True, m.group(2)[0], len(m.group(2))
            yield zeile, True
            continue
        if not zeile.strip():
            nach_leer = True
            yield zeile, False
            continue
        breit = zeile.expandtabs(4)
        einzug = len(breit) - len(breit.lstrip())
        if LISTENPUNKT_RE.match(zeile):
            in_liste = True
        elif einzug == 0:
            in_liste = False
        ist_code = einzug >= 4 and nach_leer and not in_liste
        nach_leer = False
        yield zeile, ist_code


def ohne_code(text: str) -> str:
    return "\n".join("" if code else INLINE_CODE_RE.sub(lambda m: " " * len(m.group(0)), z)
                     for z, code in zeilen_ohne_code(text))


def github_slug(titel: str) -> str:
    """Heading → anchor as on GitHub: markup out, lower case, only letters/digits/_/-/spaces, spaces → -."""
    t = re.sub(r"<[^>]+>", "", titel)
    t = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", t)
    t = re.sub(r"[`*]", "", t).strip().lower()
    return re.sub(r"[^\w\- ]", "", t).replace(" ", "-")


def anker_von(text: str) -> set[str]:
    aus: set[str] = set()
    gesehen: dict[str, int] = {}
    for zeile, code in zeilen_ohne_code(text):
        if code:
            continue
        ist_titel = HEADING_RE.match(zeile)
        zeile = INLINE_CODE_RE.sub(lambda m: m.group(2), zeile) if ist_titel else INLINE_CODE_RE.sub("", zeile)
        m = HEADING_RE.match(zeile)
        if m:
            sl = github_slug(m.group(2))
            n = gesehen.get(sl, 0)
            gesehen[sl] = n + 1
            aus.add(sl if n == 0 else f"{sl}-{n}")
        for a in ANKER_TAG_RE.findall(zeile):
            aus.add(a.strip().lower())
    return aus


def frontmatter_befunde(rel: str, text: str, pflicht: list[str] | None) -> list[str]:
    zeilen = text.split("\n")
    if not zeilen or zeilen[0].strip() != "---":
        return [f"{rel}: no frontmatter (required: {', '.join(pflicht)})"] if pflicht else []
    try:
        ende = next(i for i in range(1, len(zeilen)) if zeilen[i].strip() in ("---", "..."))
    except StopIteration:
        return [f"{rel}: frontmatter not closed (missing `---`)"]
    befunde, schluessel = [], set()
    for n, z in enumerate(zeilen[1:ende], 2):
        if not z.strip() or z.lstrip().startswith("#") or z[0] in " \t-":
            continue
        m = re.match(r"^([A-Za-z_][\w-]*):(?:\s+(.*))?$", z)
        if not m:
            befunde.append(f"{rel}:{n}: frontmatter line is not `key: value`")
            continue
        schluessel.add(m[1])
        wert = (m[2] or "").strip()
        if wert and wert[0] not in "\"'[{|>" and ": " in wert:
            befunde.append(f"{rel}:{n}: value of `{m[1]}` contains `: ` without quotes (YAML reads a mapping)")
    for p in pflicht or []:
        if p not in schluessel:
            befunde.append(f"{rel}: frontmatter without required key `{p}`")
    return befunde


def alle_md(wurzel: str) -> list[str]:
    aus = []
    for verz, unter, namen in os.walk(wurzel):
        unter[:] = sorted(u for u in unter if u not in AUSLASSEN and not u.startswith(".venv"))
        aus += [os.path.relpath(os.path.join(verz, n), wurzel) for n in sorted(namen) if n.endswith(".md")]
    return aus


def pruefe(wurzel: str, dateien: list[str] | None = None, frontmatter: list[str] | None = None) -> tuple[list[str], int]:
    """(findings, number of checked Markdown files). `dateien` relative to the root or absolute; only *.md count."""
    wurzel = os.path.realpath(wurzel)
    rels = [os.path.relpath(os.path.realpath(d) if os.path.isabs(d) else os.path.join(wurzel, d), wurzel)
            for d in (alle_md(wurzel) if dateien is None else dateien)]
    rels = sorted({r for r in rels if r.endswith(".md") and os.path.isfile(os.path.join(wurzel, r))})
    befunde: list[str] = []
    ankercache: dict[str, set[str]] = {}

    def lies(pfad: str) -> str | None:
        try:
            with open(pfad, encoding="utf-8") as fh:
                return fh.read()
        except (OSError, UnicodeDecodeError):
            return None

    def anker(pfad: str) -> set[str] | None:
        if pfad not in ankercache:
            t = lies(pfad)
            if t is None:
                return None
            ankercache[pfad] = anker_von(t)
        return ankercache[pfad]

    for rel in rels:
        quelle = os.path.join(wurzel, rel)
        text = lies(quelle)
        if text is None:
            befunde.append(f"{rel}: not readable (UTF-8?)")
            continue
        befunde += frontmatter_befunde(rel, text, frontmatter)
        for n, zeile in enumerate(ohne_code(text).split("\n"), 1):
            for _titel, ziel in MD_LINK_RE.findall(zeile):
                if SCHEMA_RE.match(ziel) or ziel.startswith("//"):
                    continue                         # external: no network
                pfad, _, frag = ziel.partition("#")
                pfad = urllib.parse.unquote(pfad.split("?", 1)[0])
                frag = urllib.parse.unquote(frag).strip().lower()
                if pfad:
                    basis = wurzel if pfad.startswith("/") else os.path.dirname(quelle)
                    abs_ziel = os.path.realpath(os.path.join(basis, pfad.lstrip("/")))
                    if abs_ziel != wurzel and not abs_ziel.startswith(wurzel + os.sep):
                        befunde.append(f"{rel}:{n}: link {ziel} points outside the root")
                        continue
                    if not os.path.exists(abs_ziel):
                        befunde.append(f"{rel}:{n}: dead link {ziel}")
                        continue
                else:
                    abs_ziel = quelle
                if frag and not frag.startswith(":~:") and abs_ziel.endswith(".md") and os.path.isfile(abs_ziel):
                    a = anker(abs_ziel)
                    if a is not None and frag not in a:
                        befunde.append(f"{rel}:{n}: dead anchor {ziel} (heading or <a id> missing in the target)")
    return befunde, len(rels)


def selbsttest() -> int:
    import tempfile
    rot = []
    with tempfile.TemporaryDirectory() as t:
        os.makedirs(os.path.join(t, "docs"))

        def schreib(rel: str, inhalt: str) -> None:
            with open(os.path.join(t, rel), "w", encoding="utf-8") as fh:
                fh.write(inhalt)
        schreib("README.md", "---\ntitle: Start\n---\n# Start\n\n## Größe & Maß\n\n<a id=\"fest\"></a>\n"
                "[doku](docs/a.md) · [abschnitt](docs/a.md#zweiter-teil) · [hier](#größe--maß) · [fest](#fest)\n"
                "[extern](https://example.com/x) · ![bild](docs/bild.png)\n\n```\n[im code](gibt-es-nicht.md)\n```\n"
                "und `[inline](auch-nicht.md)`\n")
        schreib("docs/a.md", "# A\n\n## Zweiter Teil\n\n[zurück](../README.md#start)\n")
        schreib("docs/bild.png", "png")
        befunde, n = pruefe(t)
        if befunde or n != 2:
            rot.append(f"clean tree: {befunde} ({n} files)")
        faelle = [
            ("dead link", "docs/a.md", "# A\n\n## Zweiter Teil\n\n[weg](../fehlt.md)\n", "dead link"),
            ("dead anchor", "docs/a.md", "# A\n\n## Anders\n\n[zurück](../README.md#start)\n", "dead anchor"),
            ("link outside the root", "docs/a.md", "# A\n\n## Zweiter Teil\n\n[raus](../../x.md)\n",
             "outside the root"),
            ("frontmatter with `: ` in the value", "docs/a.md",
             "---\ndescription: Wann: immer\n---\n# A\n\n## Zweiter Teil\n", "without quotes"),
            ("frontmatter not closed", "docs/a.md", "---\ntitle: A\n# A\n\n## Zweiter Teil\n", "not closed"),
        ]
        for name, rel, inhalt, muster in faelle:
            with open(os.path.join(t, rel), encoding="utf-8") as fh:
                alt = fh.read()
            schreib(rel, inhalt)
            befunde, _ = pruefe(t)
            if not any(muster in b for b in befunde):
                rot.append(f"{name}: not recognized ({befunde})")
            schreib(rel, alt)
        befunde, _ = pruefe(t, frontmatter=["title", "type"])
        if not any("required key `type`" in b for b in befunde) or not any("no frontmatter" in b for b in befunde):
            rot.append(f"--frontmatter: requirement not enforced ({befunde})")
        befunde, n = pruefe(t, dateien=["docs/bild.png"])
        if n != 0:
            rot.append("a non-Markdown file was counted as checked")
    for r in rot:
        print(f"  ✗ textpruefung self-test: {r}", file=sys.stderr)
    if rot:
        return 1
    print("  ✓ textpruefung: self-test (clean, dead link, dead anchor, outside the root, frontmatter)")
    return 0


def main(argv: list[str]) -> int:
    if "--selbsttest" in argv:
        return selbsttest()
    wurzel, pflicht, dateien = ".", None, []
    it = iter(argv)
    for a in it:
        if a == "--wurzel":
            wurzel = next(it, ".")
        elif a == "--frontmatter":
            pflicht = [p for p in next(it, "").split(",") if p]
        elif a.startswith("-"):
            print(f"textpruefung: unknown option {a}", file=sys.stderr)
            return 2
        else:
            dateien.append(a)
    befunde, n = pruefe(wurzel, dateien or None, pflicht)
    for b in befunde:
        print(f"  ✗ {b}", file=sys.stderr)
    if n == 0:
        print("textpruefung: no Markdown file checked — NOTHING checked (no green)", file=sys.stderr)
        return 2
    if befunde:
        return 1
    print(f"  ✓ textpruefung: {n} Markdown file(s), links and anchors are fine")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
