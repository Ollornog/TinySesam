"""Shared hygiene checks. One source for all repos.

This file is copied here by `repokit sync` — do not edit by hand.
The rules themselves live next to it in `hygiene_policy.json` (pure data, no code).

**No network, no dependencies.** stdlib only. The file is checked in and therefore
lives in every `git clone`, every GitHub ZIP and every release tarball.

**Every check returns a list of violations, it does not raise.** This is deliberate:
so the same code fits into an `assert not pruefe_...(...)` as well as a collecting
`r.check(name, not pruefe_...(...))`. No repo has to give up its test idiom.
"""
from __future__ import annotations

import ast
import glob
import hashlib
import json
import os
import re
import subprocess
import sys

HIER = os.path.dirname(os.path.abspath(__file__))

# TLD list deliberately NARROW: every further TLD is also a possible attribute name or
# a file extension (`.sh`, `.py`, `.io` are all three real TLDs at the same time).
_HOST_RE = re.compile(
    r"(?<![\w.@/:-])[a-z0-9][a-z0-9-]{1,40}(?:\.[a-z0-9-]{2,40})*"
    r"\.(?:com|net|org|de|at|ch|eu|io|ai|dev|app|info|co|me|tv|xyz)(?![\w-])",
    re.IGNORECASE)

# Translation lookups right before a quoted key: `t("…")`, `h.t(r, "…")`, `i18n.t('…')`, `$t('…')`, `_("…")`,
# `gettext("…")`, `t['…']`, Go templates `{{ t "…" }}`, `data-i18n="…"`. At most one plain argument (request,
# language) may come before the key.
_I18N_DAVOR = re.compile(
    r"(?:(?:^|[^\w$])(?:\$?t|tr|T|_|gettext|translate|(?:\w+\.)+t)\(\s*(?:[\w.]+\s*,\s*)?"
    r"|\b(?:t|tr|i18n|msgs?|messages|strings|texts?)\[\s*"
    r"|\{\{-?\s*(?:t|T|tr|i18n)\s+"
    r"|\bdata-i18n(?:-[\w-]+)?\s*=\s*)['\"`]$")
_I18N_FUNKTIONEN = frozenset({"t", "tr", "T", "_", "gettext", "translate"})
# A translation CATALOG by path: a folder or file stem like `i18n`, `locales`, `lang`, `translations`.
_KATALOG_PFAD = re.compile(r"(?:^|/)(?:i18n|l10n|locales?|langs?|translations?|messages|strings)(?:/|\.[a-z]+$)",
                           re.IGNORECASE)
# Source files with C-like strings and comments: here a dotted name OUTSIDE a string literal and outside a
# comment is code (`btn.dataset.ai`, Rust `self.dev`), never a hostname — a hostname in code always sits in a
# string or comment. NOT in the list: files that mix markup into code (`.php`/`.blade.php`, `.jsx`/`.tsx`,
# `.vue`, `.svelte`) — their HTML text is outside any quote, and a host there must stay red.
_C_ARTIG = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".go", ".rs", ".java", ".kt", ".kts",
            ".swift", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".dart", ".scala")


# ---------------------------------------------------------------------------
# Loading and reading
# ---------------------------------------------------------------------------
def lade_policy(pfad: str | None = None) -> dict:
    with open(pfad or os.path.join(HIER, "hygiene_policy.json"), encoding="utf-8") as fh:
        return json.load(fh)


def getrackte_dateien(root: str) -> list[str]:
    """Only versioned files; everything else is none of the repo's business."""
    out = subprocess.run(["git", "ls-files", "-z"], cwd=root,
                         capture_output=True, check=True)
    return [n for n in out.stdout.decode("utf-8").split("\0") if n]


# ---------------------------------------------------------------------------
# Stage 3 (M-1): Did a check actually SEE anything?
# ---------------------------------------------------------------------------
# A check over an empty set is always error-free. Whether "no findings" means
# "nothing there" or "nothing looked at" appeared in no output until 0.22.0. Every check
# therefore counts its CASES: read files count by themselves (via `_lies`), everything
# else the check counts explicitly with `zaehle_fall`. `pruefe_etwas_gesehen` evaluates
# that at the end of the run.
#
# Measured before it went live (2026-09-24, all eight repos): no repo had a check
# that silently saw zero cases. The measurement itself once ran into exactly this trap, though: the
# check tree was built with `git archive`, which respects `export-ignore`. In a repo with
# `/.github export-ignore` that left out `.github/`, and five workflow checks read ZERO files and were green. The same
# trap had hit `ci-local` once before on 2026-09-21, and it exists everywhere someone builds a
# file list differently than intended.
try:
    from .faelle import GESEHEN, LEER_IST_AUSSAGE, mit_fallzahl, zaehle_fall  # noqa: F401 — same object
except ImportError:  # pragma: no cover — only when loading without a package
    import importlib.util as _iu
    _spec = _iu.spec_from_file_location("_kit_faelle_fuer_hygiene", os.path.join(os.path.dirname(os.path.abspath(__file__)), "faelle.py"))
    _faelle = _iu.module_from_spec(_spec)
    _spec.loader.exec_module(_faelle)
    GESEHEN, LEER_IST_AUSSAGE = _faelle.GESEHEN, _faelle.LEER_IST_AUSSAGE
    mit_fallzahl, zaehle_fall = _faelle.mit_fallzahl, _faelle.zaehle_fall


def _lies(root: str, rel: str) -> str | None:
    """Text content, or None if the file is binary/unreadable.

    Every file read counts as a case seen by the check currently running.
    """
    try:
        with open(os.path.join(root, rel), encoding="utf-8") as fh:
            inhalt = fh.read()
    except (UnicodeDecodeError, IsADirectoryError, FileNotFoundError):
        return None
    zaehle_fall()
    return inhalt


def _texte(root: str, dateien: list[str], policy: dict, mit_selbst: bool = False):
    """(path, content) per readable file. Excludes the pattern carriers themselves."""
    binaer = tuple(policy["binaer_endungen"])
    selbst = set() if mit_selbst else set(policy["selbst_ausnahmen"])
    for rel in dateien:
        if rel in selbst or rel.endswith(binaer):
            continue
        inhalt = _lies(root, rel)
        if inhalt is not None:
            yield rel, inhalt


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------
def pruefe_artefakte(dateien: list[str], policy: dict) -> list[str]:
    """Generated artifacts do not belong in the repo.

    `pip install -e .` rewrites `<paket>.egg-info/` on every run. Versioned, that makes
    the suite non-repeatable — and invisibly so: `PKG-INFO` only changes when
    metadata changes. The tree stays clean by chance until the version rises.
    That is exactly how the error once survived six green runs. No test suite found it,
    only the leftovers check. The `.gitignore` only protects what is not yet checked in.
    """
    teile = tuple(policy["artefakt_teile"])
    verzeichnisse = set(policy["artefakt_verzeichnisse"])
    endungen = tuple(policy["artefakt_endungen"])
    treffer = []
    zaehle_fall(len(dateien))
    for rel in dateien:
        segmente = rel.split("/")
        if (any(t in rel for t in teile)
                or any(s in verzeichnisse for s in segmente[:-1])
                or rel.endswith(endungen)):
            treffer.append(rel)
    return treffer


def pruefe_private_infrastruktur(root: str, dateien: list[str], policy: dict,
                                 projekte: list[str],
                                 eigener_name_sha256: str | list[str] | None = None) -> list[str]:
    """No private infrastructure in the public repo.

    The dividing line is **identity versus infrastructure**, not "my name appears".
    Allowed and partly legally required: author, imprint address, licence, repo URL,
    project name. Forbidden is whatever helps someone find the systems behind it.

    `projekte` are the own project names whose repo URLs stay allowed.

    `eigener_name_sha256` takes a repo's OWN name out of the name list —
    as a checksum, not plain text, so the call site does not carry the name.

    WHY THIS IS NEEDED (2026-09-22): If a project's own name is itself on the
    list of protected names, the check IN ITS OWN REPO reports every place it occurs —
    project name, database name, class names, image name. Measured:
    **1605 findings** in one repo, each one formally correct and still worthless.

    Both views are right, and that is exactly the point: From outside the name is
    a **customer name** and belongs in no foreign repo. From inside it is the **project name**
    and rightly appears everywhere. `erlaubte_identitaet` does not solve this — it only allows it
    in repo URLs, not in `DB_DATABASE=<name>`.

    The exception deliberately applies to the ONE own name only. All other protected
    names stay forbidden here too: a customer project may name itself,
    but not the next customer.
    """
    muster = [re.compile(m, re.IGNORECASE) for m in policy["private_muster"]]
    # The domain anchor since 0.17.0: a subdomain is only a section of OUR
    # map if it lies under ONE OF OUR domains. The old pattern asked "three parts?"
    # and thereby hit every foreign website (135 false positives in a repo with a standards catalogue).
    eigene = frozenset(policy.get("eigene_domains_sha256_16", []))
    unter_eigener = re.compile(
        r"(?<![\w.@-])(?:[a-z0-9-]+\.)+([a-z0-9-]+)\.[a-z]{2,6}(?![\w-])", re.IGNORECASE)
    eigen = eigener_name_sha256 or []
    if isinstance(eigen, str):
        eigen = [eigen]
    namen = frozenset(policy["private_namen_sha256_16"]) - {h.lower() for h in eigen}
    erlaubt = re.compile(
        policy["erlaubte_identitaet"].format(projekte="|".join(re.escape(p) for p in projekte)),
        re.IGNORECASE)
    wort = re.compile(r"[a-z][a-z0-9-]{3,}")

    treffer = []
    # The KIT SOURCE has never been exempt from this check since 0.22.0. The self-exemptions
    # (policy, kit code, hygiene test, mutation templates) are needed by the secret and
    # address checks, because example hosts and patterns MUST appear there in plain text. The kit code
    # does not need them here: the protected names only appear as checksums in the policy. It is
    # however what `repokit sync` distributes. Found through our own error: a customer name in the
    # COMMENT of hygiene.py passed every fence and would have landed in seven repos, six
    # of them public. Measured beforehand across all eight repos: with this change the check
    # reports nothing there except exactly this comment.
    ohne_kit = dict(policy)
    ohne_kit["selbst_ausnahmen"] = [a for a in policy["selbst_ausnahmen"]
                                    if not re.search(r"(^|/)_kit/[^/]+\.py$", a)]
    for rel, inhalt in _texte(root, dateien, ohne_kit):
        for n, zeile in enumerate(zeilen_wie_grep(inhalt), 1):
            sauber = erlaubt.sub("", zeile)
            for pat in muster:
                if pat.search(sauber):
                    treffer.append(f"{rel}:{n}: {zeile.strip()[:60]}")
            # Also check the COMPONENTS of a compound.
            #
            # WHY (2026-09-23, measured on our own error): `wort` takes the hyphen
            # INTO the word (`[a-z][a-z0-9-]{3,}`). A customer name in a compound —
            # `<kunde>-Session`, `<kunde>-deploy`, `<kunde>-stack` — is thus a different
            # word whose hash is not in the list, and slips through.
            #
            # Proven by my own error: in one evening I wrote a customer name six times
            # in the form `<Kunde>-Session` into `hygiene_policy.json`
            # — a file that `repokit sync` copies into SIX public repos. The fence
            # stayed silent every time. The bare name alone triggered it, the compound never.
            #
            # *A fence that only knows the normal case does not catch the case where the name
            # appears in passing — and in passing is what it usually is.*
            kandidaten = set()
            for w in wort.findall(sauber.lower()):
                kandidaten.add(w)
                kandidaten.update(t for t in w.split("-") if len(t) >= 4)
            for w in sorted(kandidaten):
                if hashlib.sha256(w.encode()).hexdigest()[:16] in namen:
                    treffer.append(f"{rel}:{n}: forbidden name")
            for m in unter_eigener.finditer(sauber):
                eltern = m.group(1).lower()
                # `www.<eigene>` is the alias of the website, not a service.
                if _ist_eigene_identitaet(m.group(0), policy):
                    continue
                if hashlib.sha256(eltern.encode()).hexdigest()[:16] in eigene:
                    treffer.append(f"{rel}:{n}: service subdomain under own domain")
    # Since kit 0.90.0, public repos only: the names of private projects, hosts and runners (kept as checksums in
    # `manifest.py`) stand in none of the repo's OWN files either, not only in the kit files (cause: tests, workflows,
    # CHANGELOG and backlog of public repos named them, repokit #e4e8bc). A repo counts as public when no workflow
    # runs on `self-hosted`; lock files are skipped and the one ambiguous noun needs a capital (see `manifest.neutral_befunde`).
    mf = _manifest_modul()
    if mf.oeffentlich(root):
        treffer.extend(f"{b.split(': ', 1)[0]}: forbidden project name"
                       for b in mf.neutral_befunde(root, list(dateien), eigen=True))
    return treffer


def _manifest_modul():
    """`manifest.py` next to this file, however this file was loaded (package or by path)."""
    try:
        from . import manifest as mf
        return mf
    except ImportError:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "_kit_manifest_fuer_hygiene", os.path.join(os.path.dirname(os.path.abspath(__file__)), "manifest.py"))
        mf = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mf)
        return mf


def _geheimnis_regeln(policy: dict):
    """(formats, assignment pattern, placeholders) — compiled once.

    Upper/lower case handling is DIFFERENT per list and that is deliberate:

    * **Formats** case-SENSITIVE. `ghp_`, `AKIA`, `-----BEGIN … PRIVATE KEY` look exactly like that
      and not otherwise. With `IGNORECASE`, `AKIA[0-9A-Z]{16}` would trigger in the middle of a
      base64 block — a false positive nobody can trace.
    * **Assignment** case-INSENSITIVE. The name is sometimes `PAPERLESS_TOKEN`, sometimes
      `client_secret`, sometimes `Api-Key`.
    * **Placeholders** case-SENSITIVE. The first rule is "ONLY capital letters" — with
      `IGNORECASE` it would match every lowercase value and silently switch off
      the watchdog.
    """
    formate = [re.compile(m) for m in policy["geheimnis_formate"]]
    zuweisung = re.compile(policy["geheimnis_zuweisung"], re.IGNORECASE)
    platzhalter = [re.compile(m) for m in policy["geheimnis_platzhalter"]]
    return formate, zuweisung, platzhalter


def _geheimnis_kontexte(policy: dict) -> list:
    """(kind, pattern) per context pattern — case-INsensitive like the assignment.

    WHY (2026-09-27, kit 0.23.0): Measured against the backup copies of the 47 findings,
    25 files with a secret stayed undetected, because no `name=` precedes the value or
    the value is shorter than 16 characters: basic auth in code (`Buffer.from('user:pass')`),
    credentials in a URL, msmtp/Postfix relay lines, short passwords. Each pattern
    has a named group `wert`, and the same placeholder and call rules apply to it as to
    the assignment — a new pattern must not bring along a false positive
    that the assignment has long since eliminated.
    """
    return [(k["art"], re.compile(k["muster"], re.IGNORECASE))
            for k in policy.get("geheimnis_kontexte", [])]


def ist_prosa(zeile: str, m, policy: dict) -> bool:
    """Is the value a single capitalised word of prose (`geheimnis_prosa`)?

    Strict (kit 0.100.1): one capital + 15-40 lowercase letters, at most ONE closing punctuation mark, and NOT
    quoted - a quoted word is a value. Everything else (digit, mixed case, `..`, hyphen compound) stays a finding.
    """
    rx = policy.get("geheimnis_prosa")
    a = m.start("wert")
    return bool(rx and re.match(rx, m.group("wert")) and zeile[a - 1:a] not in ("'", '"'))


def ist_platzhalter(wert: str, platzhalter: list) -> bool:
    """Is the assigned value a placeholder and therefore not a secret?

    Proven occasion (2026-09-22): `REPLACE_ME_TOKEN` and `REPLACE_ME_NETBIRD_SETUP_KEY`
    from a backup were reported as secrets by a length-based pattern,
    and the false positive travelled twice up to the PO. A watchdog nobody believes
    gets switched off — false positives cost just as much as missed gaps.
    """
    return any(p.match(wert) for p in platzhalter)


def _wert_ist_aufruf(zeile: str, treffer) -> bool:
    """Is there a CALL on the right instead of a literal? — then the value is generated at runtime.

    WHY (2026-09-22, measured on a PHP repo):

        $token = DefectReporterContact::generateStatusToken();

    There is no secret here, but a **class name** before a static call —
    long enough to trigger the assignment pattern. Same family as the enum case.

    ⚠️ Deliberately solved via the CONTEXT, not via a placeholder rule. The first
    attempt was `^[A-Za-z_][A-Za-z0-9_]*$` as a placeholder — and promptly let a JWT, password
    and a character mix through, because a rule that only sees the VALUE cannot tell an identifier
    from a secret without special characters. The negative tests caught
    that; without them a hole would have been torn into the secret fence.

    What FOLLOWS the value is decisive: `::`, `->` or `(` are code, never part of a
    stored secret.
    """
    rest = zeile[treffer.end("wert"):treffer.end("wert") + 4]
    return rest.startswith(("::", "->", "(", "()"))


def _wert_ist_ausdruck(zeile: str, treffer) -> bool:
    """Is the value code instead of a stored literal? — call, concatenation, truncation.

    Three contexts, all measured on 2026-09-27 on the synced docs, when the assignment pattern
    learned `authToken`/`clientSecret` (camel case):

    * **Call** — see `_wert_ist_aufruf`.
    * **Concatenation** — `"X_AUTHTOKEN="+cfg.Token`: the quote directly before the value
      CLOSES a string, the value sits outside. Recognised by parity: before a
      literal there is an odd number of this character (the opening one), before code an even one.
    * **Truncation** — `API_KEY = abcd1234…`: a shortened display is not the value.
    * **Identifier in code** — `ClientSecret: secretHash,` (Go struct, keyword argument): a
      value WITHOUT quotes followed by `,` or `)` is a variable. In `.env`,
      YAML and msmtp a value ends at line end or before a comment.

    ⚠️ As with the call, solved via the CONTEXT, not via the value.
    """
    if _wert_ist_aufruf(zeile, treffer):
        return True
    start, ende = treffer.start("wert"), treffer.end("wert")
    vor = zeile[start - 1:start] if start else ""
    if vor in ("'", '"') and zeile[:start].count(vor) % 2 == 0:
        return True
    if vor not in ("'", '"') and zeile[ende:ende + 1] in (",", ")"):
        return True
    return zeile[ende:ende + 1] == "…" or treffer.group("wert").endswith("...")


def dependabot_bloecke(text: str) -> list[dict]:
    """Per `- package-ecosystem:` block of a dependabot.yml: ecosystem, directories, cooldown, groups.

    For the language variants of the kit (Rust 0.49.0, Node 0.49.0). stdlib-only, no YAML parser: what is read is
    `package-ecosystem`, `directory`, `directories` (inline list `["/a", "/b"]` and block list), `default-days` and whether
    the block has `groups:`. Result per block: {"oeko", "verzeichnisse" (list, without trailing slash, root
    "/"), "tage" (text or absent), "gruppen" (bool)}.
    """
    def norm(d: str) -> str:
        d = d.strip().strip("\"'")
        return d.rstrip("/") or "/"

    bloecke: list[dict] = []
    aktuell: dict | None = None
    in_liste = False
    for zeile in zeilen_wie_grep(text):
        z = zeile.split("#", 1)[0].rstrip()
        if m := re.match(r"\s*-\s*package-ecosystem:\s*[\"']?([\w-]+)", z):
            aktuell = {"oeko": m.group(1), "verzeichnisse": [], "gruppen": False}
            bloecke.append(aktuell)
            in_liste = False
            continue
        if aktuell is None:
            continue
        if in_liste:
            if m := re.match(r"\s+-\s*(\S+)\s*$", z):
                aktuell["verzeichnisse"].append(norm(m.group(1)))
                continue
            in_liste = False
        if m := re.match(r"\s+directory:\s*(\S+)", z):
            aktuell["verzeichnisse"].append(norm(m.group(1)))
        elif m := re.match(r"\s+directories:\s*\[(.*)\]\s*$", z):
            aktuell["verzeichnisse"].extend(norm(d) for d in m.group(1).split(",") if d.strip())
        elif re.match(r"\s+directories:\s*$", z):
            in_liste = True
        elif m := re.match(r"\s+default-days:\s*(\d+)", z):
            aktuell["tage"] = m.group(1)
        elif re.match(r"\s+groups:\s*$", z):
            aktuell["gruppen"] = True
    return bloecke


def zeilen_wie_grep(inhalt: str) -> list[str]:
    """Split lines the way editor, `grep` and humans count them: only at ``\n``.

    WHY NOT ``splitlines()`` (register 2026-09-23, fixed 2026-09-24):
    ``str.splitlines()`` also splits at U+2028 (LINE SEPARATOR), U+2029, U+0085, ``\v``,
    ``\f`` and U+001C-1E. If one of them sits anywhere BEFORE a finding, the watchdog reports
    a line number that does not exist in the editor — measured on
    ``tests/test_audit_runde2.py``: reported ``:1610``, meant 1606. The finding was
    right, only the place shifted, and one searches in the wrong spot. A watchdog that
    names the location wrongly costs exactly the trust it is supposed to build.

    ``rstrip("\r")`` keeps CRLF files clean: without it every line would carry a ``\r`` at the
    end and a pattern with ``$`` would no longer match.
    """
    return [z.rstrip("\r") for z in inhalt.split("\n")]


def geheimnis_zeilen(inhalt: str, policy: dict) -> list[tuple[int, str]]:
    """(line number, kind) per suspicious line. **Never the value.**

    The return value deliberately names only the kind of finding. Whoever passes the finding on
    — report, mail, log — thereby passes on no secret. That is exactly where it already failed on
    2026-09-21: an insufficiently masked finding landed in the
    session log and the value counted as burnt from then on.
    """
    formate, zuweisung, platzhalter = _geheimnis_regeln(policy)
    kontexte = _geheimnis_kontexte(policy)
    treffer = []
    for n, zeile in enumerate(zeilen_wie_grep(inhalt), 1):
        for pat in formate:
            if pat.search(zeile):
                treffer.append((n, "Format"))
                break
        else:
            # ALL assignments of the line, not just the first (kit 0.23.0): in
            # `TOKEN = process.env.X_TOKEN || '<wert>'` the first is a reference, and until
            # 2026-09-27 the check ended there.
            if any(not ist_platzhalter(m.group("wert"), platzhalter) and not ist_prosa(zeile, m, policy)
                   and not _wert_ist_ausdruck(zeile, m) for m in zuweisung.finditer(zeile)):
                treffer.append((n, "Zuweisung"))
                continue
            for art, pat in kontexte:
                if any(not ist_platzhalter(k.group("wert"), platzhalter) and not ist_prosa(zeile, k, policy)
                       and not _wert_ist_ausdruck(zeile, k) for k in pat.finditer(zeile)):
                    treffer.append((n, art))
                    break
    return treffer


def pruefe_geheimnisse(root: str, dateien: list[str], policy: dict) -> list[str]:
    """No tokens, keys or passwords in plain text.

    Combines two approaches: credential **formats** (`ghp_`, `gho_`, `github_pat_`, PEM,
    `AKIA`, `sk-…`, `PVEAPIToken=`) catch an accidentally checked-in key
    even without an assignment; the **assignment pattern** catches `token = "…"` — since 2026-09-22
    also without quotes (`PAPERLESS_TOKEN: 23f9…`), because exactly this form predominated in the
    47 documented findings and fell through EVERY one of the five watchdogs.

    Every readable file is scanned, not just known extensions — a `.pem` would otherwise fall
    through file selection already.

    The finding names file, line and kind. **Never the value.**
    """
    treffer = []
    for rel, inhalt in _texte(root, dateien, policy):
        for n, art in geheimnis_zeilen(inhalt, policy):
            treffer.append(f"{rel}:{n}: {art}")
    return treffer


# ---------------------------------------------------------------------------
# Adapters: the same policy for the non-Python repos
# ---------------------------------------------------------------------------
def _ere(muster: str, ignoriere_gross_klein: bool = False) -> str:
    """Python regex -> POSIX ERE, as `grep -E` understands it.

    WHY THE ADAPTER EXISTS (2026-09-22): There were five independent versions of the same
    check, and their gaps were complementary — `ci-infra` knew `gho_` and
    `github_pat_`, but no PEM pattern; of all repos the one with the runner build instructions
    would not have seen a checked-in SSH key. `ansible-deploy` knew
    `PVEAPIToken`, but no GitHub token. Since then `hygiene_policy.json` is the one
    source, and the shell repos get their pattern file generated from it.

    Three translations, nothing more is needed:

    * `(?:` and `(?P<name>` -> `(` — ERE knows no non-capturing and no named
      groups. The groups themselves stay, they do not change the matching behaviour.
    * `\t` -> a real tab character. In an ERE bracket class `\t` means
      **backslash or t**, not tab — `[ \t]*` would therefore have matched every `t`
      without complaint.
    * Letters -> `[aA]`, if the pattern runs in Python with `IGNORECASE`. `grep -i`
      would be the convenient way, but would soften ALL patterns of a file; `AKIA`
      must not be.

    Character classes stay untouched (they are already written out completely),
    escape sequences likewise.
    """
    aus = []
    i, in_klasse = 0, False
    while i < len(muster):
        c = muster[i]
        if c == "\\" and i + 1 < len(muster):
            aus.append("\t" if muster[i + 1] == "t" else muster[i:i + 2])
            i += 2
            continue
        if in_klasse:
            if c == "]":
                in_klasse = False
            aus.append(c)
            i += 1
            continue
        if c == "[":
            in_klasse = True
            aus.append(c)
            i += 1
            continue
        if muster.startswith("(?:", i):
            aus.append("(")
            i += 3
            continue
        if muster.startswith("(?P<", i):
            aus.append("(")
            i = muster.index(">", i) + 1
            continue
        if ignoriere_gross_klein and c.isalpha() and c.isascii():
            aus.append(f"[{c.lower()}{c.upper()}]")
            i += 1
            continue
        aus.append(c)
        i += 1
    return "".join(aus)


def grep_muster(policy: dict) -> list[str]:
    """The search patterns for `grep -nIE -f` — formats and assignment, from the same policy."""
    return [_ere(m) for m in policy["geheimnis_formate"]] + \
           [_ere(policy["geheimnis_zuweisung"], ignoriere_gross_klein=True)] + \
           [_ere(k["muster"], ignoriere_gross_klein=True)
            for k in policy.get("geheimnis_kontexte", [])]


def grep_ausnahmen(policy: dict) -> list[str]:
    """The counter-list for `grep -vE -f`: assignments whose value is a placeholder.

    ⚠️ **The exception must carry the NAME along, not just the value** — otherwise it switches
    off the watchdog. The first draft on 2026-09-22 took only the value pattern and let it loose on
    the whole line: `[A-Z][A-Z0-9_]*` then matches `PAPERLESS_TOKEN` itself, and
    of all lines the one with the real token would have been discarded as a "placeholder".
    That is why the complete assignment head from the policy stands in front here and the value pattern
    directly behind it.

    The difference from the Python version remains and must be named honestly: `grep`
    decides per LINE, Python per VALUE. A line with a real secret *and*
    a placeholder falls through in the shell version. The Python repos have the
    exact version.
    """
    koepfe = [policy["geheimnis_zuweisung"]] + \
             [k["muster"] for k in policy.get("geheimnis_kontexte", [])]
    aus = []
    for muster in koepfe:
        kopf, rest = muster.split("(?P<wert>")
        # A line anchor `^` does NOT apply in the shell chain: the exception runs over the
        # output of `grep -n`, and there `pfad:12:` precedes the content. So the
        # anchor may also sit after a colon (`[^` in a class stays as it is).
        kopf = re.sub(r"(?<!\[)\^", "(?:^|:)", kopf)
        # The tail is the counterpart of the value class of THIS pattern: the placeholder must
        # end where the pattern lets the value end — otherwise the exception takes along a
        # longer real secret that merely BEGINS with a placeholder.
        klasse = rest[1:rest.index("]")] if rest.startswith("[") else ""
        if klasse.startswith("^"):
            schwanz = "([" + klasse[1:] + "]|$)"
        else:
            schwanz = "([^" + (klasse or "A-Za-z0-9/+_.=~-") + "]|$)"
        for m in policy["geheimnis_platzhalter"]:
            kern = m[1:] if m.startswith("^") else m
            kern = kern[:-1] if kern.endswith("$") else kern
            aus.append(_ere(kopf, ignoriere_gross_klein=True) + _ere(kern) + _ere(schwanz))
        prosa = policy.get("geheimnis_prosa")
        if prosa:
            # Prose is never quoted: the head loses its optional opening quote, so `secret: "Word"` stays a finding.
            kopf_ohne = re.sub(r"\[['\"]{2}\]\?$", "", kopf)
            kern = prosa[1:] if prosa.startswith("^") else prosa
            kern = kern[:-1] if kern.endswith("$") else kern
            if not re.search(r"\[['\"]{2}\]$", kopf_ohne):  # a head that DEMANDS a quote never carries prose
                aus.append(_ere(kopf_ohne, ignoriere_gross_klein=True) + _ere(kern) + _ere(schwanz))
    return aus


def _ist_generiert(rel: str, policy: dict) -> bool:
    """Does a TOOL write this file? — then foreign addresses in it are unavoidable.

    Lock files and IDE helpers carry third-party addresses (packagist.org, tools.ietf.org …).
    Whoever makes them "neutral" breaks the file. Measured 2026-09-23: ~1400 address findings in
    a PHP repo, almost all from `composer.lock` and `_ide_helper.php`.

    ⚠️ Applies ONLY to addresses. `pruefe_geheimnisse` expressly does NOT exempt these files:
    a token in a lock file is still a token — and nobody looks there.
    """
    return any(re.search(m, rel) for m in policy.get("generierte_dateien", []))


def _ist_belegstelle(rel: str, belegstellen: list[str] | None) -> bool:
    """Directory that contains ONLY references — standards, laws, bibliographies.

    Like `_ist_generiert`, different reason: the content comes from third parties, and whoever
    anonymises a statutory citation destroys the evidence.

    ⚠️ Applies ONLY to addresses, not to `pruefe_geheimnisse`. And a pattern is as narrow as
    possible — `pruefe_belegstellen_eng` checks that, because a pattern that is too wide hides the next
    real finding with the same motion with which it removes the false positives.
    """
    return any(re.search(m, rel) for m in (belegstellen or []))


def _ist_eigene_identitaet(host: str, policy: dict) -> bool:
    r"""The BARE own domain (and its `www`) is identity, not a map.

    WHY (2026-09-23, reported from a customer repo): `eigene_domains_sha256_16` was read until
    then only by `pruefe_private_infrastruktur`. The address checks did not know the list and
    reported the own product domain as a foreign host — 8 of 96 remaining findings in a
    customer repo.

    The two checks need the list in OPPOSITE directions, and that is exactly what makes
    it valuable:

    | | own domain | foreign domain |
    |---|---|---|
    | `pruefe_private_infrastruktur` | subdomain below = RED | no matter how many dots = green |
    | `pruefe_adressen` | bare form = GREEN (identity) | depends on context |

    ⚠️ **Why NOT `erlaubte_hosts`:** That list is a subdomain wildcard
    (`(?:^|\.)…$`) — an entry there would have silently also allowed `test.<eigene-domain>`, i.e.
    exactly the finding the domain anchor was built for. The wrong door, with the same
    result as the old `erlaubte_hosts` cover-up trap.

    **`www` counts too, and that is a U-TURN from 0.17.0**, where `www.<eigene>` was deliberately
    red. The reasoning then: "since the domain anchor, `www` is a subdomain just like
    any other". That was formally right and factually wrong. The house rule does not separate by
    form, but by substance: allowed is what belongs to **identity** (author,
    imprint mail, repo URL, project name), forbidden is what reveals a **service**. `www` is
    no service, but the canonical alias of the website itself — usually a redirect to the
    bare domain, and that is in the imprint. `paperless.<eigene>` reveals where a Paperless
    runs; `www` reveals nothing the imprint does not already say.

    (Not to be confused with the `www` workaround from 0.16.0: that stood for FOREIGN domains and
    existed only because the pattern counted name parts. It was dropped with 0.17.0 and does not
    come back. Here it is about OWN domains and about substance, not about the dot count.)
    """
    eigene = frozenset(policy.get("eigene_domains_sha256_16", []))
    if not eigene:
        return False
    labels = host.lower().rstrip(".").split(".")
    if len(labels) < 2:
        return False
    if hashlib.sha256(labels[-2].encode()).hexdigest()[:16] not in eigene:
        return False
    # Bare (`domain.tld`) or exactly `www.domain.tld` — every other subdomain is a service.
    return labels[:-2] in ([], ["www"])


# Loading elements: what the browser fetches ON ITS OWN because it is in the markup.
# An `href` counts ONLY on `<link>` — never on `<a>`. See the docstring below for why this
# is the whole trick.
_FREMD_MUSTER: list[tuple[str, re.Pattern[str]]] = [
    ("src=", re.compile(r"""\bsrc(?:set)?\s*=\s*["']\s*(https?:)?//([a-z0-9.-]+)""", re.I)),
    ("<link href=", re.compile(
        r"""<link\b(?:[^>]*?\s)?href\s*=\s*["']\s*(https?:)?//([a-z0-9.-]+)""", re.I | re.S)),
    ("css url()", re.compile(r"""url\(\s*["']?\s*(https?:)?//([a-z0-9.-]+)""", re.I)),
    ("@import", re.compile(r"""@import\s+(?:url\()?\s*["']\s*(https?:)?//([a-z0-9.-]+)""", re.I)),
    # Not a PHP method or static call (`$account->fetch(…)`, `Account::fetch(…)`, since 0.65.0): that runs on the server,
    # no browser sends it (TinySesam #328, a PHP repo). A script in a .php page still calls a bare `fetch(` and counts.
    ("fetch()/import()", re.compile(
        r"""(?<!->)(?<!::)(?:\bfetch|\bimport)\s*\(\s*["'`]\s*(https?:)?//([a-z0-9.-]+)""", re.I)),
    ("<iframe src=", re.compile(r"""<iframe\b[^>]*?\bsrc\s*=\s*["']\s*(https?:)?//([a-z0-9.-]+)""",
                               re.I | re.S)),
]

# XML namespaces are not resource fetches — the browser never loads them.
_NAMENSRAUM = re.compile(r"w3\.org/(?:2000/svg|1999/xhtml|1999/xlink|XML/1998/namespace)", re.I)


def pruefe_keine_fremdressourcen(root: str, dateien: list[str], policy: dict,
                                 ausgenommen: dict[str, str] | None = None) -> list[str]:
    """Does a visitor's browser fetch something from third parties because it is in OUR markup?

    WHY (PO rule 2026-09-23, `context/fremdressourcen.md`): A third-party request transmits
    a visitor's IP to a third party he does not know and was not asked — merely
    by loading the page, without a click. LG München I has awarded damages for it
    (20.01.2022, 3 O 17493/20, dynamically reloaded fonts), and the reasoning was: a
    legitimate interest is excluded, **because local embedding is possible**.

    In addition two reasons that need no law: the third party can fail, move or
    silently swap the file — and what is embedded from outside is in no lock file, so
    no Dependabot, no integrity check, no CHANGELOG sees it.

    ⚠️ **THE WHOLE TRICK IS THE DIVIDING LINE, and it decides whether the check survives.**

        A link is a door. A `src` is a messenger we send out unasked.

    Only whoever triggers the fetch **on their own** is flagged: `src`/`srcset`, `<link href>`,
    `url()`, `@import`, `fetch()`/`import()`, `<iframe src>`. **Never an `<a href>`** — imprint,
    source references, standard citations and badges are allowed and partly legally required. A
    check that nags about imprint links is switched off after the third false positive, and then
    it protects nothing at all. That is why `_FREMD_MUSTER` checks `href` expressly only inside
    `<link …>`.

    **Markdown is exempt**, and with reason, not for convenience: a `README.md`
    is not served by us but rendered by the platform, which fetches images through
    its own proxy anyway — and the rule expressly names badges in the README as allowed.

    `ausgenommen` is a dict `{"<pfad>:<host>": "reason (expiry date)"}`. A reason is mandatory.
    ⚠️ There are things one CANNOT serve oneself (payment widget, captcha, map service
    with key) — that is what the dict is for. It is NOT for tolerating a hotlink that
    could be downloaded: *an approval for a spot one could remove
    is not an exception but an endorsement, and it covers every further hotlink as well.*
    Such approvals fall **with** the cause, not after it — in the same commit.

    **What this check does NOT see** (named limit, so nobody takes it for complete):
    addresses that JavaScript assembles at runtime. The source does not see what the browser
    finally requests. That needs the second angle — the running page with a
    CDP network log, every actually requested origin against a list. That belongs in
    the browser tests, not here. Both angles are needed, neither replaces the other.
    """
    ausgenommen = ausgenommen or {}
    treffer = []
    for schluessel, grund in sorted(ausgenommen.items()):
        if not str(grund).strip():
            treffer.append(f"Exception {schluessel!r} without a justification — a reason is mandatory")

    eigene = frozenset(policy.get("eigene_domains_sha256_16", []))
    endungen = (".html", ".htm", ".css", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".vue",
                ".php", ".j2", ".jinja", ".jinja2", ".twig", ".erb", ".hbs", ".svg")
    benutzt = set()
    for rel, inhalt in _texte(root, dateien, policy):
        if not rel.endswith(endungen) or _ist_generiert(rel, policy):
            continue
        for art, pat in _FREMD_MUSTER:
            for m in pat.finditer(inhalt):
                host = m.group(2).lower()
                umfeld = inhalt[max(0, m.start() - 60):m.end() + 60]
                if _NAMENSRAUM.search(umfeld):
                    continue
                # Own origin is not a third party.
                if _ist_eigene_identitaet(host, policy) or host in ("localhost", "127.0.0.1"):
                    continue
                labels = host.split(".")
                if len(labels) >= 2 and hashlib.sha256(
                        labels[-2].encode()).hexdigest()[:16] in eigene:
                    continue
                schluessel = f"{rel}:{host}"
                if schluessel in ausgenommen:
                    benutzt.add(schluessel)
                    continue
                zeile = inhalt[:m.start()].count("\n") + 1
                treffer.append(
                    f"{rel}:{zeile}: {art} loads from {host} — the visitor's browser "
                    f"fetches it on its own and thereby transmits its IP to a third party. "
                    f"Serve it yourself (check the licence, keep proof alongside) or do not use it")

    for schluessel in sorted(set(ausgenommen) - benutzt):
        treffer.append(f"Exception {schluessel!r} matches nothing any more — the spot is gone. "
                       f"Remove the entry, otherwise it covers the next case")
    return sorted(set(treffer))


_DOKUMENT = re.compile(r"<head\b", re.I)
_LINK = re.compile(r"<link\b[^>]*>", re.I | re.S)
_REL = re.compile(r"""\brel\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I)
_HREF = re.compile(r"""\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I)


def _favicon_links(html: str) -> list[str]:
    """The `href` of all `<link>` with the rel word `icon` (so `icon` and `shortcut icon`, NOT `apple-touch-icon`
    alone — no browser takes that for the tab)."""
    aus = []
    for tag in _LINK.findall(html):
        rel = _REL.search(tag)
        if not rel:
            continue
        woerter = (rel.group(1) or rel.group(2) or rel.group(3) or "").lower().split()
        if "icon" in woerter:
            href = _HREF.search(tag)
            aus.append((href.group(1) or href.group(2) or href.group(3) or "") if href else "")
    return aus


def favicon_befunde_html(html: str, eigener_host: str = "") -> list[str]:
    """For browser and page tests: does a DELIVERED page have a favicon, and does it come from its own origin?

    The file check `pruefe_favicon` only sees pages that lie in the repo as a file. Pages from code (FastAPI,
    Python f-strings, server templates built from blocks) are only seen by a test that holds the finished page —
    that is what this function is for. Empty = fine.

    `eigener_host`: host the page runs under. A favicon with foreign origin (`https://anderer/…`, `//…`) is
    a fetch from third parties (rule fremdressourcen) and is reported; `data:` and paths always pass.
    """
    if not _DOKUMENT.search(html):
        return []
    links = _favicon_links(html)
    if not links:
        return ["no <link rel=\"icon\"> — the tab shows an empty or foreign symbol (PO 2026-10-08: favicon everywhere)"]
    treffer = []
    for href in links:
        h = href.strip()
        m = re.match(r"(?:https?:)?//([^/:?#]+)", h, re.I)
        if m and m.group(1).lower() != (eigener_host or "").lower():
            treffer.append(f"Favicon from {m.group(1)} — a fetch from third parties; serve it yourself or as a data: URI")
        if not h:
            treffer.append("<link rel=\"icon\"> without href")
    return treffer


def pruefe_favicon(root: str, dateien: list[str], policy: dict,
                   ausgenommen: dict[str, str] | None = None) -> list[str]:
    """Does every web page in the repo have a favicon?

    WHY (PO 2026-10-08, “don't forget the favicon everywhere. please also build it in as a test generally everywhere in repos and co
    for websites”): Without `<link rel="icon">` the browser asks for `/favicon.ico` on its own. Depending on the server
    this yields a 404 in the log, a protected path that redirects to a login, or a tab without a symbol
    by which nobody recognises the page. A favicon is cheap, and it gets forgotten exactly where nobody
    looks: on side and demo pages.

    Every COMPLETE page (carrying a `<head>`) in HTML and the usual templates is checked. Partial templates without
    `<head>` (`{% extends %}`, partials) inherit the favicon and stay out. Only the rel word
    `icon` is counted — `apple-touch-icon` alone is not enough, no browser takes that for the tab.

    **What this check does NOT see** (named limit): pages that code assembles (FastAPI responses,
    f-strings). For those there is `favicon_befunde_html` — apply it in a browser or page test to the finished page.
    Both angles are needed, neither replaces the other.

    `ausgenommen` is a dict `{"<pfad>": "reason"}`; a reason is mandatory, an exception without a finding is reported.
    """
    ausgenommen = ausgenommen or {}
    treffer = []
    for schluessel, grund in sorted(ausgenommen.items()):
        if not str(grund).strip():
            treffer.append(f"Exception {schluessel!r} without a justification — a reason is mandatory")
    endungen = (".html", ".htm", ".j2", ".jinja", ".jinja2", ".twig", ".php", ".hbs", ".erb", ".vue")
    benutzt = set()
    for rel, inhalt in _texte(root, dateien, policy):
        if not rel.endswith(endungen) or _ist_generiert(rel, policy) or not _DOKUMENT.search(inhalt):
            continue
        if _favicon_links(inhalt):
            continue
        if rel in ausgenommen:
            benutzt.add(rel)
            continue
        zeile = inhalt[:_DOKUMENT.search(inhalt).start()].count("\n") + 1
        treffer.append(f"{rel}:{zeile}: page without <link rel=\"icon\"> — add a favicon "
                       f"(own file or data: URI, never from third parties)")
    for schluessel in sorted(set(ausgenommen) - benutzt):
        treffer.append(f"Exception {schluessel!r} matches nothing any more — remove the entry")
    return sorted(set(treffer))


def pruefe_adressen(root: str, dateien: list[str], policy: dict,
                    zusaetzliche_hosts: list[str] | None = None,
                    belegstellen: list[str] | None = None) -> list[str]:
    """Only neutral example addresses (RFC 2606) in docs and code."""
    hosts = list(policy["erlaubte_hosts"]) + list(zusaetzliche_hosts or [])
    erlaubt = re.compile(r"(?:^|\.)(?:" + "|".join(hosts) + r")$", re.IGNORECASE)
    url = re.compile(r"https?://([a-z0-9.-]+)", re.IGNORECASE)
    treffer = []
    for rel, inhalt in _texte(root, dateien, policy):
        if _ist_generiert(rel, policy) or _ist_belegstelle(rel, belegstellen):
            continue
        for host in url.findall(inhalt):
            # Regex literals in the frontend contain "https?://" without a real host.
            if "." not in host or not re.search(r"[a-z]", host, re.IGNORECASE):
                continue
            if _ist_eigene_identitaet(host, policy):
                continue
            if not erlaubt.search(host):
                treffer.append(f"{rel}: {host}")
    return treffer


def ohne_yaml_kommentar(zeile: str) -> str:
    """Cuts off the YAML comment and returns only the code part.

    A `#` starts a comment only if line start or whitespace precedes it
    and it is not inside quotes (`run: echo "a # b"` is not a comment).
    """
    quote = ""
    for i, c in enumerate(zeile):
        if quote:
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == "#" and (i == 0 or zeile[i - 1] in " \t"):
            return zeile[:i]
    return zeile


def pruefe_kein_self_hosted_runner(root: str, dateien: list[str]) -> list[str]:
    """Public repos run on `ubuntu-latest`.

    A self-hosted runner executes foreign code on own hardware for a fork PR,
    and the runners are not ephemeral. GitHub expressly advises against it.

    What is checked is the **code** of each line, not the comment behind it: otherwise
    `runs-on: ubuntu-latest  # never self-hosted (fork PRs)` triggered — a line that *follows*
    and *justifies* the rule (false positive, found 2026-09-19). The comment is
    the **only** exception; the label stays forbidden everywhere else, also in list form
    (`runs-on: [self-hosted, linux]`), as a multi-line list and in a matrix from which
    `runs-on` draws. A value must never be allowed just because it stands elsewhere.
    """
    treffer = []
    for rel in dateien:
        if not rel.startswith(".github/workflows/"):
            continue
        inhalt = _lies(root, rel) or ""
        for n, zeile in enumerate(zeilen_wie_grep(inhalt), 1):
            if "self-hosted" in ohne_yaml_kommentar(zeile):
                treffer.append(f"{rel}:{n}")
    return treffer


_WORKER_DATEIEN = (".sh", ".yml", ".yaml", ".toml", ".cfg", ".ini")
_WORKER_MUSTER = [
    # also " or ' before the option — pytest options appear in `addopts = "…"` (pyproject.toml)
    (re.compile(r"(?:^|[\s\"'])(?:-n|--numprocesses)[= ]*(?:auto|logical)\b"), "pytest-xdist with auto/logical"),
    (re.compile(r"--processes[= ]*auto\b"), "paratest with auto"),
    (re.compile(r"\bnproc\b|_NPROCESSORS_ONLN|\bcpu_count\s*\("), "core count detected by itself (nproc/getconf/cpu_count)"),
    (re.compile(r"\bxargs\b.*\s-P\s*0\b"), "xargs -P0 (as many as possible)"),
]


_WORKER_PY_AUFRUFE = {"cpu_count", "process_cpu_count", "sched_getaffinity"}


def _worker_in_python(root: str, rel: str) -> list[str]:
    """Python test runners (run_all.py etc.) via AST: calls of cpu_count/sched_getaffinity and an
    `nproc` as a program. AST instead of line text — docstrings and comments name the rule without
    breaking it (memory: search code patterns via AST). Since 0.27.1, finding from the TinySesam session:
    `max(1, os.cpu_count()//2)` in tests/run_all.py stayed invisible under 0.27.0."""
    inhalt = _lies(root, rel) or ""
    try:
        baum = ast.parse(inhalt)
    except SyntaxError:
        return []
    treffer = []
    for knoten in ast.walk(baum):
        if not isinstance(knoten, ast.Call):
            continue
        f = knoten.func
        name = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
        if name in _WORKER_PY_AUFRUFE:
            treffer.append(f"{rel}:{knoten.lineno}: core count detected by itself ({name}) instead of CI_KERNE")
            continue
        for arg in ast.walk(knoten):
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and re.match(r"^nproc\b", arg.value):
                treffer.append(f"{rel}:{knoten.lineno}: nproc called instead of CI_KERNE")
                break
    return treffer


def pruefe_parallel_worker(root: str, dateien: list[str]) -> list[str]:
    """The worker count of a parallel suite comes from `CI_KERNE`, never from detection.

    Contract since 2026-10-01 (concept "parallel tests"): The runner sets `CI_KERNE`
    from its CPU quota or memory limit. Detection in the repo sees, depending on the tool, the
    quota (nproc: 2) or all host cores (getconf/Python/PHP: 12) — measured in the same container.
    Several runners of one machine then crush each other. So:
      * no `-n auto`, `--processes=auto`, `nproc`, `getconf _NPROCESSORS_ONLN`, `cpu_count(`,
        `xargs -P0` in scripts, workflows and test configuration;
      * `--parallel` (artisan test/paratest) only with `--processes`, and a worker setting at
        `pytest -n` / `go test -p` / `--processes` only with `CI_KERNE`, no fixed number.
    Comments do not count (rules are justified there). Python files under tests/ and scripts/
    are checked by `_worker_in_python` via AST (since 0.27.1).
    """
    treffer = []
    for rel in dateien:
        name = os.path.basename(rel)
        if rel.endswith(".py") and rel.startswith(("tests/", "scripts/")) and not rel.startswith("tests/_kit/"):
            treffer += _worker_in_python(root, rel)
            continue
        if not (rel.endswith(_WORKER_DATEIEN) or name == "Makefile" or rel.startswith(".githooks/")):
            continue
        inhalt = _lies(root, rel) or ""
        for n, zeile in enumerate(zeilen_wie_grep(inhalt), 1):
            code = ohne_yaml_kommentar(zeile)
            for muster, grund in _WORKER_MUSTER:
                if muster.search(code):
                    treffer.append(f"{rel}:{n}: {grund}")
            if "CI_KERNE" in code:
                continue
            if re.search(r"--parallel\b", code) and "--processes" not in code and ("artisan" in code or "paratest" in code):
                treffer.append(f"{rel}:{n}: --parallel without --processes (paratest then takes all cores)")
            if re.search(r"--processes[= ]*\d", code):
                treffer.append(f"{rel}:{n}: fixed worker count instead of CI_KERNE")
            if ("pytest" in code or "addopts" in code) and re.search(r"(?:^|[\s\"'])(?:-n|--numprocesses)[= ]*\d", code):
                treffer.append(f"{rel}:{n}: fixed worker count instead of CI_KERNE")
            if "go test" in code and re.search(r"\s-p[= ]*\d", code):
                treffer.append(f"{rel}:{n}: fixed worker count instead of CI_KERNE")
    return treffer


def pruefe_versionsgleichstand(root: str, weitere: dict[str, str] | None = None) -> list[str]:
    """`pyproject.toml`, CHANGELOG and optional further sources name the same version.

    `weitere` maps file -> regex with exactly one group, e.g.
    {"tinysesam/__init__.py": r'^__version__ = "([^"]+)"'}
    """
    fehler = []
    pyproject = _lies(root, "pyproject.toml") or ""
    treffer = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.M)
    if not treffer:
        return ["pyproject.toml names no version"]
    version = treffer.group(1)

    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        fehler.append(f"Version is not SemVer: {version}")

    changelog = _lies(root, "CHANGELOG.md") or ""
    if f"[{version}]" not in changelog and f"## {version}" not in changelog:
        fehler.append(f"CHANGELOG does not know version {version}")

    for datei, regex in (weitere or {}).items():
        inhalt = _lies(root, datei)
        if inhalt is None:
            fehler.append(f"{datei} is missing")
            continue
        m = re.search(regex, inhalt, re.M)
        if not m:
            fehler.append(f"{datei} names no version")
        elif m.group(1) != version:
            fehler.append(f"{datei}={m.group(1)} but pyproject={version}")
    return fehler


def pruefe_run_all_sammelt_automatisch(root: str) -> list[str]:
    """A suite nobody calls checks nothing."""
    runner = _lies(root, "tests/run_all.py")
    if runner is None:
        return ["tests/run_all.py is missing"]
    if "glob(" not in runner and "glob.glob" not in runner and "iterdir" not in runner:
        return ["run_all.py does not collect the suites automatically"]
    return []


def pruefe_ausfuehrbar(root: str, pfade: list[str]) -> list[str]:
    treffer = []
    zaehle_fall(len(pfade))
    for rel in pfade:
        voll = os.path.join(root, rel)
        if not os.path.exists(voll):
            treffer.append(f"{rel} is missing")
        elif not os.stat(voll).st_mode & 0o111:
            treffer.append(f"{rel} is not executable")
    return treffer


def pruefe_pflichtdateien(root: str, namen: list[str]) -> list[str]:
    zaehle_fall(len(namen))
    return [n for n in namen if not os.path.exists(os.path.join(root, n))]


# ---------------------------------------------------------------------------
# Proven standards, enforced mechanically here. Sources: context/repo-standards.md
# ---------------------------------------------------------------------------
_SHA40 = re.compile(r"^[0-9a-f]{40}$")
_USES = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^'\"\s#]+)")


def pruefe_actions_sha_gepinnt(root: str, dateien: list[str]) -> list[str]:
    """Third-party actions must be pinned to a full commit SHA, not a tag.

    GitHub: „Pinning an action to a full-length commit SHA is currently the only way to use
    an action as an immutable release." A tag can be moved — whoever gains access to the
    action repo silently pulls foreign code into every workflow.

    Exempt: local actions (`./…`) and `docker://` references.
    """
    treffer = []
    for rel in dateien:
        if not rel.startswith(".github/workflows/") or not rel.endswith((".yml", ".yaml")):
            continue
        inhalt = _lies(root, rel) or ""
        for n, zeile in enumerate(zeilen_wie_grep(inhalt), 1):
            m = _USES.match(zeile)
            if not m:
                continue
            ref = m.group(1)
            if ref.startswith("./") or ref.startswith("docker://"):
                continue
            if "@" not in ref:
                treffer.append(f"{rel}:{n}: {ref} — without ref")
                continue
            pin = ref.rsplit("@", 1)[1]
            if not _SHA40.match(pin):
                treffer.append(f"{rel}:{n}: {ref} — tag instead of commit SHA")
    return treffer


def pruefe_workflow_permissions(root: str, dateien: list[str]) -> list[str]:
    """Every workflow sets `permissions:` — at least at top level.

    There is no safe default: the initial permission of the GITHUB_TOKEN comes from the
    repo setting. As soon as ONE permission is set explicitly, all the others fall to
    `none`. A workflow without `permissions:` therefore inherits whatever is configured.
    """
    treffer = []
    for rel in dateien:
        if not rel.startswith(".github/workflows/") or not rel.endswith((".yml", ".yaml")):
            continue
        inhalt = _lies(root, rel) or ""
        # At top level = without indentation.
        if not re.search(r"^permissions:", inhalt, re.M):
            treffer.append(f"{rel}: no `permissions:` at top level")
    return treffer


def pruefe_kein_abbruch_auf_default_branch(root: str, dateien: list[str],
                                           default_branch: str = "main") -> list[str]:
    """`cancel-in-progress` must not be unconditionally `true` on the default branch.

    On a feature branch the cancellation is right — only the latest state counts there.
    On the default branch, however, the image or a required status check hangs on the run:
    a cancelled commit has none afterwards, and that is only noticed when someone
    wants to roll out or trace exactly this commit.

    The damage is proven, not theoretical: paperlaiss lost four
    main runs within 33 seconds on 2026-09-21, DashMyBoard three on 2026-07-10.

    The right thing is the expression, not a blanket `false`:

        cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}

    Checked only where it matters: a workflow that does not push to the default
    branch at all (pure `pull_request` workflows) may cancel unconditionally.
    """
    treffer = []
    for rel in dateien:
        if not rel.startswith(".github/workflows/") or not rel.endswith((".yml", ".yaml")):
            continue
        inhalt = _lies(root, rel) or ""
        m = re.search(r"^\s*cancel-in-progress:\s*(.+?)\s*$", inhalt, re.M)
        if not m:
            continue
        wert = ohne_yaml_kommentar(m.group(1)).strip().strip("'\"")
        if wert.lower() != "true":
            continue          # `false` or an expression -> the decision has been made
        # Does the workflow run ON the default branch at all? A `branches:` under
        # `pull_request:` means PRs AGAINST the branch, not runs on it — that is why
        # the push block is searched for and not merely the branch name anywhere in the text.
        push = re.search(r"^\s{2,}push:\s*$(.*?)(?=^\s{2,}\w+:\s*$|^\w)", inhalt,
                         re.M | re.S)
        laeuft_auf_default = bool(push and re.search(rf"\b{re.escape(default_branch)}\b",
                                                     push.group(1)))
        if laeuft_auf_default:
            treffer.append(
                f"{rel}: `cancel-in-progress: true` also applies on {default_branch} — "
                f"use ${{{{ github.ref != 'refs/heads/{default_branch}' }}}}")
    return treffer


# ---------------------------------------------------------------------------
# The Python matrix — one source, three checks (2026-09-22)
#
# Until today the matrix stood in three places at once: in the image
# (`/opt/ci-matrix`), in every `ci.yml` and implicitly in `requires-python`. Measured on
# 2026-09-21 all three differed — the image ran 3.10/3.12/3.14, the ci.yml
# 3.10/3.12/3.13, `requires-python` said `>=3.10`. Each place on its own looked right;
# together the promise "we test what we promise" was unproven.
#
# `python_matrix.json` is the source for everything that has to hold in a FOREIGN clone and on
# `ubuntu-latest`. The image carries the same matrix in `/opt/ci-matrix`;
# that is deliberate and not a duplicate — a file in the image is unreachable at the test time of a
# public repo, and a kit that reaches into the network at runtime
# would be exactly the leak this repo is supposed to prevent.
# ---------------------------------------------------------------------------
_MATRIX_SCHLUESSEL = ("python", "python-version", "python_version")


def lade_python_matrix(pfad: str | None = None) -> dict:
    with open(pfad or os.path.join(HIER, "python_matrix.json"), encoding="utf-8") as fh:
        return json.load(fh)


def _als_zahlen(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def _matrix_listen(inhalt: str) -> list[tuple[int, str, list[str]]]:
    """All version lists under a `matrix:` block. -> (line, key, values)

    Without a YAML parser (stdlib-only, and PyYAML is missing on more than one runner), but
    kept narrow: only INSIDE a `matrix:` block is searched, recognised by
    indentation. Otherwise the pattern would also catch `python-version: ${{ matrix.python }}`
    in the steps — i.e. exactly the line that uses the matrix correctly.
    """
    treffer: list[tuple[int, str, list[str]]] = []
    zeilen = zeilen_wie_grep(inhalt)
    block_tiefe: int | None = None
    i = 0
    while i < len(zeilen):
        zeile = zeilen[i]
        nackt = zeile.strip()
        tiefe = len(zeile) - len(zeile.lstrip(" "))
        if nackt and not nackt.startswith("#"):
            if block_tiefe is not None and tiefe <= block_tiefe:
                block_tiefe = None
            if re.match(r"^matrix:\s*(#.*)?$", nackt):
                block_tiefe = tiefe
                i += 1
                continue
        if block_tiefe is not None:
            m = re.match(r"^(%s):\s*(.*)$" % "|".join(_MATRIX_SCHLUESSEL), nackt)
            if m:
                schluessel, rest = m.group(1), ohne_yaml_kommentar(m.group(2)).strip()
                if rest.startswith("["):
                    werte = re.findall(r"['\"]?(\d+\.\d+)['\"]?", rest)
                    treffer.append((i + 1, schluessel, werte))
                elif not rest:
                    # Block form:  python:\n  - "3.12"
                    werte, j = [], i + 1
                    while j < len(zeilen):
                        eintrag = re.match(r"^\s*-\s*['\"]?(\d+\.\d+)['\"]?\s*(#.*)?$", zeilen[j])
                        if not eintrag:
                            break
                        werte.append(eintrag.group(1))
                        j += 1
                    if werte:
                        treffer.append((i + 1, schluessel, werte))
                        i = j
                        continue
        i += 1
    return treffer


def _setzt(inhalt: str, schluessel: str) -> bool:
    """Does `<schluessel>: true` really stand there as a setting — not merely in a comment?

    TinySesam's `ci.yml` mentions `continue-on-error` in an explanatory comment;
    a text search would have taken the gate workflow for a prerelease job and switched off the
    whole matrix check there. The same class of error as with the
    self-hosted watchdog (register 2026-09-19).
    """
    return bool(re.search(rf"^\s*{re.escape(schluessel)}:\s*true\s*(#.*)?$", inhalt, re.M))


def pruefe_python_matrix(root: str, dateien: list[str], quelle: dict | None = None) -> list[str]:
    """The `python:` matrix of every workflow file must match the managed matrix.

    A repo whose workflow runs a different matrix than the image tests something else
    locally than in the gate — and reports both green. A workflow WITHOUT a matrix is
    not a violation: not every repo is a Python repo, and a job that deliberately runs on
    exactly one interpreter (browser job, release job) does not belong in the
    matrix.

    EXCEPTION PRERELEASE — and why it is not a back door: the upper bound only moves
    if someone could run the new version beforehand. That is what the
    nightly job is for (`allow-prereleases: true`, `continue-on-error: true`). It may run a
    version that is not in the matrix — but ONLY one above the upper bound, and only if it truly cannot
    go red. Otherwise the pattern would be exactly the way to make a gate leg vanish in a
    job that never goes red: the cell would still appear in the report, but its failure
    would no longer
    have any consequence.
    """
    q = quelle or lade_python_matrix()
    soll, ober = q["matrix"], q["obergrenze"]["version"]
    treffer = []
    for rel in dateien:
        if not rel.startswith(".github/workflows/") or not rel.endswith((".yml", ".yaml")):
            continue
        inhalt = _lies(root, rel) or ""
        listen = _matrix_listen(inhalt)
        if not listen:
            continue
        if _setzt(inhalt, "allow-prereleases"):
            if not _setzt(inhalt, "continue-on-error"):
                treffer.append(f"{rel}: runs a prerelease, but without "
                               f"`continue-on-error: true` — an RC bug would then block every push")
            for n, schluessel, ist in listen:
                zu_tief = [v for v in ist if _als_zahlen(v) <= _als_zahlen(ober)]
                if zu_tief:
                    treffer.append(f"{rel}:{n}: {schluessel}: {zu_tief} is not above the "
                                   f"upper bound {ober} — a gate leg does not belong in a "
                                   f"job that cannot go red")
            continue
        for n, schluessel, ist in listen:
            if sorted(ist, key=_als_zahlen) != sorted(soll, key=_als_zahlen):
                treffer.append(f"{rel}:{n}: {schluessel}: {ist} — managed is {soll} "
                               f"(tests/_kit/python_matrix.json)")
    return treffer


def pruefe_requires_python(root: str, quelle: dict | None = None,
                           datei: str = "pyproject.toml") -> list[str]:
    """`requires-python` must name the lower bound of the matrix — not an older one.

    A `>=3.10` with a matrix from 3.12 on is a promise to every installer,
    which delivers nothing: pip allows the package on 3.10, but since
    the matrix rework nobody has tested it there.
    """
    pfad = os.path.join(root, datei)
    if not os.path.exists(pfad):
        return []
    soll = min((quelle or lade_python_matrix())["matrix"], key=_als_zahlen)
    with open(pfad, encoding="utf-8") as fh:
        inhalt = fh.read()
    m = re.search(r"^requires-python\s*=\s*['\"]([^'\"]+)['\"]", inhalt, re.M)
    if not m:
        return []
    # Only a found entry is a case. If the file or the line is missing, the check above returns silently
    # — with zero cases, and `pruefe_etwas_gesehen` sees that.
    zaehle_fall()
    ist = m.group(1).replace(" ", "")
    if ist != f">={soll}":
        return [f"{datei}: requires-python = \"{m.group(1)}\" — the matrix starts at "
                f"{soll}, so it must say \">={soll}\" there"]
    return []


# ---------------------------------------------------------------------------
# The rolling rule: a GUARD, not an automation (3.5)
#
# The rule reads "the last three stable minors". Building it as an automation would be
# a mistake: on 2026-10-01 3.15 appears, and the matrix would move along unasked — into
# a gate every push hangs on, with wheels that do not exist for cp315 yet.
# That is why this check only reports.
#
# The data is a maintained list in `python_matrix.json`. Querying `endoflife.date` at
# test time would have made the wolf the shepherd: a suite that needs the network
# cannot run in a foreign clone any more — and a value that comes over the network
# can be swapped out.
#
# WHY THE RELEASE CARRIES A DATE: Without a deadline "3.15 is here" would be a line that
# nobody reads. With a deadline the suite goes red as soon as a stable version stands above the release
# AND the review date has passed. The way out is always one sentence in
# the JSON — raise the upper bound OR postpone the date with a justification. What is not
# possible: doing nothing.
# ---------------------------------------------------------------------------
def _heute(heute: str | None) -> str:
    if heute:
        return heute
    import datetime
    return datetime.date.today().isoformat()


def pruefe_python_matrix_regel(quelle: dict | None = None,
                               heute: str | None = None) -> list[str]:
    """Does the managed matrix contradict the rolling rule? (red)"""
    q = quelle or lade_python_matrix()
    tag = _heute(heute)
    rel = q["releases"]
    matrix = q["matrix"]
    ober = q["obergrenze"]["version"]

    treffer = []
    zaehle_fall(len(matrix))
    if ober not in rel:
        return [f"upper bound {ober} is not in any release row"]

    # The list itself must be maintained: if it knows no version that has NOT yet
    # been released, it is behind reality — and every calculation based on it
    # would have a silent hole at the top.
    if not any(d["erschienen"] > tag for d in rel.values()):
        treffer.append(f"the release list knows no future version on {tag} "
                       f"— it is unmaintained (latest: {max(rel, key=_als_zahlen)})")

    kaputt = False
    for v in matrix:
        if v not in rel:
            treffer.append(f"{v} is in the matrix, but in no release row")
            kaputt = True
        elif rel[v]["erschienen"] > tag:
            treffer.append(f"{v} is in the matrix, but is only released on "
                           f"{rel[v]['erschienen']}")
            kaputt = True
        elif rel[v]["eol"] <= tag:
            treffer.append(f"{v} is in the matrix, but its EOL date {rel[v]['eol']} has passed")
            kaputt = True

    stabil = sorted((v for v, d in rel.items() if d["erschienen"] <= tag < d["eol"]),
                    key=_als_zahlen)
    freigegeben = [v for v in stabil if _als_zahlen(v) <= _als_zahlen(ober)]
    soll = freigegeben[-3:]
    if not kaputt and sorted(matrix, key=_als_zahlen) != soll:
        treffer.append(f"managed is {matrix}, but on {tag} the rule yields {soll} "
                       f"(last three stable minors up to upper bound {ober})")

    frist = q["obergrenze"].get("naechste_pruefung")
    darueber = [v for v in stabil if _als_zahlen(v) > _als_zahlen(ober)]
    if darueber and frist and tag > frist:
        treffer.append(
            f"{', '.join(darueber)} is stable and above the upper bound {ober}; "
            f"the release was due for review by {frist}. Either raise the upper bound "
            f"or postpone 'naechste_pruefung' with a justification.")
    return treffer


def melde_python_matrix_nachschub(quelle: dict | None = None,
                                  heute: str | None = None) -> list[str]:
    """Is a stable version already above the upper bound? (notice, not red)

    Deliberately separate from `pruefe_python_matrix_regel`: the message "there is something
    new" is not a defect. Only when the deadline passes does it become one.
    """
    q = quelle or lade_python_matrix()
    tag = _heute(heute)
    rel, ober = q["releases"], q["obergrenze"]["version"]
    frist = q["obergrenze"].get("naechste_pruefung", "—")
    return [f"{v} has been stable since {rel[v]['erschienen']} and is above the upper bound "
            f"{ober} — due for review by {frist}"
            for v, d in sorted(rel.items(), key=lambda kv: _als_zahlen(kv[0]))
            if d["erschienen"] <= tag < d["eol"] and _als_zahlen(v) > _als_zahlen(ober)]


def pruefe_changelog_kategorien(root: str, policy: dict, datei: str = "CHANGELOG.md") -> list[str]:
    """Keep a Changelog 1.1.0: fixed set of categories, one language per repo.

    A heading may carry an explanatory suffix — after a dash
    („### Behoben — der Hook riet …“) or in parentheses („### Geändert (Website)“).
    Only the category name before it is checked.
    """
    inhalt = _lies(root, datei)
    if inhalt is None:
        return [f"{datei} is missing"]

    erlaubt = policy["changelog_kategorien"]
    treffer, gesehen = [], set()
    innerhalb_code = False
    for n, zeile in enumerate(zeilen_wie_grep(inhalt), 1):
        if zeile.lstrip().startswith("```"):
            innerhalb_code = not innerhalb_code
            continue
        if innerhalb_code:
            continue
        m = re.match(r"^###\s+(.+)", zeile)
        if not m:
            continue
        # "Behoben — der Hook …" -> "Behoben";  "Geändert (Website)" -> "Geändert"
        kopf = re.split(r"\s+[—–-]\s+|\s*\(", m.group(1).strip(), maxsplit=1)[0].strip()
        sprachen = [s for s, worte in erlaubt.items() if kopf in worte]
        if not sprachen:
            gueltig = sorted({w for worte in erlaubt.values() for w in worte})
            treffer.append(f"{datei}:{n}: unknown category {kopf!r} (allowed: {', '.join(gueltig)})")
        else:
            gesehen.update(sprachen)

    if len(gesehen) > 1:
        treffer.append(f"{datei}: categories mix the languages {sorted(gesehen)}")
    return treffer


def _ueberschriften(text: str) -> list[tuple[int, str]]:
    """(Level, title) per heading. Code blocks are left out — `# ...` inside is a comment."""
    aus, innerhalb_code = [], False
    for zeile in zeilen_wie_grep(text):
        if zeile.lstrip().startswith("```"):
            innerhalb_code = not innerhalb_code
            continue
        if innerhalb_code:
            continue
        m = re.match(r"^(#{1,6})\s+(.*)", zeile)
        if m:
            aus.append((len(m.group(1)), m.group(2).strip()))
    return aus


def pruefe_uebersetzungs_struktur(root: str, paare: list[tuple[str, str]]) -> list[str]:
    """Translation and original have the same heading structure.

    There is no standard for multilingual docs, and GitHub picks the README by **location**,
    not by language — so a translation goes stale silently. What is compared is the sequence
    of heading LEVELS, not their text: if someone adds a section to the original and
    forgets the translation, the sequences differ.

    Deliberately no comparison of the commit history: `actions/checkout` fetches exactly
    one commit by default, and `ci-local` recommits the tmp tree. A history check would
    always be green there — so worthless.
    """
    treffer = []
    for original, uebersetzung in paare:
        o, u = _lies(root, original), _lies(root, uebersetzung)
        if o is None:
            treffer.append(f"{original} is missing")
            continue
        if u is None:
            treffer.append(f"{uebersetzung} is missing")
            continue
        oh, uh = _ueberschriften(o), _ueberschriften(u)
        if [e for e, _ in oh] == [e for e, _ in uh]:
            continue
        for i, (a, b) in enumerate(zip(oh, uh)):
            if a[0] != b[0]:
                treffer.append(f"{uebersetzung}: structure differs at heading {i + 1} "
                               f"(original H{a[0]} {a[1]!r}, translation H{b[0]} {b[1]!r})")
                break
        else:
            fehlt = [t for _, t in oh[len(uh):]] or [t for _, t in uh[len(oh):]]
            wo = uebersetzung if len(oh) > len(uh) else original
            treffer.append(f"{wo}: {abs(len(oh) - len(uh))} heading(s) missing — {fehlt[:3]}")
    return treffer


# pytest options that take their OWN argument as the next word (without `=`). The word after it
# is then not a path: `pytest -k tests` selects tests by name, it does not collect `tests/`.
_PYTEST_WERT_SCHALTER = {"-k", "-m", "-p", "-W", "-c", "-o", "-n", "-r", "--rootdir", "--ignore",
                         "--ignore-glob", "--deselect", "--maxfail", "--tb", "--durations",
                         "--import-mode", "--junitxml", "--cov", "--basetemp", "--confcutdir",
                         "--override-ini", "--config-file", "--color", "--log-level"}


def _sammellauf_ueber_tests(text: str, testverzeichnis: str = "tests") -> bool:
    """Does `text` call pytest with the test directory itself as a path argument? (0.34.1)

    Independent of the option order: `pytest -q -p no:cacheprovider -W "error" tests` counts,
    `pytest -k tests`, `pytest tests_extra/x.py` and `pytest tests/test_a.py` (a single
    file, not a collection run) do not. The array/variable form counts too: if
    `PYTEST=(python -m pytest -q …)` is on one line and `"${PYTEST[@]}" tests` on another,
    it is the same run. Up to 0.34.0 an option with an argument broke the pattern, the check fell
    back to name comparison and reported every test file as not called (false positive).
    """
    text = re.sub(r"\\\n", " ", text)  # line continuation
    wort = re.escape(testverzeichnis)
    pfad = re.compile(rf"^(\./)?{wort}/?$")

    def tokens(rest: str) -> list[str]:
        rest = re.split(r"(?:&&|\|\||;|\||#)", rest, maxsplit=1)[0]
        return [t.strip("\"'") for t in rest.split()]

    def hat_pfad(toks: list[str]) -> bool:
        vorher = ""
        for t in toks:
            if pfad.match(t) and vorher not in _PYTEST_WERT_SCHALTER:
                return True
            vorher = t
        return False

    # Direct call: everything after the word `pytest` up to the end of the line/command.
    for zeile in zeilen_wie_grep(text):
        m = re.search(r"(?<![\w-])pytest\b(.*)", zeile)
        if m and not re.match(r"\s*#", zeile) and hat_pfad(tokens(m.group(1))):
            return True
    # Array/variable form: a name containing pytest, later called with a path.
    namen = set(re.findall(r"^\s*(?:export\s+|local\s+)?(\w+)=[(\"']?[^\n]*?(?<![\w-])pytest\b",
                           text, re.M))
    for name in namen:
        aufruf = rf"(?:\"?\$\{{{name}\[[@*]\]\}}\"?|\"?\$\{{?{name}\}}?\"?)(.*)"
        for zeile in zeilen_wie_grep(text):
            m = re.search(aufruf, zeile)
            if m and not re.match(rf"\s*{name}=", zeile) and hat_pfad(tokens(m.group(1))):
                return True
    return False



def pruefe_testdateien_gerufen(root: str, testverzeichnis: str = "tests",
                               laeufer: list[str] | None = None,
                               ausgenommen: dict[str, str] | None = None) -> list[str]:
    """Is every `tests/test_*` file CALLED by anything?

    WHY (2026-09-23, reported from a customer repo on a real repo): there
    `tests/test_hygiene.py` was called by **nothing** — neither by `scripts/check.sh` nor by
    a workflow. The 16 kit checks in it had brought 1060 findings to zero the day before and
    had not run in **any** run since.

    ⚠️ **WHY `pruefe_kit_prueffunktionen_gerufen` CANNOT SEE THIS — and never could.**
    That check proves that the kit functions are called **in** the test file. But it
    itself only runs if the file runs:

        An unwired hygiene test passes its own call check by
        staying silent.

    That is why this question has to be asked from OUTSIDE — from within the file it is
    impossible in principle. It is the same thought as "a check that has seen zero cases
    is red": *a checker that finds nothing reports green — whether that means "nothing there" or
    "nothing seen" is not in any output.*

    The file name is searched in the **runners**: `scripts/check.sh`, `scripts/run_all.py`
    and everything under `.github/workflows/`. Whoever has their own runner passes it in.

    `ausgenommen` is a dict `{"<dateiname>": "reason"}` — an empty reason does not count.
    ⚠️ A test file that intentionally does not run is almost always one that should
    be deleted. The entry here is the exception for the rare case (e.g. a test that only
    a human runs by hand), not the convenient way past an unwired file.
    """
    import glob as _glob

    ausgenommen = ausgenommen or {}
    treffer = []
    for name, grund in sorted(ausgenommen.items()):
        if not str(grund).strip():
            treffer.append(f"Exception {name!r} without a justification — a reason is mandatory")

    # ⚠️ FIRST: does any runner collect AUTOMATICALLY? Then every file is covered, and
    # a name comparison would be a pure false positive.
    #
    # On the first run over eight repos this check reported **54 findings in six repos** —
    # and none was real: five repos call `tests/run_all.py`, which collects via
    # `glob("test_*.py")`. Naturally no file name appears there.
    # *Six simultaneous false positives are a finding about the check, not about the
    # repos* — the same lesson as in the collector-function case in 0.17.1, and both times it
    # was uncovered by a measurement BEFORE arming.
    #
    # The guard is still needed: repokit's `check.sh` lists by name, and
    # exactly there two test files sat in the tree without ever running. And in a customer repo
    # `test_hygiene.py` was called by nothing — neither by name nor via a collector.
    if laeufer is None:
        # `tox.ini` and `pyproject.toml` added: reported by a customer session which,
        # while proving its finding, had to grep BOTH entry points (check.sh and
        # the workflows). A guard that only reads check.sh nags a repo that calls
        # its tests elsewhere — and a false positive switches it off.
        laeufer = ["scripts/check.sh", "scripts/run_all.py", "run_all.py", "Makefile",
                   "tox.ini", "pyproject.toml", "noxfile.py", "justfile"]
        laeufer += sorted(_glob.glob(os.path.join(root, ".github", "workflows", "*.yml")))
        laeufer += sorted(_glob.glob(os.path.join(root, ".github", "workflows", "*.yaml")))
    quelle = []
    for rel in laeufer:
        pfad = rel if os.path.isabs(rel) else os.path.join(root, rel)
        try:
            with open(pfad, encoding="utf-8") as fh:
                quelle.append(fh.read())
        except (OSError, UnicodeDecodeError):
            continue
    text = "\n".join(quelle)
    if not text.strip():
        # No runner found -> the check would have measured nothing. That is the case
        # it is built against; it must not commit it itself.
        return treffer + [f"no runner found (searched: {', '.join(laeufer[:3])}…) — "
                          f"this check would have measured nothing and would be green for "
                          f"the wrong reason"]

    # AUTODISCOVERY — but only after the runners have been read.
    #
    # ⚠️ CORRECTION 0.21.2 (reported from a foreign session, proven by mutation, register
    # `pipeline-fehler.md`): up to 0.21.1 this shortcut stood BEFORE the runner block and
    # only asked whether a collector EXISTS. Whoever removed all calls of `tests/run_all.py` from
    # check.sh and the workflows still got `[]` back:
    #
    #     An unwired collector passed the check by the fact that it exists.
    #
    # That is exactly the case this check is built against — one level up. The
    # shortcut now demands both: the collector collects automatically AND it is itself
    # called by a runner.
    for _sammler in ("tests/run_all.py", "run_all.py", "scripts/run_all.py"):
        _inhalt = _lies(root, _sammler)
        if not _inhalt:
            continue
        if not ("glob(" in _inhalt or "glob.glob" in _inhalt or "iterdir" in _inhalt
                or "discover" in _inhalt):
            continue
        _name = os.path.basename(_sammler)
        if re.search(rf"(^|[\s\"'/]){re.escape(_name)}\b", text, re.M):
            return treffer
        treffer.append(
            f"{_sammler} collects automatically, but is itself called by no runner "
            f"— so NO test file runs, and this check would be green without "
            f"this line")
        return treffer
    # `pytest tests/` or `unittest discover` in check.sh: check.sh IS a runner, the question of
    # wiring does not arise here.
    _check = _lies(root, "scripts/check.sh") or ""
    if _sammellauf_ueber_tests(_check, testverzeichnis) or re.search(r"unittest\s+discover", _check):
        return treffer

    muster = os.path.join(root, testverzeichnis, "test_*")
    dateien = sorted(d for d in _glob.glob(muster)
                     if os.path.isfile(d) and not d.endswith((".pyc", ".orig")))
    zaehle_fall(len(dateien))
    if not dateien:
        # ⚠️ DO NOT STAY SILENT. Reported by the same customer session that
        # delivered the triggering finding — and it had made the error the same evening in its own tool:
        #
        #     „Mine did it on its first run — it found zero files and reported green.“
        #
        # Exactly that is the level this check is built against (M-1 level 3: *has it seen
        # anything?*). It must not leave it open itself: a guard that finds no
        # test files and then reports green looks like a clean repo.
        #
        # Whoever legitimately has no `tests/test_*` (a pure docs or data repo) enters
        # an exception with a reason — then at least it is written down.
        if "__keine_testdateien__" in ausgenommen:
            return treffer
        return treffer + [
            f"there is not a single `test_*` file in {testverzeichnis}/ — this check measured "
            f"nothing and would be green for the wrong reason. If the repo deliberately "
            f"has none: ausgenommen={{'__keine_testdateien__': '<reason>'}}"]

    for pfad in dateien:
        name = os.path.basename(pfad)
        if name in ausgenommen:
            continue
        if not re.search(rf"(^|[\s\"'/]){re.escape(name)}\b", text, re.M):
            treffer.append(f"{testverzeichnis}/{name} is in the tree, but is called by no "
                           f"runner (check.sh, run_all, workflows) — it runs "
                           f"in NO run and therefore never reports anything")

    unbekannt = set(ausgenommen) - {os.path.basename(d) for d in dateien}
    for name in sorted(unbekannt):
        treffer.append(f"Exception {name!r} names no existing test file — typo "
                       f"or deleted?")
    return treffer


def _kit_aufrufe(quellen: dict[str, str]) -> tuple[set[tuple[str, str]], set[str], list[str]]:
    """Which kit functions are really CALLED in these sources? (`ast`, since 0.42.0)

    Returns `(getroffen, fremd, unlesbar)`:

    - `getroffen`: set of `(module, function)` — calls that resolve via the file's IMPORTS
      to a module in the `_kit` package: `manifest.pruefe(...)` after `from _kit import manifest`
      (also `as mf`), `pruefe(...)` after `from _kit.manifest import pruefe` (also `as p`),
      `_kit.manifest.pruefe(...)` after `import _kit`, `from _kit.hygiene import *`, simple
      assignment aliases (`H = hygiene`).
    - `fremd`: short names of calls that do NOT resolve into the kit (own `def pruefe`,
      `config.pruefe(...)`, unbound names) — only for the message.
    - `unlesbar`: files `ast` cannot parse (the check must not read them silently).

    WHY (2026-10-29, register T-29, TinySesam): the guard searched the short name `pruefe(` by text. A
    repo-own configuration check was also called `pruefe` and counted as a call of
    `manifest.pruefe` — the kit check (files against manifest) **never** ran there, and the
    guard stayed silent. A short name is no credential; a call only counts once it lands in the kit via
    the import. The same hit every comment and every string with `name(` in it.

    Limits, named: imports apply file-wide (no scope), `importlib` loading paths and
    `getattr(...)` are not resolved (nothing is counted there — when in doubt red and visible,
    not silently green), a bare reference without a call (`f = hygiene.pruefe_x`, never called) does
    not count. A module is only recognised as kit if `_kit` is in the import path.
    """
    getroffen: set[tuple[str, str]] = set()
    fremd: set[str] = set()
    unlesbar: list[str] = []

    def kette(knoten):
        """`a.b.c` -> ('a', ['b', 'c']); anything else (call, index …) -> None."""
        teile = []
        while isinstance(knoten, ast.Attribute):
            teile.append(knoten.attr)
            knoten = knoten.value
        if isinstance(knoten, ast.Name):
            return knoten.id, teile[::-1]
        return None

    for rel, text in sorted(quellen.items()):
        try:
            baum = ast.parse(text)
        except (SyntaxError, ValueError) as e:
            # A heredoc in a shell script need not be Python; only report real test files.
            if "#heredoc" not in rel:
                unlesbar.append(f"{rel}: {type(e).__name__}")
            continue
        bindung: dict[str, str] = {}
        sterne: list[str] = []
        lokal: set[str] = set()
        for k in ast.walk(baum):
            if isinstance(k, ast.Import):
                for a in k.names:
                    if a.asname:
                        bindung[a.asname] = a.name
                    else:
                        wurzel = a.name.split(".")[0]
                        bindung[wurzel] = wurzel
            elif isinstance(k, ast.ImportFrom):
                basis = "." * k.level + (k.module or "")
                for a in k.names:
                    if a.name == "*":
                        sterne.append(basis)
                    else:
                        trenner = "" if basis.endswith(".") or not basis else "."
                        bindung[a.asname or a.name] = f"{basis}{trenner}{a.name}"
            elif isinstance(k, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                lokal.add(k.name)

        def aufloesen(knoten) -> list[str]:
            k = kette(knoten)
            if k is None:
                return []
            wurzel, rest = k
            if wurzel in bindung:
                return [".".join([bindung[wurzel], *rest])]
            if wurzel not in lokal:
                return [".".join([s, wurzel, *rest]) for s in sterne]
            return []

        # Simple aliases: `H = hygiene` / `pruefe = manifest.pruefe` (several passes,
        # so the order in the source does not matter).
        zuweisungen = [k for k in ast.walk(baum)
                       if isinstance(k, ast.Assign) and len(k.targets) == 1
                       and isinstance(k.targets[0], ast.Name)]
        for _ in range(3):
            for z in zuweisungen:
                ziel = z.targets[0].id
                if ziel in bindung:
                    continue
                gef = aufloesen(z.value)
                if gef:
                    bindung[ziel] = gef[0]

        for k in ast.walk(baum):
            if not isinstance(k, ast.Call):
                continue
            kurz = k.func.attr if isinstance(k.func, ast.Attribute) else (
                k.func.id if isinstance(k.func, ast.Name) else None)
            if kurz is None:
                continue
            im_kit = False
            for pfad in aufloesen(k.func):
                teile = pfad.split(".")
                if len(teile) >= 3 and "_kit" in teile[:-2]:
                    getroffen.add((teile[-2], teile[-1]))
                    im_kit = True
            if not im_kit:
                fremd.add(kurz)
    return getroffen, fremd, unlesbar


def pruefe_kit_prueffunktionen_gerufen(root: str, ausgenommen: dict[str, str] | None = None,
                                       testverzeichnis: str = "tests") -> list[str]:
    """Is every `pruefe_*` of the kit also CALLED in the repo?

    WHY THIS CHECK EXISTS (2026-09-22, third case of the same kind): the kit
    ships checked functions, `repokit sync` copies them into every repo, and
    repokit's own tests prove that they compute correctly. But **nothing** proves that
    a repo calls them afterwards. Measured on 2026-09-22:

    - `pruefe_python_matrix`, `pruefe_requires_python`, `pruefe_python_matrix_regel`
      sat in seven repos and were called in **none** (since 2026-09-21).
    - `pruefe_kein_abbruch_auf_default_branch` was called in **no** repo.
    - `endpoint-check` carried the whole `hygiene.py` including policy in its tree and called
      **not a single** check from it.

    Every time the suite looked green, and every time the promise the kit makes
    was unproven. The same lesson has stood in `manifest.py` since the manifest vendoring:
    *a check nobody calls is none.* It repeated three times because
    nobody measured it — this function does that now.

    Exempting is allowed, but only **with a reason** — hence a dict, not a list:

        ausgenommen={"pruefe_python_matrix": "Go repo, ci.yml has no Python matrix"}

    That way the justification is in the repo and not in the head of the one who left it out.
    An empty reason does not count as a justification and is reported.
    """
    import inspect

    ausgenommen = ausgenommen or {}
    treffer = []

    for name, grund in sorted(ausgenommen.items()):
        if not str(grund).strip():
            treffer.append(f"Exception {name!r} without a justification — a reason is mandatory")

    angeboten = {n for n, _ in inspect.getmembers(sys.modules[__name__], inspect.isfunction)
                 if n.startswith("pruefe_")}
    angeboten.discard("pruefe_kit_prueffunktionen_gerufen")  # does not demand itself
    # Checks of OTHER kit modules — the introspection above does not see them. That was the
    # blind spot: `manifest.pruefe` failed on both, module AND name prefix.
    #
    # ONLY if the module is also PRESENT in the repo. `repokit sync` distributes all modules to
    # every repo today, but the plan may change, and a repo that does not have a module
    # cannot call its check — a demand there would be a false positive, and a
    # false positive is the start of every exception list that later hides something real.
    eigenes_modul = __name__.rsplit(".", 1)[-1]
    for modul, funktion in AUSGELIEFERTE_PRUEFUNGEN:
        if not os.path.exists(os.path.join(root, testverzeichnis, "_kit", f"{modul}.py")):
            continue
        # A check of THIS module (hygiene) already appears via the introspection above under
        # its SHORT name in `angeboten`. The qualified form `hygiene.X` would be a SECOND
        # entry for the same function — and an exception by short name (as for all other
        # hygiene checks) would then only apply to one of the two names, the qualified one would stay
        # demanded. So do not add it twice. Only relevant since `pruefe_audit_workflow` (0.31.0):
        # the first SHIPPED hygiene check that a repo EXEMPTS with a reason
        # instead of calling it (ansible-deploy: no Python dependency audit).
        if modul == eigenes_modul and funktion in angeboten:
            continue
        angeboten.add(f"{modul}.{funktion}")

    # KIT_WERKZEUGE applies HERE just as in `pruefe_tabelle_vollstaendig`.
    #
    # ⚠️ FOUND DURING THE ROLLOUT OF 0.21.2, and it is a finding about the checks,
    # not about the repos: `pruefe_fixture_deckt_muster` was in KIT_WERKZEUGE (with
    # reason: it checks the KIT against its own fixture, not a repo) — and
    # **six repos went red at once**, because THIS check did not read the table.
    # The same list applied in two checks in opposite ways.
    #
    # That it did not hit the `headers` entries was luck: they sit in a
    # DIFFERENT module, and the introspection above only sees this one.
    #
    # Why repokit's own run did not find it: repokit CALLS the function in its
    # check.sh. A dogfooding run cannot test a demand that only hits foreign
    # repos — that is what `repokit status`/the rollout are for, and next time
    # earlier: measure across ALL repos before arming.
    for _modul, _funktion, _grund in KIT_WERKZEUGE:
        if not str(_grund).strip():
            treffer.append(f"KIT_WERKZEUGE entry {_modul}.{_funktion} without a justification "
                           "— a reason is mandatory, otherwise the list is a storage compartment")
            continue
        angeboten.discard(_funktion)
        angeboten.discard(f"{_modul}.{_funktion}")

    quellen: dict[str, str] = {}
    wurzel = os.path.join(root, testverzeichnis)
    for pfad, verzeichnisse, dateien in os.walk(wurzel):
        verzeichnisse[:] = [v for v in verzeichnisse if v not in ("_kit", "__pycache__")]
        for d in dateien:
            if d.endswith(".py"):
                try:
                    with open(os.path.join(pfad, d), encoding="utf-8") as fh:
                        quellen[os.path.relpath(os.path.join(pfad, d), root)] = fh.read()
                except (OSError, UnicodeDecodeError):
                    continue
    # Python heredocs in `scripts/*.sh` count too: `endpoint-check` has called `manifest.pruefe(".")` from a
    # `"$PY" - <<'PYCHECK'` block in check.sh for ages (README: "for endpoint-check, which has no
    # test_repo.py"). Without this path the ast version would report a running call there as
    # "never called" — a false positive that switches the guard off. Only blocks whose
    # start line names a Python interpreter.
    skripte = os.path.join(root, "scripts")
    if os.path.isdir(skripte):
        for d in sorted(os.listdir(skripte)):
            if not d.endswith(".sh"):
                continue
            try:
                with open(os.path.join(skripte, d), encoding="utf-8") as fh:
                    sh = fh.read()
            except (OSError, UnicodeDecodeError):
                continue
            for n, m in enumerate(re.finditer(
                    r"^([^\n]*)<<-?\s*(['\"]?)(\w+)\2[^\n]*\n(.*?)\n[ \t]*\3[ \t]*$",
                    sh, re.M | re.S)):
                if re.search(r"python|PY\b|\$PY", m.group(1)):
                    quellen[f"scripts/{d}#heredoc{n}"] = m.group(4)
    # A call only counts if it really lands in the kit via the import (`ast`, 0.42.0) —
    # not just because a name sounds the same (register T-29: `pruefe` is also a
    # repo-own function). Comments and strings do not count, as before.
    getroffen, fremd, unlesbar = _kit_aufrufe(quellen)
    for u in unlesbar:
        treffer.append(f"{u} is not readable as Python — whether it calls kit checks is "
                       f"therefore not provable (fix the syntax error)")

    zaehle_fall(len(angeboten))
    for name in sorted(angeboten):
        if name in ausgenommen:
            continue
        modul, _, funktion = name.rpartition(".")
        if (modul or eigenes_modul, funktion) not in getroffen:
            hinweis = (f" — a call `{funktion}(...)` exists, but does NOT hit the kit "
                       f"(own function or other module of the same name)"
                       if funktion in fremd else "")
            treffer.append(f"{name} is in the kit, but is called nowhere "
                           f"(call it or enter it in `ausgenommen` with a reason){hinweis}")

    unbekannt = set(ausgenommen) - angeboten
    for name in sorted(unbekannt):
        treffer.append(f"Exception {name!r} names no kit check — typo "
                       f"or removed from the kit?")

    return treffer


def _im_index_geloescht(root: str) -> set[str]:
    """Paths that are in HEAD but explicitly removed in the index. Empty when in doubt."""
    try:
        idx = subprocess.run(["git", "-C", root, "rev-parse", "--path-format=absolute",
                              "--git-path", "index"], capture_output=True, text=True, check=False)
        if idx.returncode != 0 or not os.path.isfile(idx.stdout.strip()):
            return set()
        lauf = subprocess.run(["git", "-C", root, "-c", "core.quotePath=false", "diff",
                               "--cached", "--no-renames", "--diff-filter=D", "--name-only",
                               "-z", "HEAD"], capture_output=True, text=True, check=False)
    except OSError:
        return set()
    if lauf.returncode != 0:
        return set()
    return {z for z in lauf.stdout.split("\0") if z.strip()}


def pruefe_dateiliste_plausibel(dateien: list[str], mindestens: int = 5,
                                root: str | None = None) -> list[str]:
    """Is the file list complete? — otherwise every check after it checks too little.

    WHY (2026-09-22, reported from a customer repo): `pruefe_geheimnisse([], …)`
    and `pruefe_private_infrastruktur([], …)` both return **green**. An empty
    list is thus indistinguishable from "all clean".

    ⚠️ THE REAL CASE WAS NOT "EMPTY", though. With `ci-local`, via `git archive`
    **6 of 1326** files were missing — the whole `.github/`, because `.gitattributes` excludes it by
    `export-ignore`. Exactly the workflows, then, that `pruefe_actions_sha_gepinnt`
    and `pruefe_workflow_permissions` are meant to check. A null check would have
    waved it through; that is why this function counts with `root` against `git ls-tree -r HEAD`
    and names the missing paths instead of merely comparing a number.

    `mindestens` remains as an emergency fallback for the case that no git is reachable.
    """
    treffer = []
    zaehle_fall(len(dateien))
    if len(dateien) < mindestens:
        treffer.append(f"only {len(dateien)} tracked file(s) found (expected: "
                       f"at least {mindestens}) — the hygiene checks would have nothing "
                       f"to check and would be green anyway. Right directory?")
        return treffer

    if root is None:
        return treffer

    try:
        # `-z` AND `core.quotePath=false` are both needed, not one of the two:
        # without them git escapes non-ASCII in OCTAL and adds quotes — a file
        # `Änderungen.pdf` then comes back as `"\303\204nderungen.pdf"`. The call site
        # reads its list with `ls-files -z` and gets the umlaut right; so two differently ENCODED
        # versions of the same path were compared, and the check reported an existing file
        # as missing (measured 2026-09-23 on a repo with an umlaut PDF).
        # `-z` alone is not enough — quotePath acts independently of it.
        lauf = subprocess.run(["git", "-C", root, "-c", "core.quotePath=false",
                               "ls-tree", "-r", "-z", "--name-only", "HEAD"],
                              capture_output=True, text=True, check=False)
    except OSError:
        return treffer
    if lauf.returncode != 0:
        return treffer

    im_baum = {z for z in lauf.stdout.split("\0") if z.strip()}
    # Paths already removed in the index (`git rm`, old side of `git mv`) are no loss:
    # the caller's list comes from `git ls-files`, i.e. from the INDEX, and they no longer exist
    # there. Without this deduction the check reported the old path after `git mv` before the commit
    # as "missing" — red although nothing was missing; green after the commit (measured
    # 2026-09-27 in paperlaiss, twice). Only what the index explicitly lists as
    # deleted is deducted, and only if there is an index file: without one git considers the index
    # empty and would report EVERY file as deleted — the guard would be silently switched off.
    im_baum -= _im_index_geloescht(root)
    fehlend = sorted(im_baum - set(dateien))
    if fehlend:
        treffer.append(f"{len(fehlend)} of {len(im_baum)} files are missing from the "
                       f"checked list — the checks never look at them. "
                       f"First: {', '.join(fehlend[:5])}"
                       + (" …" if len(fehlend) > 5 else ""))
    return treffer

def pruefe_persist_credentials(root: str, dateien: list[str],
                               ausgenommen: dict[str, str] | None = None) -> list[str]:
    """Every `actions/checkout` step sets `persist-credentials: false`.

    LEVEL OF THIS RULE — please do not upgrade it: this is **own hardening**, not a
    proven standard. GitHub nowhere explicitly recommends `persist-credentials: false`
    (checked on 2026-09-22 against the Secure-Use docs and the README of
    `actions/checkout`). Whoever passes this on names the level.

    WHAT IT BRINGS, EXACTLY: with the default (`true`) checkout stores the token so that
    **every later step in the same job** can read it. Since v6 it lies under
    `$RUNNER_TEMP` instead of in `.git/config` — the risk is thus smaller than the often
    cited `.git/config` justification suggests, but it does not vanish. It matters
    where **foreign code** runs after the checkout: `pip install -e`, a
    build script, a third-party action. The `tj-actions/changed-files` incident is
    the well-known case.

    WHERE IT WOULD BE WRONG: a job that pushes afterwards itself (`git push`, `peaceiris/…`,
    a tag pusher) needs the token in the job. There an exception **with a reason** belongs —
    dict, not list, so the justification stands in the repo:

        ausgenommen={"release.yml:deploy": "pushes the tag itself"}

    The key is `<workflow-file>:<job>`, both without a path.
    """
    ausgenommen = ausgenommen or {}
    treffer = []

    for name, grund in sorted(ausgenommen.items()):
        if not str(grund).strip():
            treffer.append(f"Exception {name!r} without a justification — a reason is mandatory")

    for rel in dateien:
        if not rel.startswith(".github/workflows/") or not rel.endswith((".yml", ".yaml")):
            continue
        inhalt = _lies(root, rel)
        if inhalt is None:
            continue
        datei = os.path.basename(rel)
        job = "?"
        for i, zeile in enumerate(zeilen_wie_grep(inhalt)):
            ohne_kommentar = zeile.split("#", 1)[0]
            # Job names are at indentation depth 2 under `jobs:`.
            m = re.match(r"^  ([A-Za-z_][\w-]*):\s*$", ohne_kommentar)
            if m:
                job = m.group(1)
            if not re.search(r"uses:\s*actions/checkout@", ohne_kommentar):
                continue
            schluessel = f"{datei}:{job}"
            if schluessel in ausgenommen:
                continue
            # `with:` belongs to the step; the step ends at the next `- ` at
            # the same or lower indentation. 12 lines are plenty for that.
            block = "\n".join(zeilen_wie_grep(inhalt)[i:i + 12])
            naechster = re.search(r"\n\s*- ", block)
            if naechster:
                block = block[:naechster.start()]
            if not re.search(r"persist-credentials:\s*false", block):
                treffer.append(f"{rel}:{i + 1} (job {job}): actions/checkout without "
                               f"`persist-credentials: false` — set it or exempt it as "
                               f"'{schluessel}' with a reason")

    unbekannt = {k for k in ausgenommen if ":" not in k}
    for k in sorted(unbekannt):
        treffer.append(f"Exception {k!r} does not have the form '<workflow.yml>:<job>'")

    return treffer


# Vulnerability tools that count as an audit (0.34.0: composer/npm added). `npm audit signatures`
# only checks supply-chain signatures, not known vulnerabilities — that explicitly does NOT count.
_NPM_AUDIT = re.compile(r"\bnpm\s+audit\b(?!\s+signatures)")
_AUDIT_WERKZEUG = re.compile(
    r"\bpip-audit\b|\bgovulncheck\b|\bcomposer\s+audit\b|\bnpm\s+audit\b(?!\s+signatures)")


def _ohne_yaml_kommentare(inhalt: str) -> str:
    """The workflow text without `#` comments, line numbers kept: whole comment lines become empty, and a ` # …`
    tail is cut. Rough on purpose (a `#` inside a quoted string with a space before it is cut too) — it only decides
    which tools a workflow calls, and a quoted ` #` in front of a tool name does not occur in the fleet."""
    return "\n".join(re.sub(r"(^|\s)#.*$", "", z) for z in inhalt.split("\n"))


def pruefe_audit_workflow(root: str, dateien: list[str],
                          ausgenommen: dict[str, str] | None = None) -> list[str]:
    """Does the repo have an armed vulnerability gate? (M6/B1, "building block C", 2026-10-11)

    LEVEL OF THIS RULE: a dependency audit in CI is a **PO decision**
    (E4 = maximum, 2026-10-01), not a proven standard — `repo-standards.md` does not know
    it. Whoever passes this on names the level.

    WHY (M6 hardening backlog): Dependabot does report repo-wide, but a report is
    not a gate — a PR with a vulnerable resolution would go green. The gate looks slightly different in
    each repo — as its own workflow `audit.yml` (C22, FlyingCerts) OR as a job `audit` in
    `ci.yml` — and whether it is *armed* depended on attention until now.
    This check makes the gate's promises mechanically verifiable, so that B1 does not hang on
    memory. Templates: C22 (Python, `pip-audit`), FlyingCerts (Go, `govulncheck`).

    **What counts as an audit** (since 0.31.2 no longer just `audit*.yml`): a workflow under
    `.github/workflows/` that calls `pip-audit` or `govulncheck` — whether its own file or
    a job in `ci.yml`. That way a repo that runs the audit as a job is *really* checked instead of
    exempted. In addition a file `audit*.yml` always counts as an audit carrier (and is then
    checked for also calling a tool).

    Checked on every audit carrier:

    1. **There is one** — otherwise red, unless the repo is exempted with a reason (dict, reason
       mandatory, pattern like `pruefe_persist_credentials`). A repo without dependencies to resolve
       (e.g. collections come from a CI image) enters the reason:

           ausgenommen={"ansible-deploy": "collections in the ci-ansible image, no Python audit"}

       If an audit EXISTS and an exception is set as well, the exception is a false invitation
       (like a dead policy key) → reported.
    2. **A vulnerability tool** is called: `pip-audit`, `govulncheck`, since 0.34.0
       also `composer audit` (PHP) and `npm audit`. **`npm audit signatures` does not count** — it
       checks the supply-chain signatures, not known vulnerabilities (found in a PHP repo, 0.33.0:
       the PHP gate `composer audit --locked` was not recognised, the repo had to exempt).
    3. **The tool list is pinned by hash** — for Python `--require-hashes`, for Go its
       own `audit/go.mod` (up to 0.77.0 `.github/audit/go.mod`, still valid) with `tool …govulncheck`
       (checksums in go.sum). A
       check tool that comes from the index in its newest version on every run is
       itself an unchecked part of the supply chain. `composer audit` must carry `--locked`
       (otherwise it checks a new resolution instead of the shipped composer.lock); composer and
       npm themselves come from the toolchain of the run, there is no list of their own for them.
    4. **No `continue-on-error: true`** in the audit carrier and **no `|| true`** after an
       audit call (0.34.0) — a gate that waves through its own errors is none.
    5. **Zero-case guard — ONLY if the carrier runs a resolution.** If the workflow first resolves
       dependencies (`uv pip compile`, `pip-compile`, `go list`), an empty
       result must go red — otherwise the run checked nothing. Heuristic (as honestly named as
       measured): an `exit 1` together with a count (`-gt 0`/`wc -l`/`grep -c`). If the
       carrier instead audits **finished lockfiles** directly (a Python repo: `pip-audit -r
       requirements.txt`), there is no resolution step that could be empty — then the
       guard is neither needed nor demanded. The heuristic recognises the build form of the templates, not
       every conceivable one.
    """
    ausgenommen = ausgenommen or {}
    treffer: list[str] = []

    for name, grund in sorted(ausgenommen.items()):
        if not str(grund).strip():
            treffer.append(f"Exception {name!r} without a justification — a reason is mandatory")

    # Audit carriers: every workflow that calls a tool, PLUS every file `audit*.yml` (which is then
    # checked for also calling one). (rel, inhalt, ruft_werkzeug).
    traeger: list[tuple[str, str]] = []
    for rel in sorted(dateien):
        if not (rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml"))):
            continue
        ist_audit_datei = bool(re.match(r"\.github/workflows/audit[\w.-]*\.ya?ml$", rel))
        inhalt = _lies(root, rel)
        if inhalt is None:
            if ist_audit_datei:
                traeger.append((rel, ""))
            continue
        # Comments do not run (0.54.0): a release.yml whose COMMENT named pip-audit counted as an audit carrier, and
        # then every continue-on-error in it was forbidden — a false alarm found in TinySesam on 2026-11-22.
        inhalt = _ohne_yaml_kommentare(inhalt)
        if ist_audit_datei or _AUDIT_WERKZEUG.search(inhalt):
            traeger.append((rel, inhalt))

    # Exempted: then there must be NO audit — otherwise the exception is a false invitation
    # (same trap as a dead policy key). `zaehle_fall`, so that `pruefe_etwas_gesehen`
    # does not report the justified empty case as "nothing seen".
    if ausgenommen:
        zaehle_fall(len(ausgenommen))
        if traeger:
            treffer.append(
                f"exception set, but there is an audit after all ({traeger[0][0]}) — "
                "remove the exception, the audit is then checked")
        return treffer

    if not traeger:
        treffer.append(
            "no audit — neither a workflow `.github/workflows/audit*.yml` nor a job that calls "
            "`pip-audit`/`govulncheck`/`composer audit`/`npm audit`. Create a vulnerability gate "
            "(template C22 for Python, FlyingCerts for Go) or, if there is nothing to resolve, "
            "enter it in `ausgenommen` with a reason")
        return treffer

    for rel, inhalt in traeger:
        if re.search(r"continue-on-error:\s*true\b", inhalt):
            treffer.append(f"{rel}: `continue-on-error: true` — a gate that waves through its own "
                           "errors is none")

        hat_pip_audit = bool(re.search(r"\bpip-audit\b", inhalt))
        hat_govulncheck = bool(re.search(r"\bgovulncheck\b", inhalt))
        composer_zeilen = re.findall(r"^.*\bcomposer\s+audit\b.*$", inhalt, re.M)
        hat_npm_audit = bool(_NPM_AUDIT.search(inhalt))
        if not (hat_pip_audit or hat_govulncheck or composer_zeilen or hat_npm_audit):
            hinweis = (" (`npm audit signatures` only checks supply-chain signatures, no "
                       "known vulnerabilities — does not count)" if "npm audit signatures" in inhalt else "")
            treffer.append(f"{rel}: calls no vulnerability tool — `pip-audit` (Python), "
                           f"`govulncheck` (Go), `composer audit` (PHP) or `npm audit`{hinweis}")
            continue

        # A tool call with `|| true` waves through its findings just like continue-on-error.
        for zeile in re.findall(r"^.*$", inhalt, re.M):
            if _AUDIT_WERKZEUG.search(zeile) and re.search(r"\|\|\s*true\b", zeile):
                treffer.append(f"{rel}: audit call with `|| true` — a gate that waves through its own "
                               f"findings is none: {zeile.strip()[:80]}")

        # composer checks the committed lock file only with `--locked`; without it, it resolves anew and
        # then checks a state the repo does not ship. composer itself comes from the
        # image/toolchain of the run (like python for pip-audit), there is no own tool list
        # for it.
        for zeile in composer_zeilen:
            if "--locked" not in zeile:
                treffer.append(f"{rel}: `composer audit` without `--locked` — then checks a new "
                               "resolution instead of the shipped composer.lock")

        if hat_pip_audit and "--require-hashes" not in inhalt:
            treffer.append(f"{rel}: `pip-audit`, but the tool list is not pinned by hash "
                           "— `--require-hashes` is missing (check tool otherwise itself an "
                           "unchecked part of the supply chain)")
        if hat_govulncheck:
            # Since 0.78.0 `audit/go.mod` (GitHub rejects Dependabot gomod PRs under /.github, dependabot-core
            # #15237); the old place still counts here, `golang.pruefe_go_werkzeuge` flags it in Go-variant repos.
            go_mod = next((p for p in ("audit/go.mod", ".github/audit/go.mod") if p in dateien), "audit/go.mod")
            go_mod_inhalt = _lies(root, go_mod) if go_mod in dateien else None
            # Single line (`tool …/govulncheck`) OR block (`tool ( … )`, which is how `go get -tool` writes several
            # tools). Up to 0.37.0 only the single line — a valid go.mod in block form was red (false positive,
            # found 2026-10-22 on the first Go repo with two tools).
            if go_mod_inhalt is None or not re.search(
                    r"^\s*tool\b[^\n(]*govulncheck|^\s*tool\s*\([^)]*govulncheck[^)]*\)", go_mod_inhalt, re.M):
                treffer.append(f"{rel}: `govulncheck` without a pinned tool module — "
                               "`audit/go.mod` with `tool …govulncheck` (checksums "
                               "in go.sum) is missing")

        # Zero-case guard ONLY with a resolution step (see docstring): if the carrier audits
        # finished lockfiles directly, nothing can be "resolved empty".
        loest_auf = bool(re.search(r"uv pip compile|pip-compile|pip compile|go list", inhalt))
        if loest_auf:
            hat_exit1 = bool(re.search(r"\bexit\s+1\b", inhalt))
            hat_zaehlung = bool(re.search(r"-gt\s+0\b|wc\s+-l\b|grep\s+-c", inhalt))
            if not (hat_exit1 and hat_zaehlung):
                treffer.append(f"{rel}: resolution step without zero-case guard — a run "
                               "that resolves nothing must go red (`exit 1` together with a "
                               "count such as `-gt 0`/`wc -l`/`grep -c`)")

    return treffer


def _ist_code_kette(text: str, treffer) -> bool:
    """Is the finding in an attribute/method chain rather than a hostname?

    The telltale part comes AFTER, not before: `merkmale.de.forEach(fn)`
    starts with `merkmale`, which is not preceded by a dot — only `.forEach(` makes
    the chain recognisable. A hostname is never continued with `.name(`.
    """
    davor = text[max(0, treffer.start() - 1):treffer.start()]
    if davor == ".":
        return True

    wert = treffer.group(0)
    # UPPERCASE = code or file convention, not a hostname. Proven on
    # `log.Info(` / `entry.Info(` (Go, FlyingCerts) and `README.de in sync.`
    # (prose in C22's CLAUDE.md) — three false positives from one run.
    # ⚠️ LIMIT, accepted knowingly: a host written in MIXED case
    # (`Auer.AT`) slips through. The real finding that triggered this check
    # was lowercase, and that is how hostnames practically always are written. A
    # false positive teaches people to bypass the check; this gap does not.
    if wert != wert.lower():
        return True

    rest = text[treffer.end():treffer.end() + 40]
    # `log.info(` is a call, not a host — even entirely lowercase.
    if rest.startswith("("):
        return True
    # A longer DOTTED NAME continues (since 0.22.2): `route('neu.org.update')` yields the
    # candidate `neu.org`, because the regular expression stops before `.update`. A hostname ends
    # on its TLD, it is not continued with a name segment. The limit is at three
    # characters: `kunde.co.uk` (continuation `.uk`) remains a host and thus red.
    if re.match(r"\.[A-Za-z_][\w-]{2,}", rest):
        return True
    # Laravel/Blade (since 0.22.2): view, route, config and translation keys are
    # dotted names, not addresses (`@extends('layouts.app')`, `View::composer('layouts.app', …)`).
    # Measured on a Laravel repo: 12 of the candidates outside the research dossiers were
    # exactly that.
    davor_zeile = text[max(0, treffer.start() - 60):treffer.start()].rsplit("\n", 1)[-1]
    if re.search(r"(?:\b(?:view|route|config|trans|trans_choice|__|asset|mix|vite)"
                 r"|@(?:extends|include\w*|component|each|livewire|section|yield)"
                 r"|\b[A-Z]\w*::\w+|->(?:name|prefix|view))\(\s*['\"]$", davor_zeile):
        return True
    # Translation lookups (since 0.87.0): an i18n key is a dotted name whose last part may happen to be a
    # TLD (`day.error.info`, `tab.ai`, `grp.app`). Found in three repos (Go `h.t(r, "…")`, Jinja `t['…']`).
    # Only the CALL/LOOKUP form counts, so a host passed to any other function stays red.
    if _I18N_DAVOR.search(davor_zeile):
        return True
    return bool(re.match(r"\.[A-Za-z_]\w*\s*[(=]", rest))


def _code_maske(inhalt: str) -> bytearray:
    """1 for every character that is plain CODE (outside strings and comments), else 0.

    A small scanner for C-like sources, not a parser. Every doubt falls to 0 (= checked like text): a quote
    inside a regex literal or a Rust lifetime (`'a`) opens a "string" up to the end of the line, so the rest
    of that line is still checked. `'`/`"` strings end at a newline; backtick strings span lines (JS template
    literals, Go raw strings).
    ⚠️ NAMED LIMIT: a Rust raw string with an inner quote (`r#"a "b" c"#`) ends early for the scanner; a host
    after the inner quote would count as code.
    """
    maske = bytearray(len(inhalt))
    i, n, zustand = 0, len(inhalt), ""
    while i < n:
        c = inhalt[i]
        if zustand == "":
            if c == "/" and inhalt.startswith("//", i):
                zustand = "z"
            elif c == "/" and inhalt.startswith("/*", i):
                zustand, i = "b", i + 1
            elif c in "'\"`":
                zustand = c
            else:
                maske[i] = 1
        elif zustand == "z":
            if c == "\n":
                zustand = ""
        elif zustand == "b":
            if c == "*" and inhalt.startswith("*/", i):
                zustand, i = "", i + 1
        else:  # inside a string
            if c == "\\":
                i += 1
            elif c == zustand or c == "\n" and zustand != "`":
                zustand = ""
        i += 1
    return maske


def katalog_schluessel(root: str, dateien: list[str], policy: dict) -> frozenset[str]:
    """Keys of the repo's translation catalogs (JSON/YAML/TOML/PO files and Python dicts under a catalog path).

    Kit 0.87.0: a template may name a key without any lookup in front of it — Jinja
    `{% for id, key in [('ai', 'tab.ai')] %}` in a real repo. The key is known from the catalog, so it counts
    as a key wherever it appears. Only KEYS are collected, never values: a catalog value may be a real host
    (`"footer.contact": "<customer>.at"`) and stays red.
    """
    schluessel: set[str] = set()
    for rel, inhalt in _texte(root, dateien, policy):
        if not _KATALOG_PFAD.search(rel):
            continue
        if rel.endswith(".py"):
            try:
                baum = ast.parse(inhalt)
            except SyntaxError:
                continue
            for k in ast.walk(baum):
                if isinstance(k, ast.Dict):
                    schluessel |= {kk.value for kk in k.keys
                                   if isinstance(kk, ast.Constant) and isinstance(kk.value, str)}
        elif rel.endswith(".json"):
            schluessel |= set(re.findall(r'"([^"\\\n]+)"\s*:', inhalt))
        elif rel.endswith((".yaml", ".yml", ".toml")):
            schluessel |= set(re.findall(r"^\s*[\"']?([\w.-]+)[\"']?\s*[:=]", inhalt, re.M))
        elif rel.endswith((".po", ".pot")):
            schluessel |= set(re.findall(r'^msgid\s+"([^"]+)"', inhalt, re.M))
    return frozenset(schluessel)


def _host_kandidaten(inhalt: str, ist_python: bool, rel: str = "",
                     schluessel: frozenset[str] = frozenset()) -> set[str]:
    """Host-name candidates from a file's content — code constructs stay out.

    TWO STEPS, not one. For Python the AST narrows the **set** (only
    string literals and comments, no identifier noise). The **form** of every
    candidate is checked afterwards anyway — because embedded JavaScript code sits
    in a Python string and is a perfectly normal literal to the AST.

    Shown on C22's `gallery/build.py`: `merkmale.de.forEach(…)` sits there in a
    Python string. The first draft relied on the AST alone and reported it
    as a host — so the version without a form check was just as wrong as one without an AST.
    """
    def aus_text(text: str, maske: bytearray | None = None) -> set[str]:
        return {m.group(0) for m in _HOST_RE.finditer(text)
                if not _ist_code_kette(text, m)
                and not (maske is not None and maske[m.start()])
                and m.group(0) not in schluessel}

    if ist_python:
        try:
            baum = ast.parse(inhalt)
        except SyntaxError:
            return aus_text(inhalt)
        # dict KEYS are lookup tokens, not values — and never a host name.
        # Reported 2026-09-23: `{"admin.app": "App"}` in a translation catalog. The AST
        # sees a string literal, exactly the set one wants to extract; the
        # POSITION tells it apart.
        # ⚠️ Only the keys, not the whole dict: the real finding that triggered this check
        # was a dict VALUE (`{"domains": "<kunde>.at"}`). Whoever skips dict literals
        # wholesale hides exactly the case they were built for.
        dict_schluessel = set()
        for k in ast.walk(baum):
            if isinstance(k, ast.Dict):
                for kk in k.keys:
                    if isinstance(kk, ast.Constant) and isinstance(kk.value, str):
                        dict_schluessel.add(kk.value)
            # First argument of a translation call (`t("tab.ai")`, `_("…")`, `self.t("…")`), since 0.87.0.
            elif isinstance(k, ast.Call) and k.args:
                name = getattr(k.func, "id", None) or getattr(k.func, "attr", None)
                erstes = k.args[0]
                if name in _I18N_FUNKTIONEN and isinstance(erstes, ast.Constant) \
                        and isinstance(erstes.value, str):
                    dict_schluessel.add(erstes.value)
        roh: set[str] = set()
        for k in ast.walk(baum):
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                if k.value in dict_schluessel:
                    continue
                roh |= aus_text(k.value)
        for zeile in zeilen_wie_grep(inhalt):
            if "#" in zeile:
                roh |= aus_text(zeile.split("#", 1)[1])
        return roh
    if rel.endswith(_C_ARTIG):
        return aus_text(inhalt, _code_maske(inhalt))
    return aus_text(inhalt)

def pruefe_blanke_adressen(root: str, dateien: list[str], policy: dict,
                           zusaetzliche_hosts: list[str] | None = None,
                           grundstock: list[str] | None = None,
                           belegstellen: list[str] | None = None) -> list[str]:
    """Foreign host names WITHOUT a preceding `https://` — the gap a customer name slipped through.

    WHY (2026-09-22): In a **public** repo a real company name
    and two really registered `.at` domains stood as test fixtures. Nothing reported it:
    `pruefe_adressen` only looks for URLs **with a scheme**, and the pattern in
    `pruefe_private_infrastruktur` requires **three** name parts (`sub.domain.tld`) —
    a bare second-level domain falls through both.

    `grundstock` is the list, **reviewed once** by a human, of the hosts that already
    stand in the repo and are fine. From then on every NEW address is red.
    ⚠️ It must not be generated and committed automatically — that is exactly how you bless the
    next real customer name (the same trap as a baseline that grows
    because nobody looks).

    FOUR TRAPS, all measured in real places — the tests pin them down:
    1. File names with a language code: `login.de.html` yields `login.de`. The finding
       sits at the **start** of the name, where an extension filter does not look.
    2. JavaScript in a Python string — see `_host_kandidaten`.
    3. Short attribute names that are TLDs (`obj.it`). Counter-check: `self.cfg.base_url`,
       `d.get`, `sys.exit` do NOT trigger, because `url`/`get`/`exit` are not TLDs.
    4. Attacker placeholders of the form `evil.<tld>` / `attacker.<tld>` are **really
       registered** domains. They belong on `.example`/`.invalid`/`.test`, NOT
       on an allow list. (Deliberately written here without the real ending:
       this file is copied into public repos after `repokit sync`, and a
       negative example in plain text would be the same problem there that it describes.)
    """
    erlaubt_liste = list(policy["erlaubte_hosts"]) + list(zusaetzliche_hosts or [])
    erlaubt = re.compile(r"(?:^|\.)(?:" + "|".join(erlaubt_liste) + r")$", re.IGNORECASE)
    gesegnet = {h.lower() for h in (grundstock or [])}

    schluessel = katalog_schluessel(root, dateien, policy)
    treffer = []
    for rel, inhalt in _texte(root, dateien, policy):
        if _ist_generiert(rel, policy) or _ist_belegstelle(rel, belegstellen):
            continue
        for host in sorted(_host_kandidaten(inhalt, rel.endswith(".py"), rel, schluessel)):
            klein = host.lower()
            if klein in gesegnet or erlaubt.search(host):
                continue
            if _ist_eigene_identitaet(host, policy):
                continue
            # Trap 1: the finding is a PREFIX of a file name (`login.de.html`).
            if re.search(rf"{re.escape(host)}\.[a-z0-9]{{1,5}}\b", inhalt, re.IGNORECASE):
                continue
            # Path component (`scripts/check.sh`) or file extension at the end of a word.
            if re.search(rf"[\w./-]/{re.escape(host)}\b", inhalt):
                continue
            treffer.append(f"{rel}: {host} — foreign host name without scheme. Make it neutral "
                           f"(RFC 2606: .example/.invalid/.test) or, if it belongs "
                           f"there, add it to the baseline after review")
    return sorted(set(treffer))


def pruefe_belegstellen_eng(root: str, dateien: list[str],
                            belegstellen: list[str] | None = None) -> list[str]:
    """Does an evidence-path pattern also hit code or configuration?

    WHY (2026-09-23): An evidence path exempts directories from the address checks.
    That is right — and it is the next masking trap. Shown on a customer repo:
    67 address findings lay in `docs/claude`, **all in the same file**, which carried the only
    real infrastructure finding. A blanket `docs/**` would have hidden it with the same
    motion that removes the false positives.

    *The masking trap only changes its costume: first `erlaubte_hosts`, then `belegstellen`.*

    ⚠️ **WHAT THIS CHECK CANNOT DO — and why it does not try.** The first draft
    also had a SHARE threshold: a pattern covering more than a quarter of the files
    was supposedly too broad. On its first run it flagged `docs/research/` — a directory that
    IS exactly one correct evidence path. In the customer repo it covers 659 of 1331 files,
    i.e. 49%; for a documentation-heavy product a high share is **normal**. The
    threshold would thus have forbidden the right evidence path and not found the wrong one.
    It was dropped without replacement.

    **Whether a directory contains ONLY evidence is not mechanically decidable.** The
    file that carried the real finding was a `.md` like all the others in it. So exactly one
    criterion remains, and it is a structural one: **a pattern that hits code or
    configuration is too broad** — there an address stands as a setting, not as
    evidence. The rest is review by a human, and the list belongs accordingly narrow.
    """
    treffer = []
    zaehle_fall(len(belegstellen or []))
    if not belegstellen:
        return treffer
    code = (".py", ".sh", ".yml", ".yaml", ".go", ".php", ".js", ".ts", ".toml",
            ".cfg", ".ini", ".env", ".sql", ".tf", ".j2")
    for muster in belegstellen:
        try:
            pat = re.compile(muster)
        except re.error as fehler:
            treffer.append(f"Evidence path {muster!r} is not a valid expression: {fehler}")
            continue
        getroffen = [d for d in dateien if pat.search(d)]
        if not getroffen:
            treffer.append(f"Evidence path {muster!r} matches no file at all — "
                           f"outdated or typo? An exception without effect "
                           f"feigns diligence.")
            continue
        mit_code = sorted(d for d in getroffen
                          if d.endswith(code)
                          or os.path.basename(d) in ("Dockerfile", "Makefile"))
        if mit_code:
            treffer.append(
                f"Evidence path {muster!r} also hits code/configuration "
                f"({', '.join(mit_code[:3])}{' …' if len(mit_code) > 3 else ''}) — there "
                f"an address stands as a setting, not as evidence, and the exception would "
                f"hide it. Narrow it.")
    return treffer



# The shipped checks — EXPLICITLY, not by introspection.
#
# WHY THIS TABLE (2026-09-23): `pruefe_kit_prueffunktionen_gerufen` collected its target list via
# `inspect.getmembers(sys.modules[__name__])` and filtered on the prefix
# `pruefe_`. It thus saw only functions of THIS module with THIS name — and overlooked
# `manifest.pruefe` entirely: another module, and it is called `pruefe`, not `pruefe_…`.
#
# Consequence, measured: a repo carried the manifest check in its tree and **never** called it. Exactly the
# corpse the guard is built against — it did not report it. The sentence from its
# own docstring ("a check nobody calls is none") did not hold for itself.
#
# The lesson is more general than the case: **whoever defines "what counts as a check" implicitly via a
# naming convention builds the blindness in.** That is why it stands here as a list.
# Whoever adds a check enters it — and `pruefe_tabelle_vollstaendig` below
# compares the table against the module, so that this does not hinge on good intentions either.
# Kit modules that only come into the repo on request — module -> with what. If such a module is missing, that is no finding.
OPTIONALE_MODULE: dict[str, str] = {"golang": "repokit sync --go (0.38.0)",
                                     "rust": "repokit sync --rust (0.49.0)",
                                     "node": "repokit sync --node (0.49.0)",
                                     "browser": "repokit sync --browser (0.101.0)"}

AUSGELIEFERTE_PRUEFUNGEN: list[tuple[str, str]] = [
    ("manifest", "pruefe"),
    # Required, because it needs nothing but the repo — and because its cut is measured across ALL eight
    # repos (2026-09-24): 7 clean, one red, and the red one is a real,
    # documented finding. The obvious broad version ("every job with write permissions hangs
    # on the tag") would have wrongly flagged 7 of 9 hot jobs — Pages deploy, CI image, cleanup.
    ("hygiene", "pruefe_veroeffentlichen_am_tag"),
    # The COLLECTOR function, not its parts — it is the shipped interface.
    #
    # ⚠️ CORRECTION 0.17.1, and the lesson is bitter because it is my own: 0.17.0
    # carried `pruefe_backlog` and `pruefe_keine_zyklen` here individually, with the reasoning
    # "measured across seven repos, called in NONE". The measurement was a grep for
    # `pruefe_backlog\s*\(` — and `backlog.alle_pruefungen()` calls both. ALL seven
    # repos called them, then, via exactly the interface built for that.
    #
    # The number was a tool artifact, not a finding. And it is THE SAME mistake this whole
    # guard is built against — "function is not caller" — only once
    # around the corner: whoever searches for the function's name does not find the call that
    # goes through a collector function. It stood out immediately at the rollout, because six repos
    # turned red at the same time. *Six simultaneous false positives are a finding about the
    # check, not about the repos.*
    ("backlog", "alle_pruefungen"),
    # Component C of the hardening backlog (M6/B1): needs nothing but the repo, so it checks the
    # CALLING repo. It is a hygiene function and is already demanded there via introspection;
    # the entry here makes the demand explicit and documents that it is
    # REQUIRED (a repo without dependencies to resolve exempts it with a reason). The
    # tool runs in the repo CI (`audit.yml`), not here — this check only proves that it
    # exists and is armed.
    ("hygiene", "pruefe_audit_workflow"),
    # Go variant (0.38.0, PO 2026-10-22): `golang.py` only exists in repos that chose `repokit sync --go` —
    # so required only there (the demand applies only if the module is in the repo, see above).
    ("golang", "pruefe_go_werkzeuge"),
    ("golang", "pruefe_dependabot_go"),
    ("golang", "pruefe_go_check_verdrahtet"),
    # Rust and Node variant (0.49.0, PO 2026-11-06): like Go — required only where the module exists.
    ("rust", "pruefe_rust_toolchain"),
    ("rust", "pruefe_rust_deny"),
    ("rust", "pruefe_dependabot_rust"),
    ("rust", "pruefe_rust_check_verdrahtet"),
    ("node", "pruefe_node_paket"),
    ("node", "pruefe_dependabot_node"),
    ("node", "pruefe_node_check_verdrahtet"),
    # Browser variant (todo @6cdedc): required only where `browser.py` is (`repokit sync --browser`).
    ("browser", "pruefe_feste_pausen"),
]

# Offered, but NOT required — and each with the reason why not.
#
# The distinction is needed because "shipped" means two different things.
# A hygiene or backlog check needs nothing but the repo; whoever does not call it
# simply leaves it lying. A header checker needs an **HTTP response** — a repo
# without a web service cannot call it, and demanding it there would force five
# exceptions with reasons into every repo. An exception list that is five lines
# long in every repo is again exactly the masking trap the guard is built against.
#
# ⚠️ This list is NOT a drawer for inconvenient things. The reason must concern the form of the
# function ("needs a response that only a running app delivers"),
# not the convenience of the repo ("we have not built it in yet") — the latter
# belongs as an exception WITH a reason in the respective repo, where it stays visible.
KIT_WERKZEUGE: list[tuple[str, str, str]] = [
    ("textpruefung", "pruefe",
     ("runs in every repo through `hygiene.pruefe_texte` (since 0.35.0) — the wrapper counts the cases; the "
      "building block itself stays callable without repo context (CLI, dokutool)")),
    ("automerge", "pruefe",
     ("runs in every repo through `manifest.pruefe` (since 0.30.0) — a demand of its own "
      "would mean checking the same workflow twice")),
    ("wiederholung", "pruefe",
     ("runs in every repo through `manifest.pruefe` (since 0.59.0), like automerge — a demand of its own would "
      "check the same workflow twice")),
    ("binaerdateien", "pruefe",
     ("runs in every repo through `manifest.pruefe` (since 0.84.0), like automerge and wiederholung — a demand of "
      "its own would make every repo wire the same call")),
    ("hygiene", "pruefe_dateien_geschlossen",
     ("checks the kit source itself, not the calling repo — it belongs in repokit's "
      "own suite, and that is where it runs")),
    ("hygiene", "pruefe_zeilennummern_wie_grep",
     ("checks the kit source itself, not the calling repo — it belongs in repokit's "
      "own suite, and that is where it runs")),
    ("headers", "pruefe_cookie_flags",
     "needs parsed Set-Cookie headers of a real response"),
    ("headers", "pruefe_security_header",
     "needs the response headers of a running service"),
    ("headers", "pruefe_csp", "needs a CSP value from a response"),
    ("headers", "pruefe_hsts",
     "belongs on the proxy/deploy level, not in an app suite (see docstring)"),
    ("headers", "pruefe_kein_versions_leak",
     "needs the response headers of a running service"),
    ("hygiene", "pruefe_fixture_deckt_muster",
     ("checks the KIT against its own fixture, not a repo — it runs in "
      "repokit's check.sh; the repos inherit the result via `repokit muster`")),
]


def pruefe_policy_schluessel_gelesen(policy: dict,
                                     kit_verzeichnis: str | None = None) -> list[str]:
    """Does the policy carry a key that NO kit module reads?

    WHY (2026-09-23, found in our own 0.17.0): The policy got the key
    `belegstellen` with an empty default — and **nothing read it**. The evidence paths go
    as a parameter into the call (`pruefe_blanke_adressen(..., belegstellen=[...])`), exactly
    like `grundstock`, because the policy file is guarded by the manifest: a repo that
    enters there breaks its own manifest check.

    The dead key was thus not merely useless, it was a **false invitation** —
    it pointed to the one place where a repo can NOT enter its evidence paths.

    The same kind of finding as "shipped is not called", only for **data** instead of
    functions: *a configuration value nobody reads is no configuration — it is
    a promise that redeems nothing.*

    Checked by text search for `policy["<name>"]` and `policy.get("<name>")` across all
    kit modules. Keys beginning with `_` are comments and do not count.
    """
    treffer = []
    wurzel = kit_verzeichnis or HIER
    quellen = []
    for datei in sorted(glob.glob(os.path.join(wurzel, "*.py"))):
        try:
            with open(datei, encoding="utf-8") as fh:
                quellen.append(fh.read())
        except OSError as fehler:
            treffer.append(f"Kit module {os.path.basename(datei)} not readable: {fehler}")
    quelle = "\n".join(quellen)
    if not quelle:
        treffer.append("No kit module found — the check would have measured nothing "
                       "and would be green for the wrong reason")
        return treffer

    zaehle_fall(sum(1 for k in policy if not str(k).startswith("_")))
    for name in sorted(k for k in policy if not str(k).startswith("_")):
        muster = (rf'\[\s*["\']{re.escape(name)}["\']\s*\]'
                  rf'|\.get\(\s*["\']{re.escape(name)}["\']')
        if not re.search(muster, quelle):
            treffer.append(
                f"Policy key {name!r} is read by no kit module — remove it "
                f"or wire it up. A value nobody reads is a promise that "
                f"redeems nothing; if it stands in a place a repo MAY NOT change "
                f"(manifest), it is also a false invitation.")
    return treffer


def pruefe_zeilennummern_wie_grep(kit_verzeichnis: str | None = None) -> list[str]:
    """No kit check may use `splitlines()` where it counts lines.

    WHY (register 2026-09-23, fixed 2026-09-24): `splitlines()` also splits at U+2028,
    U+2029, U+0085, ``\v``, ``\f`` and U+001C-1E. A single such character in a
    file shifts EVERY line number reported after it — measured: reported ``:1610``,
    meant 1606. Twelve places in this module were affected, not one; that is why there
    is [`zeilen_wie_grep`](#) and why it is enforced here instead of remembered.

    *A guard that names the location wrongly costs exactly the trust it is meant to
    build — and one searches in the wrong place.*

    Checked via **AST**, not in the line text: a `splitlines` in the docstring (the
    reasoning stands there) is not a call. This very difference has once already produced a
    false positive.
    """
    import ast as _ast
    verz = kit_verzeichnis or os.path.dirname(os.path.abspath(__file__))
    treffer: list[str] = []
    for name in sorted(os.listdir(verz)):
        if not name.endswith(".py") or name == "__init__.py":
            continue
        pfad = os.path.join(verz, name)
        try:
            # `with`, not `open(...).read()`: otherwise CodeQL reports `py/file-not-closed`,
            # and in EVERY repo that carries this copy — reported from the
            # TinySesam session on the day of delivery. The fix belongs in the source,
            # not in seven dismissed alerts.
            with open(pfad, encoding="utf-8") as fh:
                baum = _ast.parse(fh.read())
        except (OSError, SyntaxError) as fehler:
            treffer.append(f"{name}: not readable ({fehler}) — not checked")
            continue
        zaehle_fall()
        for knoten in _ast.walk(baum):
            if isinstance(knoten, _ast.Call) and isinstance(knoten.func, _ast.Attribute) \
                    and knoten.func.attr == "splitlines":
                treffer.append(f"{name}:{knoten.lineno}: splitlines() — "
                               "use zeilen_wie_grep() (U+2028 shifts the number)")
    return treffer


# What PUBLISHES in a workflow? Recognized by the ACTION, not by the name.
#
# The trap comes from the TinySesam session (2026-09-24): its first version recognized the
# PyPI job by `name: pypi` — and fired on `name: pypi-dist`, an ARTIFACT NAME in the
# build job. *A guard that recognizes by name hits everything that is called similarly.*
_VEROEFFENTLICHT: list[tuple[str, str]] = [
    (r"gh\s+release\s+create", "gh release create"),
    (r"docker/login-action", "docker/login-action"),
    (r"pypa/gh-action-pypi-publish", "pypi-publish"),
    (r"actions/attest", "actions/attest*"),
    (r"twine\s+upload", "twine upload"),
    (r"docker/build-push-action", "build-push-action"),
]
# Pure setup does not count as "the dry run checks something".
_NUR_AUFBAU = re.compile(r"actions/(checkout|setup-|cache|download-artifact|upload-artifact)"
                         r"|docker/setup-")
_AM_TAG = re.compile(r"ref_type\s*==\s*'tag'|startsWith\(github\.ref,\s*'refs/tags")
# REHEARSAL (since 0.30.0, PO 2026-10-11 “automate everything without anything breaking”): A
# step that runs ONLY without a tag and drives the same action against a throwaway target (local
# registry, local package server, sample file) publishes nothing — it exercises the action on
# every PR so that its update may merge itself. Allowed only without a real target and without
# a secret; creating a release is never a rehearsal.
_GENERALPROBE = re.compile(r"ref_type\s*!=\s*'tag'")


def _ist_generalprobe(bedingung: str) -> bool:
    """Does a step/job run ONLY without a tag? `ref_type != 'tag'` is not enough if a `||` stands
    next to it: `… || github.ref_type != 'tag'` also runs on the tag (TinySesam `image`, found 0.30.2)."""
    return bool(_GENERALPROBE.search(bedingung)) and "||" not in bedingung
_ECHTES_ZIEL = re.compile(r"ghcr\.io|docker\.io|registry-1\.|pypi\.org|secrets\.|github\.token"
                          r"|subject-name\s*:|push-to-registry\s*:\s*true", re.I)
_NIE_PROBE = ("gh release create", "twine upload")


def _workflow_bloecke(inhalt: str) -> tuple[bool, list[dict]]:
    """(is_tag_workflow_with_button, [{name, if, steps:[{text, if}]}]) — WITHOUT PyYAML.

    Deliberately textual: `yaml` only exists in `ci-ansible` and `ci-runner-tools`, NOT in
    `ci-python-web`, `ci-go` and `ci-php` (measured 2026-09-24). A check that ends there
    with an ImportError or skips itself is none — "skip is not green".
    """
    zeilen = zeilen_wie_grep(inhalt)
    tiefe = lambda z: len(z) - len(z.lstrip(" "))          # noqa: E731 — local, one line

    # --- on: … tags: + workflow_dispatch?
    in_on = False
    hat_tags = hat_knopf = False
    for z in zeilen:
        if re.match(r"^on:", z):
            in_on = True
            continue
        if in_on:
            if z.strip() and tiefe(z) == 0:
                in_on = False
            else:
                if re.match(r"^\s+tags:", z):
                    hat_tags = True
                if re.match(r"^\s+workflow_dispatch:", z):
                    hat_knopf = True
    # Short form `on: [push]` carries no tags — then the check does not apply.

    # --- jobs:
    jobs: list[dict] = []
    in_jobs = False
    job: dict | None = None
    job_tiefe = None
    schritt: dict | None = None
    if_offen: tuple[dict, int] | None = None
    for z in zeilen:
        if re.match(r"^jobs:", z):
            in_jobs = True
            continue
        if not in_jobs:
            continue
        if z.strip() and tiefe(z) == 0:                    # next top-level key
            break
        m = re.match(r"^(\s+)([A-Za-z_][\w-]*):\s*$", z)
        if m and (job_tiefe is None or len(m.group(1)) == job_tiefe):
            job_tiefe = len(m.group(1))
            job = {"name": m.group(2), "if": "", "steps": []}
            jobs.append(job)
            schritt = None
            continue
        if job is None:
            continue
        # Continuation of a multi-line `if: >` / `if: |` (lost until 0.30.0: the condition
        # then stood empty, and a job with `if: >-` on the tag counted as uncovered).
        if if_offen is not None:
            if z.strip() and tiefe(z) > if_offen[1]:
                if_offen[0]["if"] += " " + z.strip()
                if schritt is not None:
                    schritt["text"] += "\n" + z
                continue
            if_offen = None
        # Step start: "- " deeper than the job name
        if re.match(r"^\s+-\s", z) and tiefe(z) > job_tiefe:
            schritt = {"text": z, "if": ""}
            job["steps"].append(schritt)
            # `- if: …` as the FIRST key of the step (overlooked until 0.30.0: the step counted
            # as uncovered — a false positive, found while building the rehearsal).
            mif = re.match(r"^(\s+)-\s+if:\s*(.*)$", z)
            if mif:
                schritt["if"] += " " + mif.group(2)
                if mif.group(2).strip() in (">", ">-", "|", "|-"):
                    if_offen = (schritt, len(mif.group(1)) + 2)
            continue
        mif = re.match(r"^(\s+)if:\s*(.*)$", z)
        if mif:
            ziel = schritt if schritt is not None else job
            ziel["if"] += " " + mif.group(2)
            if mif.group(2).strip() in (">", ">-", "|", "|-"):
                if_offen = (ziel, len(mif.group(1)))
            if schritt is not None:
                schritt["text"] += "\n" + z
            continue
        if schritt is not None:
            schritt["text"] += "\n" + z
        else:
            job["if"] += ""                                 # other job keys: uninteresting
            if re.match(r"^\s+environment:", z):
                job["environment"] = z.split(":", 1)[1].strip() or "?"
            if re.match(r"^\s+continue-on-error:\s*true\b", z):
                job["continue_on_error"] = True
    return (bool(hat_tags and hat_knopf), jobs)


# Attestation retry (0.54.0, PO 2026-11-22): Sigstore writes the transparency log entry, and reading it back right
# away sometimes returns `error fetching tlog entry - (404) Not Found` (seen 2026-10-29 and twice on 2026-11-22).
# The actions have no retry input (actions/attest and attest-build-provenance v4.2.2, action.yml), and a `uses:` step
# cannot be repeated natively, so the retry is a chain of steps:
#
#   - id: attest-1                 # attempt 1, continue-on-error: true
#   - if: steps.attest-1.outcome == 'failure'   run: sleep 20
#   - id: attest-2                 # same condition, continue-on-error: true
#   - if: steps.attest-2.outcome == 'failure'   run: sleep 60
#   - (attempt 3)                  # same condition on attest-2, NO continue-on-error -> red if it fails too
#
# `outcome` is the result before continue-on-error, `conclusion` the one after; a skipped step has outcome `skipped`,
# so every later link stays quiet once one attempt succeeded.
_ATTEST_USES = re.compile(r"^\s*(?:-\s+)?uses:\s*actions/attest", re.M)
_STEP_ID = re.compile(r"^\s*(?:-\s+)?id:\s*['\"]?([\w-]+)", re.M)
_STEP_COE = re.compile(r"^\s*(?:-\s+)?continue-on-error:\s*true\b", re.M)
_NACH_FEHLSCHLAG = re.compile(r"steps\.([\w-]+)\.outcome\s*==\s*'failure'")
_PAUSE = re.compile(r"\bsleep\s+(\d+)")


def _beglaubigung_wiederholt(rel: str, job: dict, probe_job: bool) -> list[str]:
    """Findings on the attestation retry chain of one job (see the comment above)."""
    treffer: list[str] = []
    schritte = job["steps"]
    beglaubigt = [i for i, s in enumerate(schritte) if _ATTEST_USES.search(s["text"])]
    if not beglaubigt:
        return treffer
    wo = f"{rel}:{job['name']}"
    if job.get("continue_on_error"):
        treffer.append(f"{wo}: job-level `continue-on-error: true` on a job that attests — it would hide a failed "
                       "last attempt")
    ids = {i: (m.group(1) if (m := _STEP_ID.search(schritte[i]["text"])) else None) for i in beglaubigt}
    lockert = {i: bool(_STEP_COE.search(schritte[i]["text"])) for i in beglaubigt}
    nach = {i: _NACH_FEHLSCHLAG.findall(schritte[i]["if"]) for i in beglaubigt}
    for i in beglaubigt:
        sid = ids[i]
        # A follow-up attempt behind a strict step never runs: the strict step's failure already ends the job.
        for vorher in nach[i]:
            vorg = next((j for j in beglaubigt if j < i and ids[j] == vorher), None)
            if vorg is not None and not lockert[vorg]:
                treffer.append(f"{wo}: attempt after `{vorher}` never runs — `{vorher}` has no continue-on-error")
        ist_anfang = not any(any(ids[j] == v for j in beglaubigt if j < i) for v in nach[i])
        probe = probe_job or _ist_generalprobe(schritte[i]["if"])
        if probe and ist_anfang and not lockert[i]:
            treffer.append(f"{wo}: rehearsal attestation without retry — Sigstore's transparency log answers 404 "
                           "now and then; attempt 1 with `id` and continue-on-error, pause, further attempts, the "
                           "last one strict (kit README, \"Attestation retry\")")
        if not lockert[i]:
            continue
        if not sid:
            treffer.append(f"{wo}: attestation with continue-on-error but without `id` — the next attempt cannot "
                           "refer to its outcome")
            continue
        folge = next((j for j in beglaubigt if j > i and sid in nach[j]), None)
        if folge is None:
            treffer.append(f"{wo}: last attempt `{sid}` carries continue-on-error — the last attempt must be "
                           "strict, or a failed attestation turns green")
            continue
        pausen = [int(m.group(1)) for s in schritte[i + 1:folge]
                  if sid in _NACH_FEHLSCHLAG.findall(s["if"]) and not _ATTEST_USES.search(s["text"])
                  for m in [_PAUSE.search(s["text"])] if m]
        if not any(p > 0 for p in pausen):
            treffer.append(f"{wo}: no pause between `{sid}` and the next attempt — a step with "
                           f"`if: steps.{sid}.outcome == 'failure'` and `run: sleep <seconds>` belongs in between")
    return treffer


def pruefe_veroeffentlichen_am_tag(root: str, dateien: list[str] | None = None) -> list[str]:
    """In a tag-triggered workflow WITH `workflow_dispatch`: nothing is published without a tag.

    WHY (register 2026-09-23/24, pattern from the TinySesam session): A workflow with
    `on: push: tags` is never touched by the normal CI — it looks maintained because the repo is
    green, but the green comes from another workflow. The way out is a
    `workflow_dispatch` dry run. That is exactly where the trap lay: five of six repos had the
    button, none had ever pressed it — and a press would have **published from a
    branch** (`gh release create`, `docker push` to ghcr), because only `--verify-tag` stood
    before it. *An emergency exit that jams when opened or leads outdoors is none.*

    **The cut is measured, not guessed** (across all eight fleet repos, 2026-09-24):
    The obvious rule “every job with `write` permissions hangs on the tag” would have flagged **7 of 9** hot
    jobs wrongly — the Pages deploy (`pages`/`id-token: write`, publishes on EVERY
    push to main and is meant to), a customer repo's CI image and a registry cleanup
    (`packages: write`, both intended). Therefore: checked **only in tag-triggered workflows
    with a button**, and there **the action** (create release, registry login, pushing build,
    PyPI, attestation) — not the permission and not the name.

    An action is covered if the **job** or the **step** carries an `if` with
    `github.ref_type == 'tag'` or `startsWith(github.ref, 'refs/tags…')`.

    **Second part (since 0.21.9): the dry run must also CHECK something.** If the *whole*
    job hangs on the tag, the button is green and does nothing — the same jamming emergency exit in another
    guise. Reported from the TinySesam session, which covered this in its own guard;
    generalized here. Counted are steps that RUN in the dry run and are not merely
    setup (`actions/checkout`, `setup-*`, `cache`, `*-artifact`, `docker/setup-*` do not
    count). Measured across the fleet: 4-7 effective steps per workflow, no repo was affected —
    so it is a regression guard.

    **Third part (since 0.54.0): attestation retry.** In every workflow, a step using `actions/attest*` with
    `continue-on-error: true` needs an `id`, a later attempt with `if: steps.<id>.outcome == 'failure'`, and a
    `sleep` step with the same condition in between; the last attempt and the job carry no continue-on-error. A
    rehearsal attestation (`ref_type != 'tag'`) must retry at all — Sigstore's transparency log answers 404 now
    and then right after the write (see `_beglaubigung_wiederholt`).
    """
    treffer: list[str] = []
    verz = os.path.join(root, ".github", "workflows")
    if not os.path.isdir(verz):
        return treffer
    for name in sorted(os.listdir(verz)):
        if not name.endswith((".yml", ".yaml")):
            continue
        inhalt = _lies(root, os.path.join(".github", "workflows", name))
        if inhalt is None:
            continue
        tag_workflow, jobs = _workflow_bloecke(inhalt)
        # Attestation retry (0.54.0): checked in EVERY workflow, not only in tag workflows with a button — a
        # chain whose last attempt is lenient hides a failed attestation wherever it stands.
        for job in jobs:
            treffer.extend(_beglaubigung_wiederholt(f".github/workflows/{name}", job,
                                                    _ist_generalprobe(job.get("if", ""))))
        if not tag_workflow:
            continue
        for job in jobs:
            job_am_tag = bool(_AM_TAG.search(job.get("if", "")))
            job_probe = _ist_generalprobe(job.get("if", ""))
            if job.get("environment") and not job_am_tag:
                treffer.append(f".github/workflows/{name}:{job['name']}: `environment: "
                               f"{job['environment']}` without tag condition on the job")
            for s in job["steps"]:
                if job_am_tag or _AM_TAG.search(s.get("if", "")):
                    continue
                probe = job_probe or _ist_generalprobe(s.get("if", ""))
                for muster, bezeichnung in _VEROEFFENTLICHT:
                    if not re.search(muster, s["text"]):
                        continue
                    if probe and bezeichnung not in _NIE_PROBE:
                        if not _ECHTES_ZIEL.search(s["text"]):
                            continue
                        treffer.append(f".github/workflows/{name}:{job['name']}: rehearsal "
                                       f"`{bezeichnung}` names a real target or a secret "
                                       f"— a rehearsal runs only against a throwaway target")
                        break
                    if bezeichnung == "build-push-action":
                        # A build that does NOT push publishes nothing. `push:` with an
                        # expression (`${{ github.ref_type == 'tag' }}`) is exactly the solution and
                        # must not count as a finding.
                        # Read the WHOLE line after `push:`, not the first word: with
                        # `push: ${{ github.ref_type == 'tag' }}` `\S+` catches only `${{` and
                        # wrongly reported DashMyBoard (noticed because a second,
                        # independent measurement with PyYAML contradicted — two implementations
                        # that disagree are cheaper than a false positive in the gate).
                        mp = re.search(r"push:\s*(.*)$", s["text"], re.M)
                        wert = (mp.group(1) if mp else "").strip().strip("\"'")
                        if wert.lower() in ("false", "") or "ref_type" in wert or "refs/tags" in wert:
                            continue
                    treffer.append(f".github/workflows/{name}:{job['name']}: "
                                   f"`{bezeichnung}` without tag condition — a dry run "
                                   f"would PUBLISH with it")
                    break
        # And the opposite direction: does anything effective run in the dry run at all?
        wirkend = 0
        for job in jobs:
            if _AM_TAG.search(job.get("if", "")):
                continue                     # whole job only on the tag -> silent in the dry run
            for s in job["steps"]:
                if _AM_TAG.search(s.get("if", "")):
                    continue
                if _NUR_AUFBAU.search(s["text"]):
                    continue
                wirkend += 1
        if jobs and wirkend == 0:
            treffer.append(f".github/workflows/{name}: the dry run checks NOTHING — every "
                           "effective step hangs on the tag. The button is then green and does "
                           "nothing (the same jamming emergency exit in another guise)")
    return treffer


def pruefe_dateien_geschlossen(kit_verzeichnis: str | None = None) -> list[str]:
    """No `open()` in the kit outside a `with` — the file would stay open.

    WHY (2026-09-24, reported on the day of delivery of 0.21.6): `open(pfad).read()` in
    a freshly built check made CodeQL in TinySesam report `py/file-not-closed` — and
    because the kit travels as a **copy** into every repo, the same alert would have
    hit every repo with CodeQL. Seven dismissed alerts are no fix; the fix belongs in the source.

    *What the kit ships multiplies every mistake — and every fix.*

    Checked via AST (an `open(` in a docstring or in a comment is not a call).
    CodeQL only runs in the repos that set it up; this check runs everywhere,
    even offline in `ci-local`.
    """
    import ast as _ast
    verz = kit_verzeichnis or os.path.dirname(os.path.abspath(__file__))
    treffer: list[str] = []
    for name in sorted(os.listdir(verz)):
        if not name.endswith(".py") or name == "__init__.py":
            continue
        pfad = os.path.join(verz, name)
        try:
            with open(pfad, encoding="utf-8") as fh:
                baum = _ast.parse(fh.read())
        except (OSError, SyntaxError) as fehler:
            treffer.append(f"{name}: not readable ({fehler}) — not checked")
            continue
        zaehle_fall()
        im_with = set()
        for knoten in _ast.walk(baum):
            if isinstance(knoten, _ast.With):
                for eintrag in knoten.items:
                    for x in _ast.walk(eintrag.context_expr):
                        im_with.add(id(x))
        for knoten in _ast.walk(baum):
            if isinstance(knoten, _ast.Call) and getattr(knoten.func, "id", None) == "open" \
                    and id(knoten) not in im_with:
                treffer.append(f"{name}:{knoten.lineno}: open() without `with` — the file stays "
                               "open (CodeQL: py/file-not-closed)")
    return treffer


def pruefe_tabelle_vollstaendig(kit_verzeichnis: str | None = None) -> list[str]:
    """Does the table know EVERY check of the other kit modules?

    WHY (2026-09-23): `AUSGELIEFERTE_PRUEFUNGEN` closes the gap that the
    introspection left — but as a **hand-maintained list**. Whoever adds a check to
    `backlog.py` tomorrow and forgets the line here has the old blindness back,
    just one level higher. That is exactly how the first case arose: the guard was built,
    `manifest.pruefe` was not in it, and nobody noticed because nothing checks it.

    *Whoever introduces a list to replace a convention must check the list —
    otherwise they have merely renamed the convention.*

    That is why this function compares the table against the source tree: every top-level
    `pruefe*` function of a kit module except `hygiene` itself must be in **exactly one**
    of the two lists. It reads via AST, so it imports nothing.
    """
    treffer = []
    wurzel = kit_verzeichnis or HIER
    gefordert = {(m, f) for m, f in AUSGELIEFERTE_PRUEFUNGEN}
    werkzeug = {(m, f) for m, f, _ in KIT_WERKZEUGE}

    for m, f, grund in KIT_WERKZEUGE:
        if not str(grund).strip():
            treffer.append(f"{m}.{f} is listed as a tool without a reason — a reason is mandatory")
    for doppelt in sorted(gefordert & werkzeug):
        treffer.append(f"{doppelt[0]}.{doppelt[1]} is in BOTH lists — required "
                       f"or offered, not both")

    # TWO sets, and the separation is the core: `alle` answers "does the
    # table row still exist?" and must NOT hang on the name — otherwise the check reports
    # `alle_pruefungen` as vanished, because the name does not have `pruefe` in front. Exactly
    # the prefix filter whose blindness this whole rebuild fixes; it crept right back in on the first
    # attempt.
    #
    # `gefunden` answers the other direction — "is there a check that is in no
    # list?" — and THERE the prefix is a heuristic with a **named limit**: a
    # new `pruefe_*` stands out, a new `bewerte_*` does not. Mechanically "what is a
    # check?" is not decidable; that is why the limit stands here instead of pretending
    # there were none.
    alle: set[tuple[str, str]] = set()
    gefunden = set()
    # What a registered function ITSELF calls counts as covered — otherwise the
    # check reports the parts of a collector function as "not registered" and drives exactly
    # the single entries that turned six repos red in 0.17.0 (see above).
    ueber_sammler: set[tuple[str, str]] = set()
    for datei in sorted(glob.glob(os.path.join(wurzel, "*.py"))):
        modul = os.path.splitext(os.path.basename(datei))[0]
        if modul in ("hygiene", "__init__"):
            continue
        try:
            with open(datei, encoding="utf-8") as fh:
                baum = ast.parse(fh.read())
        except (OSError, SyntaxError) as fehler:
            treffer.append(f"Kit module {modul} not readable: {fehler}")
            continue
        zaehle_fall()
        for knoten in baum.body:
            if not isinstance(knoten, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            alle.add((modul, knoten.name))
            if knoten.name.startswith("pruefe"):
                gefunden.add((modul, knoten.name))
            if (modul, knoten.name) in gefordert or (modul, knoten.name) in werkzeug:
                for inner in ast.walk(knoten):
                    if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name):
                        ueber_sammler.add((modul, inner.func.id))

    for m, f in sorted(gefunden - gefordert - werkzeug - ueber_sammler):
        treffer.append(f"{m}.{f} is a kit check but stands in NO list — "
                       f"enter it in AUSGELIEFERTE_PRUEFUNGEN (then every repo must "
                       f"call it) or in KIT_WERKZEUGE with a reason")
    for m, f in sorted((gefordert | werkzeug) - alle):
        if m == "hygiene":
            continue
        # An OPTIONAL module is missing in repos that did not choose it (golang.py only with `sync --go`). Its
        # entries are not “renamed or removed” there, but not shipped. Until 0.38.0 every repo without Go was
        # red here (found while syncing a PHP repo, 2026-10-22). If the module is there, it continues to be checked.
        if m in OPTIONALE_MODULE and not os.path.exists(os.path.join(wurzel, f"{m}.py")):
            continue
        treffer.append(f"{m}.{f} is in the table but does not exist in the kit "
                       f"(renamed or removed?)")
    return treffer


FIXTURE_SCHMUTZIG = "fixture_geheimnis_schmutzig.txt"
FIXTURE_SAUBER = "fixture_geheimnis_sauber.txt"


def _fixture_zeilen(kit_verzeichnis: str, name: str) -> list[str]:
    pfad = os.path.join(kit_verzeichnis, name)
    with open(pfad, encoding="utf-8") as fh:
        return [z for z in zeilen_wie_grep(fh.read()) if z and not z.startswith("#")]


def pruefe_fixture_deckt_muster(policy: dict,
                                kit_verzeichnis: str | None = None) -> list[str]:
    """Every pattern line needs a case in the fixture — and the fixture needs no false positive.

    WHY (2026-09-24): The fixture claimed in its own header “EVERY line of the
    pattern list has a case here”. When the list grew by `nbp_` (NetBird PAT) and `pat=`,
    the fixture did NOT grow with it — and the self-test stayed green, because it only
    checks against a hard number (13). A promise nobody re-measures is no
    promise: the new pattern was unchecked from the day it was added.

    LIMIT that this check does NOT close: it covers PATTERN LINES, not the
    alternatives WITHIN a line. The assignment pattern is a single line with
    a dozen keywords (`token`, `secret`, `pat`, …); if one of them
    drops out, the line is still hit and this check stays silent. Whoever adds a keyword
    adds to the fixture by hand — all that stands here is that there can be no pattern WITHOUT
    a case.
    """
    kit_verzeichnis = kit_verzeichnis or os.path.dirname(os.path.abspath(__file__))
    befunde: list[str] = []
    try:
        schmutzig = _fixture_zeilen(kit_verzeichnis, FIXTURE_SCHMUTZIG)
        sauber = _fixture_zeilen(kit_verzeichnis, FIXTURE_SAUBER)
    except OSError as e:
        return [f"Fixture not readable: {e} — the self-test of the patterns cannot be measured"]
    if not schmutzig:
        return [f"{FIXTURE_SCHMUTZIG} contains no case — an empty self-test is green and worthless"]

    muster = grep_muster(policy)
    ausnahmen = [re.compile(a) for a in grep_ausnahmen(policy)]
    zaehle_fall(len(muster))

    def trifft(regex, zeilen: list[str]) -> list[str]:
        r = re.compile(regex)
        return [z for z in zeilen
                if r.search(z) and not any(a.search(z) for a in ausnahmen)]

    for m in muster:
        if not trifft(m, schmutzig):
            befunde.append(
                f"no case in {FIXTURE_SCHMUTZIG} for the pattern {m[:48]}… — "
                "it could be deleted without the self-test turning red")

    for m in muster:
        for z in trifft(m, sauber):
            befunde.append(
                f"{FIXTURE_SAUBER}: false positive on a placeholder ({z[:40]}…) — "
                "a guard nobody believes gets switched off")
    return befunde


# ---------------------------------------------------------------------------
# Optional extras: unguarded imports in tests (T-9, 2026-09-27)
# ---------------------------------------------------------------------------
# WHY: `ci-local` installs the full environment (`.[all]`). A test that imports an extra
# unguarded is always green there and only breaks in the GitHub job `minimal` —
# happened three times (TinySesam: `tomllib` under 3.10, a guard without extra, most recently `ldap3`
# in PR #101). This guard finds the most common form via AST: an `import <extra>` in
# `tests/` that is not guarded. What AST does not see (the library itself imports an
# extra transitively) is caught by the narrow run `ci-local --minimal`.
#
# Guarded means: inside `try` with `except ImportError`/`ModuleNotFoundError`/`Exception`
# (or bare `except`), inside an `if` (conditional import), or in the same block AFTER a
# call of `importorskip`/`braucht_modul`/`voraussetzung` that names the module; in a function
# also if a decorator carries `skip…`.
_EXTRA_MODULE = {  # package name -> import name, where they differ
    "pyyaml": ["yaml"], "python-ldap": ["ldap"], "pysaml2": ["saml2"], "python-jose": ["jose"],
    "pyjwt": ["jwt"], "beautifulsoup4": ["bs4"], "pillow": ["PIL"], "python-multipart": ["multipart"],
    "psycopg2-binary": ["psycopg2"], "psycopg-binary": ["psycopg"], "python-dateutil": ["dateutil"],
    "scikit-learn": ["sklearn"], "opencv-python": ["cv2"], "pymupdf": ["fitz", "pymupdf"],
    "python-magic": ["magic"], "argon2-cffi": ["argon2"], "python-dotenv": ["dotenv"],
    "pycryptodome": ["Crypto"], "pyopenssl": ["OpenSSL"], "google-auth": ["google.auth"],
    "xmlsec": ["xmlsec"], "lxml": ["lxml"], "python3-saml": ["onelogin"],
}
_TEST_EXTRAS = {"dev", "test", "tests", "testing", "lint", "docs", "all", "typing"}
_SCHUTZ_AUFRUFE = ("importorskip", "braucht_modul", "voraussetzung")


def _paket_name(spec: str) -> str:
    return re.split(r"[\s\[<>=!~;@(]", spec.strip(), maxsplit=1)[0].lower().replace("_", "-")


def _module_von(spec: str, zusatz: dict[str, list[str]] | None) -> list[str]:
    name = _paket_name(spec)
    return (zusatz or {}).get(name) or _EXTRA_MODULE.get(name) or [name.replace("-", "_")]


def _extra_module(root: str, zusatz: dict[str, list[str]] | None = None) -> dict[str, str] | None:
    """Import name -> extra, for modules that come ONLY via an extra. None = no pyproject."""
    import tomllib
    pfad = os.path.join(root, "pyproject.toml")
    if not os.path.exists(pfad):
        return None
    with open(pfad, "rb") as fh:
        projekt = tomllib.load(fh).get("project", {})
    kern = {m for spec in projekt.get("dependencies", []) for m in _module_von(spec, zusatz)}
    aus = {}
    for extra, specs in (projekt.get("optional-dependencies") or {}).items():
        if extra.lower() in _TEST_EXTRAS:
            continue
        for spec in specs:
            if _paket_name(spec) == _paket_name(projekt.get("name", "")):
                continue                     # self-reference like `pkg[ldap]` in the extra `all`
            for m in _module_von(spec, zusatz):
                if m not in kern:
                    aus.setdefault(m, extra)
    return aus


def _schuetzt(knoten, modul: str) -> bool:
    """Does `knoten` (a statement) contain a guard call that names `modul`?"""
    for n in ast.walk(knoten):
        if isinstance(n, ast.Call):
            f = n.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            if name in _SCHUTZ_AUFRUFE and any(
                    isinstance(a, ast.Constant) and isinstance(a.value, str)
                    and (a.value == modul or a.value.split(".")[0] == modul.split(".")[0])
                    for a in n.args):
                return True
    return False


def _faengt_importfehler(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    namen = []
    for n in ([handler.type] if not isinstance(handler.type, ast.Tuple) else handler.type.elts):
        namen.append(n.attr if isinstance(n, ast.Attribute) else getattr(n, "id", ""))
    return any(x in ("ImportError", "ModuleNotFoundError", "Exception", "BaseException") for x in namen)


def pruefe_extras_imports(root: str, dateien: list[str],
                          zusatz: dict[str, list[str]] | None = None,
                          auch_minimal: list[str] | None = None) -> list[str]:
    """Does a test import an optional extra unguarded? (red in the job `minimal`)

    `zusatz` adds to the mapping package name -> import name for packages where both
    differ and that are not yet listed here (`{"mein-paket": ["meinmodul"]}`).
    `auch_minimal` names import names that the job `minimal` installs anyway (e.g. `httpx`
    for the TestClient) — exactly the list from its `pip install`, no more.
    """
    extras = _extra_module(root, zusatz)
    if extras:
        for m in auch_minimal or []:
            extras.pop(m, None)
    if extras is None:
        return []
    zaehle_fall()                            # pyproject read
    if not extras:
        return []
    befunde = []
    tests = [f for f in dateien if f.endswith(".py")
             and (f.startswith("tests/") or "/tests/" in f or os.path.basename(f).startswith("test_")
                  or os.path.basename(f) == "conftest.py")]
    for rel in tests:
        try:
            baum = ast.parse(_lies(root, rel) or "", filename=rel)
        except SyntaxError:
            continue

        def pruefe_block(stmts, geschuetzt: bool, deko_skip: bool = False):
            for i, st in enumerate(stmts):
                if isinstance(st, (ast.Import, ast.ImportFrom)):
                    if isinstance(st, ast.ImportFrom) and (st.level or not st.module):
                        continue
                    namen = [a.name for a in st.names] if isinstance(st, ast.Import) else [st.module]
                    for voll in namen:
                        top = voll.split(".")[0]
                        treffer = voll if voll in extras else top if top in extras else None
                        if not treffer or geschuetzt or deko_skip:
                            continue
                        if any(_schuetzt(v, treffer) for v in stmts[:i]):
                            continue
                        befunde.append(f"{rel}:{st.lineno}: `import {voll}` — module from the extra "
                                       f"`{extras[treffer]}`, unguarded; in the job `minimal` "
                                       f"(without extras) the test aborts. Guard: try/except "
                                       f"ImportError, pytest.importorskip or braucht_modul")
                elif isinstance(st, ast.Try):
                    schutz = geschuetzt or any(_faengt_importfehler(h) for h in st.handlers)
                    pruefe_block(st.body, schutz, deko_skip)
                    for h in st.handlers:
                        pruefe_block(h.body, geschuetzt, deko_skip)
                    pruefe_block(st.orelse, geschuetzt, deko_skip)
                    pruefe_block(st.finalbody, geschuetzt, deko_skip)
                elif isinstance(st, ast.If):
                    pruefe_block(st.body, True, deko_skip)
                    pruefe_block(st.orelse, True, deko_skip)
                elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    skip = deko_skip or any("skip" in ast.unparse(d).lower() for d in st.decorator_list)
                    pruefe_block(st.body, geschuetzt, skip)
                elif isinstance(st, (ast.With, ast.AsyncWith, ast.For, ast.While)):
                    pruefe_block(st.body, geschuetzt, deko_skip)

        pruefe_block(baum.body, False)
    return befunde


# ---------------------------------------------------------------------------
# Stage 3 (M-1): the evaluation — and the wrapper around every check
# ---------------------------------------------------------------------------
# Empty exception list = no exception that is too broad. That is a true statement, not a failure to see.
LEER_IST_AUSSAGE.add("pruefe_belegstellen_eng")


def pruefe_texte(root: str, dateien: list[str] | None = None, frontmatter: list[str] | None = None) -> list[str]:
    """Dead links, dead anchors, front matter in Markdown (since 0.35.0, T-16) — wrapper around `textpruefung.py`.

    The building block itself (`tests/_kit/textpruefung.py`) needs no repo and also runs alone (CLI, root and
    path list as arguments); here it is called with the repo's file list and counts every Markdown file as a case.
    It is the core of the text fast path: in text mode check.sh runs the hygiene — including this check — and otherwise
    nothing. Without `dateien`: all *.md under `root`.
    """
    import importlib.util
    pfad = os.path.join(os.path.dirname(os.path.abspath(__file__)), "textpruefung.py")
    spec = importlib.util.spec_from_file_location("_kit_textpruefung", pfad)
    modul = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modul)
    befunde, n = modul.pruefe(root, dateien, frontmatter)
    zaehle_fall(n)
    return befunde


NUR_TEXT_SKRIPT = "scripts/_nur_text.sh"
NUR_TEXT_VERENGUNG = "scripts/nur-text-verengung.txt"
NUR_TEXT_PRUEFUNG = "tests/test_repo.py"
# Sprint lane (kit 0.68.0): base branch of a sprint PR. Same pattern as SPRINT_ZWEIG in scripts/_nur_text.sh.
SPRINT_ZWEIG = re.compile(r"^sprint/[A-Za-z0-9][A-Za-z0-9._-]*$")
SPRINT_HOOK = ".githooks/pre-push"
SPRINT_SCHUTZ = "REPOKIT_SPRINT_SCHNELL"   # set while the fast checks run: no second run from inside them


def sprint_schnellpruefung(root: str) -> list[str]:
    """Sprint lane (kit 0.68.0, PO 2026-11-26): run the fast checks of the pre-push hook in the PR CI.

    WHY: a PR into `sprint/<name>` runs only the fast checks — hygiene, format/lint and the tests of the changed files,
    the same as the fast pre-push; the full suite runs once, in the closing PR into the default branch.
    `scripts/_nur_text.sh` answers such a PR with exit 0 and a line "SPRINT LANE …", so every classifier job skips the
    heavy jobs (`nur_text=ja`) and check.sh runs only tests/test_repo.py — with no change to any repo's check.sh or
    workflow. The rest of the fast checks hangs here, because tests/test_repo.py is what check.sh runs in that lane and
    every repo's tests/test_repo.py calls `pruefe_nur_text`.

    Runs only if ALL hold, else returns [] at once: base branch `sprint/<name>` in $GITHUB_BASE_REF, not already
    inside such a run (env REPOKIT_SPRINT_SCHNELL), and `scripts/_nur_text.sh` answers "SPRINT LANE" — it alone
    decides that this is a pull_request in GitHub Actions, that HEAD is GitHub's merge commit, and fetches its base;
    any other answer means the full suite or the text lane runs, and this adds nothing. Then the base is the first
    parent of HEAD and `PREPUSH_SPRINT_BASIS=<base> .githooks/pre-push` runs in the checkout as it is, with this
    interpreter as $PYTHON (unless set). Its output goes to the log as it comes. A finding: the hook is missing or
    red.
    """
    # Cheap way out first (every local hygiene run passes here); whether this IS a sprint PR in GitHub Actions decides
    # _nur_text.sh alone (event pull_request, merge commit, base fetched) — no second, drifting copy of its rules here.
    if not SPRINT_ZWEIG.match(os.environ.get("GITHUB_BASE_REF", "")) or os.environ.get(SPRINT_SCHUTZ):
        return []
    try:
        entscheid = subprocess.run([os.path.join(root, NUR_TEXT_SKRIPT)], cwd=root, capture_output=True, text=True,
                                   stdin=subprocess.DEVNULL)
    except OSError as fehler:
        return [f"sprint lane: {NUR_TEXT_SKRIPT} not runnable ({fehler})"]
    if entscheid.returncode != 0 or not entscheid.stdout.startswith("SPRINT LANE"):
        return []
    hook = os.path.join(root, SPRINT_HOOK)
    if not os.access(hook, os.X_OK):
        return [f"sprint lane: {SPRINT_HOOK} missing or not executable — the fast checks cannot run (`repokit sync`)"]
    # "SPRINT LANE" means _nur_text.sh found HEAD to be GitHub's merge commit with two parents and fetched the first
    # one, the base. Read from the raw object (a shallow clone shows no parents in `git log`). No parent here would be
    # an IndexError: the hygiene crashes, red.
    roh = subprocess.run(["git", "cat-file", "commit", "HEAD"], cwd=root, capture_output=True, text=True)
    eltern = [z[7:] for z in zeilen_wie_grep(roh.stdout.split("\n\n", 1)[0]) if z.startswith("parent ")]
    umgebung = dict(os.environ, PREPUSH_SPRINT_BASIS=eltern[0], **{SPRINT_SCHUTZ: "1"})
    umgebung.setdefault("PYTHON", sys.executable)
    print(f"\n▸ Sprint lane: fast checks against {eltern[0][:9]} ({SPRINT_HOOK})", flush=True)
    sys.stderr.flush()
    lauf = subprocess.run([hook], cwd=root, env=umgebung, stdin=subprocess.DEVNULL)
    if lauf.returncode != 0:
        return [f"sprint lane: the fast checks are red (exit {lauf.returncode}, {SPRINT_HOOK} — output above)"]
    return []


def _nur_text_block_faehrt_pruefung(code: list[str]) -> bool:
    """Does the if block from the first `_nur_text.sh` line to its `fi` run tests/test_repo.py and end with exit?"""
    for i, z in enumerate(code):
        if "_nur_text.sh" not in z:
            continue
        block = []
        for z2 in code[i:]:
            block.append(z2)
            if z2.strip() == "fi" or z2.rstrip().endswith("; fi") or z2.rstrip().endswith(";fi"):
                break
        text = "\n".join(block)
        return NUR_TEXT_PRUEFUNG in text and re.search(r"\bexit\s+0\b", text) is not None
    return False


NUR_TEXT_IF = re.compile(r"""^\s*if:\s*(\$\{\{\s*)?!cancelled\(\)\s*&&\s*needs\.[A-Za-z0-9_-]+\.outputs\.nur_text"""
                         r"""\s*!=\s*'ja'\s*(?P<rest>.*?)\s*(?(1)\}\})\s*$""")


def _nur_text_if_sicher(code: str) -> bool:
    """Safe form, optionally with ONE further condition as a bracketed group: `… != 'ja' && (<old condition>)`.

    The bracket must enclose the whole group (balanced, closed only at the end) — otherwise
    `… && (a) || (b)` would defeat the `&&`. Strings in single quotes do not count.
    """
    m = NUR_TEXT_IF.match(code)
    if not m:
        return False
    rest = m.group("rest")
    if not rest:
        return True
    g = re.match(r"^&&\s*(\(.*\))$", rest)
    if not g:
        return False
    gruppe, tiefe, in_str = g.group(1), 0, False
    for i, c in enumerate(gruppe):
        if c == "'":
            in_str = not in_str
        elif not in_str and c == "(":
            tiefe += 1
        elif not in_str and c == ")":
            tiefe -= 1
            if tiefe == 0 and i != len(gruppe) - 1:
                return False
    return tiefe == 0 and not in_str


def _nur_text_in_workflows(root: str) -> list[str]:
    """If an `if:` in a workflow reads `outputs.nur_text`, it must have the safe form (see pruefe_nur_text)."""
    treffer = []
    verz = os.path.join(root, ".github", "workflows")
    if not os.path.isdir(verz):
        return treffer
    for name in sorted(os.listdir(verz)):
        if not name.endswith((".yml", ".yaml")):
            continue
        rel = f".github/workflows/{name}"
        text = _lies(root, rel) or ""
        zeilen = zeilen_wie_grep(text)
        liest = False
        for n, zeile in enumerate(zeilen, 1):
            code = zeile.split(" #", 1)[0]
            if "outputs.nur_text" not in code or not re.match(r"^\s*(?:-\s+)?if:", code):
                continue
            liest = True
            if not _nur_text_if_sicher(code):
                treffer.append(f"{rel}:{n}: `if:` reads outputs.nur_text, but not in the safe form "
                               f"`${{{{ !cancelled() && needs.<job>.outputs.nur_text != 'ja' }}}}` — a skipped "
                               f"job counts as a green check, if the classification fails nothing would run otherwise")
        if liest and not any("scripts/_nur_text.sh" in z.split("#", 1)[0] for z in zeilen):
            treffer.append(f"{rel}: reads outputs.nur_text, but does not call scripts/_nur_text.sh — the decision "
                           f"lives only there")
    return treffer


def pruefe_nur_text(root: str) -> list[str]:
    """Text fast path (since 0.35.0): wired up, and the allow list is only NARROWED.

    WHY (2026-10-15, CI policy “text and doc changes: only their own test”): A pure
    `BACKLOG.md` PR cost ~25 min ci-local and ~1 h CI in one repo. If a PR changes only text, the pipeline runs
    only the checks that concern text — “one line for all repos”: The decision lives ONCE in the kit
    (`scripts/_nur_text.sh`, default allow list inside it), not as a home-grown version per repo.

    Checked:
    - `scripts/_nur_text.sh` is in the repo (its content is a matter for the manifest).
    - `scripts/nur-text-verengung.txt` (optional) knows only lines `aus <pattern>  # reason` or
      `aus alles  # reason`. A repo can only NARROW the list this way; there is no widening form, and every
      other line is a finding (the script runs the full suite for it anyway). No entry without a reason.
    - `scripts/check.sh` calls `_nur_text.sh` — otherwise a text change keeps running the full suite, and the fast path
      exists only on paper. Whoever waives deliberately (the docs are part of the product, the suite takes only
      minutes anyway), writes `aus alles  # reason` into the narrowing.
    What the repo runs in text mode (hygiene, changelog and link checks) is decided by its check.sh.
    - Heavy jobs without check.sh (since 0.52.0, docs fast lane): A workflow may skip a job (startup probe, audit,
      build) in text mode — via a classifier job that calls `scripts/_nur_text.sh` and
      outputs `nur_text=ja`. Every `if:` that reads `outputs.nur_text` must then read exactly
      `!cancelled() && needs.<job>.outputs.nur_text != 'ja'` (an old condition only behind it as
      `&& (<condition>)`, fully bracketed): A skipped job counts as a green check —
      if the classifier job fails, an `== 'nein'` (or an `if` without `!cancelled()`, which is not evaluated at all with a red
      `needs`) would be a green check without checking. Empty or broken means: the job runs.
      And the workflow must itself call `scripts/_nur_text.sh`.
    - Sprint lane (since 0.68.0): in the PR CI of a PR into `sprint/<name>` the fast checks of the pre-push hook run
      here (`sprint_schnellpruefung`); a red one is a finding. Everywhere else that adds nothing.
    """
    treffer = []
    treffer += _nur_text_in_workflows(root)
    # Sprint lane (kit 0.68.0): in a PR into sprint/<name> this is where the fast checks run (sprint_schnellpruefung).
    treffer += sprint_schnellpruefung(root)
    if _lies(root, NUR_TEXT_SKRIPT) is None:
        treffer.append(f"{NUR_TEXT_SKRIPT} is missing — `repokit sync`")
    verzicht = False
    verengung = _lies(root, NUR_TEXT_VERENGUNG)
    for n, zeile in enumerate(zeilen_wie_grep(verengung or ""), 1):
        if re.match(r"^\s*(#|$)", zeile):
            continue
        m = re.match(r"^aus\s+(\S+)\s+#\s*\S", zeile)
        if not m:
            treffer.append(f"{NUR_TEXT_VERENGUNG}:{n}: not a narrowing — only `aus <pattern>  # reason` is allowed "
                           f"(the allow list can be narrowed, never widened)")
            continue
        if m[1] == "alles":
            verzicht = True
            continue
        # The script applies the pattern with bash `=~`, i.e. as POSIX ERE. Python notations would be invalid there
        # (`(?i)`) or silently match nothing (`\d`, `\w`, lazy quantifiers) — attack round 2026-10-21, finding 1.
        if re.search(r"\(\?|\\[A-Za-z]|[*+?}]\?", m[1]):
            treffer.append(f"{NUR_TEXT_VERENGUNG}:{n}: pattern {m[1]!r} is Python notation — the script reads "
                           f"POSIX ERE (bash `=~`): `[0-9]` instead of `\\d`, no `(?…)` groups, no lazy quantifiers")
            continue
        try:
            re.compile(m[1])
        except re.error as fehler:
            treffer.append(f"{NUR_TEXT_VERENGUNG}:{n}: pattern {m[1]!r} invalid ({fehler})")
    if not verzicht:
        check = _lies(root, "scripts/check.sh")
        if check is None:
            treffer.append("scripts/check.sh is missing — nobody calls the text fast path")
        else:
            code = [z.split("#", 1)[0] for z in zeilen_wie_grep(check)]
            if not any("_nur_text.sh" in z for z in code):
                treffer.append("scripts/check.sh does not call scripts/_nur_text.sh — a text change keeps running the "
                               f"full suite. Wire it up, or in {NUR_TEXT_VERENGUNG} with `aus alles  # reason` "
                               "waive with justification")
            elif not _nur_text_block_faehrt_pruefung(code):
                # Text mode IS tests/test_repo.py: only for that reason may _nur_text.sh ignore its mentions of a
                # file name. If check.sh runs something else in text mode, this exception no longer holds.
                treffer.append(f"scripts/check.sh: the line with _nur_text.sh does not run {NUR_TEXT_PRUEFUNG} — the "
                               f"text mode is exactly this file (`if grund=\"$(scripts/_nur_text.sh)\"; then … "
                               f"{NUR_TEXT_PRUEFUNG} …; exit 0; fi`)")
    return treffer


def pruefe_etwas_gesehen(leer_erlaubt: dict[str, str] | None = None) -> list[str]:
    """Has every kit check of this run looked at at least one case?

    **Call as the LAST check.** It evaluates what the checks before it in this process
    have counted (`GESEHEN`).

    WHY (M-1, stage 3): *A check that has seen zero cases is red — not green.*
    Stage 1 (`pruefe_kit_prueffunktionen_gerufen`) proves that a check is called,
    stage 2 (`repokit gegenprobe`) that it CAN fire. Neither sees whether it had
    anything IN FRONT of it in this run. An empty file list, a wrong `root` or a
    check tree without `.github/` (built via `git archive`, `export-ignore`) lets every check
    run green.

    Two cases must be told apart, that was the lesson from T-1:

    - **not applicable** (nothing there that could be judged): this check REPORTS that.
      If it is intended, it stands with a reason in `leer_erlaubt`:

          leer_erlaubt={"pruefe_requires_python": "no Python package, only scripts"}

    - **applicable, nothing found** (e.g. an empty `backlog/`, an empty exception list):
      that is a true statement. Such checks enter themselves into `LEER_IST_AUSSAGE`
      and are never reported here.

    Limit, honestly named: What is counted is what a check LOOKED AT (files read,
    entries judged), not whether its subject occurred in them. A workflow check that reads
    three workflows, none of which has a matrix, has seen three cases.
    """
    leer_erlaubt = leer_erlaubt or {}
    treffer = []
    for name, grund in sorted(leer_erlaubt.items()):
        if not str(grund).strip():
            treffer.append(f"Exception {name!r} without a reason — a reason is mandatory")
    if not GESEHEN:
        return treffer + [
            ("no kit check ran in this process before pruefe_etwas_gesehen — it must be called as "
             "the last one, otherwise it measures nothing and would be green for the wrong reason")]
    for name in sorted(GESEHEN):
        zahlen = GESEHEN[name]
        leer = sum(1 for z in zahlen if z == 0)
        if not leer or name in LEER_IST_AUSSAGE or name in leer_erlaubt:
            continue
        wie = "has" if len(zahlen) == 1 else f"has in {leer} of {len(zahlen)} calls"
        treffer.append(
            f"{name} {wie} seen ZERO cases and is therefore green without having checked anything. "
            f"Either wired wrongly (empty file list, wrong root, check tree without "
            f"`.github/` via `export-ignore`) or not applicable here, then with a reason in "
            f"`leer_erlaubt`")
    for name in sorted(set(leer_erlaubt) - set(GESEHEN)):
        treffer.append(f"Exception {name!r} names no check that ran in this run "
                       f"— typo, or is the check no longer called?")
    return treffer


# Every check of this module gets the wrapper — via a loop, not via a decorator at each
# place, so that a NEW check cannot forget it. Only the evaluation is exempt.
for _name, _fn in list(globals().items()):
    if _name.startswith("pruefe_") and _name != "pruefe_etwas_gesehen" and callable(_fn) \
            and not hasattr(_fn, "__fallzahl__"):
        globals()[_name] = mit_fallzahl(_name, _fn)
del _name, _fn
