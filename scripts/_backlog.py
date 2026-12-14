#!/usr/bin/env python3
"""backlog — generate and check the overview of the repo backlog. stdlib-only.

    python3 scripts/_backlog.py index    regenerate backlog/README.md
    python3 scripts/_backlog.py check    structure check (exit 1 on violations)
    python3 scripts/_backlog.py list     open items, by milestone
    python3 scripts/_backlog.py list --alle --type Decision

The check logic lives in `tests/_kit/backlog.py` — the same file the
test suite uses. Here is only the user interface.

NOTE: The generated text of `backlog/README.md` (`index`) stays German on purpose: the repos' tests compare their
committed index with it (`index --dry-run`), so changing the text means regenerating the index in every repo.
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests"))
from _kit import backlog as bl  # noqa: E402

OFFEN = ("offen", "in-arbeit")
SYMBOL = {"offen": "☐", "in-arbeit": "◐", "erledigt": "☑", "verworfen": "✗"}


def _sortier(e: dict):
    ident = str(e.get("id") or "")
    praefix, _, nummer = ident.partition("-")
    return (praefix, int(nummer) if nummer.isdigit() else 0)


def cmd_check(args) -> int:
    fehler = bl.alle_pruefungen(args.root)
    if not fehler:
        n = len(bl.lade(args.root))
        print(f"Backlog clean ({n} entries).")
        return 0
    for f in fehler:
        print(f"✗ {f}")
    print(f"\n{len(fehler)} violation(s).")
    return 1


def cmd_list(args) -> int:
    eintraege = sorted(bl.lade(args.root), key=_sortier)
    if args.type:
        eintraege = [e for e in eintraege if e.get("type") == args.type]
    if not args.alle:
        eintraege = [e for e in eintraege if e.get("status") in OFFEN]
    if not eintraege:
        print("nothing found.")
        return 0
    nach_ms: dict[str, list[dict]] = {}
    for e in eintraege:
        nach_ms.setdefault(str(e.get("milestone") or "—"), []).append(e)
    for ms in sorted(nach_ms):
        print(f"\n{ms}")
        for e in nach_ms[ms]:
            s = SYMBOL.get(str(e.get("status")), "?")
            blk = e.get("blocked_by") or []
            blk = [blk] if isinstance(blk, str) else blk
            hint = f"  (waiting for {', '.join(blk)})" if blk else ""
            print(f"   {s} {e.get('id'):<7} {e.get('title')}{hint}")
    print(f"\n{len(eintraege)} entries.")
    return 0


def cmd_index(args) -> int:
    eintraege = sorted(bl.lade(args.root), key=_sortier)
    if not eintraege:
        print("no backlog found — nothing to do.")
        return 0

    ms = [e for e in eintraege if e.get("type") == "Milestone"]
    zeilen = [
        "# Backlog",
        "",
        # Parentheses are REQUIRED, not taste: without them CodeQL reads the two
        # lines as two list entries with a forgotten comma
        # (py/implicit-string-concatenation-in-list) and attaches a
        # review thread to every PR. In TinySesam #53 the alert had already been fixed — and came
        # back with the next `repokit sync`, because the kit overwrote it with the old
        # version. A fix that lives only in the target repo does not survive a sync.
        ("<!-- GENERIERT von scripts/_backlog.py — nicht von Hand pflegen. Neu bauen: "
         "`python3 scripts/_backlog.py index` -->"),
        "",
        "Die Wahrheit sind die Einzeldateien in diesem Verzeichnis; diese Seite ist ihr Abzug.",
        "Konventionen: [README-KONVENTION.md](README-KONVENTION.md).",
        "",
    ]

    # WHY the index lists milestones only, without counters (kit 0.86.0, S9 @350ffa): the file is committed, and a
    # list of every task plus "n/m erledigt" changes in EVERY pull request that touches the backlog. Two open
    # pull requests then conflict on it after the first merge, and neither update-branch nor a rebase regenerates it
    # (TinySesam #587 red; in S5 every PR was handwork). Milestones change rarely, so the file stays stable; the
    # per-task view is `scripts/_backlog.py list`, and the files themselves are the truth.
    if ms:
        zeilen += ["## Meilensteine", ""]
        for m in ms:
            s = SYMBOL.get(str(m.get("status")), "?")
            zeilen.append(f"* {s} **[{m.get('id')}]({os.path.basename(m['_datei'])})** {m.get('title')}")
        zeilen.append("")
    zeilen += [
        ("Aufgaben, Fehler und Entscheidungen: die Einzeldateien hier, oder "
         "`python3 scripts/_backlog.py list --alle`."),
        "",
    ]

    ziel = os.path.join(args.root, bl.BACKLOG_DIR, "README.md")
    inhalt = "\n".join(zeilen).rstrip() + "\n"
    alt = ""
    if os.path.exists(ziel):
        with open(ziel, encoding="utf-8") as fh:
            alt = fh.read()
    if alt == inhalt:
        print("Index is up to date.")
        return 0
    if args.dry_run:
        print("Index would change.")
        return 1
    with open(ziel, "w", encoding="utf-8") as fh:
        fh.write(inhalt)
    print(f"written: {os.path.relpath(ziel, args.root)}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="backlog", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--root", default=".", help="repo root (default: .)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("check", help="structure check")
    s.set_defaults(func=cmd_check)

    s = sub.add_parser("list", help="list entries")
    s.add_argument("--alle", action="store_true", help="also completed/rejected ones")
    s.add_argument("--type", choices=sorted(bl.TYPEN))
    s.set_defaults(func=cmd_list)

    s = sub.add_parser("index", help="generate backlog/README.md")
    s.add_argument("--dry-run", action="store_true", help="exit 1 if it would change")
    s.set_defaults(func=cmd_index)

    args = p.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
