#!/usr/bin/env bash
# _nur_text.sh — Is the change against the default branch plain text? (repokit, since kit 0.35.0)
#
# Rule (2026-10-15, CI policy "text and doc changes: only their own test"): If a commit
# or PR changes only text, the pipeline runs only the checks that concern text. Reason: A pure BACKLOG.md PR cost
# ~25 min of ci-local in pre-push and ~1 h of CI. This file is the ONE place where that is decided — for the
# pre-push hook (check.sh native), for ci-local (passes CI_AENDERUNGEN in) and for the workflow jobs (check.sh in the
# first step). Required checks keep running and report green; a path filter in the workflow (paths-ignore) is forbidden,
# a skipped required check blocks the merge permanently.
#
#   Exit 0  text only → check.sh runs only tests/test_repo.py (hygiene including the text check) and ends
#   Exit 1  full suite ("volle Suite") — also on any doubt: no base, no change, a file outside the list
#   stdout  ONE line of reason. Print it! Nobody should mistake a hygiene run for the full suite.
#           (The prefixes "volle Suite:", "NUR TEXT" and "SPRINT LANE" are literal protocol tokens.)
#
# Wiring in scripts/check.sh (the kit requires it, `hygiene.pruefe_nur_text`):
#     if grund="$(scripts/_nur_text.sh)"; then echo "$grund"; "$PY" tests/test_repo.py || fail "Repo-Hygiene"; exit 0; fi
#     echo "$grund"
#
# Where the list of changed files comes from:
#   * GitHub Actions, event pull_request: HEAD must be GITHUB_SHA, the merge commit GitHub built; the base
#     is its first parent (from the raw object — a shallow clone shows no parents otherwise). If it is missing (actions/checkout fetches only depth 1), exactly that commit is fetched. If that fails
#     (private repo without credentials, no network): full suite.
#   * CI_AENDERUNGEN set, only with CI_LOCAL_INSIDE=1 and never in GitHub Actions → one file per line. (A
#     forgotten `export` in an ordinary shell does not count.) ci-local creates it on the
#     host, where the default branch is known; the test container only has a mini repo without history. Set empty =
#     full suite. In Actions it does not count: no environment variable may replace the list there.
#   * otherwise itself: base = merge-base of HEAD with the default branch (origin/$GITHUB_BASE_REF, origin/HEAD, origin/main,
#     origin/master — the first that exists), difference to the WORKING TREE (staged and unstaged) plus new untracked
#     files. `--no-renames`: a move roles/x.md → docs/x.md would otherwise show only the new name.
#     No default branch, merge-base fails → full suite. A stale default branch only enlarges the list.
#   * GitHub Actions, event push to a branch (since kit 0.53.0, PO 2026-11-22: "main after a text-only commit runs
#     only the fast check"): base is the `before` SHA of the event payload ($GITHUB_EVENT_PATH), compared with HEAD,
#     which must be GITHUB_SHA. One commit: before = HEAD^ (a merge commit: its first parent). Several commits in one
#     push: text only if all of them together are text only (before..HEAD). Full suite when before is missing or all
#     zeros (first push, new branch), when the push was forced, when it pushes a tag, when the payload is unreadable
#     (neither jq nor python3), or when before cannot be fetched.
#   * SPRINT LANE (since kit 0.68.0, 2026-11-26 "sprint branch for every repo but the fleet repo"): event
#     pull_request whose base branch ($GITHUB_BASE_REF) is `sprint/<name>` (letters, digits, `.`, `_`, `-`; no further
#     `/`) → exit 0 whatever the PR changes, once HEAD is the merge commit and its base is here (as above). The reason
#     line starts with "SPRINT LANE". Effect: check.sh runs tests/test_repo.py, whose `hygiene.pruefe_nur_text` sees
#     that line and runs the fast checks of the pre-push hook (`PREPUSH_SPRINT_BASIS=<base> .githooks/pre-push`:
#     format/lint and the tests of the changed files) — a red one is a red hygiene; every classifier job answers
#     `nur_text=ja`, so the heavy jobs skip. The full suite runs once, in the closing PR sprint/<name> → default branch
#     (an ordinary PR). `aus alles` in the narrowing (below) switches the sprint lane off as well. Push, schedule and
#     every other event never take it.
#   * Any other event in GitHub Actions (schedule, workflow_dispatch, release, merge_group …) → full suite, always.
#   * No change (push to the default branch itself) → full suite. The default branch is always checked in full.
#     Since 0.53.0 that holds outside Actions; in Actions a push that changes only text runs the fast check (above).
#     Named limit: the fast check on a push trusts that before was checked in full — a red main stays red only
#     in the earlier run, the text push itself turns green.
#
# STANDARD ALLOW LIST (one for all repos, only here): Markdown that no program reads, renders or ships —
#     *.md in the root · docs/**.md · backlog/**.md · changelog.d/**.md · i18n/**.md (translations of the root
#     community files and READMEs, since kit 0.57.0)
#   Nothing else, not even a .md under roles/, templates/, playbooks/, src/, tests/, scripts/, .github/ … and no path with
#   spaces or control characters. In addition, every file must be an ordinary, non-executable file (no
#   symlink, no +x — an executable ".md" is a script), and
#   NO PROGRAM MAY NAME IT: If its file name (as a word) appears in a tracked file that is itself not
#   a text from the list, the full suite runs — pyproject `readme = "README.md"`, a generator that writes API.md,
#   a release workflow that reads CHANGELOG.md. If the file lies in a subfolder (backlog/README.md), the
#   bare name counts only from its folder tree or from a line that also names part of the folder path as a word
#   (the full path or `ROOT / "docs" / "API.md"`), since kit 0.52.2. Limit: paths assembled across lines. Exempt are only the readers that run in text mode anyway:
#   tests/test_repo.py and the kit files, named individually (tests/_kit/, scripts/_nur_text.sh, _residue_check.sh,
#   _backlog.py, .githooks/pre-push), dazu (since kit 0.57.0) the release automation scripts/_release_automatik.py with
#   .github/release-automatik.json and every workflow without a text-mode gate (`nur_text` outside a comment): check.sh
#   never runs them, their jobs run in CI regardless, so the full suite would add nothing. A Markdown file that names it (also outside the list, e.g. i18n/), is
#   no reader — unless the repo executes Markdown (signature doctest-glob, doctest.testfile, mktestdocs …) and a
#   program names that Markdown file (second stage, same folder rule). If the file is reachable through a tracked symlink outside the list,
#   the full suite runs as well. Submodules always count (`--ignore-submodules=none`).
#   Limit (named): A program that reads text by glob (`docs/*.md`) names no name — the repo then narrows.
#   NOT A READ (since kit 0.65.0): a mention on a comment line (the line starts with `#`, `//`, `/*`, `* `, `*/` or `<!--`)
#   and a mention inside a URL (`https://…/blob/main/README.md`, a link in a page). Measured on 2026-11-24: C22 (a CSS
#   comment, a link), EightPerDay and UnderDoc (a Go comment), paperlaiss (a link) ran the full suite for a pure README or
#   CHANGELOG change. Named limit: a docstring is no comment, and a program that builds the URL to fetch the file reads it
#   (it then names the file outside the URL as well, or the repo narrows).
#   NOT A READ either (since kit 0.70.0): a mention in an ignore file (`.gitignore`, `.dockerignore`, any `.<name>ignore`)
#   — it keeps the file out. Only a negation line (`!README.md`) takes it back in and still counts. Measured in a private PHP repo
#   on 2026-11-27 (kit 0.69): a README.md change ran the full suite because of .dockerignore, CLAUDE.md because of .gitignore.
#   A PATH NAMES ITS OWN FILE (since kit 0.72.0): for a file in the root, `<folder>/README.md` names another file and is no
#   read of README.md (`grep -w` matched after the `/`; same repo, a JSON note naming database/rules/README.md). Still a
#   read: `README.md`, `./README.md`, `../README.md`, a folder from a variable (`$ROOT/`, `${dir}/`, `{ROOT}/`) and a
#   join with spaces (`ROOT / "README.md"`). A file in a subfolder keeps the folder rule above.
#
# NARROW, never widen: scripts/nur-text-verengung.txt in the repo, per line
#     aus <ERE pattern>   # reason      → a matching file triggers the full suite
#     aus alles           # reason      → this repo always runs in full (e.g. docs are part of the product)
#   (`aus` = "from"; the keyword and `alles` are literal German tokens.)
#   Patterns are POSIX ERE (bash `=~`), not Python regex: an invalid pattern yields the full suite.
#   There is no other form; the kit (pruefe_nur_text) rejects every line without a reason or with another
#   key. A broken file here: full suite.
set -uo pipefail
cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." || { echo "volle Suite: repo not found"; exit 1; }

VERENGUNG="scripts/nur-text-verengung.txt"
# Base branch of a sprint PR (sprint lane, kit 0.68.0): sprint/<name>, a plain ref name. hygiene.SPRINT_ZWEIG is the
# same pattern (Python spelling), a test holds the two together.
SPRINT_ZWEIG='^sprint/[A-Za-z0-9][A-Za-z0-9._-]*$'

erlaubt() {
    [[ "$1" =~ ^[^/[:space:][:cntrl:]]+\.md$ ]] && return 0
    [[ "$1" =~ ^(docs|backlog|changelog\.d|i18n)/[^[:space:][:cntrl:]]+\.md$ ]]
}

# Read the narrowing: patterns that force the full suite. Any unreadable line → full suite (never continue silently).
verengt=()
if [[ -e "$VERENGUNG" ]]; then
    while IFS= read -r zeile || [[ -n "$zeile" ]]; do
        [[ "$zeile" =~ ^[[:space:]]*(#|$) ]] && continue
        if [[ "$zeile" =~ ^aus[[:space:]]+([^[:space:]]+)[[:space:]]+#[[:space:]]*[^[:space:]] ]]; then
            muster="${BASH_REMATCH[1]}"
            # The pattern is POSIX ERE (bash `=~`), not Python: `(?i)` is invalid (rc 2), `\d` matches nothing.
            # An invalid pattern would silently mean "never matches" — so full suite (attack round 2026-10-21, finding 1).
            [[ "" =~ $muster ]]
            if [[ $? -eq 2 ]]; then
                echo "volle Suite: $VERENGUNG: pattern $muster is not a valid ERE expression"
                exit 1
            fi
            verengt+=("$muster")
        else
            echo "volle Suite: $VERENGUNG has a line that is not a narrowing: $zeile"
            exit 1
        fi
    done < "$VERENGUNG"
fi
for m in "${verengt[@]}"; do
    if [[ "$m" == alles ]]; then
        echo "volle Suite: this repo waives the text fast lane ($VERENGUNG)"
        exit 1
    fi
done

if [[ "$(git rev-parse --is-inside-work-tree 2>/dev/null)" != true ]]; then
    echo "volle Suite: no git working tree"
    exit 1
fi

# List of changed files, NUL-separated (umlauts stay readable, a newline in a name stays recognizable).
dateien=()
if [[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_EVENT_NAME:-}" == pull_request ]]; then
    # The parents from the RAW commit object: In a shallow clone (depth 1) `git log --format=%P` shows none — the
    # clone "grafts" HEAD as parentless. Found in the self-test before CI would have found it.
    # Only the merge commit GitHub built for THIS run: If a workflow checks out the PR head and that is
    # an "Update branch" merge, parent 1 would be own code, not the base (attack round, finding 6).
    if [[ -z "${GITHUB_SHA:-}" || "$(git rev-parse -q --verify HEAD 2>/dev/null)" != "$GITHUB_SHA" ]]; then
        echo "volle Suite: pull_request, but HEAD is not GITHUB_SHA (the merge commit from GitHub)"
        exit 1
    fi
    mapfile -t eltern < <(git cat-file commit HEAD 2>/dev/null | sed -n '/^$/q; s/^parent //p')
    if [[ ${#eltern[@]} -ne 2 ]]; then
        echo "volle Suite: pull_request, but HEAD is not a merge commit (${#eltern[@]} parent(s))"
        exit 1
    fi
    basis="${eltern[0]}"
    if ! git cat-file -e "$basis^{commit}" 2>/dev/null \
            && ! git fetch -q --no-tags --depth=1 origin "$basis" 2>/dev/null; then
        echo "volle Suite: base ${basis:0:7} of the PR not fetchable"
        exit 1
    fi
    # Sprint lane (since kit 0.68.0, see the head): a PR into sprint/<name> takes the fast lane whatever it changes.
    if [[ "${GITHUB_BASE_REF:-}" =~ $SPRINT_ZWEIG ]]; then
        echo "SPRINT LANE — fast checks instead of the full suite: PR into $GITHUB_BASE_REF, base ${basis:0:7}; the hygiene (tests/test_repo.py) runs them, the full suite runs once in the closing PR into the default branch"
        exit 0
    fi
    git diff --quiet --no-renames --ignore-submodules=none "$basis" HEAD 2>/dev/null; rc=$?
    if [[ $rc -gt 1 ]]; then
        echo "volle Suite: difference to ${basis:0:7} not readable"
        exit 1
    fi
    mapfile -d '' -t dateien < <(git diff -z --name-only --no-renames --ignore-submodules=none "$basis" HEAD 2>/dev/null)
    woher="PR, base ${basis:0:7}"
elif [[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_EVENT_NAME:-}" == push ]]; then
    # Push to a branch (since 0.53.0, see the header). Every doubt means the full suite.
    if [[ "${GITHUB_REF:-}" != refs/heads/* ]]; then
        echo "volle Suite: push of ${GITHUB_REF:-an unknown ref}, not a branch (tags are always checked in full)"
        exit 1
    fi
    if [[ -z "${GITHUB_SHA:-}" || "$(git rev-parse -q --verify HEAD 2>/dev/null)" != "$GITHUB_SHA" ]]; then
        echo "volle Suite: push, but HEAD is not GITHUB_SHA (the pushed commit)"
        exit 1
    fi
    # A top-level field of the event payload, printed as JSON scalar text ("true", a SHA); nothing if unreadable.
    # jq first (GitHub images and the self-hosted runners carry it), python3 as fallback.
    ereignis_feld() {
        local datei="${GITHUB_EVENT_PATH:-}"
        [[ -n "$datei" && -r "$datei" ]] || return 1
        if command -v jq >/dev/null 2>&1; then
            jq -r --arg k "$1" 'if type == "object" and has($k) then .[$k] | tostring else empty end' "$datei" 2>/dev/null
        elif command -v python3 >/dev/null 2>&1; then
            python3 -I -c 'import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
v = d.get(sys.argv[2]) if isinstance(d, dict) else None
print(v if isinstance(v, str) else json.dumps(v)) if v is not None else None' "$datei" "$1" 2>/dev/null
        else
            return 1
        fi
    }
    basis="$(ereignis_feld before)"
    if [[ ! "$basis" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ || "$basis" =~ ^0+$ ]]; then
        echo "volle Suite: push without a usable before SHA (first push, new branch or unreadable event payload)"
        exit 1
    fi
    if [[ "$(ereignis_feld forced)" != false ]]; then
        echo "volle Suite: forced push (or the payload does not say it was not forced)"
        exit 1
    fi
    if ! git cat-file -e "$basis^{commit}" 2>/dev/null \
            && ! git fetch -q --no-tags --depth=1 origin "$basis" 2>/dev/null; then
        echo "volle Suite: before ${basis:0:7} of the push cannot be fetched"
        exit 1
    fi
    git diff --quiet --no-renames --ignore-submodules=none "$basis" HEAD 2>/dev/null; rc=$?
    if [[ $rc -gt 1 ]]; then
        echo "volle Suite: difference to ${basis:0:7} not readable"
        exit 1
    fi
    mapfile -d '' -t dateien < <(git diff -z --name-only --no-renames --ignore-submodules=none "$basis" HEAD 2>/dev/null)
    woher="push, before ${basis:0:7}"
elif [[ "${GITHUB_ACTIONS:-}" == true ]]; then
    echo "volle Suite: event ${GITHUB_EVENT_NAME:-unknown} is always checked in full (only pull_request and a push to a branch may take the text lane)"
    exit 1
elif [[ -n "${CI_AENDERUNGEN+x}" && "${GITHUB_ACTIONS:-}" != true && "${CI_LOCAL_INSIDE:-}" == 1 ]]; then
    mapfile -t dateien < <(printf '%s\n' "$CI_AENDERUNGEN" | sed '/^[[:space:]]*$/d')
    woher="list from ci-local, base ${CI_AENDERUNGEN_BASIS:-?}"
else
    standard=""
    for k in ${GITHUB_BASE_REF:+"origin/$GITHUB_BASE_REF"} \
             "$(git symbolic-ref -q --short refs/remotes/origin/HEAD 2>/dev/null)" origin/main origin/master; do
        [[ -n "$k" ]] || continue
        if git rev-parse -q --verify "$k^{commit}" >/dev/null 2>&1; then standard="$k"; break; fi
    done
    if [[ -z "$standard" ]] || ! basis="$(git merge-base HEAD "$standard" 2>/dev/null)" || [[ -z "$basis" ]]; then
        echo "volle Suite: no base (no default branch known or merge-base fails)"
        exit 1
    fi
    git diff --quiet --no-renames --ignore-submodules=none "$basis" -- 2>/dev/null; rc=$?
    if [[ $rc -gt 1 ]]; then
        echo "volle Suite: difference to ${basis:0:7} not readable"
        exit 1
    fi
    mapfile -d '' -t dateien < <(git diff -z --name-only --no-renames --ignore-submodules=none "$basis" -- 2>/dev/null
                                 git ls-files -z --others --exclude-standard 2>/dev/null)
    woher="base merge-base with $standard ${basis:0:7}"
fi

# Drop duplicates (staged + untracked can name the same file twice), stable order.
declare -A gesehen=()
eindeutig=()
for f in "${dateien[@]}"; do
    [[ -z "$f" || -n "${gesehen[$f]+x}" ]] && continue
    gesehen[$f]=1
    eindeutig+=("$f")
done
dateien=("${eindeutig[@]}")
if [[ ${#dateien[@]} -eq 0 ]]; then
    echo "volle Suite: no change against the default branch ($woher) — the default branch is always checked in full"
    exit 1
fi

# Readers that run in text mode anyway — their mention of a file name is no reason for the full suite.
# Named individually, no glob: `scripts/_*.sh` hit the repos' own scripts (_abbild_probe.sh) and, because `*` in a
# pathspec also skips `/`, scripts/_lib/… (attack round, finding 2).
# Since kit 0.57.0 also the kit's release automation (script and its config): it runs only in its own workflow, never
# in check.sh, so the full suite cannot catch anything a text change breaks there; the CHANGELOG form it needs is
# checked by the hygiene (version, categories), which does run in text mode. Before 0.57.0 its mention of CHANGELOG.md
# sent every CHANGELOG change in every repo to the full suite (1pipe 2026-11-23: a contact-address commit waited for a
# ci-local slot).
text_leser=(':!tests/test_repo.py' ':(glob,exclude)tests/_kit/**' ':!scripts/_nur_text.sh' ':!scripts/_residue_check.sh'
            ':!scripts/_backlog.py' ':!.githooks/pre-push' ':!scripts/_release_automatik.py'
            ':!.github/release-automatik.json')

# A workflow is a reader only if it skips something in text mode (since kit 0.57.0). Its jobs run in CI on their own
# triggers whatever _nur_text.sh decides, unless a job is gated on the decision — and the only gate the kit allows is
# `outputs.nur_text` (hygiene.pruefe_nur_text). check.sh never runs workflow steps, so for an ungated workflow (a
# release.yml on tags, the auto-merge workflow) the full suite adds nothing. Conservative: any `nur_text` on a line
# that is not a comment counts as a gate.
#   workflow_liest <path>   -> 0 = counts as a reader (gated, or not a workflow, or unreadable), 1 = ungated workflow
workflow_liest() {
    local rc
    [[ "$1" =~ ^\.github/workflows/[^/]+\.ya?ml$ ]] || return 0
    git -c core.quotePath=false grep -q -E -e 'nur_text' --and --not -e '^[[:space:]]*#' -- ":(literal)$1" 2>/dev/null
    rc=$?
    [[ $rc -eq 1 ]] && return 1
    return 0
}

# Tracked symlinks outside the list, resolved: A program can read a text under another name (finding 5).
symlink_ziele=()
while IFS= read -r -d '' eintrag; do
    [[ "$eintrag" == 120000\ * ]] || continue
    l="${eintrag#*$'\t'}"
    erlaubt "$l" && continue
    symlink_ziele+=("$(readlink -m -- "$l")")
done < <(git ls-files -s -z 2>/dev/null)

# Does <file> name <name> on a line that reads it? 0 = yes, 1 = no, 2 = search failed. Extra arguments: `-e <part>` words
# of which one must stand in the same line (folder rule). Not a read: a comment line, a mention only inside a URL.
echte_nennung() {  # echte_nennung <file> <name> [--wurzel] [-e <part>]…
    local datei="$1" name="$2" zeilen rc z ohne wurzel=nein muster_name
    shift 2
    if [[ "${1:-}" == --wurzel ]]; then wurzel=ja; shift; fi
    if [[ $# -gt 0 ]]; then
        zeilen="$(git -c core.quotePath=false grep -h -F -w -e "$name" --and \( "$@" \) -- ":(literal)$datei" 2>/dev/null)"
    else
        zeilen="$(git -c core.quotePath=false grep -h -F -w -e "$name" -- ":(literal)$datei" 2>/dev/null)"
    fi
    rc=$?
    [[ $rc -gt 1 ]] && return 2
    [[ $rc -eq 0 ]] || return 1
    # An ignore file (.gitignore, .dockerignore, .prettierignore …, any `.<name>ignore`) leaves a file OUT of git, a
    # build context or a tool: that reads nothing (a private PHP repo 2026-11-27, kit 0.69: a README.md change ran the
    # full suite because .dockerignore named README.md, a CLAUDE.md change because .gitignore did). Only a negation
    # line (`!README.md`) takes the file back IN, so that line still counts.
    local ignoriert=nein
    [[ "${datei##*/}" =~ ^\.[A-Za-z0-9_-]*ignore$ ]] && ignoriert=ja
    while IFS= read -r z; do
        [[ "$z" =~ ^[[:space:]]*(#|//|/\*|\*/|\*[[:space:]]|\*$|<!--) ]] && continue
        [[ "$ignoriert" == ja && ! "$z" =~ ^[[:space:]]*! ]] && continue
        ohne="$(sed -E 's#[A-Za-z][A-Za-z0-9+.-]*://[^[:space:]"'"'"'<>()]*##g' <<<"$z")"
        # A file in the root (since kit 0.72.0): `database/rules/README.md` names ANOTHER file — `grep -w` matched
        # README.md after the `/` (a private PHP repo, 2026-11-27). Dropped: the name behind a named folder
        # (`<folder>/README.md`, `a/b/README.md`, since 0.77.0 also with a leading slash: `/p/README.md`, `"/p/README.md"`). Kept: `README.md`, `./README.md`, `../README.md`, a folder from a
        # variable (`$ROOT/README.md`, `${dir}/README.md`) and a join with spaces (`ROOT / "README.md"`).
        if [[ "$wurzel" == ja ]]; then
            muster_name="$(sed -e 's/[][\.^$*+?(){}|/#]/\\&/g' <<<"$name")"
            ohne="$(sed -E ':a; s#(^|[^A-Za-z0-9_$}{)%@./-])/?([A-Za-z0-9_-][A-Za-z0-9_.-]*/)+'"$muster_name"'([^A-Za-z0-9_]|$)#\1\3#; ta' <<<"$ohne")"
        fi
        # The word test of `grep -w` again, on the line without its URLs.
        grep -q -F -w -e "$name" <<<"$ohne" && return 0
    done <<<"$zeilen"
    return 1
}

# Who names the name? 0 = a program (stdout: who), 1 = nobody, 2 = search failed. $2 = also keep searching through texts of the
# list (one stage): A text that is itself executed (doctest in the README) is a reader if
# a program names it (finding 4).
genannt_von() {  # genannt_von <name> <ja|nein> <own path> [<folder> of the file, empty = root]
    local name="$1" weiter="$2" selbst="$3" ordner="${4:-}" treffer l rc teil gefiltert=""
    local -a teile=() muster=()
    treffer="$(git -c core.quotePath=false grep -l -F -w -e "$name" -- . "${text_leser[@]}" 2>/dev/null)"; rc=$?
    [[ $rc -gt 1 ]] && return 2
    if [[ -n "$ordner" ]]; then
        # File in a subfolder (since kit 0.52.2 also in the first stage): The bare name counts only from its own
        # folder tree (a role names its README relatively) or from a line that also names part of the folder path as a
        # word — the full path (`"backlog/README.md"`) or assembled (`ROOT / "docs" / "API.md"`). In the
        # same line: The kit's auto-merge template mentions the branch `backlog` in a comment, and a
        # release list names the root README further down (DashMyBoard) — that does not read the backlog index.
        # `readme = "README.md"` in pyproject means the root, not backlog/README.md — and a Go test with a
        # wiki page "README.md" does not read the backlog index (UnderDoc 2026-11-22: every `dokutool backlog` push ran
        # the full suite because of it, over 180 s). Case counts: paths on Linux distinguish it too.
        IFS=/ read -r -a teile <<<"$ordner"
        for teil in "${teile[@]}"; do [[ -n "$teil" ]] && muster+=(-e "$teil"); done
        while IFS= read -r l; do
            [[ -z "$l" ]] && continue
            if [[ "$l" != "$ordner"/* && "$l" != *.md ]]; then
                echte_nennung "$l" "$name" "${muster[@]}"; rc=$?
                [[ $rc -gt 1 ]] && return 2
                [[ $rc -eq 0 ]] || continue
            elif [[ "$l" != "$ordner"/* ]]; then
                git -c core.quotePath=false grep -q -F -w -e "$name" --and \( "${muster[@]}" \) -- ":(literal)$l" \
                    2>/dev/null; rc=$?
                [[ $rc -gt 1 ]] && return 2
                [[ $rc -eq 0 ]] || continue
            fi
            gefiltert+="$l"$'\n'
        done <<<"$treffer"
        treffer="$gefiltert"
    fi
    while IFS= read -r l; do
        [[ -z "$l" || "$l" == "$selbst" ]] && continue       # a file that names its own name does not read itself
        # Markdown reads nothing. A .md as a "reader" (reference in a translation, an index, a role doc) counts
        # only if a program in turn names IT — doctest in the README, a role's template. Until
        # 0.36.0 every .md outside the list counted as a program; in bilingual repos (i18n/README.de.md links
        # backlog/README.md) the fast lane thus never kicked in (found during the rollout, 2026-10-21).
        if [[ "$l" == *.md ]]; then
            [[ "$weiter" == ja ]] || continue
            local wer
            # Second stage narrow (found during the rollout 0.36.1, 2026-10-21): With the bare name,
            # `readme = "README.md"` in pyproject would mean that backlog/README.md is read as well.
            local o="${l%/*}"; [[ "$o" == "$l" ]] && o=""
            if [[ -z "$o" ]]; then
                wer="$(genannt_von "${l##*/}" nein "$l")"; rc=$?
            else
                wer="$(genannt_von "${l##*/}" nein "$l" "$o")"; rc=$?
            fi
            if [[ $rc -eq 0 ]]; then echo "$l (named by $wer)"; return 0; fi
            [[ $rc -eq 2 ]] && return 2
            continue
        fi
        workflow_liest "$l" || continue
        if [[ -z "$ordner" ]]; then echte_nennung "$l" "$name" --wurzel; else echte_nennung "$l" "$name"; fi; rc=$?
        [[ $rc -gt 1 ]] && return 2
        [[ $rc -eq 0 ]] || continue
        echo "$l"; return 0
    done <<<"$treffer"
    return 1
}

# Does a program execute Markdown (doctest over *.md, mktestdocs …)? Only then does a text that names the changed one
# count as a reader, as soon as a program names IT (second stage). Without this signature every page that links the README would be
# "read" — pyproject always names the README — and the fast lane would never kick in (measured during the rollout 2026-10-21).
md_laeuft=nein
git -c core.quotePath=false grep -q -E -e 'doctest-glob|doctest\.testfile|mktestdocs|markdown-docs|pytest-markdown|phmdoctest' \
    -- . ':(exclude)*.md' "${text_leser[@]}" 2>/dev/null; rc=$?
if [[ $rc -eq 0 ]]; then md_laeuft=ja; elif [[ $rc -gt 1 ]]; then
    echo "volle Suite: search for executed Markdown failed (git grep exit $rc)"; exit 1
fi

for f in "${dateien[@]}"; do
    if ! erlaubt "$f"; then
        echo "volle Suite: $f is not plain text ($woher, ${#dateien[@]} file(s))"
        exit 1
    fi
    for m in "${verengt[@]}"; do
        [[ "$f" =~ $m ]]; rc=$?
        if [[ $rc -ne 1 ]]; then
            echo "volle Suite: $f falls under the narrowing $m ($VERENGUNG)"
            exit 1
        fi
    done
    if [[ -L "$f" ]] || { [[ -e "$f" ]] && { [[ ! -f "$f" ]] || [[ -x "$f" ]]; }; }; then
        echo "volle Suite: $f is not an ordinary text file (symlink, directory or executable)"
        exit 1
    fi
    voll="$(readlink -m -- "$f")"
    for z in "${symlink_ziele[@]}"; do
        if [[ "$z" == "$voll" || "$voll" == "$z"/* ]]; then
            echo "volle Suite: $f is reachable through a symlink ($z)"
            exit 1
        fi
    done
    o="${f%/*}"; [[ "$o" == "$f" ]] && o=""
    leser="$(genannt_von "${f##*/}" "$md_laeuft" "$f" "$o")"; rc=$?
    if [[ $rc -eq 2 ]]; then
        echo "volle Suite: search for readers of $f failed (git grep)"
        exit 1
    fi
    if [[ -n "$leser" ]]; then
        echo "volle Suite: $f is named by $leser — a program reads it"
        exit 1
    fi
done
mehr=""
[[ ${#dateien[@]} -gt 5 ]] && mehr=" …"
echo "NUR TEXT — hygiene instead of the full suite: ${#dateien[@]} file(s) on the allow list ($woher): ${dateien[*]:0:5}$mehr"
exit 0
