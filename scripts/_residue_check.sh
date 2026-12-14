#!/usr/bin/env bash
# Residue check — THE one implementation.
#
# This file is copied here by `repokit sync` — do not edit by hand.
#
# WHY: A test run must not change the working tree. A test that writes is no longer
# repeatable on the second run. This check alone found the bug in which a versioned
# `egg-info/` survived six green runs — no test suite found it.
#
# WHY ONE SCRIPT: It used to exist five times (ci-local, two pre-push hooks, two ci.yml),
# and the two `ci.yml` versions ignored `.ci-allow-dirty` — so the binding gate
# contradicted the local safety net. Now hook, check.sh and CI run the same file.
#
# USAGE
#   scripts/_residue_check.sh snapshot > before.txt   # record the state BEFORE the run
#   scripts/_residue_check.sh check --seit before.txt # afterwards: what did the run leave behind?
#   scripts/_residue_check.sh check                   # without --seit: the tree must be completely clean
#                                                     # (CI: pristine checkout)
#
# Exceptions: one line per path pattern in `.ci-allow-dirty` in the repo root (globs, '#' = comment).
#
# IGNORED FILES COUNT TOO (kit 0.26.0, T-12): Until then `git status` ran without `--ignored`.
# A test that writes into an ignored path stayed invisible — in TinySesam `.mypy_cache/` was in the tree
# after every run (mypy creates its own `.gitignore` in it, so the folder is ignored in EVERY repo).
# Ignored does not mean stateless: the next run inherits it, and parallel runs share it.
# Only folders that SETUP creates, not the test, are exempt (STANDARD_IGNORIERT).
# Measured over 14 repos (2026-09-27): the only hit was DashMyBoard with `.venv/` and
# `*.egg-info/` from the one-time setup in check.sh.
# Limit: `git status` shows an ignored folder only as a whole. If a folder that was
# already there before grows, the comparison does not see it.
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel)"

# Only for ignored entries (`!! `). Globs; `*` also spans `/`.
STANDARD_IGNORIERT=('.venv/' 'venv/' '*.egg-info/' '*__pycache__/' 'node_modules/' 'vendor/')

snapshot() {
    # `=matching`, not the bare `--ignored`: that collapses a new folder containing only
    # ignored files into `!! pkg/` — then `*__pycache__/` no longer matches.
    git -C "$ROOT" status --porcelain --ignored=matching || true
}

# Reads the allowed patterns. If the file is missing, the list is empty — fail-closed.
lies_ausnahmen() {
    local datei="$ROOT/.ci-allow-dirty" pat
    [[ -r "$datei" ]] || return 0
    while IFS= read -r pat; do
        [[ -z "$pat" || "$pat" == \#* ]] && continue
        printf '%s\n' "$pat"
    done < "$datei"
}

check() {
    local vorher_datei="" vorher="" nachher line path pat skip
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --seit) vorher_datei="${2:-}"; shift 2 ;;
            *) echo "unknown option: $1" >&2; exit 2 ;;
        esac
    done

    # Without --seit the pristine checkout is the starting point (that is how CI runs).
    if [[ -n "$vorher_datei" ]]; then
        [[ -r "$vorher_datei" ]] || { echo "Snapshot not readable: $vorher_datei" >&2; exit 2; }
        vorher="$(cat "$vorher_datei")"
    fi

    nachher="$(snapshot)"

    local ausnahmen=() rueckstaende=()
    while IFS= read -r pat; do
        [[ -n "$pat" ]] && ausnahmen+=("$pat")
    done < <(lies_ausnahmen)

    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        # Already there before the run? Then not a residue of THIS run.
        if [[ -n "$vorher" ]] && grep -qxF -- "$line" <<<"$vorher"; then
            continue
        fi
        path="${line:3}"
        skip=0
        if [[ "$line" == '!! '* ]]; then
            for pat in "${STANDARD_IGNORIERT[@]}"; do
                # shellcheck disable=SC2053
                [[ "$path" == $pat ]] && { skip=1; break; }
            done
        fi
        for pat in ${ausnahmen[@]+"${ausnahmen[@]}"}; do
            # Glob comparison is intended here (pattern from .ci-allow-dirty).
            # shellcheck disable=SC2053
            [[ "$path" == $pat ]] && { skip=1; break; }
        done
        [[ $skip -eq 0 ]] && rueckstaende+=("$line")
    done <<<"$nachher"

    if [[ ${#rueckstaende[@]} -gt 0 ]]; then
        if [[ -z "$vorher_datei" ]]; then
            # In CI it IS decidable, even without a snapshot: the checkout is fresh,
            # so every changed file comes from the run.
            #
            # ⚠️ CORRECTION 2026-09-24 (reported from another session, register
            # `pipeline-fehler.md`): Until here the message claimed "this never occurs in
            # CI" — and that is exactly where it was called: four repos call
            # `_residue_check.sh check` WITHOUT `--seit` after the suite. A real
            # residue came out there as "not decidable … no accusation". The job
            # still turned red (exit ≠ 0), the gate held — but the statement was wrong.
            if [[ -n "${CI:-}${GITHUB_ACTIONS:-}" ]]; then
                {
                    echo
                    echo "Residue check: ABORTED — residues arose in this run"
                    echo "(CI detected, checkout fresh, so they come from the run)."
                    echo "WHICH step left them, this call does NOT say: without a"
                    echo "snapshot, a preparation step (e.g. an editable install that"
                    echo "creates egg-info) cannot be told apart from the suite."
                    printf '  %s\n' "${rueckstaende[@]}"
                    echo
                    echo "Better than this inference is the snapshot way — BEFORE the suite:"
                    echo "    scripts/_residue_check.sh snapshot > \"\$RUNNER_TEMP/vorher.txt\""
                    echo "and afterwards:"
                    echo "    scripts/_residue_check.sh check --seit \"\$RUNNER_TEMP/vorher.txt\""
                } >&2
                return 1
            fi
            # Without a before-state it is NOT decidable whether the run did this. Exit 2 instead of 1:
            # it is no acquittal, but also no accusation this script can substantiate.
            {
                echo
                echo "Residue check: NOT DECIDABLE — the tree is changed, but there"
                echo "is no before-state. Whether the run did it or it was already there,"
                echo "this script cannot know:"
                printf '  %s\n' "${rueckstaende[@]}"
                echo
                echo "In a working tree this is the normal case. Under ci-local and in CI"
                echo "exit 1 is reported instead — there the tree is clean before the run"
                echo "by construction."
                echo
                echo "To make it decidable everywhere, once BEFORE the suite:"
                echo "    scripts/_residue_check.sh snapshot > \"\$TMPDIR/vorher.txt\""
                echo "and afterwards:"
                echo "    scripts/_residue_check.sh check --seit \"\$TMPDIR/vorher.txt\""
            } >&2
            return 2
        fi
        {
            echo
            echo "Residue check: ABORTED — the suite left residues behind:"
            printf '  %s\n' "${rueckstaende[@]}"
            echo
            echo "A test that writes is no longer repeatable on the second run."
            echo "Allowed exceptions: one line per path pattern in .ci-allow-dirty"
        } >&2
        return 1
    fi
    # A check whose run you never see deserves no trust.
    echo "Residue check: tree clean.${vorher_datei:+ (against before-state)}"
    return 0
}

case "${1:-check}" in
    snapshot) snapshot ;;
    check)    shift || true; check "$@" ;;
    *) echo "Usage: $0 {snapshot|check [--seit DATEI]}" >&2; exit 2 ;;
esac
