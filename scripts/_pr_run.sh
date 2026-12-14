#!/usr/bin/env bash
# Take over a green PR run (kit 0.67.0) — copied here by `repokit sync`, do not edit by hand.
#
# WHY (PO 2026-11-23 "merge by fast-forward instead of squash, so main does not repeat the PR run"): after a
# fast-forward merge (pr-mergen, or the kit auto-merge with the app) the default branch carries EXACTLY the commit whose
# PR run was green. The push run of that SHA has nothing new to check. This script is the step `pr` of a CI pipeline's
# job `art` (ci.yml), as a kit building block: it finds that green PR run, and the expensive jobs skip.
# A squash commit never had a PR run of its own. Since 2026-12-14 (every bot squash ran the whole suite on main and
# starved the merge queue) it is taken over only when it carries exactly the tree of a PR head
# with a green PR run, on a parent that head already contains (rule "squash of a checked head" below). Every other
# squash is not found, and the main run stays full. No merge way is guessed from a commit message.
#
# Use as a step of the job that classifies the change (needs `actions: read`), after the checkout:
#
#       - name: Green PR run for exactly this SHA?
#         id: pr
#         env:
#           GH_TOKEN: ${{ github.token }}
#         run: scripts/_pr_run.sh
#
#   job output:   pr_run: ${{ steps.pr.outputs.run }}
#   expensive job: if: ${{ !cancelled() && needs.<job>.outputs.pr_run == '' }}
#
# The `if:` form matters: an empty output means "full run", so a failed or skipped classifier job runs everything.
#
# Counted only — all of it, else nothing is written and the run stays full:
#   - the event is `push` or `workflow_dispatch` (the follow-up of an auto-merge without app), on the default branch
#     (from the event file); a PR run, a schedule (nightly-repeat) or another branch is never taken over;
#   - GITHUB_SHA is a full SHA;
#   - a run of THIS workflow file (from GITHUB_WORKFLOW_REF, or PR_RUN_WORKFLOW) in THIS repo (never a fork), event
#     pull_request, head SHA equal, status completed, conclusion success — head SHA = GITHUB_SHA, or the PR head that
#     GITHUB_SHA squashes (all conditions below).
# Why the PR run checked the same tree: a PR run tests the merge of its head into the base of that moment. The base only
# moves forward, so when the default branch later IS that head, the base of that moment is an ancestor of the head, and
# the merge is the head itself. (A force-pushed default branch breaks this — the kit never forces.)
#
# Output: `run=<id>` in $GITHUB_OUTPUT and one line in the job summary when found; one log line either way.
# Exit code: always 0 — every read is guarded; this step must never fail the classifier job.
set -uo pipefail

full() { echo "pr-run: $1 — full run"; exit 0; }

case "${GITHUB_EVENT_NAME:-}" in
  push|workflow_dispatch) ;;
  *) full "event ${GITHUB_EVENT_NAME:-unknown} is not a push to the default branch" ;;
esac
default_branch=""
if [ -n "${GITHUB_EVENT_PATH:-}" ] && [ -r "$GITHUB_EVENT_PATH" ]; then
  default_branch="$(jq -r '.repository.default_branch // empty' "$GITHUB_EVENT_PATH" 2>/dev/null)" || default_branch=""
fi
[ -n "$default_branch" ] || full "default branch not readable from the event"
[ "${GITHUB_REF:-}" = "refs/heads/$default_branch" ] || full "${GITHUB_REF:-no ref} is not the default branch $default_branch"
sha="${GITHUB_SHA:-}"
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || full "no full SHA (${sha:-empty})"
repo="${GITHUB_REPOSITORY:-}"
[[ "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || full "repository not readable (${repo:-empty})"
file="${PR_RUN_WORKFLOW:-}"
if [ -z "$file" ]; then
  file="${GITHUB_WORKFLOW_REF:-}"; file="${file%%@*}"; file="${file##*/}"
fi
[[ "$file" =~ ^[A-Za-z0-9._-]+\.ya?ml$ ]] || full "workflow file not readable (${file:-empty})"

# green_run <head> → the id of a green PR run of this workflow file in this repo with exactly that head SHA, or nothing.
# Exit 1 when the runs are not readable (the reason on stdout).
green_run() {
  local h="$1" runs id head origin event st conclusion
  if ! runs="$(gh api "repos/$repo/actions/workflows/$file/runs?head_sha=$h&event=pull_request&status=success&per_page=100" \
        --jq '.workflow_runs[] | "\(.id) \(.head_sha) \(.head_repository.full_name) \(.event) \(.status) \(.conclusion)"' 2>&1)"; then
    echo "PR runs of $h not readable (${runs:0:120})"; return 1
  fi
  while read -r id head origin event st conclusion; do
    if [[ "$id" =~ ^[0-9]+$ && "$head" == "$h" && "$origin" == "$repo" && "$event" == pull_request \
          && "$st" == completed && "$conclusion" == success ]]; then
      echo "$id"; return 0
    fi
  done <<<"$runs"
  return 0
}

# take_over <run id> <text> → write the output, or a full run when it is not writable.
take_over() {
  if [ -n "${GITHUB_OUTPUT:-}" ] && echo "run=$1" >> "$GITHUB_OUTPUT"; then
    echo "pr-run: green PR run $1 of $file $2 taken over"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
      echo "### Green PR run $1 $2 taken over — the expensive jobs skip" >> "$GITHUB_STEP_SUMMARY" \
        || echo "::warning::job summary not writable"
    fi
    exit 0
  fi
  full "GITHUB_OUTPUT not writable"
}

if ! found="$(green_run "$sha")"; then full "$found"; fi
[ -z "$found" ] || take_over "$found" "for \`$sha\`"

# --- Squash of a checked head (since 2026-12-14) ---
# WHY: the kit auto-merge squashes a PR whose head is more than one commit on top of the base (a Dependabot branch the
# app brought up with a merge commit). That squash commit S has no PR run of its own, yet it can carry exactly the tree
# a green PR run checked. Taken over only if ALL of this holds, read from the API (anything unreadable → full run):
#   - S has exactly one parent P;
#   - exactly one merged PR of this repo into the default branch names S as its merge commit; its head is H;
#   - P is an ancestor of H (compare P...H: status ahead, behind 0, merge base P);
#   - the tree of S is the tree of H;
#   - a green PR run of this workflow file in this repo with head SHA H (the same test as above).
# Why that run checked the tree of S: it tested the merge of H into the base of that moment. The base only moves
# forward, so that base is an ancestor of P and thus of H, and the merge is H itself — whose tree is the tree of S.
# A squash onto a base that moved past the checked head (P not an ancestor of H) has a tree nobody checked: full run.
squash_of="no green PR run of $repo/$file for $sha"
if ! line="$(gh api "repos/$repo/commits/$sha" --jq '"\(.commit.tree.sha) \(.parents | length) \(.parents[0].sha // "-")"' 2>&1)"; then
  full "$squash_of, and the commit is not readable (${line:0:120})"
fi
read -r tree parents parent _ <<<"$line" || true
[[ "${tree:-}" =~ ^[0-9a-f]{40}$ && "${parent:-}" =~ ^[0-9a-f]{40}$ ]] || full "$squash_of, and the commit is not readable"
[ "${parents:-}" = 1 ] || full "$squash_of, and it has ${parents:-?} parents (no squash)"
if ! prs="$(gh api "repos/$repo/commits/$sha/pulls" \
      --jq '.[] | "\(.number) \(.merge_commit_sha) \(.base.ref) \(.head.sha) \(.head.repo.full_name // "-") \(.merged_at // "-")"' 2>&1)"; then
  full "$squash_of, and its PRs are not readable (${prs:0:120})"
fi
head_sha=""; matches=0
while read -r number merge base h origin merged _; do
  if [[ "${number:-}" =~ ^[0-9]+$ && "${merge:-}" == "$sha" && "${base:-}" == "$default_branch" && "${origin:-}" == "$repo" \
        && "${merged:-}" != - && -n "${merged:-}" && "${h:-}" =~ ^[0-9a-f]{40}$ ]]; then
    head_sha="$h"; matches=$((matches + 1))
  fi
done <<<"$prs"
[ "$matches" -eq 1 ] || full "$squash_of, and $matches merged PRs of this repo into $default_branch name it as their merge commit"
if ! line="$(gh api "repos/$repo/compare/$parent...$head_sha" --jq '"\(.status) \(.behind_by) \(.merge_base_commit.sha)"' 2>&1)"; then
  full "$squash_of, and compare of its parent with the PR head $head_sha is not readable (${line:0:120})"
fi
read -r status behind mbase _ <<<"$line" || true
[[ "${status:-}" == ahead && "${behind:-}" == 0 && "${mbase:-}" == "$parent" ]] \
  || full "$squash_of, and its parent $parent is no ancestor of the PR head $head_sha (${status:-?}, ${behind:-?} behind) — the squash carries a tree nobody checked"
if ! htree="$(gh api "repos/$repo/commits/$head_sha" --jq '.commit.tree.sha' 2>&1)"; then
  full "$squash_of, and the PR head $head_sha is not readable (${htree:0:120})"
fi
[[ "$htree" =~ ^[0-9a-f]{40}$ && "$htree" == "$tree" ]] || full "$squash_of, and its tree is not the tree of the PR head $head_sha"
if ! found="$(green_run "$head_sha")"; then full "$found"; fi
[ -n "$found" ] || full "$squash_of, nor for the PR head $head_sha it squashes"
take_over "$found" "for the PR head \`$head_sha\`, whose tree \`$sha\` squashes"
