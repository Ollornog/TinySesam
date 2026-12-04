#!/usr/bin/env bash
# _client_scope.sh <workflow> — does this pull request touch the gate client a workflow checks? (T-150) Also the
# scope `browser`: the browser suites of ci.yml (job `browser`, its own classifier `classify-browser`); the scope
# `docker`: the Docker suites of ci.yml (job `gate-caddy`, its own classifier `classify-docker`, T-205); and the scope
# `code`: the core install of ci.yml (job `minimal` with mypy and the fuzz suites, its own classifier `classify-code`,
# T-246) — any change that is not text only.
#
# The one place for the scope of the client workflows (client-go, client-js, client-php, client-rust): the client's
# folder, the specification spec/ (its text and vectors concern every client) and the workflow itself; for Go also the
# pinned tools in audit/. Two callers:
#   * the job `classify` (the same in every workflow, tests/test_ci_aggregate.py): in the shared kit's sprint lane
#     (scripts/_nur_text.sh answers "SPRINT LANE") it answers `nur_text=ja` only when this script says no — a sprint
#     pull request that changes a client or spec/ runs that client's jobs, any other skips them as before;
#   * the scope step of each client job: an ordinary pull request that touches nothing of the client ends it green.
# Compares HEAD^1 (the first parent of GitHub's merge commit: the base) with HEAD.
#   exit 0  the pull request touches the client — or doubt (no first parent, unreadable diff): the tests run
#   exit 1  it does not, or <workflow> checks no gate client
#   stdout  one line: the reason
set -uo pipefail
cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." || { echo "repository not found: the client's tests run"; exit 0; }

case "${1:-}" in
    client-go) pattern='^(clients/go/|spec/|audit/go\.(mod|sum)$|\.github/workflows/client-go\.yml$)' ;;
    client-js) pattern='^(clients/js/|spec/|\.github/workflows/client-js\.yml$)' ;;
    client-php) pattern='^(clients/php/|spec/|\.github/workflows/client-php\.yml$)' ;;
    client-rust) pattern='^(clients/rust/|spec/|\.github/workflows/client-rust\.yml$)' ;;
    # The browser suites drive TinySesam's pages and the examples behind a proxy: the library, the examples and their
    # deployments, the suites and their helpers, the workflow. (The sprint lane missed it for T-149: #451 was red.)
    browser) pattern='^(tinysesam/|examples/|clients/js/examples/|deploy/ex[0-9]+/|tests/test_[a-z_]*browser\.py$|tests/_browser_stack\.py$|tests/_test_idp\.py$|tests/_cdp\.py$|tests/voraussetzung\.py$|\.github/workflows/ci\.yml$)' ;;
    # The Docker suites (job `gate-caddy`: test_gate_caddy, test_proxies, test_quickstart, test_saml_image and the
    # acceptance of the reference stacks) measure what `deploy/` ships — the stacks, the proxy templates, the gateway's
    # image recipe — the images' Dockerfiles, the suites and their helpers, and the workflow itself.
    docker) pattern='^(deploy/|Dockerfile$|tests/proxies/|tests/test_(gate_caddy|proxies|quickstart|saml_image)\.py$|tests/_(gate_caddy_binary|quickstart_names)\.py$|tests/voraussetzung\.py$|\.github/workflows/ci\.yml$)' ;;
    # The core install (job `minimal`: every suite without the extras, the type check `test_types.py` and the fuzz suites
    # in their short run) measures the whole tree, so its scope is the inverse of the shared kit's text list: a pull
    # request changes code when one file is not Markdown in the root, docs/, backlog/, changelog.d/ or i18n/. (S6: mypy,
    # a fuzz suite and the core install were first red in the closing pre-check, all three in the sprint lane's blind spot.)
    code) pattern='^[^/[:space:][:cntrl:]]+\.md$|^(docs|backlog|changelog\.d|i18n)/[^[:space:][:cntrl:]]+\.md$'; inverse=1 ;;
    *)
        echo "workflow ${1:-<none>} has no scope here"
        exit 1
        ;;
esac
if ! changed="$(git diff --name-only --no-renames HEAD^1 HEAD 2>/dev/null)"; then
    echo "$1: the change of the pull request is not readable (no first parent of HEAD) — the client's tests run"
    exit 0
fi
if [[ -n "${inverse:-}" ]]; then
    # The scope is everything outside the pattern: the first file that does not match. No file at all is doubt.
    if [[ -z "$changed" ]]; then
        echo "$1: the pull request changes no file that can be read — its tests run"
        exit 0
    fi
    hit="$(grep -m1 -v -E -e "$pattern" <<<"$changed")"
else
    hit="$(grep -m1 -E -e "$pattern" <<<"$changed")"
fi
if [[ -n "$hit" ]]; then
    echo "$1: the pull request changes $hit — its tests run"
    exit 0
fi
echo "$1: nothing in its scope changed"
exit 1
