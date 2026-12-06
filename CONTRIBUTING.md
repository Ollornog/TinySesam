# Contributing

<b>English</b> · <a href="i18n/CONTRIBUTING.de.md">Deutsch</a>
<br /><br />

Thanks for taking the time. TinySesam is an authentication library — a small surface that other
projects trust with their front door. A change that keeps that surface small and obvious is usually
the better change.

## Ground rules

1. **Tests belong to the change, not to the cleanup.** If you change behaviour, change a test in the
   same commit. Documentation and `CHANGELOG.md` move with it too.
2. **The suite must be repeatable.** The nightly repeat run (`nightly-repeat`: the CI suite twice on
   `main`) checks it; before a push the fast pre-push hook is enough, the header of `.githooks/pre-push` names the switch for the full gate. A test
   that fails on the second run is broken, not the code. The residue check enforces it.
   A change in `deploy/forward-auth/` also runs the gate-Caddy suite in the fast hook (the repo extra in `.githooks/`): on a
   machine with Docker the suite builds the Caddy with caddy-jwt once and keeps it by content under
   `tinysesam/gate-caddy/` in the user cache directory (`tests/_gate_caddy_binary.py`); without Docker the hook names the missing tool and the
   PR CI job `gate-caddy` runs the suite. `TINYSESAM_GATE_CADDY=<binary>` overrides the build.
3. **Security changes are not cosmetic.** Anything touching sessions, guards, factor chains, token
   handling or the login flow gets a test that would fail without the fix. "It obviously works" is
   not a review.
4. **No personal names in the repository.** No private hostnames, no service domains, no customer
   names — not in code, docs, tests or commit messages. Identity is fine (author, contact e-mail,
   repo URL); infrastructure is not. `tests/test_repo.py` enforces this.
5. **Everything optional stays optional.** A feature (a new factor, a provider) must not become a
   hard dependency of the core. The frontend is replaceable; keep it that way.
6. **The database schema starts from a baseline** (schema 26, the state of 0.30.0). A schema change brings exactly
   one migration step from the state before and a test that opens a database of that state — no chain from older
   versions, no fixtures of old files (`AGENTS.md`, pitfalls).
7. **A parser or an endpoint that reads foreign input gets a fuzz target** (`tests/test_fuzz_*.py`, harness
   `tests/_fuzz.py`, Hypothesis from the extra `test`): a property that must hold for every input, a self-probe with a
   planted error that the short run must catch, seeds in `tests/fuzz_corpus/`. The normal suite runs each target for
   seconds with fixed inputs; the `fuzz` job of `nightly.yml` gives it two minutes with fresh seeds
   (`TINYSESAM_FUZZ_SECONDS=120 python tests/run_all.py test_fuzz_http.py` locally; `TINYSESAM_FUZZ_TARGETS=<name>`
   for one target). A finding becomes a regression in `tests/test_fuzz_findings.py` with its mutation, or a seed.

## Workflow

Work on a feature branch. CI does not run there — `ci-local` (or `./scripts/check.sh`) is your safety
net. Open a pull request; CI runs on the PR and on `main`, and `main` merges only when it is green.

A maintainer's sprint collects its pull requests in a branch `sprint/<name>`: a pull request into it runs only the
fast checks (the job `classify` of each workflow answers for the shared kit's sprint lane, and the heavy jobs skip; so
they do for a pull request that changes only text nobody reads). The full suite runs once, in the closing pull request
into `main`. A sprint pull request that changes a gate client, the specification `spec/` or a client's workflow runs
that client's jobs all the same (`scripts/_client_scope.sh`; the Python client's vector and HTTP suites run in the
fast checks, the repository's extra of the pre-push hook); a sprint pull request that changes the library, an example
or a browser suite runs the browser job (its own classifier `classify-browser`, scope `browser`); one that changes
`deploy/`, an image's Dockerfile or a Docker suite (`test_quickstart`, `test_proxies`, `test_saml_image`,
`test_gate_caddy`) runs `gate-caddy` (classifier `classify-docker`, scope `docker`), any other leaves it skipped; and a
sprint pull request that changes anything but text runs `minimal` (classifier `classify-code`, scope `code`, T-246): the
suites without the extras, the type check `tests/test_types.py` (mypy) and the fuzz suites in their short run, as three
legs (`tests/run_all.py --shard K/3`, T-247) under the one required check `minimal`.
`tests/test_ci_aggregate.py` holds every workflow to it. CodeQL runs in the sprint lane too, for Python and
JavaScript, without uploading: the job `sprint` of `codeql.yml` compares its findings with `main`'s analyses
(`scripts/_codeql_sprint.py`) and is red on a finding the sprint adds, never on one already on `main`
(`tests/test_codeql_sprint.py`).

```bash
git switch -c my-change
python -m venv .venv && . .venv/bin/activate
pip install -e ".[all,test]"           # [test]: Hypothesis for the fuzz suites
git config core.hooksPath .githooks    # once per clone; runs the suite before every push
# ... edit, then:
./scripts/check.sh
```

`scripts/check.sh` also runs `ruff check` with the rule set of `pyproject.toml`, at the version the CI job `lint`
installs (`.github/lint/requirements.txt`, pinned with hashes; kept in an environment of its own under
`$XDG_CACHE_HOME/tinysesam-ruff/`). The code is ruff-formatted (T-231, `ruff format .` at that version) and the script,
like the CI job `lint`, runs `ruff format --check`; `.git-blame-ignore-revs` keeps `git blame` past the format commit
(`git config blame.ignoreRevsFile .git-blame-ignore-revs`). A block that must keep its layout sits between `# fmt: off`
and `# fmt: on` (the fields of `TinySesamConfig`). More in [T-231](backlog/T-231-the-ruff-format-pass-into-main.md).
The pre-push hook checks the changed Python files with that version too: the kit's stage uses a `ruff` on PATH,
and without one the repository's extra of the hook installs the pinned ruff into the same cache once
and runs `ruff check` and `ruff format --check` — an unformatted file stops the push locally (T-248).

## Docker suites next to other stacks

`tests/test_quickstart.py` starts compose projects named `<prefix>-<mode>-<pid>` (`tsqs-ip-1234`), every container with
a test label (see the suite's header), and checks per project that nothing is left behind. On a Docker host that runs
other stacks (yours, an agent's) set `TINYSESAM_QUICKSTART_PROJECT_PREFIX=<name>` (lower-case letters, digits, `-`, `_`)
and the names are yours; a value Compose would refuse stops the run. The naming is tested without Docker by
`tests/test_quickstart_names.py`.

## Testing a commit before a release

A commit between two releases carries the version of the last release. `pip install "tinysesam @ git+…@<sha>"` over an
installed release reports "already satisfied" and installs nothing — the service keeps running the old code (or, on a
restart in between, a half-replaced one). Force the reinstall — with the dependencies, which is safe also when the
commit adds or changes an extra or a dependency, or when you switch extras (say to `[all]`):

```bash
pip install --force-reinstall "tinysesam[all] @ git+https://github.com/Ollornog/TinySesam.git@<sha>"
```

Quicker, when neither the extras nor the dependencies change: add `--no-deps` — only the package is replaced. With a
changed extra that leaves packages missing.

Restart the service afterwards; `pip freeze | grep -i tinysesam` names the commit that is installed.

## Releasing

A release is cut by the release automation (`release.yml`, job `automatik`), not by hand — no `git tag`, no artifact
check by hand. `python3 scripts/_release.py --how patch|minor|major` prints the path with the next version:

1. **The summary first.** For a minor or major release, the first paragraph under `## [Unreleased]` in `CHANGELOG.md`
   says whether anything breaks and who needs the release; it is written in the closing pull request of the sprint, so
   the release pull request needs no edit. A patch release carries only the categories `Fixed`, `Security` and
   `Dependencies` there, without a summary paragraph: the automation refuses a patch over anything else.
2. **The go** is the maintainer's: `gh workflow run release.yml -f automatik=vorbereiten -f stufe=<level>`, for minor
   and major with the target version as approval (`-f version=X.Y.Z`; refused when it is not the next version, or when
   a bot dispatches it). Patch releases after a Dependabot merge that changes an image are dispatched by the auto-merge.
3. **The release pull request** `release/v<version>` comes from the automation's app; `scripts/_release.py <version>`
   has set the version everywhere and closed the CHANGELOG. Nobody edits it. It merges itself once the required checks
   are green and it changes only the release files; otherwise the auto-merge says why in a comment and the maintainer
   merges it.
4. **The tag** comes from `taggen`: after the auto-merge by itself, after a merge by hand with
   `gh workflow run release.yml -f automatik=taggen`. It checks the version files and `scripts/_release.py --check`,
   then sets `v<version>`; `release.yml` sets the Go module tag `clients/go/v<version>` on the same commit, last.
5. **The check** is the tag run's job `release-verify` (release files and checksums, attestations, image platforms and
   digests, PyPI, the Go proxy). A red `release-verify` is the finding; nobody repeats it by hand.

## Module map

The core is split into building blocks, one per feature (T-112); a feature that is switched off loads none of its code.

- `tinysesam/manager.py`: the `TinySesam` class — constructor, class attributes; the index of its building blocks
  `_PART_METHODS` lives in `_parts_manager.py` (as `PART_METHODS`, T-237). Its methods
  live in `tinysesam/_manager_<part>.py` (users, API keys, factors, sign-in, account, forward auth, LDAP, SAML, QR, …)
  and load on first use; `_manager_startup.py` holds the constructor's tail (clients of the sign-in methods, start
  checks of existing data), so `manager.py` keeps room below its limit.
- `tinysesam/store.py`: the SQLite core; the other queries in `tinysesam/_store_<part>.py`, the schema in
  `_store_schema.py`, loaded the same way; the index of the parts in `_parts_store.py`.
- `tinysesam/templates.py`: the registry of the built-in pages and their shared helpers; the account page in
  `_account_page.py` (its sections, CSS and script also serve the action pages), loaded on its first render.
- `tinysesam/router.py`: the routes of the built-in pages; a feature's routes in `_routes_<feature>.py` (forward auth,
  SAML, trusted browsers, …), registered only when the feature is on.
- `tinysesam/gate_client.py`: the gate client (identify, guards, middleware); the views of TinySesam's data (top bar,
  account, administration, action pages, spec §8) in `_gate_views.py` and the permission registration (spec §3.4) in
  `_gate_permissions.py`; the building blocks all three share (the errors, the strict JSON decoding, the bounded fetch)
  in `_gate_base.py`. The dependencies run one way — the base imports nothing of the others, the two modules only the
  base — and `gate_client` re-exports every name with its type (`tests/test_gate_client.py`).
- `tinysesam/_features.py`: the feature registry — per feature its configuration switch, building blocks and routes.
  A new feature registers here; its routes are added by the router only when the switch is on (as
  `_routes_forward.py` for forward auth), and heavy optional libraries are imported inside its functions.
- `tinysesam/config_check.py`: every contradiction of a configuration; rules by feature in `_config_check_<part>.py`,
  shared helpers in `_config_check_base.py`.
- Limits: no module in `tinysesam/` reaches 2,000 lines, `manager.py` and `store.py` stay below 1,500 (counted on
  the formatted layout; T-237 split the modules the format pass of T-231 had pushed over them);
  `tests/test_store_parts.py` checks them, the indexes and that switched-off features load nothing.

## Style

Match the surrounding code: same naming, same comment density. A comment states a constraint the
code cannot show — not what the next line does. The project language is English: identifiers
(functions, classes, parameters, variables, constants, file names), database table and column
names, comments, docstrings, documentation, commit messages and pull requests are written in English.
German exists only as a translation of the interface (`lang="de"`, `i18n/`). `tests/test_english_code.py`
enforces this: a German word in an identifier, a file name, SQL or a comment makes the suite red.

## Reporting a bug

Run `python -m tinysesam diagnose` (gateway image: `python -m tinysesam.gateway diagnose`) and open the link it prints:
it fills the bug form with a redacted report — no network request, nothing sent until you submit. See the README,
["Reporting a bug"](README.md#reporting-a-bug).

## Reporting a vulnerability

Do **not** open a public issue for security problems. Use GitHub's private vulnerability reporting
(the *Report a vulnerability* button under *Security*), or write to tinysesam-github@ollornog.de. See
[`SECURITY.md`](SECURITY.md).

<br /><br />
<p align="right"><img src="docs/wizard.png" alt="TinySesam" width="60" height="60"></p>
