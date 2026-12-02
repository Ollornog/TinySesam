---
id: T-121
type: Task
title: "Fuzz the server side: gate token, forward headers, OAuth endpoints, JSON APIs, template escaping"
status: erledigt
points: 5
milestone: M-4
blocked_by: [T-112]
tags: [security, fuzzing, hardening]
created: 2026-11-23
---
# T-121 — Fuzz the server side: gate token, forward headers, OAuth endpoints, JSON APIs, template escaping

**Story points:** 5 · **Estimate:** 8–12 h (not measured) · **Milestone:** [M-4](M-4-trust-hardening-and-launch.md)

The Go client has five fuzz targets; the Python server has none. Fuzzing finds the parser and boundary errors the
example-based tests do not think of.

## Content
- Targets (Atheris or Hypothesis, decided in the entry's first step): gate token and approval token parsing, the
  `/auth/forward` header handling (`X-Forwarded-*`, `X-Original-*`, `Remote-*`), the OAuth endpoints (authorize,
  token, DCR, pairing), the account and approval API JSON, `next`/`return_url` checks, and the escaping of the
  built-in templates.
- A short corpus in the repository, longer runs in `nightly`, every crash becomes a regression test.

## Acceptance
- At least eight targets run in `nightly`; a planted parser bug (mutation) is found within the configured run time;
  findings fixed with tests or recorded as accepted with a reason.

## Decision: Hypothesis, not Atheris (2026-12-02)
- **Python versions.** Atheris 3.1.0 (the newest) ships wheels for CPython 3.12–3.14 on Linux x86_64 only; 3.15 (in the
  CI matrix) and the prerelease of the nightly job would build it from source with clang and libFuzzer. Hypothesis
  6.170 has wheels for 3.11 to 3.15 (abi3) and every platform, and falls back to pure Python.
- **CI without a special image.** Hypothesis installs with pip like any test tool (the extra `test`); Atheris needs a
  clang toolchain in the runner image and an instrumented build to find more than a random fuzzer.
- **What the targets need.** The interesting inputs are structured (a JWS whose claims change member by member and are
  signed again, a JSON body near a valid one, a set of proxy headers): Hypothesis' strategies build exactly those and
  shrink a failure to the smallest input. Coverage guidance would add little to that.
- **No pytest.** The suites stay standalone assert scripts: `given(...)` wraps a plain function, `tests/_fuzz.py`
  runs it — short with `derandomize=True` (repeatable for `nightly-repeat`), long with fresh seeds per round.

## Result (2026-12-02)
- **13 targets** in three suites, each a property plus a self-probe with an error planted in the product:
  `tests/test_fuzz_tokens.py` — `gate_token_server` (`gate.check`), `gate_token_client` (`GateClient.verify`),
  `approval_token` (`approval_token.verify`), `gate_headers_client` (`GateClient.identify`);
  `tests/test_fuzz_http.py` — `forward_headers`, `oauth_register`, `oauth_authorize`, `oauth_token`, `oauth_pairing`,
  `accounts_api`, `approvals_api` (with the approval page's escaping); `tests/test_fuzz_text.py` — `next_targets`
  (`safe_next`, `link_next_ok`, `approval_return_url_ok`), `templates` (16 built-in pages).
- **Corpus:** the vectors of `spec/vectors/` (167 tokens, 50 header sets) and `tests/fuzz_corpus/` (regressions).
- **Runs:** short in every suite run (about 6 s for all three), `fuzz` job in `nightly.yml`: 120 s per target.
- **Planted parser bugs, found with generated inputs only (no seeds), nightly budget 120 s:** the gate client's header
  member check loosened (`crit`, `jwk`, … let through) — 0.3 s; `safe_next` without its backslash rule — 0.2 s; the
  account API's display name without its control-character check — 4.3 s, 9.0 s, 10.7 s in three runs (before the
  string branch of `tweak_object` it was not found in 120 s). With the seeds the first two are red in the short run.
- **Findings, all fixed with a regression in `tests/test_fuzz_findings.py` and proven by mutation (PR #534):**
  lone surrogates from JSON escapes reached SQLite (500 on the open client registration, confirmation fields, display
  names) — `security.json_body`; `/auth/forward` with an unreadable target (500) — 400 `forwarded-malformed`;
  `POST /auth/api/approvals` with `"type": []` (500); unknown members quoted whole; `approval_return_url_ok` allowed a
  backslash; `gate.check` raised `OverflowError` on `exp: 1e400`; `url_for_log` raised on an unreadable URL;
  `approval_token.verify` documented the wrong error class.
- **Accepted:** `gate.check` (the proxy-side check, tests and diagnostics only) accepts the header and claim forms the
  client refuses (`crit`, non-canonical base64 in the signature, …) — by design (`tests/test_gate_vectors.py` item 4);
  the fuzz target holds it to "never a forged claim". Lone surrogates are not fed into the page templates: no request
  can bring one any more (query and form decode with replacement, JSON bodies refuse it).
