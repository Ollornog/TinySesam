# Backlog — Convention

This repo's backlog is **Markdown in the repo**, not an external list. One file per item,
frontmatter for the structure, body for the rationale.

## Why here and not in GitHub Issues

**Issues are the inbox, this folder is the truth.** Anyone may open an issue —
bug reports, wishes, questions. Whatever is accepted gets an entry here. Reasons:

- **The entry travels in the same commit as the code.** A task closes in the PR that
  completes it — visible in the diff, not on a separate board.
- **The hygiene check applies.** `scripts/check.sh` reads the backlog like any other file;
  an internal address is caught immediately. In an issue nobody catches it — ever.
- **Offline and without a token.** No API access needed to know what is pending.
- **Versioned.** Why a decision was made sits next to the code it explains.

## Frontmatter

```yaml
---
id: T-12                 # Required. M-/T-/ADR-/B- + number, unique, = file name prefix
type: Task               # Required: Milestone | Task | Decision | Bug
title: Short sentence     # Required
status: offen            # Required: offen | in-arbeit | erledigt | verworfen (literal German values)
milestone: M-1           # Required for Task and Bug
blocked_by: [T-11]       # optional
superseded_by: ADR-7     # Required for rejected (verworfen) Decisions
tags: [auth, cookies]
created: 2026-07-23
---
```

If a value contains a colon, it must be quoted.

## The four types

| Type | Purpose | Body contains |
|---|---|---|
| **Milestone** | a series of tasks with a common goal | What is true when it is done |
| **Task** | one unit of work | What to do, how to tell it is done |
| **Decision** | architecture decision (ADR) | Context · Options · Choice · Consequences |
| **Bug** | reproducible defect | Repro steps, expected vs. actual behavior |

## Decisions are never deleted

When a decision changes, the old one gets `status: verworfen` **and** `superseded_by`.
It stays readable. Whoever later asks "why not X, actually?" finds the answer instead of
working it out again — and sees that it is outdated. A guard enforces the reference: a
rejected decision without a successor is a dead end.

## Usage

```bash
python3 scripts/_backlog.py list            # open items by milestone
python3 scripts/_backlog.py list --alle     # including completed ones
python3 scripts/_backlog.py list --type Decision
python3 scripts/_backlog.py check           # structure check (also runs in the suite)
python3 scripts/_backlog.py index           # regenerate README.md
```

`README.md` is **generated** — never maintain it by hand.
