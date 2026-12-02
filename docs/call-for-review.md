# Call for review

<b>English</b> · <a href="../i18n/call-for-review.de.md">Deutsch</a>
<br /><br />

**Help wanted: an independent review of TinySesam.** TinySesam is an authentication library for FastAPI that also runs
as a forward-auth gateway in front of other applications. Other projects trust it with their front door. Every audit
so far was the project's own — three rounds, a threat model with a test behind each promise, fuzz targets, mutation
proofs — and that is exactly the limit: the people who built it checked it. The README says so ("hardened, not
independently reviewed") until someone from outside has looked.

There is no budget for a paid audit. So this is a request to the community: if you review authentication code,
OAuth servers, reverse-proxy setups or Python web applications, your eyes would help most here.

## What to look at

The [review brief](review-brief.md) is the map: the scope by area with its entrance in the code, a probe installation
(the library in a Python shell, the quickstart stack with and without tenants, the test identity providers), how to
run the suites and the fuzz targets. Start with the [threat model](threat-model.md): a finding that breaks one of its
promises, or shows a promise that is missing, is what this review is for.

You do not need to cover everything. A focused look at one area is welcome — a few well-founded findings in the
sign-in flow are worth more than a skim of the whole tree.

## What counts as a review

For the project's record ([T-123](../backlog/T-123-independent-review-external-penetration-test-or-human.md)), a review is a
**written report** that

- covers at least **sign-in and step-up**, **the gate and forward auth** and **the OAuth authorization server** (the
  first, fourth and third rows of the brief's scope table) — more is welcome;
- names the version or commit reviewed, the method (code review, black-box test, both) and the time spent;
- lists each finding with the steps to reproduce it, or says that the area held up and what was tried.

Smaller contributions are welcome too and are credited the same way — a single finding, a review of one area, a
question that shows a gap in the threat model. They do not change the README's label on their own.

## How to report

- **Security findings privately**, never in a public issue: GitHub private vulnerability reporting or mail, as
  [SECURITY.md](../SECURITY.md#reporting-a-vulnerability) says — with its deadlines (acknowledgement within 7 days,
  first assessment within 14, a fixed release or an advisory within 90).
- **The report itself**, once the security findings are fixed or you have none: privately the same way, or as an
  issue with the template "Review report (non-security)" for everything that is not a vulnerability (hardening ideas,
  unclear documentation, gaps in the tests).

Every finding becomes a `B-` entry in [`backlog/`](../backlog/) with its fix and a test that fails without it, or an
accepted risk with a reason. The report, or its summary, is published with the fixes — with your consent.

## Credit

With your consent, every reviewer is named in the CHANGELOG entry of the release with the fixes and in the list below,
with the scope and the version reviewed. If you prefer to stay anonymous, say so: the findings are credited to
"an independent reviewer".

## Reviewers

None yet — this list grows with the first report.

| Reviewer | Scope | Version | Report |
|---|---|---|---|
