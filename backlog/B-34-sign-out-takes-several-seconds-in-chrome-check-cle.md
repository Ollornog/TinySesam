---
type: Bug
title: Sign-out takes several seconds in Chrome — check Clear-Site-Data "cache"
status: erledigt
id: B-34
milestone: M-5
created: '2026-12-07'
---
# B-34 — Sign-out takes several seconds in Chrome — check Clear-Site-Data "cache"

Found in T-261 (Chrome on Linux, localhost, main 2f5eeee): the maintainer reported that signing out took very long; the access log shows the first /auth/logout answered 303 at once and a second click. Suspected cause: the header Clear-Site-Data: "cache" from T-52 — Chromium clears the whole HTTP cache of the origin and can stall the navigation for seconds with a large profile cache. Not measured yet. Measure with a large cache (with and without the header); if confirmed, weigh T-52 (ASVS 14.3.1) against the delay: e.g. Cache-Control: no-store on authenticated pages instead of the header, or keep it with a note. Points: 2.

## Measured (2026-12-08)

Headless Chrome 158 over CDP (the harness of `tests/_cdp.py`), one uvicorn server on `http://localhost` (a secure
context, where Chrome honours the header), the cache filled with `fetch` of `Cache-Control: public, max-age=86400`
blobs from four origins (`localhost`, `127.0.0.1`, two more host names on the same port), then sign-in and
`/auth/logout`; time from the navigation to the sign-in page complete (wall clock, 10 ms polling) and the navigation
timing of the target. Variant "header" as shipped, variant "stripped" the same server with a middleware removing the
header; the order alternates per run, every run refills the cache first.

| Cache | Runs | With `Clear-Site-Data: "cache"` | Without |
|---|---|---|---|
| empty | 5 | median 58 ms (54–60) | median 56 ms (55–56) |
| 400 × 50 kB | 2 | 67 / 466 ms | 56 / 56 ms |
| 8,000 × 25 kB per run, growing over the runs | 5 | median 5,256 ms (225 – 12,610) | median 56 ms (55–58) |

The time is in the redirect step (`redirectEnd − redirectStart` 204 – 12,589 ms): Chrome holds the 303 of the
sign-out until the clearing is done. With the header the origin's blobs were really gone afterwards (transferSize
> 0), without it they came from the cache (transferSize 0). Confirmed.

## Decision and fix

ASVS 14.3.1 does not need the header here: every TinySesam response carries `Cache-Control: no-store`
(`_header_lines_in`, pinned by `tests/test_csp.py`), TinySesam keeps nothing in browser storage. The header is removed
from `logout()`; an application whose own pages show account data sends `no-store` there (README "Security",
threat model P48 and the operator table), one that wants the header sets it on the response it passes to `logout()`.
Test: `tests/test_response_hardening.py` (no header on GET and POST sign-out, `no-store` on the signed-in page and
the sign-out). Mutation: the header back in `logout()` → red, restored.
