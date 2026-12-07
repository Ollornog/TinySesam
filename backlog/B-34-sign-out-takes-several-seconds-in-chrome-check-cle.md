---
type: Bug
title: Sign-out takes several seconds in Chrome — check Clear-Site-Data "cache"
status: offen
id: B-34
milestone: M-5
created: '2026-12-07'
---
# B-34 — Sign-out takes several seconds in Chrome — check Clear-Site-Data "cache"

Found in T-261 (Chrome on Linux, localhost, main 2f5eeee): the maintainer reported that signing out took very long; the access log shows the first /auth/logout answered 303 at once and a second click. Suspected cause: the header Clear-Site-Data: "cache" from T-52 — Chromium clears the whole HTTP cache of the origin and can stall the navigation for seconds with a large profile cache. Not measured yet. Measure with a large cache (with and without the header); if confirmed, weigh T-52 (ASVS 14.3.1) against the delay: e.g. Cache-Control: no-store on authenticated pages instead of the header, or keep it with a note. Points: 2.
