---
type: Bug
title: 'OIDC re-check: a pause counted as an unanswered re-check and ended the session after 25 hours'
status: erledigt
id: B-37
milestone: M-5
points: 3
created: '2026-12-29'
---
# B-37 — OIDC re-check: a pause counted as an unanswered re-check and ended the session after 25 hours

The upper limit without a successful re-check (`oidc_session_max_unverified_hours`, 25 h) counted from the provider's last yes, and the re-check runs only on a request. Whoever made no request for more than 25 hours was signed out on the next one before the provider was asked at all, so a long `session_ttl_hours` (or `session_ttl_sliding`, T-268) never applied to an OIDC session. Fix: when no re-check ran since the last yes, the request asks the provider first and waits for the answer (a parallel request waits for that one); only a no or no answer ends the session.
