---
type: Bug
title: An account page action refused for step-up is not resumed after the confirmation
status: erledigt
id: B-35
milestone: M-5
created: '2026-12-07'
---
# B-35 — An account page action refused for step-up is not resumed after the confirmation

Found in T-261 (main 2f5eeee): delete passkey -> 403 step-up -> reauth with password -> back on /auth/account, but the passkey was still there; a second click deleted it. Replaying the POST would be wrong, but the person is not told that the action did not happen. Fix: after the reauth show a notice on the account page (the action was not carried out, try again) or pass the pending action in next so the button is highlighted. Points: 1.

## Done (2026-12-08)

`J()` on the account page (and its action pages, the same script) sends a refused call's way back with `ts_again=1`
in `next`; back from the reauth page the page shows `#ts_again` (role `status`): "Confirmed — but the action was not
carried out. Please do it again." (en/de in `_ACCOUNT_TEXT`) and takes the marker out of the address. The refused
POST is not replayed. Test: `tests/test_stepup_browser.py` S3 (delete a passkey from a stale session → reauth with the
password → the notice, the passkey still there, the next click deletes it). Mutation: no `ts_again` in `next` → S3
red, restored.
