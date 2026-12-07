---
type: Bug
title: An account page action refused for step-up is not resumed after the confirmation
status: offen
id: B-35
milestone: M-5
created: '2026-12-07'
---
# B-35 — An account page action refused for step-up is not resumed after the confirmation

Found in T-261 (main 2f5eeee): delete passkey -> 403 step-up -> reauth with password -> back on /auth/account, but the passkey was still there; a second click deleted it. Replaying the POST would be wrong, but the person is not told that the action did not happen. Fix: after the reauth show a notice on the account page (the action was not carried out, try again) or pass the pending action in next so the button is highlighted. Points: 1.
