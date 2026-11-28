---
type: Bug
title: keys list and diagnose say the approval key is created at start
status: offen
points: 1
id: B-23
milestone: M-3
created: '2026-11-28'
---
# B-23 — keys list and diagnose say the approval key is created at start

**Story points:** 1 · follow-up of M-3 S1

The approval keyring is created lazily on the first approval confirmation (_approval_ring), not at start. keys list prints 'none yet (TinySesam creates it on its next start)' and diagnose 'none yet (created on the first start)', which stays true forever on an instance without approvals and misleads operators. Fix: say 'created on the first approval confirmation' (or create it at start when approvals are on). Found while rolling out 0.32.0.
