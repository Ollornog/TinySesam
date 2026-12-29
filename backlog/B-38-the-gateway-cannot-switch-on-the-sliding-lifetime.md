---
type: Bug
title: The gateway cannot switch on the sliding lifetime
status: erledigt
id: B-38
milestone: M-5
points: 1
created: '2026-12-29'
---
# B-38 — The gateway cannot switch on the sliding lifetime

0.39.0 (T-268) added session_ttl_sliding and session_max_days, but the gateway without a configuration file reads only its environment variables (ENVIRONMENT_FIELDS, config_from_env), and none set them. Fix: TINYSESAM_SESSION_TTL_SLIDING, TINYSESAM_SESSION_MAX_DAYS and TINYSESAM_SESSION_TTL_HOURS (the preset's lifetime was fixed at 168 h), in the preset path and in the overlay over a file; tests/test_server_config.py holds both paths to the same value.
