---
type: Bug
title: The gate Caddy test takes a foreign listener on its port for its own Caddy
status: erledigt
id: B-27
milestone: M-7
created: '2026-11-29'
---
# B-27 — The gate Caddy test takes a foreign listener on its port for its own Caddy

**Story points:** 1 · found 2026-11-29 (pre-push before 0.33.0)

`tests/test_gate_caddy.py` went red once in the T-84 token-mode block: the application got `/t84-back` with 200 and
the session headers, but without `X-TinySesam-Gate-Token`. It did not recur in 227 runs. Reproduced on purpose: Caddy
sets SO_REUSEPORT, so a second Caddy can listen on the same port, and the kernel spreads the connections over both
(19 of 40 requests without a token, the same header list). How a second listener got there in that one run is **not
proven**.

The gap in the test setup is real: `start_caddy` took the port as ready as soon as a TCP connect succeeded — which it
also does when another process listens there. `tests/test_proxies.py` had the same pattern.

## Done

This is hardening, not a proven fix of that one red.

- `tests/_port_owner.py`: the listeners of a port read from `/proc/net/tcp{,6}` (every process and user of the network
  namespace), compared with the socket inodes of the started process; `ss -ltnp` only for the evidence.
- `start_caddy` (every Caddy of the suite, the token, rotation, late and fetch ones included) is ready only when its
  own process listens on the port and nobody else does; a foreign listener stops that Caddy, prints the evidence and
  takes the next port. A self-probe puts a second SO_REUSEPORT listener on the main Caddy's port and expects `foreign`.
- The T-84 assertions on the way back carry `ss -ltnp` for the port, the end of that Caddy's log and the last matching
  line of TinySesam's log, so the next red brings its evidence.
- `tests/test_proxies.py`: the port must be free right before the container starts and carry exactly one listener once
  it answers (the proxy runs as root in its container, its sockets cannot be matched to it).

Mutation: a foreign SO_REUSEPORT listener on the port before Caddy binds it — the old check accepted the port (40 of 40
requests answered by the intruder), the new one refuses it; for `test_proxies` the old check accepted the intruder and
hung on the first request, the new one stops with "port taken before the start". Breaking the ownership comparison
turns the self-probe red.
