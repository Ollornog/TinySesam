---
type: Bug
title: 'caddy-gate image: Go module x/net v0.62.0 (GO-2026-7051, High) blocks image-probe on every PR'
status: erledigt
id: B-36
milestone: M-5
points: 2
created: '2026-12-28'
---
# B-36 — caddy-gate image: Go module x/net v0.62.0 (GO-2026-7051, High) blocks image-probe on every PR

Since 2026-12-17 the required check `image-probe` is red on every open PR (#695–#703): Grype finds GO-2026-7051 (High, fixed upstream) in Go module x/net v0.62.0, an indirect dependency in deploy/forward-auth/caddy-gate/go.mod. Dependabot does not bump indirect modules, so nothing moves by itself and all Dependabot PRs pile up.

Fix: raise Go module x/net to the fixed version in caddy-gate/go.mod (go get + go mod tidy), rebuild, image-probe green. Then let the waiting PRs rebase and merge. Check whether the gomod Dependabot entry should also cover indirect security updates (allow: dependency-type: all) so this does not repeat.

Done when: image-probe green on main and on a fresh PR without a new .grype.yaml exception; open Dependabot PRs merged or closed.
