# M7-03 stream and relay fair-share admission (2026-11-18)

Status: source change with local tests only. No lab host, installed stack or
real browser population was used. Base: `codex/network-retention-integration`
at `61a9d483` (PR #438 merged). PR #440 (typed WebSocket close reasons) was
still open, so every refusal keeps its current behaviour.

## Starting point

Before this change the browser pools already had per-user and per-project
shares (`streamlimit.Pool`, `stream_shares`, PR #357), and the node relay
control/data pools had a per-node share (PR #388). Reading the pools end to end
found two places where one project could still occupy a whole pool:

1. **Node relay streams.** Each relay control connection on a node admits at
   most 2 desktop, 2 file-stream and 4 preview streams (`len(active) < N` in
   `internal/nodeclient/*_relay.go`), with no tenant attribution. One project
   with streams on a node could hold all of them and every other project on
   that node got the capacity refusal.
2. **Preview data connections.** Every proxied preview stream holds one of the
   control plane's 16 preview data connections, but the preview gateway pool
   is 32 slots with a 16-slot project share. One project could hold all 16
   data connections of a process (the per-node share of 8 only spreads them
   over two nodes). Desktop and file streams were already bounded: their
   browser pools (8 slots, 4 per project) hold at most a quarter of their 16
   data connections per project.

## Change

- `streamlimit.Pool.AcquireProject` (global and project bounds only, for
  streams with no attributable user) and `streamlimit.NewWithin(total, relay,
  shares)`, which also bounds the project ceiling by the project share of a
  downstream pool (and the user ceiling by the resulting project ceiling).
- Preview gateway: `newSlots` uses `NewWithin(32, previewrelay.DataCapacity=16,
  shares)`. Defaults: 32 global, 8 per user (unchanged), **8 per project**
  (was 16). With `project_percent: 100` a project may use all 16 data
  connections, as an operator explicitly allowed. Refusal unchanged:
  `429 {"error":"preview_capacity","scope":"project"}`. The slot is taken at
  the same point as before, after `AttachPreview` authenticated the preview
  session, keyed by the stored route's project.
- Node agent: new `relay_project_percent` (default 50, valid 1–100, absent or
  0 = default, 100 = previous behaviour). `relayStreams` admits a stream when
  it is added to the session's active map and releases it when it is removed,
  under the same mutex, so every exit path that removes the stream releases
  its slot exactly once. The project is the one the control plane bound into
  the open request (desktop/preview `identity.project_id`, file stream
  `command.project_id`). A refused open is the existing capacity answer
  (`ok:false`, `stage=open_capacity`, now with `scope=project|global` in the
  node log); the control plane and browser learn nothing about other tenants.
  Defaults: desktop 1 of 2, file stream 1 of 2, preview 2 of 4 per project per
  relay connection.
- Desktop and file-stream relay loops were extracted into
  `desktopRelaySession`/`fileStreamRelaySession` (same shape as the existing
  `previewRelaySession`) so they can be driven by a fake control plane in
  tests. Behaviour is otherwise unchanged.
- Named constants for the control-plane relay pools (`relayControlCapacity`
  64, `relayDataCapacity` 16, `previewrelay.DataCapacity` 16); values
  unchanged.

## Scope decisions

- Per process / per relay connection only, like the per-process request
  ceilings of #429. Several control-plane processes each apply their pools in
  full. During a node relay handover the old (draining) and new connection
  each apply their own bounds, exactly as the previous global bound did.
- No node-side per-user share: the node cannot attribute a stream to a user.
  Users are bounded by the browser pools on the control plane.
- Terminal relay: it carries short PTY requests (10 s timeout), not streams.
  Its per-node in-flight window of 2 requests is not given a project share; a
  50 % share would leave one terminal unable to write while its read is in
  flight.
- Request-level broker windows (16 concurrent control calls, 4 pending per
  node connection, 8 unpaired data handshakes) are short-lived and unchanged.

## Operator impact

A node serving one project now admits only 1 desktop stream, 1 file stream and
2 concurrent preview requests of that project by default. The control plane
already grants one live desktop attachment per machine, so this matters only
for several desktop machines of one project on one node, concurrent uploads
and downloads, or preview pages that issue more than two concurrent requests.
Such nodes (including a single-project lab host) should set
`"relay_project_percent": 100`. The M3 lab workflow uses one machine, one
desktop at a time and sequential file transfers.

Reviewer note: with a one-slot project share, a desktop or file stream of the
same project opened while the node is still tearing down the previous one
(between the close request and the stream's removal, normally milliseconds)
is refused once; before, the second slot absorbed that overlap. The control
plane's single-attachment rule and the lab workflow's attach retry already
cover this, but a client that reattaches without retry could see one
`unavailable`.

## Tests

New (all native, any platform):

| Test | Proves |
| --- | --- |
| `TestNodeRelayProjectShareUnderFlood` (desktop, file stream, preview) | A flood from one project stops at its share while a second project attaches up to its own share; the global bound holds; duplicate stream ids are refused; a released slot is reusable |
| `TestNodeRelayStreamsReleasedOnEveryExitPath` (desktop, file stream, preview) | Helper-open failure, data-dial failure, close request, data stream end, guest end and session end each release the slot; after all of them the project still has its whole share; session end closes every guest connection |
| `TestRelayStreamsAdmitReleaseOnce`, `TestRelayProjectPercentConfig` | Idempotent release, duplicate refusal, config default/validation, legacy configuration wire unchanged |
| `TestGatewayProjectShareBoundedByPreviewDataPool`, updated `TestGatewayPerPrincipalSharesRefuseTyped` | Preview gateway project ceiling is 8 by default (16 at 100 %), typed 429 at the share, another tenant still attaches, no leak |
| `TestNewWithinBoundsProjectByDownstreamShare`, `TestAcquireProjectBoundsProjectsOnlyAndReleasesOnce` | Pool arithmetic and project-only acquisition |
| `TestBrowserPoolsBoundRelayDataShares` | For every valid `stream_shares`, desktop and file browser pools never let a project exceed its share of the data pool |

Revert sensitivity (each mutation applied to a container copy, the target test
run, the file restored): 13 of 13 mutants killed — for each of the three node
relays, admission replaced by the old `len(active) < N` (flood test), the
release removed from the open-failure path (exit-path test) and from the
stream-end path (flood test); preview gateway back to `streamlimit.New`;
`AcquireProject` without the project check; node config validation removed;
default share raised to 100.

Runs (`golang:1.27.3`, source streamed into the container):

- `gofmt -l ./internal ./cmd`: clean. `go vet` of streamlimit, nodeclient,
  previewgateway, previewrelay, httpapi, config: clean.
- `go test -race -p 1 -count=1` of `internal/streamlimit`,
  `internal/previewgateway`, `internal/previewrelay`, `internal/config`: pass.
- `go test -race -count=1 -run 'Relay|Preview|FileStream|Desktop'
  ./internal/nodeclient`: pass. `-run
  'TestBrowserPoolsBoundRelayDataShares|Relay|StreamLimits|Pool'
  ./internal/httpapi`: pass.

- After all docs edits, a second container run with a disposable tmpfs
  `postgres:16.15` (1.2 GiB tmpfs, `max_wal_size=96MB`):
  - `go test -race -p 1 -count=1` of `internal/nodeclient` (whole package,
    424 s), `internal/previewgateway`, `internal/streamlimit`,
    `internal/previewrelay`, `internal/desktoprelay`,
    `internal/filestreamrelay`: pass.
  - `go test -race -p 1 -count=1 ./internal/httpapi` (native): pass.
  - `go test -race -p 1 -count=1 -tags integration -run
    'TestAuthorizationMatrix|Preview|Desktop|FileStream|Terminal|Principal|PerUserAndProject|Relay|Limits|Idle'
    ./internal/httpapi`: pass (124 s). This includes the authorization
    matrix (`TestAuthorizationMatrixEveryBrowserAndNodeRoute`, unaffected),
    the desktop/preview/file-stream HTTP and relay-boundary suites,
    `TestOperationSSEPerUserAndProjectShares`, the request-limit suites and
    the relay-rotation suites.
- Not run: the full `internal/httpapi` integration package and other
  packages' integration suites (not touched by this change).

## Docs

- `docs/operator/request-limits.md`: new "Stream and relay fair shares"
  section (every pool, its shares and refusal, `relay_project_percent`,
  single-project nodes, per-process scope) and a "Not covered" entry.
- `docs/operator/known-gaps.md`: per-process/per-connection fairness gap and
  the single-project node default.
- `docs/security/threat-model.md`: row "One tenant occupying a shared stream
  pool" updated; §5 item 18 (per-process fairness); §7 test table.
- `docs/security/findings-register.md`: SEC-54 (fixed in source: one project
  holding every node relay stream / preview data connection) and SEC-55
  (accepted-risk-proposed: per-process scope); counts updated.

## Not done

- No lab or installed-stack evidence; no two-project run on one real node.
- No shared (cross-process) stream accounting.
- `docs/implementation-tracker.md` not edited (coordinator-owned).
