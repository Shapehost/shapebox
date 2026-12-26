# S42 machine lifecycle replay and inventory

On 2026-12-14 the CLI client was exercised against a loopback HTTP fixture
with a private state directory on Darwin arm64 using Go 1.27.3. The fixture
models the [machine API](../../internal/httpapi/machines.go) response fields.
The [dashboard script](../../internal/httpapi/assets.go) ran in a Node 22.22.3
VM with simulated DOM, fetch and event streams. All 54 dashboard tests passed.
The installed comparison remains open.

## Comparison matrix for L04

| Boundary | Local result | Installed comparison to collect |
| --- | --- | --- |
| Interruption and restart | A mismatched deletion reply leaves the original body and key on disk. A reopened client sends identical bytes and accepts a replay. The open dashboard page keeps the same key across bad replies, HTTP 408 and 429. | Correlate a single operation, machine and assignment across API, dashboard and CLI after each approved interruption. |
| Stop or delete admission | Both clients require the requested machine, correct envelope and a usable operation distinct from create. A malformed retained reply is withheld without another POST. | Compare the three surfaces' operation IDs and confirm the selected operation survives a page change. |
| Checkpoint admission | The CLI and dashboard check discovery identity and select the operation for the requested action on replay. | Compare the original operation and source with the API after a later command and a page change. |
| Access change | Loss of management permission blocks cached output. Mixed project rows and mismatched operation snapshots fail. | Switch projects and revoke access during an active watch. Check each visible page and subsequent replay for foreign rows. |
| Active to history | A stopped machine with deletion requested stays active. An SSE notification triggers a fresh operation read. After success the fixture returns an empty active list and an observed deleted history row. | Delete concurrently with pagination. Refresh both views and compare observed state and lifecycle ID with the API. |
| Stale observation and holds | Both single-page and combined output preserve false runtime freshness and checkpoint and cold source hold flags. | Compare runtime freshness and hold labels with actual reservations, disk charges and node evidence. |
| Event interruption | Client tests cover cursor reconnect, cancellation and authorization loss. | Record cancellation, reconnect and final operation status across the installed dashboard and CLI. |

Use the [LW4 procedure](../runbooks/lw4-create-family-kills.md) for eligible
cases only. LNX-18 and LNX-19 remain excluded. Neither a successful operation
nor an empty list proves resource release. Reconcile VM count, assignments,
disk charges and network objects independently. The initial comparison used no host interruption, browser
session or live control plane. Later checks appear below.

Only the CLI persists the mutation across process restarts. The dashboard
checks the parsed JSON object, so it cannot detect duplicate keys discarded
by the browser's JSON parser. The CLI watch and snapshot validators check for duplicate keys.

## Local verification

The race tests and vet passed for all three packages.

```sh
go test -p 1 -race -count=3 -run '^Test(MachineDelete|MachineAdmission|UserRestorePrintsForkDisclosure|Operation|MachineInventory|LostMutation)' ./internal/userclient ./cmd/shapebox
node --test internal/httpapi/assets_test.mjs
go test -p 1 -race -count=1 ./internal/userclient ./cmd/shapebox ./internal/httpapi
go vet -p 1 ./internal/userclient ./cmd/shapebox ./internal/httpapi
```

## Create, start and fork follow-up

The CLI and dashboard check the machine project and operation IDs on create,
start and both restore routes. Create additionally checks the requested
template. Start requires the requested machine and a current operation
distinct from its historical create. Snapshot deletion checks the embedded
command against the operation, snapshot and project. Publishing checks the
source snapshot and project. Snapshot capture is a CLI action and checks
the source machine and embedded command. Both clients withhold a recovery
view with foreign snapshot or publication rows. The CLI also checks single
snapshot and list reads.

The restore API returns the new machine and optional disclosure. It omits
the source snapshot or publication ID. The clients can verify the returned
project and first operation but cannot independently verify the source from
the response. The request path and key retain the original source on retry.
Existing fallback disclosure behavior for older servers is covered.

All 217 Node tests passed with `node --test internal/httpapi/*test.mjs`.
The race and vet commands above passed for the three affected packages.
These local checks add no installed fork or disk evidence.

## Publication operations

Both clients verify the publication and project on cancel, delete and undo.
Cancel and undo must identify an operation distinct from the original one.
Import abort must match the machine, project and original restore operation
across the command and restore specification, with a separate abort operation.
The CLI checks collector reassignment against the publication, project, target
node, disposition and prior tombstone operation. A malformed reply keeps the
request available for same-key retry.

All 217 Node tests and the three package race and vet checks passed again.
The following focused race tests also passed three times.

```sh
go test -p 1 -race -count=3 -run '^Test(WorkflowAdmission|Publication|Snapshot)' ./internal/userclient
```

## Recovery permissions after a role change

At `c0fd25e4077a1d3302e08d0af204f7b9b8502eef`, two local tests covered
access changes while the user remained signed in.

- [Cached collector reassignment](../../internal/userclient/snapshot_test.go)
  requires both project management and the platform administrator flag on
  the current session for the original user. A project writer who lost
  platform authority, an administrator without project write access and
  a mismatched session all received no cached output. A matching
  administrator with write access received the original assignment. Each
  case issued just one mutation across client restart and replay.
- [Dashboard recovery](../../internal/httpapi/recovery_ui_test.mjs)
  clears recovery rows, messages and retry state when a catalog poll reports
  `can_manage: false`. A viewer can still list machines. Read and publication
  responses started before demotion could not repopulate the recovery panel
  even after management access returned. A fresh recovery read succeeded.
  Clearing pending state does not cancel a request already sent to the server.
  Check observed recovery state before repeating an action after a role change.

All 218 Node tests passed on a clean archive, together with the three Go
package race and vet checks above. The CLI cache and session tests passed
three race-enabled runs. Separate integration tests exercised the actual
handlers and stores on a disposable PostgreSQL 16.16 Unix socket cluster.
They covered the route matrix, collector authority, viewer refusal on the
recovery endpoint and current catalog permissions after demotion. The
dashboard DOM and the CLI's HTTP server were simulated independently.

```sh
go test -p 1 -race -count=3 -run '^Test(PublicationCollectionCached|SessionRedaction)' ./internal/userclient
go test -p 1 -race -count=1 -tags integration -timeout=5m -run '^Test(TemplateDiscoveryUsesCurrentProjectAuthorityAndCatalog|SnapshotRecoveryProjectAuthorizationAndCurrentCharges|SnapshotRecoveryHTTPProjectIsolation|PublicationCollectionReassignCollectorHolders|AuthorizationMatrixEveryBrowserAndNodeRoute)$' ./internal/httpapi ./internal/machines
```

## Cold recovery replay

The [cold recovery comparison](s42-cold-recovery-2026-12-14.md) covers
unconfirmed operation status, same-key retry, command identity and the
separate operation IDs used by the three cold cleanup actions.

## Native event stream reconnect

At `42907dd13` and `ad549fc11`, Chromium 151 used one EventSource
against an isolated PostgreSQL 16.16 fixture. The browser acknowledged
revision zero before the first handler disconnected. Two transitions
committed while disconnected. A fresh handler required the original
Last-Event-ID and served revisions one and two in order. A separate GET
confirmed terminal success and both handlers released their stream slots.
The [opt-in procedure](../../internal/httpapi/operation_events.md)
uses two handlers in one process. It leaves installed restart, crash
cleanup and two-host scheduling open.

Three race-enabled runs passed after adding the acknowledgement check
and bounding the terminal read. An early disconnect in a temporary
test copy failed as expected. Both vet modes passed and the temporary
databases retained zero test schemas.

The November [process restart](evidence/m2-operation-events/result.json)
and [CLI watcher](evidence/m2-event-consumers/result.json) runs used
real control-plane processes with synthetic operations. They remain
separate from this browser test and from installed machine workloads.

## Local control-plane restart and CLI precision

At `38bc4f11faf3d505049a786b4e65d2d5b40be036`, the macOS ARM64
control plane and CLI ran from a clean Git export built with Go 1.27.3
and `-trimpath`. PostgreSQL 16.16 held a synthetic operation and
transactional outbox rows. TLS used a temporary loopback certificate.

After revision one reached running, the fixture killed only its own
control-plane child with SIGKILL. A second process started on the same
port after a 1.6 second pause. The original CLI watcher printed pending
twice, running twice and succeeded once, then exited zero. Repeated
snapshots were allowed. A separate SSE request using the original
revision-zero cursor returned the same revision-one event ID followed
by revision two and EOF. The terminal cursor returned no further events.
A separate GET confirmed success at revision two.

The previous user CLI formatter rounded `9007199254740993` down to
`9007199254740992` and printed `18446744073709551615` as
`18446744073709552000`. The [shared formatter](../../cmd/shapebox/user.go)
now retains JSON numbers and rejects trailing data. The watch snapshots,
CLI operation GET and API GET preserved both original integers and
`-9223372036854775808` exactly in synthetic desired state. The CLI
and userclient race suites and both CLI vet modes passed.

| Local evidence | SHA-256 |
| --- | --- |
| Control plane | `990d3ec4ede3aee7bf5d66ef17daf42d4c3537b41ccabf5fa427d3fca3f726e4` |
| CLI | `4eb073d359fddfe166fbc1213731b48d0f89fb747135579b925e2759bc6997d1` |
| Shell driver | `f5fdd8be9acde2d2c9abc3d17adf031967c0d75e4cb1172ab6dd8fad5fa90d1c` |
| Python driver | `9d77bd957ed6c99769b1f85b72f097e8ffe51c82442a3c9f373ed35d60542205` |
| Run log | `e717b241cbe61f10df874d7baa597f2004dda8e4278f1b4c62039ba5ba5f4783` |

The local drivers and log use the prefix `output/b4/m205-sse-38bc4f11f`.
All three children exited, the cluster retained zero test schemas and
stopped, and the fixture removed its private tree. No installed guest,
machine creation crash cleanup or two-host scheduling was exercised.

At `d14288108` a simulated cancellation after reconnect produced one
terminal CLI snapshot, exit status 1 and stream closure. The simulated
dashboard waited for the final GET, closed its stream and ignored late
callbacks. Three CLI race runs, CLI vet and 75 dashboard tests passed.

## CLI pagination and operation fields

At `81519532e` the [opt-in CLI test](../../internal/httpapi/inventory_client_integration_test.go)
ran separate login, machine listing and logout processes. It compared
six pages against the API across a synthetic deletion, including an
empty continuation, plus the default aggregate and a cursor without a
limit. Three race runs passed on PostgreSQL 16.16. A temporary build
ignoring the cursor failed. No test schemas remained. Set
`SHAPEBOX_INVENTORY_CLI` to an absolute path to the matching CLI and
run `TestInventoryCLIEmptyContinuationDuringDeletion` with integration
enabled against a disposable test database.

At `70f143277` ambiguous fields were rejected on direct operation and
inventory reads. Review reproduced a regression with `Team` and `team`
in opaque state. At `a024326c2` case folding applies to the operation
envelope while nested state retains case-sensitive keys and rejects
exact duplicate names after decoding. Three focused race runs, both
CLI and userclient race suites and both userclient vet modes passed.
This does not change ordinary browser JSON parsing.

### Checkpoint admission on 25 December

The [client tests](../../internal/userclient/checkpoint_admission_test.go)
cover suspend, resume, deletion, resume abort, suspend abort, collection
and discovery cancellation. The CLI withholds mismatched cached replies.
A malformed live reply leaves the durable key and body available for a
retry after reopening. Resume, resume abort and collection also compare
the manifest source with discovery. A fresh suspend must begin in discovery.
Replay can return a later state.

The [dashboard tests](../../internal/httpapi/assets_test.mjs) cover an
abort replay with a later cleanup command, retry with identical bytes and
the separate damage fence ticket. Damage-fenced deletion has no ordinary
cleanup operation to follow.

The [PostgreSQL lifecycle fixture](../../internal/httpapi/soak_lifecycle_integration_test.go)
verified the admitted suspend operation against the database, cancelled
discovery by checkpoint ID and checked the retired checkpoint and restored
running state. The HTTP handler and store ran locally with simulated node
observations. The installed three-surface comparison remains open.
