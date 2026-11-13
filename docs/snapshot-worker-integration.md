# Snapshot publication worker integration contract

Status: the initial successful-publication path is implemented on `codex/snapshot-publication-worker` and passed [managed local acceptance](reports/m4-managed-snapshot-publication-2026-11-13.md). [Live worker-crash recovery](reports/m4-publication-worker-crash-2026-11-13.md) also passed with same-command recovery, reconstruction and cleanup. Independent-host acceptance remains pending. The interface sketches below preserve the broader design. Actual APIs are `hostruntime.ExportCommand`, `NextPublication`, `AuthorizePublication`, `CompletePublication` and `CompletePublicationRelease`. [Dispatched cancellation/drain](reports/m4-publication-cancellation-2026-11-13.md) is implemented and locally qualified: `canceling` fences fresh reads, exact drainage/helper release produces `canceled_dispatched`, and remote cleanup debt stays charged. Never-dispatched cancellation still releases immediately. Product retention/GC and independent-host qualification remain unimplemented. Neither publication state `verified` nor `released` means off-host durable.

## Existing components and missing connection

`internal/hostruntime/persistent_snapshot_store.go` owns the immutable paired snapshot and serializes its deletion under `PersistentFleet.mu`. `persistent_snapshot_linux.go` opens private snapshot files through owned directory descriptors and verifies their inode, owner, length and digest seals. Existing restore references in `persistent_snapshot_restore.go` already prevent deletion while a clone depends on the pair.

`internal/localhelper/runtime_snapshot.go` checks the configured node UID/socket, dedicated execution grant and qualified profile before capture. `runtime_snapshot_lookup.go` retrieves an exact historical result without granting new execution. `internal/nodeclient/snapshot.go` journals an immutable operation and result before acknowledgement. Its 100-second iteration context is appropriate to the current bounded snapshot mutation, not a general upload job.

`internal/snapshotpublication` can publish verified chunks and a manifest last, reconcile ambiguous PUT results by reading the same immutable key, and verify/reconstruct published bytes. It accepts readers and an injected backend; it does not acquire source ownership, admit a user operation, manage credentials or release references. `internal/snapshotstore` supplies the S3 adapter. The missing connection is an authorized persistent source reference, bounded helper reader, durable node job and control-plane terminal/release exchange.

## Immutable operation and backend binding

Keep the implemented publication ID and operation ID distinct. `PublicationID` is the export-reference identity and the publication-engine ID; `OperationID` identifies the durable control-plane operation and its execution grants. Bind both in the immutable command. Never regenerate either ID when an acknowledgement, process or network connection is lost. A canonical command should contain:

```go
// Proposed shared contract; names may be aligned with the admission foundation.
type PublicationCommand struct {
    Version                  int
    PublicationID            string // 32 lowercase hex; export reference and engine ID
    OperationID              string // distinct durable operation and grant identity
    ProjectID                string
    SnapshotID               string
    SnapshotManifestSHA256   string
    NodeID                   string
    NodeGenerationSHA256     string
    BackendID                string
    BackendRevisionSHA256    string
    BackendScope             string // local | independent_unqualified
    Source                   snapshotexport.SourceSpec
    StagingMiB               int64  // fixed 40 for the initial admission policy
    RemoteLogicalMiB         int64
}
```

The helper journal is keyed by `PublicationID` and records the exact `OperationID` and canonical command hash. An operation cannot be substituted for another publication or vice versa. The source specification must equal the existing local snapshot manifest's project, snapshot ID, manifest digest, root/data lengths and full digests. It is not supplied by a tenant, inferred from filesystem paths, or reconstructed from an untrusted remote manifest. Validate both the command and its canonical hash at every boundary. Share retained-operation limits between control-plane admission, node journals and root references; count terminal identities consistently, across projects, to avoid accepting an operation the node cannot retain.

The backend revision digest binds canonical endpoint, bucket, prefix, region, provider-contract configuration and placement classification. The node resolves this exact revision from protected operator configuration. It must not substitute a current default, follow a tenant URL, change prefix, or relabel placement during replay. Credentials are excluded from namespace identity so an authorized credential rotation can retain the same destination; credential changes cannot change that destination. The root helper receives only the opaque backend binding and source authority, never remote credentials or URLs.

Neither `local` nor `independent_unqualified` establishes off-host durability. Record verified publication bytes and backend scope without changing the existing snapshot's `local_ready` state to `durable`. Independent storage qualification and source-unavailable restore remain separate gates.

## Control-plane lifecycle

Admission locks the existing project quota/node/snapshot rows in the established order, checks the exact ready local snapshot and configured backend revision, reserves 40 MiB of staging plus the logical remote pair, and inserts both the operation and source-transfer reference before dispatch. The staging reservation participates in existing machine/capacity consumers. The source reference participates in snapshot deletion admission.

A worker claim/dispatch marker must become durable before returning work. Cancellation can release a truly undispatched pending operation immediately only when no dispatch was possible. Once dispatch may have happened, cancellation enters `canceling`; it does not immediately free staging or source references. The disabled admission foundation's pending-cancellation behavior must not be reused unchanged for active workers.

Proposed management-node methods, behind authenticated node APIs rather than tenant access to grants:

```text
NextPublication(node certificate)
AuthorizePublication(operation ID, immutable command SHA, requested scope)
ReportPublicationVerified(exact publication ID, command SHA, backend revision,
                          source-manifest SHA, artifact-manifest SHA, byte counts)
ReportPublicationWorkerDrained(operation ID, command SHA, cancellation identity)
GetPublicationReleaseAuthority(operation ID, terminal-decision SHA)
CompletePublicationRelease(exact root-helper release receipt)
```

Fresh authorization requires the current assigned node/certificate, active operation, exact backend revision, current dispatch policy and applicable generation. A revoked/canceled operation must receive no new data-read grant. An already issued grant remains bounded by its remaining expiry and current read deadline until the helper receives a closing decision; do not claim instantaneous revocation across this boundary. Historical completion may reconcile an already persisted exact receipt without current execution readiness; it cannot start new reads, upload to a new backend, or recreate a released source reference.

Keep three things separate: remote-byte verification, the control-plane terminal decision, and source-reference release. On success, accept the verified artifact receipt and retain remote storage charge; issue release authority for the exact terminal decision while source/staging charges remain held. Only the helper release acknowledgement permits local source/staging release. On cancellation, first stop the worker's helper reads and backend calls and persist its drain result. Remote orphan cleanup and associated quota debt need their own accounting; a canceled upload may have accepted objects even when its PUT response was lost. Do not free remote charge merely because the local reader stopped.

## Root reference journal and deletion fence

Add a private `snapshot-exports` journal beneath the existing trusted runtime workspace. Store immutable begin intent, prepared source receipt, closing/release intent and released receipt. Files retain the same protected-directory, exclusive-write, fsync, strict decoding and bounded enumeration rules as other root journals. The prepared receipt privately records the exact source manifest and file seals; its public portion contains only the command hash, source specification and export identity.

The host surface can be small:

```go
BeginSnapshotExport(ctx, command) (ExportPrepared, error)
LookupSnapshotExport(ctx, command) (ExportStatus, bool, error)
AcquireSnapshotExportChunk(ctx, command, role, index) (ChunkLease, error)
ReleaseSnapshotExport(ctx, command, signedTerminalDecision) (ExportReleased, error)
```

`Begin` runs under the same fleet serialization as snapshot deletion. It requires the exact ready snapshot, no delete intent, matching source specification and a valid grant. It persists the reference before returning any bytes. An existing exact intent may be resumed; an existing terminal reference must never be reopened. A conflicting command or malformed journal fails closed.

Snapshot deletion must check export references before writing its delete intent, alongside its current restore-reference check. A begin/delete race therefore has only two outcomes: begin owns the reference and deletion is refused, or deletion owns the snapshot and begin is refused. Any unfinished, closing or uncertain reference keeps deletion blocked, including after helper restart.

An export chunk lease increments an in-memory active-reader count under the export lock before opening the file, and remains held through descriptor closure and HTTP response completion. It reads only the recorded root/data role through descriptor-relative no-follow opens and verifies owner, mode, link count, inode and exact size against the sealed pair before and after the bounded read. Capture already established full digests; the worker's complete scan verifies them again before manifest publication. Optional modification-time/change-time stamps can detect unexpected root-side writes earlier, but cannot replace the full-digest check.

Do not hold the fleet mutex across network response writes, full object-store calls, or an entire upload. Use a separate single-chunk semaphore and per-export lease state. An operation that cannot obtain bounded read capacity returns a retryable busy result rather than accumulating unbounded waiting readers. Helper shutdown cancels/drains readers before closing its service ownership; after a process crash, file descriptors are gone, but the durable reference still blocks deletion until explicit recovery/release.

## Grants, binary transport and historical lookup

Use distinct begin, read and release scopes. A read grant may authorize the bounded source pair for the same immutable command; role/index/length are still validated against that pair. Do not reuse a machine-start, snapshot-create, or snapshot-delete grant. Grants retain short expiry and node/operation/command binding. Refresh the grant while the same active job runs; do not change the command or publication identity to renew authority. A changed generation denies new work until the control-plane recovery policy resolves it. Cleanup/release can accept its exact signed historical terminal decision without requiring a fresh smoke qualification.

Historical lookup is receipt-only. It can report an existing prepared or released identity to the configured node UID, but cannot open tenant bytes, create directories, resume an intent or release a reference. Returning source data merely because an old reference exists would bypass revocation and is prohibited.

Keep the existing helper JSON response limit at 64 KiB. Add a dedicated binary endpoint and client:

```text
POST /v1/linux-runtime/snapshot-export/begin     small strict JSON
POST /v1/linux-runtime/snapshot-export/lookup    small strict JSON; receipt only
POST /v1/linux-runtime/snapshot-export/read      small JSON command/grant/role/index
POST /v1/linux-runtime/snapshot-export/release   small JSON terminal authority
```

A successful read response is `application/octet-stream`, an exact `Content-Length` of at most 8 MiB, and bounded headers binding export ID, command SHA, snapshot-manifest SHA, role, chunk index and returned-byte SHA. The helper derives offset and final partial length; the caller never sends a host path, arbitrary offset, file descriptor or backend URL. The client validates every binding, exact length, final EOF and chunk digest before exposing the bytes to the scan. It verifies the root peer UID, uses only the protected Unix socket, rejects redirects, and has separate read/write deadlines and one in-flight chunk budget. A slow node reader must not occupy the lifecycle/heartbeat resource pool indefinitely.

Adapt this endpoint to `io.ReaderAt` for `snapshotexport.Scan`: accept only exact fixed-chunk reads at the derived aligned offsets and the final partial chunk. The known source-length EOF probe is answered locally using the root-prepared source specification and the helper's exact-size checks on every chunk; it does not create a read outside the manifest. Unexpected ranges are rejected. First implementation can transport zero bytes normally and let the existing scanner identify zero extents; a future zero-frame optimization needs its own authenticated length/digest contract.

## Durable worker and terminal release

Add a dedicated publication worker, independent from the existing snapshot mutation and terminal loops. Persist compact command/intent, prepared receipt, verified publication receipt, control-plane terminal receipt and helper release receipt in that order. Do not persist an entire 32 MiB artifact manifest in the node journal: retain its digest and exact remote identity, and fetch/verify immutable remote bytes when needed. This avoids silently doubling disk staging for atomic manifest rewrites.

The worker resolves exact backend configuration, obtains the root reference keyed by `PublicationID` and reads through the bounded adapter. It invokes `snapshotpublication.Publish` with `PublicationID` (never `OperationID`); immutable PUT/readback reconciliation supplies restart-safe object identity. It records the verified result before reporting it to the control plane. After a crash, it first reconciles saved terminal results; if still active, it resumes the same publication, same source and same backend. It must not infer success from a worker exit, ETag or last attempted PUT.

Do not inherit the current 100-second snapshot-worker iteration timeout. Use dedicated job cancellation and a trusted overall policy bound, plus bounded helper, authorization and S3 calls. A policy timeout retains the resumable identity and charges; it is not implicit cancellation or success. The format's 1 TiB bound is not a throughput or supported-upload-duration claim. Qualify admitted sizes against the configured worker deadline.

The fixed 40 MiB staging reservation is an admission policy, not measured total process memory. Manifest structs, canonical/readback JSON, helper and worker buffers have additional memory costs. Explicitly bound worker concurrency, helper payloads, decoded metadata and backend connections, and measure peak memory before claiming resource isolation. No upload network I/O may hold `Client.mu` or the fleet lifecycle lock.

A terminal release is a separate signed control-plane action binding both IDs through the immutable command, plus the terminal decision, backend revision and verified artifact digest (or cancellation identity). The node cannot free the root reference by asserting "upload finished." The helper first persists a closing intent, rejects new readers, cancels/drains current leases, and only then writes/fsyncs a released receipt. If drainage or writing fails, it leaves the reference charged and deletion-blocking. Exact repeated release returns the same receipt. Historical lookup can recover it after a lost reply. The node journals it before acknowledging control-plane release.

For cancellation, the worker must stop issuing helper/S3 calls and await its in-flight calls before reporting drained. The root helper independently confirms its own reader count is zero. Ambiguous remote writes remain cleanup debt under the same publication identity; later GC must honor manifest references and its grace-period contract.

## Files and rollout boundaries

| Area | Proposed changes |
| --- | --- |
| Shared identity | A small publication protocol package, or carefully aligned existing foundation types, for canonical command/receipts; no imports that create hostruntime/worker cycles |
| Grants | New scoped helpers and tests in `internal/executiongrant`; preserve legacy grant serialization |
| Root ownership | New `persistent_snapshot_export*.go` plus export-ref check in `persistent_snapshot_store.go`; Linux descriptor operations stay platform-specific |
| Helper | New export handler/client files; routing in `runtime.go`; a dedicated bounded binary client rather than widening `helperRequest` |
| Node | New publication journal/worker and bounded ReaderAt adapter; protected backend configuration; explicit enablement in `cmd/node-agent` only after acceptance |
| Control plane | Existing publication admission foundation plus dispatch, cancellation/drain, terminal authority and release acknowledgement; source/staging references remain transactional |
| Public API/CLI | Authenticated manage-only create/status/cancel routes with idempotency; expose backend scope and retained charges, never grants/credentials/host paths |
| Harness | New opt-in actual paired-snapshot publication fixture and source-hash evidence; reuse the local storage contract service only under its lab identity gate |

Before public enablement, prove this exact sequence: create managed snapshot through existing APIs; admit publication; block snapshot deletion; crash node after a helper chunk or ambiguous PUT; restart and resume the same ID; obtain verified publication; drain/release both root and control-plane references; delete the local snapshot; and verify/reconstruct from the local object store alone. Add helper restart with a retained reference, slow-reader cancellation, release while a reader is active, wrong-node/project/snapshot/backend/grant tests, and missing/corrupt remote object tests. Preserve peer applications and source images throughout.

This demonstrates the managed local storage path only. A qualified independent namespace and second authorized host with the source unavailable are still required for off-host recovery acceptance. RAM/session snapshots, application-consistent snapshots and broad remote garbage collection remain outside this increment.
