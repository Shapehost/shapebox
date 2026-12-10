# Bounded snapshot publication proposal

Status: the bounded format, publication engine, S3 adapter and same-VM fixture are implemented and verified in [PR #67](https://github.com/Shapehost/shapebox/pull/67); see the [acceptance report](reports/m4-snapshot-publication-engine-2026-11-13.md). Local paired snapshots passed bounded actual acceptance in PR #65. Durable admission and source-reference accounting are the current implementation work. Worker/helper integration remains proposed below; no snapshot is marked off-host durable. P0-11 still lacks a qualified independent namespace. This proposal authorizes no purchase, production deployment or use of unrelated storage.

## Source boundary and first deliverable

Reuse the existing immutable `hostruntime.SnapshotManifest`, paired disk seals and exact snapshot identity. Current `snapshotOpenDir`, `snapshotDisk` and `verifySnapshotPair` provide a starting point for descriptor-relative source validation. Do not mutate the existing manifest or reinterpret machine snapshot headroom as free upload capacity.

First deliverable: an authenticated export operation that can resume publication after worker/process loss, with bounded memory and staging use, and which records remote durability only after verifying every referenced object and publishing an immutable manifest last. It includes a restore verifier/reader that reconstructs a fresh local pair from the published format and rejects missing/corrupt objects. A local test backend demonstrates software behavior only; off-host acceptance requires the qualified independent storage target and a restore with the source unavailable.

## Proposed interfaces and identity

Add a distinct publication format, version 1, binding project ID, snapshot ID, original manifest SHA-256, root/data logical sizes and digests, format/chunking version, and ordered extent descriptors. Each descriptor identifies role, offset, uncompressed length, encoding and content SHA-256. No caller supplies filesystem paths, bucket URLs, object keys or arbitrary endpoints.

Use fixed 8 MiB logical chunks initially; a final chunk may be shorter. Encode all-zero chunks as explicit zero extents. Other chunks are immutable raw objects first; compression can be added only with bounded decompression and an explicit new encoding contract. This is sparse-aware even when the source filesystem's hole representation differs. Reconstructed logical root/data digests must equal the original sealed manifest. Require contiguous nonoverlapping coverage, exact total lengths and bounded descriptor count before allocation.

Proposed root-helper interface: `BeginSnapshotExport(command)` acquires an immutable export reference and returns metadata; `ReadSnapshotExportChunk(exportID, role, index)` returns at most one bounded chunk after exact reference/source validation; `FinishSnapshotExport(exportID, publicationProof)` and an explicit cancellation path retire the reference only after durable terminal state. These names are design placeholders, not existing methods. Export commands need a dedicated signed scope, snapshot/manifest binding and current dispatch authorization. Historical result lookup is read-only and cannot create a new reference.

The unprivileged node worker owns remote credentials and outbound upload. Keep credentials in protected operator configuration/systemd credentials, never the root helper, guest, PostgreSQL command payload or logs. Configure one trusted backend/prefix per installation initially. Object keys derive from project scope, digest and encoding; prohibit arbitrary cross-project reads even if content hashes match. Avoid cross-project deduplication in this first slice.

A small backend interface should expose bounded put-if-absent, get/range with exact length, head metadata and conditional immutable manifest publication. Implement an S3-compatible adapter only after choosing and pinning its SDK and verifying the actual provider's semantics. Do not treat ETag as SHA-256. Independently verify object bytes or a qualified checksum contract; test conditional-create behavior, TLS, retries and ambiguous responses. Requests carry total deadlines and limited retries; retry immutable object identity, never generate a new publication identity after ambiguity.

## Durable state and references

Add `snapshot_publications` with immutable publication ID, project/snapshot/manifest binding, backend identifier, idempotency request digest, state (`pending`, `uploading`, `verifying`, `durable`, `canceling`, `canceled`, `failed`), revision, timestamps and sanitized error code. Add unique project/idempotency identity and a bounded node pending index. Separate `snapshot_transfer_references` holds the source against deletion until the exact export terminates. Lock in the existing quota/node/snapshot order; do not hold database locks during disk or network I/O.

Retain an immutable per-publication node journal: intent before source reads/upload, acknowledged object progress, verified manifest/result before control-plane ACK. Replacement workers resume the exact publication. A lost PUT response triggers verification of the same object; a lost final manifest response triggers readback of the same manifest. Neither case permits overwriting unrelated remote data. Control-plane completion atomically updates durability, operation state and audit events. Output includes no credentials or presigned URLs.

Begin with a per-node single upload worker, 8 MiB chunk buffer, separately bounded remote calls and at most one temporary chunk. Set project publication counts and pending limits under admission locks. These are proposed defaults to validate, not capacity measurements. Charge retained remote logical bytes separately from existing machine/local-snapshot reservations; reserve staging overhead before starting. A source transfer reference prevents local snapshot deletion even when uploading is stalled. Explicit cancellation must retain the reference while any source access is still live and record completion before release.

## Publication, cleanup and restore

1. Validate current authority, exact sealed local pair, quotas and backend configuration; persist intent/reference.
2. Read each fixed chunk through owned descriptors, derive its digest and upload immutable bytes or record a zero extent. Verify content before acknowledging progress.
3. Re-read/verify the complete extent map and full logical disk digests. Reject mutation or uncertain source ownership.
4. Publish the small immutable manifest conditionally **after** every object verifies. Read it back and verify exact bytes/digest before recording `durable`.
5. Restore into an exclusively allocated new workspace, verify every chunk plus full reconstructed pair, fsync and publish local-ready atomically. Apply the existing pinned fork bootstrap for restore-as-new; never overwrite the source machine.

Deletion requires a durable tombstone, an explicit grace period, and checks for active runtime, restore and transfer references. Do not delete content-addressed objects merely because one publication is canceled; determine whether another live manifest references them. Initially a conservative bounded mark-and-sweep/reconciliation job can retain uncertain objects instead of risking deletion. Record cleanup debt and quota impact. Small chunk objects avoid multipart uploads in the first format; if multipart is introduced later, persist upload IDs and qualify abort/resume/orphan accounting separately. No automatic broad bucket cleanup.

Implemented locally (source/contract evidence only): tombstones with grace and revocation, restore-admission fencing, reference-fenced and per-project serialized collection with manifest-last deletion, owned-only multipart abort, and an optional pinned CA. See the [retention/GC report](reports/m4-remote-retention-gc-2026-11-17.md). Follow-ups (also source/contract evidence only): admin reassignment of collection to another node after the source collector is revoked or declared lost, under a collection lease; dispatched-canceled remote debt collected as a reference-checked project sweep; and `shapebox`/dashboard delete actions. See the [follow-ups report](reports/m4-collection-followups-2026-11-17.md). Provider qualification remains open.

## Required failure matrix

- Stop the worker before intent, after chunk PUT but before ACK, after all chunks but before manifest, and after manifest publication before CP ACK. Resume exact identity without duplicate billing or false durability.
- Corrupt/truncate/miss a chunk, change the manifest, supply overlapping extents, exceed declared expansion/descriptor bounds, or swap project scope: reject before ready publication.
- Exhaust local staging, project remote quota or backend capacity; keep reservations/reference coherent and diagnostics bounded.
- Race source deletion with begin/export/cancel, race remote deletion with restore, and replay completion after revocation or changed node generation. New dispatch must fail; valid historical result handling must not recreate authority.
- Slow or disconnect the backend; ensure upload traffic cannot starve heartbeats, lifecycle control or terminal streams. Bound memory, disk, connection counts and shutdown duration.
- Verify safe remote credential handling, TLS failure, conditional-create conflicts and ambiguous responses against the selected S3 implementation.

## Rollout and acceptance gates

1. Shared format, strict validation and deterministic reconstruction tests; store admission/reference/atomic completion tests; fault-injected local backend tests.
2. Actual disposable S3-compatible contract fixture with process interruption and source reconstruction. Label it local-backend acceptance if hosted in the same failure domain.
3. Explicitly configured P0-11 independent test namespace with restricted credentials, retention/capacity policy and verified checksum/publication behavior. Only this can establish off-host custody.
4. Restore to a second authorized qualified host while the source host and its disks are unavailable, using only published artifacts and required trusted bootstrap/kernel inputs. Prove data, fork identity, integrity rejection and cleanup; record compatibility and recovery time.

The UI/CLI must show local-ready versus remote-durable, transfer progress, retained charge, cancellation eligibility and recovery-required state. Independent-host restore, full retention/GC, application-consistent/live snapshots, RAM/session snapshots and the original M0–M7 goals remain open until their own acceptance succeeds.
