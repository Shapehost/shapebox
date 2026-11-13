# Snapshot publication engine and local storage acceptance — 13 November 2026

The bounded publication engine, S3 adapter and isolated local fixture passed focused source tests and actual storage contract checks. Tested product revision: `41e37cb` (full commit in [validation receipt](evidence/m4-local-object-store/validation.json)); all 512 transferred source files matched the checkout. This establishes a reusable same-VM fixture, not off-host durability or control-plane upload integration. The user selected local storage preparation first.

## Implementation

`internal/snapshotpublication` accepts an explicit source specification and immutable publication ID. It derives project-scoped keys, writes chunks conditionally, verifies bytes by bounded readback, and publishes the canonical manifest last. Ambiguous writes reconcile through the same key. Verification and scratch reconstruction check chunk and full-disk digests, including zero extents. The engine owns no credentials, paths, database state, durable operation journal or source references.

`internal/snapshotstore` uses AWS Go SDK S3 v1.114.10, core v1.48.0 and Smithy v1.28.9. Configuration and credentials are explicit. Production endpoints require TLS; only explicitly selected literal loopback addresses may use HTTP. Redirects, proxies and SDK retries are disabled. Conditional PUT includes content length and SHA-256 checksum; GET bodies and transport deadlines are bounded. Before the SDK can buffer error bodies, a transport wrapper caps non-success responses and PUT responses at 64 KiB. Errors do not expose provider URLs or credentials. ETags are not integrity evidence.

The Linux-only `lab-storage-contract` tool requires the exact lab host identity, persists a private run record before writes, exercises the engine against a fixed local bucket, and deletes only eight deterministically derived owned keys. Its direct SDK client is used only for negative-test mutations and cleanup, not the product adapter path.

## Actual fixture

Pinned [SeaweedFS 4.53](https://github.com/seaweedfs/seaweedfs/releases/tag/4.53) runs inside `agents-cloud-m0-01`, UUID `7d884427-4524-4109-a73b-fc847229a72d`, as UID/GID 61003. Binary SHA-256: `fa936e61bfb11f33c1f823045c4007e7da4b8b38bb6adc3b970f132d832e805b`. The new 2 GiB ext4 backing file is mounted nodev/nosuid/noexec with UUID `702bcf01-ce7c-4a43-91ed-bf9e74768715`. Existing XFS data and permissions were preserved.

Effective limits: one CPU, 1 GiB memory, 256 tasks, empty capabilities, no-new-privileges, two private 64 MiB temporary filesystems. All ten owned TCP listeners bind 127.0.0.1; unsigned S3 access returns 403. Credentials remain root-owned 0600; the application data parent remains 0700. The service is active and disabled at boot. Runtime identities, listeners, mount options and source hashes are in [runtime evidence](evidence/m4-local-object-store/runtime-and-source.json).

Two setup issues were observed and corrected without recreating the disk or account: the private tools directory prevented executable traversal, fixed with a service-private read-only executable bind; `PrivateTmp` overlaid the intended bounded tmpfs mounts, fixed by explicit private tmpfs mounts owned by the service account. Final startup verifies the effective tmpfs limits and stops only the owned service if verification fails or times out. The first startup failure was retained as an interrupted provisioning intent until explicit inspection and repair.

## Validation

On Go 1.27.3 in the isolated VM:

```sh
go test -p 1 -race -count=1 -timeout=5m ./internal/snapshotexport ./internal/snapshotpublication ./internal/snapshotstore ./cmd/lab-storage-contract
go vet ./internal/snapshotexport ./internal/snapshotpublication ./internal/snapshotstore ./cmd/lab-storage-contract
CGO_ENABLED=0 go build -o /opt/agents-cloud-lab/publication-bin/lab-storage-contract ./cmd/lab-storage-contract
PYTHONPATH=scripts/lab python3 -m unittest test_prepare_local_object_store
```

Race suites passed in 3.977 s, 1.341 s and 1.411 s respectively; the CLI compiled with no test files. Vet and build passed; four Python mount-identity tests passed. Wire tests exercise the actual SDK, including signed conditional writes, ambiguous success reconciliation, oversized/chunked error responses, deadline handling and corruption.

The [actual contract log](evidence/m4-local-object-store/contract.log) records run `14dbfb7e9056813cb53ac99bc6f50bb3` under the final service configuration:

- Reapply verified existing resources without restarting the service (PID comparison passed).
- Process exited 77 after its first successful chunk PUT. Verification then returned publication-not-found, proving the manifest was absent.
- Same-record replay completed; a second replay returned the same manifest digest. Reconstruction matched both fixture disks and overwrote nonzero scratch with zero extents.
- Concurrent conditional creation had exactly one winner. Incorrect checksum was rejected without an object. Same-length corruption and missing referenced chunks were rejected; the positive publication remained valid.
- Restarting only the fixture service preserved the publication and all full-disk digests.
- Cleanup deleted only the eight owned keys and verified each absent.

Parent observations before and after matched current containers, running services and normalized firewall hash exactly. The older installation baseline already had unrelated differences; those historical flags are not claimed repaired. This is preservation evidence for the observed inventories, not an end-to-end health test of every parent application.

Review of the product source and subsequent installer corrections found no blocking findings. No new CI workflows were added.

## Remaining integration

Add durable export admission, pending quota reservations and a source transfer reference before reading a sealed snapshot. The root helper must expose bounded reads of the exact pair; the unprivileged worker owns credentials. Persist node upload intent/result before acknowledgement, recover the same publication identity after worker death, and fence deletion until terminal state and no active reader. Actual local-snapshot upload and reconstruction remain next.

Storage-full behavior, provider TLS/retention semantics, remote quota/GC, independent storage custody, source-unavailable second-host restore, compression, and full M0–M7 completion remain open. P0-11 is partially satisfied by this fixture, not closed. No snapshot is marked remotely durable. See the [bounded publication plan](../bounded-snapshot-publication-plan.md).
