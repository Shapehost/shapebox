# Sealed snapshot export helper — 13 November 2026

Status: source tests passed and review found no blocking findings on `codex/snapshot-export-helper`, based on PR #68. No managed upload worker or off-host durability is enabled by this increment.

Persistent export references bind publication and operation IDs, the exact local snapshot/source specification, node generation, qualified profile and backend configuration revision. Preparing, prepared, closing and released records retain immutable identity across restart. Uncertain references block snapshot deletion and retain 40 MiB of fleet staging headroom. Released identities still count toward the 1,024-entry lifetime bound.

Beginning an export pins the original pair seals before verifying both disks outside the fleet mutex. One global export lease bounds hashing and reads; chunk reads are at most 8 MiB and run outside the lifecycle mutex. Release records a closing decision before refusing an active reader, preventing new reads while the existing lease drains. A closed fleet cannot mutate export references; shutdown retains ownership locks if a lease cannot drain within the bound.

The helper uses separate signed begin/read/release scopes. Historical lookup returns metadata only. Reads require current generation/profile and fresh authority; release binds the exact terminal decision without requiring fresh qualification. A dedicated binary Unix-socket endpoint preserves the existing 64 KiB JSON limit. Its client verifies the root peer, response identity, exact size and SHA-256, rejects redirects and chunked framing, disables automatic compression and caps headers at 16 KiB. The reader exposes only aligned fixed-size chunks and the declared EOF boundary.

## Validation

Tested product revision: `af9ece1b260595aebb1c0ecd5e73fe77d0d46c50`. All 533 transferred source files matched. See [validation](evidence/m4-snapshot-export-helper/validation.json) and [source hashes](evidence/m4-snapshot-export-helper/source-hashes.json).

On Go 1.27.3 inside the isolated VM:

```sh
go test -p 1 -race -count=1 -timeout=4m ./internal/hostruntime ./internal/executiongrant ./internal/localhelper
go vet ./internal/hostruntime ./internal/executiongrant ./internal/localhelper
CGO_ENABLED=0 go build ./cmd/...
go test -p 1 -race -count=1 -timeout=2m ./internal/hostruntime -run '^TestSnapshotExportBeginReadsReplaysAndReleasesRealPair$' -v
```

Full race suites passed in 6.598 s, 1.093 s and 6.749 s respectively; vet and all Linux command builds passed. The late real-pair test passed separately in 1.185 s after its transfer was verified. A first targeted invocation found no matching test because the late test file had been overwritten by the earlier transfer; it receives no test credit. The final 533-file comparison proves the corrected source set.

Coverage includes journal recovery/corruption fences, original inode pinning, scoped grants, malformed binary framing, wrong peer, deadlines, response identity/digest mismatch, invalid read ranges, and an authenticated Unix reader feeding sparse publication/reconstruction. The file-pair test uses copied fixture files and exercises actual Begin/read/release/delete methods; the wire test uses a fake source and in-memory backend. Neither is a managed microVM upload or worker-recovery test.

Review corrected release-after-fleet-close mutation and moved disk reads outside the fleet mutex while retaining the lease. Parent current containers, running services and normalized firewall hash remained equal. Older baseline differences are retained without claiming repair. No persistent service was deployed or restarted by this source-validation increment.

 The initial Linux read test correctly failed because its test directory used the shared temporary parent; the fixture now uses the existing private root-owned test directory helper. Product path checks were preserved.

## Remaining integration

Control-plane dispatch/current authorization, backend credential configuration, node worker intent/result journaling, terminal acknowledgement and explicit helper release remain to be connected. Actual managed-snapshot upload, worker interruption/replay, remote cleanup debt, second-host restore and the complete M0–M7 gates remain open. See the [worker integration contract](../snapshot-worker-integration.md).
