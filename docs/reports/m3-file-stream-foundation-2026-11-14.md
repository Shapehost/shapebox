# M3 file-stream foundation — 14 November 2026

Implemented a metadata-only version-2 contract, bounded binary framing, a Linux
guest transaction engine and operation-specific short-lived grants. This is a
source-tested foundation. No listener, API route, helper adapter or CLI transfer
is enabled, and M3-02 remains in progress.

The initial policy permits 64 MiB files, 64 KiB chunks and 16 KiB metadata.
Runtime identity includes the guest boot ID and agent epoch. One unresolved
transfer holds the guest staging allowance; at most 1024 permanent transfer
identities are retained. Upload bytes remain private until explicit Commit,
which rechecks identity and content before create-only publication. Downloads
capture a private guest spool and retain its descriptor for full replay. Guest
root remains outside the journal's trust boundary; no tenant disk is host-mounted.

The engine does not authenticate callers. Integration must verify current
principal/runtime policy and signed grants before each operation, bind short
leases to cancellation, and supply an observed epoch provider. Bytes do not go
through the existing file-v1 JSON contract. Existing grants omit the new optional
transfer field, and legacy scopes reject it when present.

## Validation

All commands used Go 1.27.3. Linux checks ran only inside the existing isolated
`agents-cloud-m0-01`, UUID `7d884427-4524-4109-a73b-fc847229a72d`, at low CPU priority
with `GOMAXPROCS=1` and `-p 1`. No service or application was deployed.

| Check | Result |
| --- | --- |
| Darwin `go test -race ./internal/guestfilestream ./internal/executiongrant ./internal/guestfile` | Passed; streaming 1.435s, grants cached, legacy file 1.633s |
| Linux `go test -race -p 1 -count=1 -timeout=90s ./internal/guestfilestream ./internal/executiongrant ./internal/guestfile` | Passed; 2.343s, 1.163s and 1.019s respectively |
| Linux `go vet -p 1 ./internal/guestfilestream ./internal/executiongrant` | Passed |
| Darwin `go build ./cmd/...` | Passed |
| Full 64 MiB in-process pipe transfer | Passed with writes bounded to 64 KiB; not process-RSS or network acceptance |
| Final source bundle | 35 files matched the retained SHA-256 manifest before tests and matched the local final source afterward |
| Parent preservation | Containers, running services and normalized firewall hash matched the fresh baseline exactly |

Coverage includes explicit commit and create-only behavior, immutable download
spool replay, aggregate holds and expiry, truncation/excess/corruption, blocked
reader/writer deadline cancellation and join, symlink/FIFO/hardlink refusal,
replaced inode and missing/orphan commit history, swapped-journal sweep refusal,
boot/agent epoch fencing and a second epoch check immediately before commit.
Framing tests cover offset ordering, explicit termination, subsequent receipts,
short writes and bounded metadata parsing. Grant tests cover all six operation
scopes, old/new scope confusion, changed identity/descriptors and expiry.

The initial Linux attempt passed the guest package in 1.992s but could not load
the grant package because the test bundle omitted its existing `guestdesktop`
dependency. The bundle was corrected; the final results above include that
package. This was a test-packaging failure, not a passing grant test.

Retained evidence: [Linux output](evidence/m3-file-stream-foundation/linux-validation.txt),
[source manifest](evidence/m3-file-stream-foundation/source-manifest.json),
[parent baseline](evidence/m3-file-stream-foundation/parent-before.json),
[parent final](evidence/m3-file-stream-foundation/parent-after.json), and
[comparison](evidence/m3-file-stream-foundation/parent-comparison.json).

## Remaining acceptance and limits

GET's `streamed` indication is not a durable delivery receipt. Lookup remains
prepared; retries stream the same retained copy, never recapture the original.
A failed rename after durable commit intent, including an existing destination,
retains an uncertain hold. It does not authorize automatic retry or release.
Incomplete journal writes and ambiguous ownership fail closed for recovery.
Blocking filesystem calls can delay cancellation. Power-loss durability and real
disk-exhaustion recovery are not established by these tests.

Next is the authenticated helper/node/gateway transport, current membership and
incarnation rechecks, lease renewal/cancellation and lifecycle joining, followed
by CLI/UI and actual jailed microVM upload/download acceptance. Full M0–M7,
independent-host storage, private preview domains and other documented gates
remain open. See the [implementation contract](../file-streaming-implementation.md).
