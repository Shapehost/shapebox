# Network allocation history at the pool limit, 14 December 2026

**Reclaiming journal space kept all 32 live network slots occupied.**
The [Linux test](../../internal/hostruntime/tenant_network_pressure_linux_test.go)
fills the shared pool with 1,024 allocation IDs. A new setup returns
`ErrRecoveryRequired` at that ceiling. After retention removes 276 old
releases, setup returns `ErrBusy` because all slots remain in use. Neither
attempt reaches the network executor.

## Fixture and accounting

The fixture uses the production journal writers and pool reader on a
private tmpfs. The pool contains 32 unreleased claims, 100 released
qualification claims and 892 released tenant claims across eight owners.
Of the tenant releases, 276 are old enough for cleanup and 616 are recent.
The [selection rules](../tenant-network-pool-retention.md) count 16 of
the recent releases as newest and the other 600 as younger than 24 hours.

The caller cancels during the first batch, just after the first owner
tombstone is linked. The prune finishes that batch, including removal of
the pre-release records and then the released records. Later calls use a
fresh context. The occupancy warning applies at or above 768 allocations,
including those still reserved for live use.

| Prune | Removed | Remaining | Eligible for a later batch | High occupancy |
| ---: | ---: | ---: | ---: | --- |
| 1 | 64 | 960 | 212 | Yes |
| 2 | 64 | 896 | 148 | Yes |
| 3 | 64 | 832 | 84 | Yes |
| 4 | 64 | 768 | 20 | Yes |
| 5 | 20 | 748 | 0 | No |
| 6 | 0 | 748 | 0 | No |

Each removed allocation accounts for three unlinked records and one
owner tombstone matching the serialized claim. A fresh pool read checks
all retained claim values and their active and released flags.

## Verification

Go 1.27.3 ran clean archives of `352ccfef9`. Seven Linux ARM64 tests
passed three times, including cancellation before the first write,
interrupted cleanup, restore retention and release ordering. Linux vet
passed. The static binary ran as UID 0 to supply the required root-owned
journals in an isolated container with no capabilities, no external
network, private temporary and lock directories, and a read-only binary
mount. Five portable tests passed with race detection on macOS ARM64.

```sh
# Linux
tests='^TestTenantNetwork(PruneFullPool|PruneHonoursCancellationBeforeTheFirstWrite|PruneRelocatesThenRemovesDeadAllocations|PruneReleaseOrderIsDurable|PruneMidpointWaitsForItsEvidence|PruneKeepsRestoreAllocations|PoolOccupancyReport)$'
go test -p 1 -v -count=3 -run "$tests" ./internal/hostruntime
go vet ./internal/hostruntime

# macOS
tests='^TestTenantNetwork(VictimsKeepRules|RetentionLongRun|PoolOccupancyReport|PoolReadersAreClassified|RecoveryCallersArePinned)$'
go test -p 1 -race -v -count=1 -run "$tests" ./internal/hostruntime
```

This fixture checks journal accounting and cancellation using synthetic
claims. No runtime was launched and no policy changed. Installed network
enforcement, actual link cleanup and independent host observations remain
open for [L06](../plans/completion/delegation.md#l06) and
[L18](../runbooks/lw18-two-host-lab.md).
