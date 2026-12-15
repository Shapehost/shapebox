# Snapshot portability and visibility

[X11](../plans/completion/integrations.md#x11) reviews the existing Linux
snapshot contract. A verified publication can supply a disk pair for a
fresh machine in the same project when the local pair is gone. This review
does not qualify an independent host or provider, enable live capture or
grant an external application snapshot access.

## Who can read what

| Existing project read | Current authority and limits |
|---|---|
| [Snapshot](../../internal/machines/snapshot.go) and [publication](../../internal/machines/publication.go) detail and lists | Active project owner, admin or operator. Lists refuse more than 1,024 entries. Detail lookups bind the ID to the requested project. Platform administrator status alone is insufficient. |
| [Snapshot recovery](../../internal/machines/snapshot_recovery.go) | Same write membership. One repeatable-read view with at most 1,024 items per category. Read actions as state hints. Admission can still refuse an eligible restore for lack of capacity. |
| [Publication retention](../../internal/machines/publication_retention.go) | A project member including a viewer may read the latest tombstone for a known publication ID. This gives no permission to revoke it or list publications. |

A role change takes effect on the next read. An application must discard
cached access decisions. The [server client proposal](server-client-trust.md)
covers operation status alone. Any later read capability needs separate
approval and [compatibility review](api-compatibility.md). Limit it to
an authorized project and specific resource, recheck both on every read,
and expose only IDs, state, consistency, observation time, dependency counts,
current reservations and release status. Exclude host identity, full
manifests, storage locators, raw receipts, credentials and execution grants.
Keep existing client response shapes and permissions intact.

## Capture and restore boundaries

The [14 December beta decision](../decisions-brief.md#storage-and-retention)
limits capture to a cleanly stopped machine. Its root and data disks form
one local pair on the source host. The [manifest](../../internal/hostruntime/persistent_snapshot.go)
requires both disk sizes and digests, `offline` consistency and `local_ready`
durability. Filesystem evidence gives no application consistency guarantee.
The separate [M3-05 proposal](../runbooks/m3-05-offline-snapshot-readback.md)
about every completed write remains unapproved.

- Fresh capture requires desired and observed stopped state, a matching
  completed stop, released compute, held disk and a non-forced guest shutdown
  with valid root and data filesystem evidence. Replaying a prior key after
  restart can return the prior snapshot. A fresh key cannot capture the
  running guest.
- Local restore requires the original pair and a compatible local target.
  It creates a new machine identity. Active restore and export references
  prevent local deletion. Retain the local charge until verified deletion.
- [Managed restore](../publication-managed-restore.md) requires a verified
  or released publication, retained remote reservation, matching enabled
  backend and supported format, without a live tombstone or cleanup debt.
  The store rechecks target capacity, qualification, pinned artifacts,
  runtime profile and identity reset support. An unqualified storage scope
  cannot establish off-host durability. Compressed managed restore is gated.
- The target verifies the pinned manifest and chunks and must seal both
  disks before first boot. Expect new machine and guest identities, with
  disk contents preserved. Neither memory nor active sessions transfer.
  An accepted initial runtime observation releases the import reference
  and staging. The new machine still consumes its own resources.

Live capture is outside beta. Future support would need a separately
advertised capability and independent acceptance. Define the root/data consistency point and whether the guarantee
is crash-consistent or includes application quiescence. Test concurrent
writes, failed freeze, bounded thaw after interruption and isolated recovery
of both disks at that point. Stopped-state evidence cannot prove any of these.

On 14 December, five PostgreSQL 16.16 tests at `1072f7adf` passed twice
under the race detector. The synthetic cases covered capture and replay,
refusal without shutdown evidence, refusal of fresh capture after restart,
a new identity on cold restore and recovery authorization and charges.
The temporary database retained zero test schemas. The two
[installed R8 readbacks](../reports/r8-fresh-install-drill-2026-12-13.md#restore-profile)
and [dashboard and CLI comparison](../reports/s22-snapshot-browser-2026-12-14.md#historical-durability-and-local-availability)
used separate fixtures. Together they leave the selected release's
installed workflow and the broader write guarantee open.

## Accounting and receipt boundaries

The [recovery view](../snapshot-recovery-view.md) reports current MiB holds.
Local capture rounds up the combined filesystem bytes from shutdown evidence.
Publication admission rounds up the two logical source lengths. Each export
and import has its own 40 MiB staging reservation. Embedded admission amounts
remain historical after release. These numbers cannot answer how many bytes
a provider stores. A measured usage read would need a timestamped inventory
of verified object lengths, explicit treatment of shared chunks, versions
and unfinished uploads, and reconciliation against deletion evidence.
Report unknown when inventory is incomplete. Keep quota holds independent.

| Evidence | What may be released |
|---|---|
| Accepted export release | Export staging and source transfer reference. The verified publication keeps its remote charge across local deletion. |
| Failed import or abort request | No release from failure alone. A terminal failure starts cleanup. Drain and an exact accepted helper abort receipt release target machine resources, import staging and reference when startup never won. Uncertain ownership remains held. |
| [Deletion tombstone](../operator/publications.md) | Fence new restores immediately. Preserve admitted references and remote charges through grace and deferrals. Reassignment after source loss does not waive an import reference. |
| Accepted collection report | Release the remote reservation after verifying the assigned plan, protector accounting and manifest absence. Shared chunks may remain protected. Receipt replay cannot release capacity twice. |

Keep machine, snapshot, transfer, import and publication obligations distinct
during teardown. A local deletion receipt, lost source or zero current charge
alone cannot authorize removing other owners' data. Preserve unresolved
receipts and ownership evidence for the existing teardown checks.

## Evidence still needed

The [PostgreSQL tests](../../internal/machines/snapshot_portability_integration_test.go)
cover role downgrade, a running incarnation after clean shutdown, and a
deleted local snapshot with a revoked source node. The last case admits on
a second node record, reports missing storage through terminal failure,
defers reassigned collection through the abort, and reconciles remote
capacity after an exact collection report. All receipts are synthetic.
[Successful restore tests](../../internal/machines/publication_restore_integration_test.go)
also exercise target identity and cold restart with the source unavailable.

The [verification receipt test](../../internal/machines/snapshot_recovery_receipt_integration_test.go)
checks that recovery and admission agree when the stored export command,
digest or verification receipt is damaged. An existing import retains its
reference and staging. Repairing the fixture makes the same request eligible
for a second target. The test uses database records for both targets.

Independent portability acceptance still needs an isolated qualified host
with the original machine, pair and local caches inaccessible. Verify provider
identity, source hashes and guest markers, fresh identity, cold restart with
storage disconnected, interrupted import cleanup and final capacity against
real receipts. Exercise dependency-protected deletion, collection replay and
safe teardown before advertising this capability.

## Clean stop evidence at capture

A PostgreSQL regression at `92d3bdfa9` admitted a new snapshot when the
recorded stop receipt digest was zeroed. At `89f25b338` the [control
plane](../../internal/machines/snapshot.go) checks the current incarnation,
node, stop request, receipt, completion, applied observation and reservation
state together. Admission, delivery, authorization and completion use the
same check. Twelve inconsistent records each refused fresh capture without
creating work or a reservation. Evidence drift after admission prevented
dispatch and completion while preserving the original receipt and disk hold.

The [regressions](../../internal/machines/snapshot_stop_evidence_integration_test.go)
ran with disposable PostgreSQL 16.16 on macOS ARM64. All 47 top-level
tests selected by the following command passed without skips. Installed
guest persistence and paired-disk readback remain separate acceptance work.

```sh
go test -tags integration -race -count=1 -v -run '^Test(Snapshot|Stop)' ./internal/machines
```
