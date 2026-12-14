# Transfer fence inventory for schema 101, 14 December 2026

**No transfer fence is installed.** The [catalog test](../../migrations/transfer_fence_inventory_integration_test.go)
at `4bc593324` checks the inputs for
[durable suspend §5.1](../design/m5-06-durable-suspend-fenced-recovery.md#51-cp-admission).
The original proposal covered 51 tables with reboot triggers plus
`machine_command_receipts` and `machine_reservations`. Migration
[0096](../../migrations/0096_checkpoint_damage_fence.sql) brings the
reboot-trigger count to 52 and the initial transfer list to 54.
The trigger on `checkpoint_damage_fences` runs before insert, update and
delete. Omitting it would miss a machine-scoped write to the damage fence.

The [schema 102 follow-up](checkpoint-transfer-writers-2026-12-14.md)
extends the original source scan below to all 54 initial tables and adds
the preview session revocation in control-plane restore.

## Catalog results

A fresh schema contained 127 ordinary tables including the migration
ledger. Starting with `machines` and following foreign keys from parent to
child reached 78 tables including the starting table. The walk never
expands from a machine through its project or node to unrelated machines.
Two more tables require explicit consideration.

- `checkpoint_transition_execution_grants` refers to an operation.
  [0062](../../migrations/0062_reboot_fence_completeness.sql) resolves its
  machine via a transition attempt or lifecycle record. This table is
  already among the 52 with a reboot trigger.
- `session_record_tombstones` retains a text machine ID after pruning.
  That identifier has no machine foreign key.

The other 47 tables have no such catalog signal. This includes shared
operation, audit and outbox records. The test lists each table so even a
new table with no foreign keys requires classification. It cannot infer
authority carried inside a JSON document or prove application lock order.

## Writer review outside the initial 54

The original [writer test](../../migrations/transfer_fence_writers_test.go) recorded
91 SQL statements for 25 foreign-key descendants and one retained text ID.
It found 26 inserts, eight upserts, 43 updates and 14 deletes. It also checks
two deletes on the parent `auth_sessions`. These recommendations apply to
the transferring source. No exception below is approved. For any proposed
exception verify both old and new lineage, forbid reassignment and test the
exact allowed field changes and the effect on the surrounding transaction.

### Storage, reboot and recovery

| Tables | Observed writers and recommended treatment |
| --- | --- |
| `machine_checkpoint_reservations` | [suspendTx](../../internal/machines/checkpoint.go) inserts the charge. Three disposal paths decrement disk and nine paths release by receipt, including cancellation, abort, collection, cleanup, residue and reboot. Fence creation, reduction, release and deletion. Require a dedicated post-transfer source collection or cleanup proof binding the owners, checkpoint and exact charge before releasing once. |
| `machine_reboot_retirements` | [Admission](../../internal/machines/reboot_retirement.go) can supersede an earlier retirement. Exclude active retirement at transfer admission and prevent new retirement, supersession and completion during transfer. Check `AuthorizeRebootRetirement` separately because a read can yield a grant without firing a write trigger. |
| `machine_reboot_collections`, `machine_reboot_collection_repairs`, `machine_reboot_collection_grants`, `machine_reboot_collection_copy_releases` | [Collection](../../internal/machines/reboot_collection.go) can admit work, authorize it, accept completion and release storage. Fence all four paths including repair. Preserve storage-only handling for cleaned or deleted owners only with the original closure proofs and no overlap with a protected source. |
| `checkpoint_damage_probes`, `checkpoint_damage_diagnoses` | [Probe and observation](../../internal/machines/checkpoint_damage.go) persist a challenge for a read-only grant and a diagnosis used by [damage fence admission](../../internal/machines/checkpoint_damage_fence.go). Block new challenges, grants and diagnoses. Require exact identity for any replay. An observation alone cannot authorize deletion. |
| `checkpoint_suspend_residue_disposals` | Block disposal admission, grant and completion. Completion changes state and a later delete path can release the reservation through `releaseSuspendDisposedHold`. |
| `machine_runtime_observations` | [ObserveRuntime](../../internal/machines/observations.go) records both unapplied events and events that change machine state, operations, outbox, references or compute charges. Three resume completion paths also insert observations. Fence applied events and completions. Require proof of no side effects for any retained diagnostic replay. |
| `checkpoint_resume_failures`, `machine_vmm_exits` | [Resume failure](../../internal/machines/checkpoint_resume_failure.go) and [exit](../../internal/machines/vmm_exit.go) upserts also run global pruning. Restrict changes to source evidence. Keep expiry and stale or deleted owner cleanup separate so unrelated diagnostics can proceed. |

### Activity and session retention

| Tables | Observed writers and recommended treatment |
| --- | --- |
| `machine_idle_policies`, `machine_running_intervals` | Block changes to policy, activity and running generation. `Wake` calls `resumeTx` before recording wake IDs, so check before resume. [ReconcileIdle](../../internal/machines/idle_reconcile.go) rotates timestamps outside its decision transaction with `SKIP LOCKED`. Skip transferring rows or strictly limit bookkeeping to the timestamp. |
| `machine_keepalive_leases`, `machine_activity_reporters` | Refuse acquisition, renewal and sequence upserts. Preserve release that only shortens access, expiry, obsolete generation cleanup and verified session eviction. |
| `terminal_tickets`, `desktop_tickets`, `preview_tickets` | Block issue and consumption. Preserve expiry cleanup. [Terminal](../../internal/machines/terminal_ticket.go) purges by project, while [desktop](../../internal/machines/desktop_ticket.go) and [preview](../../internal/machines/preview_session.go) issue can delete expired tickets across machines globally. |
| `desktop_attachments`, `preview_attachments`, `preview_browser_sessions` | Block opening, extension and browser session creation. Preserve revocation, release, discard and proven retention cleanup that cannot confer access. |
| `session_record_tombstones` | Preserve immutable insertion with the exact retired identity in the same pruning transaction. Retain protection against request and host reuse. Do not introduce a machine lock after the project and session locks. |

A blanket delete refusal could prevent **login**. During session creation,
[newSessionAt](../../internal/auth/auth.go) removes expired or revoked sessions
and evicts older sessions beyond nine before inserting another. Both deletes
can cascade to leases and reporters under [0035](../../migrations/0035_idle_wake.sql).
A cascade grants no right to create or renew access.

[pruneSessionBatch](../../internal/machines/session_retention.go) holds the
project lock, runs child deletes from `sessionSurfaces`, writes a tombstone
and dynamically deletes the parent. The initial 54 already cover
`terminal_sessions`, `desktop_sessions`, `preview_routes` and `file_transfers`.
Review those parent rules together with child cleanup so partial pruning
cannot lose audit history. [0088](../../migrations/0088_session_record_retention.sql)
omits the machine foreign key to avoid a key-share lock inversion with close.

### Publication

| Tables | Observed writers and recommended treatment |
| --- | --- |
| `publication_restore_failures` | Fence the restore **target**. The fifth counted [restore failure](../../internal/machines/publication_restore_failure.go) can request abort in the same transaction. |
| `snapshot_publication_cancellation_refusals`, `snapshot_publication_journal_retirements` | Restrict refusal evidence to the exact cancellation identity. [Journal retirement](../../internal/machines/publication_journal_retention.go) verifies a settled dispatch or cancellation receipt before the helper can free the journal. Require that settlement proof and preserve the reservation. |

An implementation must also handle different directions of lineage.
[0084](../../migrations/0084_reboot_fence_snapshot_holds.sql) resolves a
snapshot reservation through its source and a restore reference through
its target. The resolver in 0062 does not implement the direct snapshot
lookup. Copying trigger masks would also leave gaps. The reboot trigger
on `machines` covers update only, 15 others cover insert and update, and
36 cover insert, update and delete.

## Reproduction

On a disposable PostgreSQL 16.16 cluster, the guard verified table
classification, trigger function, event mask and enabled status. Within a
rolled-back transaction it detected four changes. A new child
table referenced a resume attempt, a machine ID column appeared on
templates, the reporter session cascade was removed and the damage fence
reboot trigger was disabled. The two
existing reboot tests exercised history and snapshot holds. All 12
top-level runs passed under race detection in 6.820 seconds with Go 1.27.3
on macOS arm64. Native and Linux amd64 integration vet passed.

In a separate disposable source copy an extra idle policy update failed the
writer test with the new function name. The original test scanned production Go string
literals in `internal/machines` and `internal/auth` by table, verb and enclosing
function or variable. It cannot resolve dynamic SQL, detect predicate-only
edits, prove reachability or detect writers in other packages.

Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated test database and run

```sh
go test -p 1 -race -v -count=3 -tags integration ./migrations \
  -run '^Test(TransferFenceInventory|TransferFenceWriterInventory|RebootFenceCompletenessUpgradeFencesHistoryTables|RebootFenceSnapshotHoldsMigration)$'
```

This guard cannot prove transfer trigger behavior, grant refusal or
concurrency safety. The S7a write matrix, source and successor ownership
rules, installed transfer and fenced recovery remain open.
