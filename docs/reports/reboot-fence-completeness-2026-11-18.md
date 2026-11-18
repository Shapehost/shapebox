# Reboot fence completeness — 2026-11-18

Scope: close the fence gaps that the reboot retirement composition report
([reboot-retirement-composition-2026-11-17.md](reboot-retirement-composition-2026-11-17.md))
left open after PR #381, on `codex/network-retention-integration` at `fe28baed`. This was
local source work only. No lab host, LAN parent or cloud was used. Typed storage collection
(gap 1 of that report) is out of scope and is being implemented separately.

Branch: `codex/reboot-fence-completeness`. Migration 0047 is unchanged. Before the PR, the
branch was merged with integration at `bc40b917`. That merge touched no file this branch
changes, and no migration. After it, build, vet and the three source-scan guards were rerun
and passed. The full matrix below ran on the pre-merge head `bc280c26`.

## What changed

| Gap (composition report numbering) | Status | Change |
|---|---|---|
| 4. The DB fence covers only pre-0048 tables | Closed | Migration **0062** (`reboot_fence_completeness`) |
| 8. No CP fence for tombstone collection or reassignment | Closed | `publication_retention.go`, `publication_collection_reassign.go`, admission busy set |
| 6. No PostgreSQL fixtures for the busy-set clauses | Closed | `rebootRetirementBusy` plus per-clause fixtures |
| 9. The hostruntime guard sees only `persistentLock` | Closed | Module-wide lock-acquisition guard with fixtures |
| 2. The inventory does not know post-15-Nov families | **Open**: pinned as refused | Classification and refusal tests only. See below |

### Migration 0062

A new trigger function, `reject_reboot_fenced_history_write`, resolves every lineage
column of the new row and, for `UPDATE` and `DELETE`, of the old row to a machine
(`reboot_fence_history_lineage`). It takes those machines `FOR SHARE` in id order (so it
serializes with reboot admission's `FOR UPDATE`) and raises `machine_reboot_recovery_fence`
(SQLSTATE 23514, the same constraint name 0047 uses) on `INSERT`, `UPDATE` or `DELETE` when
any of them has a `machine_reboot_retirements` row. A row whose lineage does not resolve is
refused with the same error. It covers all 24 machine-scoped tables from 0048–0059:

- checkpoint resume attempts, retirements and their executions, disposals and their executions, and copy releases
- transition preparations and acceptances, attempts, lifecycle, execution grants and owner observations
- ordinary recoveries with their grants, repairs and repair grants; ordinary disposals with their grants and repairs; ordinary cleanups with their grants and repairs
- publication tombstones and collection assignments

Only one write is allowed on a fenced machine's tombstone: recording
`deferred_reason='reboot_fenced'` with a non-decreasing `next_check_at`, and nothing else
changed. That exception lives in its own function, `reboot_fence_history_exception`, which
must return exactly `TRUE`. The `deferred_reason` check constraint gains `reboot_fenced`.
Transition policies and revocations (pool-scoped), enrollment ticket cancellations and node
maintenance transitions (node-scoped) are exempt because they have no machine lineage. The
catalog coverage test spans every migration after 47, so a later migration must classify
each table it creates as fenced or exempt.

No reboot or retirement path writes these tables, so the triggers do not block the existing
retirement flow. A future typed storage collection that needs to write any of them for a
fenced machine must add its own narrowly scoped exception (see "Typed storage collection"
below).

### Control-plane publication fence

`publicationRebootFenced` maps a publication to its source machine through `disk_snapshots`
and checks the fence with `rebootUnfenced`, which takes the machine `FOR SHARE`. For a
fenced source machine:

- `TombstonePublication`, `RevokePublicationTombstone`, `ReassignPublicationCollection` and
  `CompletePublicationCollection` return `ErrConflict` and change nothing.
- `NextPublicationCollectionFor` hands out no work. It records `reboot_fenced` as the
  deferral reason and keeps the objects and the remote charge. A started collection under a
  fence is an invariant break and returns `ErrConflict`, as for other fences.
- `AdmitRebootRetirement` also refuses while a tombstone collection of the machine's
  publications is started and not yet collected, so the fence never strands remote deletion
  authority. The busy set is now a separate function, `rebootRetirementBusy`.

Reboot registration still refuses machines with live local snapshots. A fenced machine can
therefore hold publications only of deleted snapshots, and those publications are the
retained-graph export holds that this fence keeps.

### Lock guard

`TestOwnerLocksApplyRebootRecoveryFence` now parses every non-test Go file in the module.
It looks for any lock acquisition: `Flock` through any package, `FcntlFlock`, `FcntlInt`
with `SETLK`/`OFD_`, raw `SYS_FLOCK`/`SYS_FCNTL` syscalls, and package-level literals. It
also catches `persistentLock` used as a value. The function that acquires the lock must call
`recoveryAdmissionFence` after the lock, or it must appear in `nonOwnerLockSites` with a
reason. Stale classifications fail.

The broader scan found 13 lock sites outside hostruntime that the old guard never examined.
All of them are now classified. Only `checkpoint.Store.withLocked` lives inside an owner
workspace. Its callers are hostruntime managers that already hold the owner lock, but the
scan does not prove that (see remaining gaps).

`TestOwnerLockGuardRejectsUnfencedPrimitives` adds eight deliberately unfenced primitives to
the real sources and requires the guard to report each one:

- a new flock wrapper
- an OFD record lock
- a raw flock syscall
- a fence check placed before the lock
- the workspace passed through `persistentLock`
- an aliased `persistentLock`
- `persistentLock` passed as a callback
- a package-level lock

The test also checks that a correctly fenced primitive is accepted. Reverting the #381
smoke-fence fix or the retained-peer fix makes the real-source guard fail.

### Reboot inventory families (not implemented)

The inventory still refuses 16 owner-directory families:

- `checkpoint-resume-{retirements,disposals,quarantine}`
- `checkpoint-transition-{retirements,quarantine,disposals,ambiguous-retirements,ambiguous-quarantine,ambiguous-disposals,predecessor-disposals,collections,deletions}`
- `ordinary-resume-{recovery,disposals,quarantine,cleanups}`

It also refuses 16 new `persistent-checkpoints` phases, such as `.resume-retired.json`,
`.ordinary-terminal.json` and `.transition-execution.json`.

Accepting even one family needs more than parsing its records:

- `validateOwner` must accept unlaunched or retired resume routes. Today it requires every
  resume to have a result and every route to have a launched runtime.
- Each quarantined tree must be bound object by object to its plan objects (device, inode,
  mode, owner, size and timestamps).
- The `ownership.json` retirement and disposal references must be validated.
- Every record must be linked into the graph with typed edges.

Each earlier inventory family was a separate PR with real-executor fixtures. Accepting these
records without that binding would weaken the fence, so they stay refused (fail closed). Two
new tests pin that state:

- `TestRebootInventoryHistoryFamiliesClassified` (a source scan) fails when a new
  `checkpoint-resume-*`, `checkpoint-transition-*` or `ordinary-resume-*` family appears
  that is neither supported nor listed as pending.
- `TestRebootInventoryRefusesPendingHistoryFamilies` (Linux root) puts one record of each
  pending family and phase into an otherwise valid retained root and requires a typed
  refusal.

### Review fixes (2026-11-18)

An independent review of the PR found that the first version of 0062 could be bypassed. It
resolved one lineage column on the new row only, and it let an unresolved lineage through.
These writes on a fenced machine's history were accepted, and each is now refused:

- moving a fenced tombstone or collection assignment to an unfenced publication (`UPDATE`)
- deleting a fenced tombstone or assignment (neither table has a history trigger)
- an assignment that names a fenced tombstone with an unfenced publication
- a resume attempt that names an unfenced machine with a fenced checkpoint
- an execution grant whose operation is neither a transition attempt nor a lifecycle
  operation (its only foreign key is to `operations`)

Each case has a migration test, and each test fails against the first version.

The review also tightened the hostruntime lock guard:

- The fence must come after the last lock in a function, not only the first.
- `Flock` and `FcntlFlock` used as values are reported.
- `checkpointProbePoolLock`, the one classified wrapper that takes a path, is pinned to its
  `/run` lock path.

Each change has a guard fixture.

The recovery view now shows `delete` and `delete-revoke` as unavailable for a publication
whose source machine is fenced, with the fence as the reason.

Review validation ran on the head after the integration merge (`bc959630`), using the same
container setup as below:

- gofmt was clean, and build and vet passed for linux and darwin, with and without
  `-tags integration`.
- PostgreSQL `./migrations` passed, in full and with `-race`.
- The full `./internal/machines` integration suite passed (505 s).
- The machines subset `Reboot|Retirement|Publication|SnapshotRecovery` passed (55 tests),
  also with `-race`.
- The Linux root hostruntime reboot and lock-guard tests passed, also with `-race`. They need
  `/root` tmpfs of at least 1 GiB; 512 MiB fills up during a checkpoint fixture.

### Typed storage collection (branch `codex/reboot-storage-collection`)

That branch (unmerged, migration currently numbered 0062) writes these tables for a fenced
machine:

- `checkpoint_resume_copy_releases` (`INSERT`, one row per released checkpoint copy hold).
  This table is fenced by 0062, so the insert is refused until the branch adds an exception.
  The narrow case is: `op='INSERT'`, the row's `release_operation_id` is a
  `machine_reboot_collections` operation for the same machine (`fenced` holds exactly that
  machine) whose `result` is still `NULL`, and the copy release is one of the holds named in
  that collection's command.
- `machine_reboot_collections`, `machine_reboot_collection_repairs` and
  `machine_reboot_collection_grants`: these are new tables. The coverage test requires the
  branch to classify them as exempt, with the reason "typed reboot recovery authority".
- `machine_reservations` and `machine_checkpoint_reservations`: neither 0047 nor 0062
  fences these tables.

To add the exception, the branch renumbers its migration to 0063. It then replaces
`reboot_fence_history_exception` with `CREATE OR REPLACE`, adding the copy-release case next
to the tombstone deferral. It leaves `reboot_fence_history_lineage` and the trigger
unchanged, so lineage resolution, locking and the old-row check stay in force. 0047 needs no
exception for this branch.

## Validation

Go 1.27.3 linux/arm64 containers and PostgreSQL 16.15 on tmpfs. The Docker VM had 3.8 GiB
and was shared with other workloads. The first PostgreSQL run was OOM-killed, and the
cause was the Go build cache on a tmpfs. Everything was rerun with the cache on disk.

| Check | Result |
|---|---|
| gofmt; `go build` and `go vet` for linux and darwin, with and without `-tags integration` | Clean |
| PostgreSQL `./migrations`, full (+ `-race -p 1`) | Pass. Includes the 61→62 upgrade test |
| PostgreSQL `./internal/machines -run 'Reboot\|Retirement\|Publication'` (+ `-race -p 1`) | Pass (51 tests) |
| `-race -p 1` unit: `internal/machines`, `migrations` | Pass |
| Linux root (no network, `/root` tmpfs, `TMPDIR` under it, `CAP_DAC_READ_SEARCH`): hostruntime `TestReboot*`, `TestRetainedRecoveryFleet*`, `TestOwnerLock*` (+ `-race`) | Pass (56 tests, plus the expected crash-child skip). Without `CAP_DAC_READ_SEARCH`, the `linkat` journal tests fail |
| `go test ./...` as non-root | The same 7 packages and the same 105 failing tests as baseline `fe28baed` (environment). No new failure |

**Mutation checks.** Each of these was reverted on purpose, and each revert made a new test
fail:

- one 0062 trigger
- one 0062 lineage lookup
- the collection-deferral fence
- the reassignment fence
- the started-collection busy clause
- the ordinary-cleanup busy clause
- the #381 smoke-fence fix
- the #381 retained-peer fix

## Remaining gaps

1. **Inventory support for the 16 post-15-Nov families and phases** (composition gap 2).
   This should be done per family group: resume retirement and disposal, then ordinary
   recovery, disposal and cleanup, then the transition families. Each group needs
   real-executor fixtures and tampered-record tests. Until then, a root holding any of these
   histories cannot be registered.
2. Typed storage collection (composition gap 1), which is in progress separately. It needs
   the `checkpoint_resume_copy_releases` exception and the exempt classifications described
   under "Typed storage collection" above. It needs no 0047 exception.
3. The lock guard does not prove that every `checkpoint.Open` caller in hostruntime holds
   the owner lock. That nested store lock is classified, not verified.
4. Composition gaps 3 (installed acceptance) and 5 (8 MiB HTTP body ceiling) are unchanged.
