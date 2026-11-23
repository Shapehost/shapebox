# Qualification history retention (lane journal and network pool)

**Status:** product change for the release after REV_S2. REV_S2 does not
contain it. It builds on capture retention (#554,
[qualification-provenance-retention.md](qualification-provenance-retention.md)).

## Problem

Each qualification renewal (about every 14.5 minutes) leaves:

- an intent and a receipt in the lane smoke journal,
  `<root>/qualification/operations`;
- with a restricted network, an intent, an active and a released record for
  its `ac-qualification-<id>` allocation in the shared pool,
  `<root>/persistent-network`.

Nothing removed either. That gave two node-lifetime ceilings:

- **Journal.** `scanJournal` refuses more than 2048 entries, so it fills after
  1024 renewals, about 10.3 days. Once full, the lane's clean check fails and
  the lane blocks, so the node can no longer renew.
- **Pool.** `readPool` refuses more than 1024 allocations, and `setup` refuses
  a new one at 1024. Each qualification run adds one allocation, and tenant
  allocations share the pool, so it fills after 1024 renewals minus the
  tenant allocations. From then on every new allocation is refused, tenant
  ones included. (The #554 write-up estimated 1000 to 1700 runs from the
  5 × 1024 file cap; the allocation cap binds first.)

## What references a lane operation

Every reader of the two directories was checked:

| Reader | What it needs |
| --- | --- |
| `lookupQualificationProvenanceLocked` (capture lookup, node-agent bind, transition, retirement and recovery source bindings) | The receipt of every capture on disk. |
| `Run`, `Lookup`, `Fence` and `LookupQualification` for operation X | X's receipt makes Run replay instead of relaunching, and makes Fence refuse. `qualificationFenceResidue` also treats any pool record for X as proof that X ran. |
| Node agent (`nodeclient` qualification and recovery) | Only its single current challenge. It asks for a new challenge only once the previous one was accepted or its generation changed (`prepareQualificationLocked`), so the current challenge is always the newest operation. Node-local history (`qualification-history`) never reads the helper again. |
| `laneJournalClean` and `qualificationIdleResidue` | A readable journal with no unfinished intent, and no unreleased qualification claim. |
| Tenant and checkpoint pool readers (`readPool` callers in checkpoint network, transition-never, resume retirement, restore, persistent recovery, ownership) | Their own tenant records. They need every other record only to be readable. |
| Service-install drain verifier (`forwarding_runtime_linux.go`) | `.intent.json` records in `operations` paired with their receipt, and every pool allocation released (`VerifyReleasedPersistentNetworkHistory`). |
| Reboot inventory (`validateQualification`, `inspectRetainedNetwork`, `validateQualificationPool`) | Each journal operation bound to the lane generation, and each qualification allocation bound to its receipt and to a retained helper identity. A successful pair must have complete pool history. |
| r4 teardown and M5 lab observe payloads (`scripts/lab/m5_lab02/`) | Neither reads these files. r4 removes the workspace as a whole. `observe-qualification.sh` reads only `qualification-provenance`. |

Checkpoint manifests and the in-memory transition, retirement and recovery
pins reach an operation only through its capture.

## Retention rule

`qualificationHistoryVictims` removes a completed operation (one with a
receipt, including a lone receipt) only when **all** of the following hold:

1. it has no capture or acceptance on disk, checked after the capture prune;
2. it is not among the 16 newest receipts, so the journal is never emptied
   (an empty `operations` directory is refused as an interrupted first
   write);
3. it completed more than 24 hours ago (a margin for diagnosis: challenges
   live 6 minutes and acceptances 16);
4. it is not the challenge about to run;
5. its pool allocation, if any, is a released `ac-qualification-<id>` claim.
   An unreleased or foreign allocation under the same ID keeps it.

Fences are never removed. They forbid a never-started challenge, and they are
rare (one per operator recovery). Tenant allocations are never touched.

In steady state the lane keeps about 100 operations (one day of renewals):
about 200 journal entries and 300 pool records. The 1250-renewal long-run
test peaks at 200 journal entries, 302 pool records and 9 captures. The
2100-run test peaks at 106 allocations, 20 of them tenant allocations. Both
caps stay as backstops: a journal or pool past its cap is still refused, and
the prune, which cannot read it, then removes nothing.

## Removal order and the readers' midpoints

Each pruned operation X is removed in four steps. The step is applied to
every victim, and the step's directory is then fsynced before the next
step starts:

1. the journal intent, leaving X's receipt as a **lone receipt**;
2. X's pool intent and active records;
3. X's pool released record;
4. the lone receipt.

Every step goes through the durable seam (`durableNamespace`,
`durableSyncDir`). The AST guard in
`durable_persistent_delete_seam_linux_test.go` covers
`pruneQualificationHistory`.

The context is checked for the last time just before the first unlink. Once
removal has started, a cancellation is ignored: the four steps and their
barriers run to the end, or stop at the first I/O error. So a cancelled
renewal never leaves a step half applied and not yet fsynced, and never
leaves a midpoint at all. Only a process death, a power cut or an I/O error
can leave one. The work is bounded by the victims: at most five unlinks each,
and four directory fsyncs.

The fsync between steps means a power cut can leave only these per-operation
states: the full pair with complete pool history; a lone receipt with
complete pool history, any part of it that still holds the released record,
or no pool history at all; or nothing. Every reader accepts exactly these
states:

- **`scanJournal`** returns a lone receipt as complete evidence
  (`journalRecords.Retiring`), but only in a `laneJournal` scan: the
  qualification lane journal `<root>/qualification/operations`, the one
  journal the prune edits. A receipt is written only after its intent was
  durable, and the intent records nothing the receipt does not (operation,
  profile, generation, start). So Lookup returns it, Run replays it without
  relaunching, Fence refuses it and the lane's clean check passes. An intent
  without its receipt is still refused. The scope comes from the profile
  (`journalScopeOf`). Only the lane profile built by `qualificationLaneProfile`
  (or the recovery source's identical reconstruction) carries the unexported
  `qualificationNetwork` marker, and a profile read from disk never does. Every
  other journal is a `smokeJournal` and still refuses a lone receipt, because
  no prune runs there and one can only mean damage. That covers the legacy
  root journal `<root>/operations` (`legacyQualification` and the switch-over
  check in `EnableQualificationLane`) and a standalone smoke profile's journal
  (the helper's `Run`, `Lookup` and `Fence` without a lane).
- **`readPool`** (`poolRetiringQualification`) accepts an
  `ac-qualification-<id>` allocation whose released record is present when
  some earlier records are gone. Every record still present must equal what
  the full released set holds. Staged phases, tenant namespaces and sets
  without a released record keep the old rules. A released record is written
  only after the allocation's kernel objects were verified gone, so on its
  own it proves the claim holds no slot.
- **Reboot inventory.** A lone receipt goes through the same generation
  bindings as a pair, with its own fields standing in for the intent's. A lone
  receipt may have complete pool history, a part of it that holds the released
  record, or none. The helper-identity binding still applies. A pair still
  requires complete history. The inventory reads only
  `qualification/operations`: a root `operations/` directory is an
  `unsupported_root_context` refusal. So it accepts lone receipts in exactly
  the journal `scanJournal` does.

The receipt is the last record of X anywhere. Until it goes, Run(X) replays
and Fence(X) refuses. After it goes, X is forgotten. The node agent never
presents X again (see the table above). If it did, X would no longer be a
current challenge: Run would produce a receipt the control plane cannot
accept, and Fence would vouch only for a challenge that was never accepted.
The node agent refuses an accepted challenge with no helper receipt before
it ever fences.

The prune takes the lane workspace's exclusion lock without waiting (Run,
Lookup and Fence take the same lock; a held lane returns `ErrBusy`). It then
takes the shared pool lock and holds both to the end. The lock order is lane,
then pool. Like every ordinary lane writer, it refuses while a reboot recovery
fence holds the root (`recoveryAdmissionFence`). It reads every record durably
first: data fsync each, then one directory barrier each. Any unreadable or
unexpected record in the journal, the capture directory or the pool fails the
prune with every file in place. The next prune selects the same victims and
finishes the work.

Only the pool-lock wait is bounded: `qualificationHistoryPoolWait` is 5
seconds, like the lane's other pool-lock wait under the fleet lock
(`qualificationResourceCapacity`). A pool held longer, for example by a tenant
network setup, skips the prune with `errQualificationHistoryBusy` and removes
nothing. The durable scans run under the renewal request's context alone. An
earlier version bounded the whole prune, scans included, by 5 seconds. On a
slow disk that could time out every renewal, so retention stopped with no
visible error. Now a slow disk makes the prune slow. It still completes,
holding the fleet lock while it scans: about 200 journal records, 300 pool
records and the captures in steady state.

### Pool readers and the pool lock

The prune removes pool records under the pool lock. Every reader of the pool
directory:

| Reader | Pool lock |
| --- | --- |
| `Setup`, `SetupForRestore*`, `Close` (release), `VerifyClosedForRestore`, `ActivateForRestore` (`network_pool_linux.go`, `network_pool_restore_linux.go`; `verifyRestoreKernel` and `verifyStageLocked` only under these) | Taken |
| `qualificationIdleResidue` and the capacity checks (`qualification_lane_linux.go`) | Taken |
| Checkpoint transition-never, resume retirement, cold contained validation and termination | Taken |
| Persistent recovery `inspectNetwork` (through `inspectRecoveryResources`) | Held by every caller: `validatePersistentRecoveryResources`, `recoverPersistentResources`, the ordinary-recovery session (`s.pool` from prepare to close), and the recovery probe (`checkpointProbePoolLock`) |
| `stagedOwnershipNetworkClaim` (restore launch ownership, checkpoint capture of a restored guest) | **Taken since this change.** It runs outside the fleet lock, so an unlocked read could see a pruned file vanish between the listing and its read and refuse a restore. No caller holds the lock there: the restore path takes and releases it in `SetupForRestorePreferringFreshSlot` just before, and checkpoint capture never takes it. |
| `ownershipNetworkClaim` (unstaged), `inspectNetwork`'s record read | Read only the session's own tenant record by name, which the prune never touches |
| `qualificationFenceResidue` | `Lstat` of the fenced operation's own names, under the lane lock the prune also takes |
| `VerifyReleasedPersistentNetworkHistory` (service-install drain verifier) | **Not taken, by design.** It runs in the installer's process, and taking the lock would create the helper's `/run` lock file. Because the prune only removes records, released ones last, a racing read can only fail: a file vanishes between the listing and its read, or a released record is missing so the allocation looks unreleased. It can never pass a state that did not exist. It also runs only with the runtime drained, or under the recovery helper, which runs no lane. Every pool state an interrupted prune leaves, with all allocations released, passes it (`TestDrainVerifierAcceptsEveryPrunePoolMidpoint`). |
| Reboot inventory | Reads a snapshot under the recovery fence, which the prune refuses |

A new pool reader that can run outside the fleet lock must take the pool lock.

## When it runs

`runQualification` runs the history prune under the fleet lock right after
the capture prune, and only if the capture prune succeeded. It is deferred
under the same conditions: an in-flight checkpoint publication, or a
prepared transition, retirement or recovery session. A failed or deferred
prune never blocks the renewal. Its error is also joined into the renewal's
error when the run fails.

Every outcome of both prunes is counted, and every prune that does not
complete is reported (`qualification_retention_report.go`). Without this, a
prune that kept failing would stop retention with no sign until a record cap
blocked the lane days later. The counters
(`PersistentFleet.QualificationRetention`) are kept per prune:

- completed;
- deferred;
- busy (the lane lock was held, or the pool-lock wait expired);
- not_run (the history prune after an incomplete capture prune);
- failed;
- consecutive incomplete prunes.

The helper installs a report hook that writes each incomplete prune to the
service journal as one JSON line:

```json
{"version":1,"event":"qualification_retention_incomplete","prune":"history","outcome":"busy","class":"pool_lock","consecutive_incomplete":3}
```

`prune` is `provenance` or `history`. `class` is a fixed word:

- `in_flight_session` for deferred;
- `lane_lock` or `pool_lock` for busy;
- `capture_prune_incomplete` for not_run;
- `canceled`, `deadline`, `recovery_required` or `io` for failed.

Like the generation metrics, neither the counters nor the events carry
operation IDs, paths or error text. There are at most two lines per renewal,
and none while retention completes. A `consecutive_incomplete` that keeps
growing means retention has stopped, and the lane will block when a cap is
reached.

## Compatibility

The on-disk format is unchanged. A completed prune leaves only full pairs and
full pool sets, which a helper without this change reads normally. The
midpoint states (a lone receipt, or a released allocation missing earlier
records) exist only after a prune was interrupted by a process death, a power
cut or an I/O error during its removal. A cancelled renewal no longer leaves
one: the prune ignores cancellation once removal has started. An older helper
refuses these states: its lane blocks, and its `readPool` fails for every
allocation. So downgrade only after a clean renewal under this helper. The
first renewal after any interruption completes the prune. A
`qualification_retention_incomplete` history event since the last completed
prune means that renewal has not happened yet.

## Tests

- **Unit tests.** `qualification_history_retention_test.go`: the rule keeps
  each reference, a pure 1300-renewal bound, and lone-receipt journal
  semantics, accepted in the lane journal and refused by every reader of any
  other journal (`TestJournalLoneReceiptRefusedOutsideTheLane`).
  `qualification_history_followups_linux_test.go`:
  - a scan slower than 5 seconds still completes the prune;
  - only the pool-lock wait is bounded, and lane-busy, pool-busy and
    caller-cancelled prunes stay distinct;
  - the counters and events, reported outside the fleet lock;
  - a cancellation at every recorded operation either removes nothing or
    completes the prune;
  - `stagedOwnershipNetworkClaim` waits on a held pool lock until the
    caller's deadline, and releases it;
  - the drain verifier accepts every pool midpoint.

  In `qualification_history_retention_linux_test.go`: pool reader midpoints, reboot inventory
  midpoints (`TestRebootInventoryQualificationRetiringPoolHistory`,
  `TestRebootInventoryQualificationLoneReceipt`), fail-closed cases, the
  recovery fence, the cap backstop, and deferral in `runQualification`.
- **Long runs.** 1250 renewals through `runQualification`, with captures,
  acceptances and allocations. 2100 runs against a pool shared with 20 tenant
  allocations.
- **Matrices.** A `qualification-history-prune` row in the hostruntime
  power-loss, I/O-error and process-death matrices. Each state must also
  satisfy the readers' acceptance condition (`hjFixture.state`). Results:
  539 power-loss states, 577 injections with 352,288 states, 152 deaths, and
  0 violations.
- **Mutations.** 14 of 14 killed. They cover removing each reference clause
  (capture, newest, age floor, running, unreleased, tenant namespace),
  skipping each of the four fsyncs, removing receipts before intents, removing
  the released record with the others, a pool reader that accepts a set
  without its released record, and a reboot inventory that accepts a pair
  without pool history.

## Not changed

Tenant allocations still accumulate a released record set per allocation.
That is a slower ceiling shared with qualification. It needs its own
reference analysis, because fleet routes, ownership and checkpoints bind
those records.
