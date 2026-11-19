# Reboot recovery: cleaned ordinary owners (ordinary-resume-cleanups) — 2026-11-18

Scope: the `ordinary-resume-cleanups` family and the store's ordinary collection records,
left refused by [reboot-inventory-ordinary-resume-2026-11-18.md](reboot-inventory-ordinary-resume-2026-11-18.md)
(#424). Local source work only. No lab host was used.

Branch: `t3/reboot-cleaned-owner-collection`, developed and validated on
`codex/network-retention-integration` at `00e4a1d7`, then rebased onto `f53b701f` (#434's
guest exec jobs took migration 0066). Migration **0067** (`0067_reboot_cleaned_owner_collection.sql`);
0065 is #429's and 0066 is #434's.

## The gap

Accepting an ordinary source cleanup (`CompleteOrdinaryResumeCleanup`) deletes the machine
(`desired_state`/`observed_state` = `deleted`) and releases its machine and checkpoint
reservations. The owner directory on the node keeps the protected history the cleanup executor
wrote: the cleanup journal, the store's collection records, the recovery and disposal records,
routes and start records. `validateRebootOwnership` required a live reservation for every graph
owner, so a root still holding that directory could never be registered — and so no peer machine
on the root could be retired or collected either.

## What changed

### 1. Control plane: typed cleaned-owner rule at registration

`validateRebootOwnership` now classifies every graph owner:

- **Live owner** (unreleased reservation on this node and old generation): as before, and the
  graph must hold *no* `ordinary-resume-cleanups/` record for it. A cleanup that the control
  plane has not accepted (pending, or completed on the node but undelivered) therefore refuses.
- **Cleaned owner** (`rebootCleanedOwner`, `internal/machines/reboot_cleaned_owner.go`): accepted
  only when all of these hold, otherwise `ErrConflict`:
  - a machine row exists with this project and owner operation, `deleted`/`deleted`, on the
    registration's node; its reservation is on that node, fully released (`released_at`,
    `disk_released_at`, `compute_released_at`) and carries no reboot storage receipt;
  - it has an incarnation on the registration's old generation, was never reboot-fenced
    (`machine_reboot_retirements`) and has no completed reboot collection;
  - every checkpoint is `retired` and every checkpoint hold released;
  - it has exactly one ordinary cleanup and the control plane accepted its result
    (`rebootAcceptedCleanup`, through `readOrdinaryResumeCleanup`, which re-validates the
    command chain and the disposal binding); the cleanup names this owner as start and disk
    owner, and its resume names this project, machine, node and old generation; the machine's
    current operation is that failed resume;
  - the graph registers `fleet/<owner>/ordinary-resume-cleanups/<cleanup>.completed.json` as the
    owner's `result` node, and its raw digest equals `rebootRecordSHA256` of the control
    plane's own accepted result (the helper writes `json.Marshal` bytes, as #427 relies on).
- The closure lists cleaned owners apart from reservations (`RebootOwnershipClosure.Cleaned`,
  omitted when empty, so existing closures are unchanged). `validateRebootClosureProgress`
  requires that list unchanged. A cleaned owner has no reservation, so
  `AdmitRebootRetirement` refuses it (`ErrUnauthorized`, the existing ownership query).

The existing `TestRebootRegistrationRefusesCleanedOrdinaryOwner` (released reservation, no
cleanup, machine not deleted) still refuses; it is renamed
`TestRebootRegistrationRefusesReleasedOwnerWithoutCleanup`.

### 2. Host inventory: exact cleaned history

`ordinary-resume-cleanups` moves from pending to supported
(`TestRebootInventoryHistoryFamiliesClassified`). An owner holding it is accepted only as the
exact closure of one completed cleanup of its single failed ordinary resume
(`internal/hostruntime/reboot_inventory_ordinary_cleanup_linux.go`). To keep one rule for the
executor and the inventory, three executor checks were split into a pure core that both call
(behaviour of the executor unchanged):

| Executor check | Shared core |
|---|---|
| `readOrdinaryCleanupChainBound` | `ordinaryCleanupChainFrom` (collection receipts, preparation records and lineage absence supplied by the caller) |
| `ordinaryCleanupPlanChain` | `ordinaryCleanupPlanChainFrom` |
| `ordinaryCleanupProgressAt` | `ordinaryCleanupProgressStep` (one record, in name order) |

Validators, in executor order:

1. **Family.** Root-owned, mode 0700, group root or the owner directory's group; no nested
   directory. Exactly one `*.completed.json`; anything without one is
   `incomplete_ordinary_cleanup_history`.
2. **Receipt.** Self-valid (`SHA256() != ""`), named for its operation; the command names this
   owner as start and disk owner with this owner's profile, project and machine; the cleanup
   operation is not a route alias.
3. **Plan and shards.** `C.plan.json` is valid for the command, hashes to the receipt's plan
   digest and has the receipt's amounts; each of its 3n shards `C.<kind>.<id>.json` is valid and
   hashes to its plan reference.
4. **Executions.** `C.execution-NN.json` records follow `ordinaryCleanupProgressStep` (initial
   first, strictly increasing generations, each naming the last recorded execution or declaring
   it absent); repair operations are not route aliases; the latest record's digest and
   generation are the receipt's, and it accepts the receipt.
5. **Only these records.** Every file in the family must have been consumed: a staging leftover
   (`.publish-*.tmp`), a foreign or orphan record, or a second receipt refuses.
6. **Disposal and recovery.** Exactly one terminal and one disposal, the ones the command embeds
   (digests); no never-launched resume retirement history.
7. **Source chain** (`ordinaryCleanupChainFrom` over the inventoried suspends, resumes,
   acceptances, checkpoint ownership, earlier typed collections, preparation records and an
   empty restart lineage) hashes to the command's chain digest, and the plan matches it
   (`ordinaryCleanupPlanChainFrom`: shard set and amounts from the preparation records).
8. **Absence.** Every shard tree is gone (`checkpoint-artifacts/<id>`,
   `checkpoint-captures/<id>`, `persistent-disks/<id>`), and `persistent-disks`,
   `checkpoint-captures` and `ordinary-resume-quarantine` hold nothing at all; those parents (and
   the store root) are root-owned mode 0700 — exactly `ordinaryCleanupParentInventory(complete)`.
   No preparation record names a runtime other than the removed ones and the failed copy. The
   prepared-runtime loop treats the original owner and every accepted predecessor as removed.
9. **Store collections the cleanup performed.** For the terminal checkpoint:
   `.ordinary-collection-intent.json` and `.ordinary-collected.json` checked by the new
   `checkpoint.ValidateOrdinaryTerminalCollectionSnapshot` (exact canonical bytes, intent pinned
   objects, authority reconstructed from the receipt — operation, recovery, disposal digests,
   expected-ownership digest and terminal time — and retained provenance) and the failed
   claimant's untouched `resume_claimed` ownership (`bindOwnership`). For an accepted
   predecessor: `.collection-intent.json` and `.collected.json` via
   `checkpoint.ValidateCollectionSnapshot` (version 1, no integrity, no disposals), the
   ownership retired by its accepted consumer's runtime with a successor's exit
   (`verifyOrdinaryCleanupCollections`). The collection record carries the manifest node, as
   #427's lineage does, so the control plane's checkpoint check still binds every checkpoint.
   A publication stage left in the store root is an unconsumed record and refuses.
10. **Disposal preserved objects.** The failed-copy disposal pinned the source runtimes and the
    checkpoint payload as preserved; the cleanup later removed them. Each preserved object must
    be exactly (identity, type, mode, owner, and for files size, mtime, ctime) an object of the
    cleanup shard that covered it when the cleanup plan was taken. A source runtime removed by
    an earlier typed checkpoint collection (empty shard) is accepted only for that exact
    collection.

Edges: plan → shards, plan → first execution, later execution → prior execution, first
execution → the disposal receipt, receipt → plan, latest execution and each store collection the
cleanup performed; store receipt → intent → provenance and → first execution; resume intent →
`.ordinary-collected.json` (manifest parent). All records are owner-private nodes.

What the node cannot prove alone is *which* of several self-valid receipts the control plane
accepted. That is exactly the control plane's digest binding:
`TestRebootInventoryCleanupReceiptDigestIsTheControlPlaneBinding` substitutes another
self-valid receipt; the inventory still accepts it, but its recorded digest no longer satisfies
the accepted binding.

### 3. Typed collection: version 2 (cleaned owner)

- **Command.** `RebootCollectionCommand.Version = 2` with `CleanedOwner`
  (`RebootCleanedOwnerBinding`: owner, cleanup operation, typed result digest, raw record
  digest). `ValidFor` requires no retirement fields, an empty reservation set
  (`machine_disk_mib` 0, empty lists), exactly the one cleaned owner selected, and the graph's
  `result` node at the record path with the bound digest (`RebootCleanedOwnerBound`).
  `MatchesRetirement` is false for version 2. Version 1 with a binding is invalid. Version 1
  commands and hashes are unchanged (`cleaned_owner` is omitted when nil).
- **Admission** (`AdmitRebootCollection`, same route and CLI) branches on the registration
  closure: a cleaned owner goes to `admitRebootCleanedCollection`, which re-runs
  `validateRebootOwnership` and closure progress, rechecks the cleaned preconditions, refuses a
  second collection of the machine or cleanup, and stores the row with `cleanup_operation_id`.
  The project ownership check uses `ownedRebootCollectionRegistration` (reservations or cleaned).
- **Preconditions** (`rebootCleanedCollectionPreconditions`, at admission, every grant and
  completion): machine still deleted on this node, reservation fully released without storage
  receipt, never fenced, the single accepted cleanup still exactly the bound one (operation,
  owner, typed and raw digests), not busy, no snapshot, cold recovery, restore reference or
  unreleased checkpoint hold.
- **Busy.** The failed launched resume's own `machine.resume` operation is never finalized by
  the ordinary cleanup path: it stays `pending` after acceptance. The generic busy check would
  therefore block every cleaned owner forever. `rebootCollectionBusyExcept` ignores exactly that
  operation (the one bound by the accepted cleanup, required to be `machine.resume`); any other
  unfinished operation still refuses (tested). `rebootCollectionBusy` is unchanged for every
  existing caller.
- **Completion.** Validates the receipt and grant exactly as version 1, records the result and
  marks the operation succeeded with a `reboot_cleaned_owner_collection` receipt. It releases
  nothing (each statement must affect exactly one row).
- **Migration 0067.** `machine_reboot_collections.retirement_operation_id` becomes nullable; new
  `cleanup_operation_id` (unique, references `checkpoint_ordinary_resume_cleanups`); check
  `num_nonnulls(retirement_operation_id, cleanup_operation_id) = 1`; a `BEFORE INSERT` trigger
  admits a cleanup row only for an accepted cleanup of that machine and project, whose
  reservation on that node is fully released without storage receipt, and which was never
  fenced. The 0063 immutability triggers still apply. No table is added; the
  `machine_reboot_collections` exemption reason in the reboot-fence completeness test, and the
  `AuthorizeRebootCollection` / `advanceRebootCollection` classifications, now name cleaned
  owners.
- **Helper.** `CollectRegisteredRoot` with a version 2 command replaces the retirement proof by
  `rebootCollectionCleanedProof`: no retirement intent in the registry may name the machine or
  the owner. A cleaned owner may be the first recovery mutation of its root, so when no registry
  entry exists the collection creates the same root fence retirement creates — inside the pinned
  inventory, after the observed graph equals the command graph, and before its intent — which
  blocks ordinary admission on the root exactly as a retirement does. An interrupted empty entry
  is recovered as retirement recovers it. Quarantine, deletion and receipt are unchanged. Other
  collections of the same cleaned owner or cleanup refuse.

## Order with peers

Either order works on one root: collect the cleaned owner first, then retire the peer from a
fresh registration (the cleaned collection's fence and journals do not block retirement); or
retire the peer first, then collect the cleaned owner on the same registry. After the cleaned
collection completes, a registration still showing that owner refuses.

## Tests

### Linux root (`reboot_inventory_ordinary_cleanup_linux_test.go`)

The fixture extends #424's: a real checkpoint published and claimed through `checkpoint.Store`,
a launched never-acknowledged resume, executor-format terminal recovery records, the production
disposal executor, and then the **production cleanup executor**
(`PrepareOrdinaryResumeCleanup`, `ExecuteOrdinaryResumeCleanup`, `LookupOrdinaryResumeCleanup`),
which removes the original runtime and checkpoint payload and collects the checkpoint through
the store. The fixture option `cleanable` sizes the original owner's disks like the failed copy
(the cleanup amounts require it) and gives the recorded source exit a PID that cannot exist in
the container (the executor proves that process absent).

- `TestRebootInventoryAcceptsOrdinaryCleanedOwner` (initial; repaired recovery plus a cleanup
  interrupted after `plan_published` and completed by repair generation 1): accepted, read-only
  replay identical, no removed object registered, every cleanup record registered with its
  typed edges, the receipt node satisfies the control plane's binding and no other digest does.
- `TestRebootInventoryRefusesPendingOrdinaryCleanup`: a cleanup stopped at
  `execution_intent_published`, `plan_published`, after the terminal store collection, after
  the original runtime's removal, and before the completion time — each refused.
- `TestRebootInventoryRefusesTamperedOrdinaryCleanup` (31 cases, each a typed refusal, most with
  the exact reason): receipt missing / foreign name / second receipt; plan missing / changed;
  shard missing / changed; execution missing / generation renamed / later execution after the
  receipt; staging leftover; foreign record; nested directory; family mode; parent directory
  mode; cleanup operation used as a route alias; terminal store receipt missing / intent missing
  / authority substituted; publication stage leftover; checkpoint ownership changed; provenance
  missing; payload directory, original runtime or capture reappearing; a foreign runtime; a
  non-empty quarantine; and four self-consistent forgeries of the whole receipt chain (another
  source chain, other plan amounts, a plan pinning another original disk inode, a plan pinning
  another checkpoint payload inode).
- `TestRebootInventoryRefusesTamperedOrdinaryCleanupRepair` (3): latest repair missing,
  interrupted execution missing, repair prior substituted.
- `TestRebootInventoryCleanupReceiptDigestIsTheControlPlaneBinding`.
- `TestRebootCollectionRemovesCleanedOwner` — **register → collect end to end with a live
  peer**, real executors: `cleaned-first` (the collection creates the root fence, removes the
  cleaned owner's directory, routes and every record, replays its receipt, leaves the peer
  inventoriable byte for byte and still retirable on the same registry) and
  `peer-retired-first` (peer retired by the real retirement executor, then the cleaned owner
  collected on the same registry).
- `TestRebootCollectionCleanedOwnerRefusals`: a registry retirement naming the cleaned machine
  refuses with nothing removed; a binding of another digest is not bound; process death at
  `registry_created`, `root:written`, `root:linked`, `root:directory_synced`, `intent:linked`
  each converges on replay.
- Updated: #424's `cleanup-history` tamper now expects `incomplete_ordinary_cleanup_history`;
  `TestRebootInventoryHistoryFamiliesClassified` / `...RefusesPendingHistoryFamilies` no longer
  list `ordinary-resume-cleanups`.

### Unit

- `TestRebootCleanedCollectionCommandBindsCleanup` (version 2 command: 15 mutations and two
  substituted record nodes refuse; version 1 with a binding refuses; never matches a
  retirement).
- `TestValidateOrdinaryTerminalCollectionSnapshot` (checkpoint package: exact history accepted;
  10 substitutions refused).

### PostgreSQL (`reboot_cleaned_owner_integration_test.go`)

The cleaned machine is driven through the **real control-plane paths** on a two-machine reboot
registration fixture: suspend, resume admission and authorization, ordinary recovery admission
with the real 35-second grant drain, preparation, grant and completion, disposal, cleanup
admission, preparation, grant and acceptance. The graph is built from the database as the
inventory records it (#427's approach).

- `TestRebootRegistrationAcceptsCleanedOrdinaryOwner` through `RegisterRebootRoot`: before
  acceptance the reserved owner's cleanup record refuses; after, the root registers, the closure
  holds the cleaned owner as storage only and the peer as the only reservation, and retirement of
  the cleaned machine refuses. Twelve tampers each refuse on their own, the untampered baseline
  registering before and after: receipt node missing, other digest, other kind; an unknown
  owner; a live owner holding a cleanup record; cleanup not accepted; a substituted self-valid
  cleanup receipt; another node; machine not deleted; reservation not fully released; checkpoint
  hold unreleased; another old generation.
- `TestRebootCleanedOwnerCollectionReleasesNothing` through `AdmitRebootCollection`,
  `AuthorizeRebootCollection`, `CompleteRebootCollection` and `RebootCollectionReceipt`: direct
  inserts refused by migration 0067 (cleanup row for another machine; no authority); a viewer and
  a stray pending operation refused; a version 2 command binding exactly the cleanup and no hold;
  stable replay; second collection refused; old boot refused; **grant refused over a substituted
  cleanup receipt and completion refused for a machine no longer deleted (both at the real call
  sites), each accepted after restore**; a receipt removing a peer object refused; exact replay;
  a second receipt refused; accounting and every hold unchanged; a registration still showing
  the collected owner refused; the peer retirable from a fresh registration.
- Existing `TestRebootAdmissionRefusesOrdinaryRecoveringMachine` (busy while
  `resume_recovering`) unchanged and passing.

### Mutation checks

Each new check was disabled in turn in a copy of the tree; each made the named test fail.

| Disabled check | Failing test (case) |
|---|---|
| receipt names its own operation | `...TamperedOrdinaryCleanup/receipt-foreign-name` |
| single receipt | `.../second-receipt` |
| plan digest and amounts | `.../plan-changed` |
| shard digests | `.../shard-changed` |
| executor generation order | `...TamperedOrdinaryCleanupRepair/interrupted-execution-missing` |
| latest execution produced the receipt | `...TamperedOrdinaryCleanupRepair/latest-repair-missing` |
| only bound records in the family | `.../staging-leftover` |
| family directory owner and mode | `.../family-mode` |
| parent directories root-owned 0700 | `.../parent-directory-mode` |
| cleanup operation not a route | `.../cleanup-operation-alias` |
| source chain | `.../forged-chain` |
| plan matches the chain | `.../forged-plan-amounts` |
| every shard tree absent | `.../payload-directory-reappears` |
| parents hold nothing else | `.../foreign-runtime` |
| disposal preserved objects bound to the plan | `.../forged-plan-substitutes-original-disk` |
| terminal store collection snapshot | `.../terminal-collection-authority-substituted` |
| collector: no retirement names the machine | `TestRebootCollectionCleanedOwnerRefusals/retired-machine` |
| command binds the graph's receipt node | `TestRebootCleanedCollectionCommandBindsCleanup` |
| CP: live owner holds no cleanup record | `TestRebootRegistrationAcceptsCleanedOrdinaryOwner` (pre-acceptance) |
| CP: receipt node digest | `.../receipt-digest-differs` |
| CP: accepted cleanup result | `.../cleanup-not-accepted` |
| CP: machine deleted | `.../machine-not-deleted` |
| CP: reservation on this node | `.../other-node` |
| CP: checkpoint holds released | `.../checkpoint-hold-unreleased` |
| CP: not already reboot-collected | `TestRebootCleanedOwnerCollectionReleasesNothing` (stale registration) |
| CP: grant rechecks the exact cleanup | `TestRebootCleanedOwnerCollectionReleasesNothing` (substituted receipt) |
| CP: cleaned busy check | `TestRebootCleanedOwnerCollectionReleasesNothing` (stray operation) |
| CP: completion rechecks the deleted state | `TestRebootCleanedOwnerCollectionReleasesNothing` |
| migration 0067 insert trigger | `TestRebootCleanedOwnerCollectionReleasesNothing` (direct insert) |

## Validation

Go 1.27.3 linux/arm64 in a privileged container (2.3 GiB, `/root` and `/src` on tmpfs,
`TMPDIR=/root/tmp`, `GOFLAGS=-p=1`, `GOMAXPROCS=2`); PostgreSQL 16.15 on tmpfs with
`wal_level=minimal`, `max_wal_size=96MB`.

| Check | Result |
|---|---|
| gofmt; `go build` linux and darwin; `go vet` with and without `-tags integration` (hostruntime, machines, checkpoint, migrations) | Clean |
| Linux root, new suites | All pass (above) |
| Linux root, `Reboot\|RetainedRecoveryFleet\|OwnerLock\|ResumeRetirement\|ResumeDisposal\|Retry\|Ordinary\|RecoveryInventory` | 143 top-level pass; only the 5 crash-child helpers skip (they run as subprocesses); owner-lock guards pass |
| `-race`, new host suites and family guards; checkpoint snapshot tests | Pass, no race |
| PostgreSQL `./internal/machines -run 'Reboot\|Retirement\|Collection\|CheckpointResume\|Ordinary\|Cleaned'` | 59 top-level pass (490 s, real drains) |
| PostgreSQL `-race`, new CP tests plus #424's two, `TestRebootCollectionReleasesExactHoldsOnce`, the grant fence guard | Pass, no race |
| PostgreSQL `./migrations` (incl. `TestRebootFenceCompletenessUpgradeFencesHistoryTables`, `TestCanonicalMigrationPlan`) | Pass |
| `go test ./...` as root, `TMPDIR=/root/tmp` | 95 packages pass. `internal/hostruntime` fails 22 environmental top-level tests (cold-clone reflink and host-generation fixtures on the arm64 VM); base `00e4a1d7` fails the identical 22 |
| Mutation checks (29) | Each fails its named test |

### After the rebase onto `f53b701f`

The rebase changed only the migration number (0066 → 0067, `migrate.go` re-derived from the
base with `Version66SHA256` for #434's file) and the reboot-fence exemption comment. #434's
`guest-exec-jobs` family is an owner-private, consumed family, so a cleaned owner's job intents
are registered and collected with the owner; its 0066 trigger ends the exec jobs of a machine
when it becomes `deleted`, which the ordinary cleanup acceptance does. Post-rebase rerun: see
below (pending the shared lab gate at the time of opening).

### Post-rebase validation and independent review (head `e0c60f03` + review commit)

Run by the independent reviewer once the shared lab gate opened (20:47Z), on `e0c60f03`
(based on `f53b701f`) plus the review's test-only commit. The base later gained only #438
(a lab report, no code), so nothing was revalidated for it. Environment as above, except the Go
build cache was moved off tmpfs onto the container disk (the shared Docker VM has 3.9 GiB and
another delegate's containers were running; with the cache on tmpfs the compiler was
OOM-killed).

| Check | Result |
|---|---|
| gofmt; `go build ./...` linux and darwin; `go vet` with and without `-tags integration` (hostruntime, machines, checkpoint, migrations) | Clean |
| PostgreSQL `./migrations` (0001–0067 incl. 0067, `TestRebootFenceCompletenessUpgradeFencesHistoryTables`, `TestCanonicalMigrationPlan`) | Pass |
| PostgreSQL `./internal/machines -run 'Reboot\|Retirement\|Collection\|CheckpointResume\|Ordinary\|Cleaned'` | 60 top-level pass, none fail (491 s, real drains; the new cleaned-owner tests with the review cases included) |
| `./internal/checkpoint` | Pass |
| Linux root `./internal/hostruntime -run 'Reboot\|RetainedRecoveryFleet\|OwnerLock\|ResumeRetirement\|ResumeDisposal\|Retry\|Ordinary\|RecoveryInventory'` | 144 top-level pass; only the 5 crash-child helpers skip. All new suites pass (`...TamperedOrdinaryCleanup`: 31 cases) |
| `-race -p 1`, Linux root: the new inventory and collection suites, `HistoryFamilies`, `OwnerLock` | Pass, no race |
| `-race -p 1`, PostgreSQL: both new CP tests, `...RefusesReleasedOwnerWithoutCleanup`, `...RefusesOrdinaryRecoveringMachine`, `TestRebootCollectionReleasesExactHoldsOnce`, `TestEveryMachineGrantChecksRebootFence` | Pass, no race |

**Review result.** No safety defect found. Checked specifically: an owner is never accepted as
cleaned unless the CP holds the single accepted cleanup of that machine on this node and old
generation, with the full raw record digest bound to the graph's `result` node (no partial
comparison). A pending or undelivered cleanup refuses, through the live-owner
cleanup-record rule. The cleanup acceptance and registration serialize on the machine and
reservation row locks, and nothing undoes a deleted machine. A `resume_recovering` machine
still holds its reservation, so it can never be cleaned. Version 2 collection releases nothing
and selects only the owner's own subgraph. Migration 0067 does not collide (0065 #429, 0066
#434) and adds no table; its trigger and the one-authority check hold. The busy exception
ignores only the bound failed resume's own `machine.resume` operation: any other unfinished
operation still refuses, at admission and at every grant. The executor refactors
(`ordinaryCleanupChainFrom`, `ordinaryCleanupPlanChainFrom`, `ordinaryCleanupProgressStep`)
preserve its behaviour. The helper creates the root fence only inside the pinned inventory,
after graph equality, and recovers only an empty entry.

**Tests added by the review** (`reboot_cleaned_owner_integration_test.go`). These are
revert-sensitive cases at the real call sites for CP facts that no test exercised before:

- Registration (`RegisterRebootRoot`): a reboot storage receipt on the released reservation;
  the machine's current operation not the failed resume; the machine row's project differs; a
  completed reboot retirement (fence) of the machine.
- Grant (`AuthorizeRebootCollection`, after admission): a storage receipt, a completed
  retirement, an unreleased checkpoint hold, and another pending operation. Each is refused at
  the grant, and the grant is then issued once restored.
- Migration 0067 trigger (direct insert of the machine's own accepted cleanup): refused when
  the reservation is not fully released, or when the machine was ever reboot-fenced.

Ten new mutations were each killed: the registration checks `!unreceipted`, `fenced`, the
current-operation check and the project check; the grant checks `fenced`, `!unreceipted`, the
hold clause and the busy check; and trigger clauses `disk_released_at` and the never-fenced
clause (the 0067 checksum was re-derived in the mutant). The fence tamper must be a
*completed* retirement. A pending one is already caught by the busy check, which would hide a
missing fence check (the first version of this test let that mutant survive).

**Notes, not defects.**

- 0063's `preserve_reboot_storage_release` accepts a storage receipt on a reservation whenever
  the machine has *any* pending typed collection, now including a version 2 one. No code path
  writes it (the version 1 release requires `released_at IS NULL`), and a cleaned reservation
  is already fully released, so nothing live can be released. A later migration could restrict
  that trigger to retirement-backed rows.
- Gap 1 (an accepted-predecessor chain with no Linux-root fixture) remains. Wrongly accepting
  it could only delete storage of a machine the CP already deleted under a digest-bound
  accepted cleanup. Wrongly refusing it fails closed.
- The reasons in the reboot-fence exemption list for `machine_reboot_collection_repairs` and
  `_grants` still say "requires the fence". For a cleaned owner the authority is the accepted
  cleanup instead.

## Remaining gaps

1. **Multi-checkpoint chains on the host.** The Linux-root fixture is a single-checkpoint chain
   (original start → checkpoint → failed resume). The accepted-predecessor branch (store
   `.collected.json` written by the cleanup, and earlier typed checkpoint collections inside a
   cleanup chain) is implemented with the executor's own checks but is not exercised by a
   Linux-root fixture.
2. **The failed resume operation stays `pending`.** Pre-existing: nothing finalizes the
   original `machine.resume` operation of a failed ordinary resume, even after cleanup. The
   cleaned-owner busy check ignores exactly that operation; finalizing it belongs in the
   ordinary cleanup path.
3. **Staging leftovers refuse.** A `.publish-*.tmp` left by a crash in an execution record that
   a repair then superseded is executor-producible, but refused here (fail-closed, as #424 does
   for disposal staging). Such a root stays held until a reviewed repair.
4. **Node completion state string.** The node client still expects
   `storage_collected_holds_released` from collection completion; for a cleaned owner nothing is
   released (none was bound). No API change was made.
5. **Transition families** stay refused, as before. No installed acceptance.
