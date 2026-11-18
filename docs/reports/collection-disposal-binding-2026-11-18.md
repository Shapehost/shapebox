# Version 2 collection bound to typed disposal receipts — 2026-11-18

Scope: remaining gap 2 of
[reboot-inventory-families-2026-11-18.md](reboot-inventory-families-2026-11-18.md). Version 2
checkpoint collections (collection after resume disposals) recorded `resume_disposals`
references without proving that each reference came from the exact typed disposal receipt that
produced it. This branch binds every reference by digest to that receipt, on the node (reboot
inventory and store snapshot) and on the control plane (reboot registration and the typed
storage collection plan). Local source work only; no lab host was used.

Branch: `t3/bind-resume-disposals`, from `codex/network-retention-integration` at `5ba0a638`, rebased onto `d2b15141` (a report-only change; validated on `5ba0a638`).
No migration, and no wire or on-disk format change.

## Where version 2 collections referenced resume disposals

| Place | Before | After |
|---|---|---|
| Store `ResumeDisposalsValidFor` / `CollectAfterResumeDisposals` | Chain integrity only: each reference names ownership attempt *i*; `receipt_sha256` is any digest. Its comment requires the privileged caller to verify the typed receipt. | Unchanged (still the store's own contract). |
| Live node collect (`checkpointCollectMatches`) | References re-derived from the owner's projected typed receipts (`checkpointOwnerDisposalRefs`). | Unchanged; already bound. |
| Live CP collect (`CollectCheckpoint` / `CompleteCheckpointCollect`) | References derived from `checkpoint_resume_disposals.result` at admission; completion compares to the admitted command. | Unchanged; already bound. |
| Store snapshot (`ValidateCollectionSnapshot`) | Did not compare the intent's references with the receipt's. | Requires the intent to carry exactly the receipt's references, as the live store does. |
| Reboot inventory | Refused every version 2 collection and every version 2 `retired` ownership. | Accepts them only when every reference is bound to the inventoried typed receipt. |
| CP reboot registration (`validateRebootOwnership`) | Never looked at collection receipts. | Re-binds each version 2 collected checkpoint to its typed rows and to the graph's records. |
| CP typed collection plan (`rebootCollectionHolds`) | Excluded a resume copy as released when its disposal row had any `result IS NOT NULL`. | Excludes it only when that result is the exact typed receipt of the row's command. |

## The binding

`hostruntime.BindResumeDisposalReceipts(m, profile, o, refs, receipts)` is the one binder both
sides call (`BindCollectionResumeDisposals` and `BindCollectionResultResumeDisposals` wrap it for
a collection command and a completed collection). Receipts are given in ownership order. The
checks run in this order, and each reports its own reason:

| Reason | Check |
|---|---|
| `invalid_references` | The references are a valid chain for the checkpoint's ownership (`ResumeDisposalsValidFor`); for a command or result, it is itself valid. |
| `duplicated` | No receipt, disposal operation or retired attempt appears twice. |
| `missing` / `extra` | Exactly one receipt per reference. |
| `invalid_receipt` | The receipt is valid for its own command (preparation, quarantine digest, copy budget, times). |
| `foreign` | The receipt disposes a retirement of this checkpoint (ID and manifest pin) under this owner profile. |
| `stale` | Its retirement is exactly ownership attempt *i* (`StoreRetirement()` digest), not another retirement of the same resume. |
| `substituted` | Reference *i* equals the receipt's `StoreDisposal()`: operation, retirement digest, receipt digest and disposal time. |

A version 1 collection has no references and accepts no receipt (`extra`), exactly as before.

**Owner, node, generation, attempt, pinned objects.** The manifest pin binds the checkpoint's
owner (disk owner), node, node generation, project and machine, because the manifest source
carries them. The attempt digest binds the retired resume identity, the retirement receipt
digest and its quarantine digest. On the node, that quarantine digest is additionally the
inventoried plan's digest, and each planned object was bound object by object
(`reboot-inventory-families`).

### Reboot inventory

- `inspectCheckpointCollections` accepts a version 2 intent and completion. For a version 2
  collection it looks up, for each retired attempt of the retry's ownership, the owner's
  inventoried `persistent-checkpoints/<attempt>.resume-disposed.json` (already bound to its
  retirement, plan and disposal intent) and calls the binder. A refusal is
  `collection_resume_disposal_<reason>`. The completed collection gains `command_parent` edges to
  each disposal receipt.
- The collected checkpoint's `retired` version 2 ownership goes through `bindOwnership`: every
  retired attempt must still be an exact retirement receipt, bound once, and the collection's
  retry must be the exact `resume_retryable` claimant. The `retired` phase is accepted only for
  such a collected checkpoint; a `retired` version 2 ownership without a completed collection
  stays refused.
- The retired attempt's resume intent now has its `manifest_parent` edge to the
  `.collected.json` of a collected checkpoint (its `manifest.json` no longer exists).

### Control plane

- `rebootCollectedDisposalsBound` (called from `validateRebootOwnership` for every machine in the
  closure) reads each version 2 collected checkpoint, its retirement results and their typed
  `checkpoint_resume_disposals.result` rows (never intent rows), and calls the binder. A
  transition predecessor disposal of the same attempt is a different typed family, which the
  reboot inventory still refuses, so it is refused here rather than accepted as a stand-in. The
  graph must then hold the completed collection record and each disposal receipt in the owner's
  directory, with the node kind and owner the inventory assigns, and with the raw digest of the
  control plane's own record. Node writers publish compact `json.Marshal` bytes, so the control
  plane recomputes that digest from its row.
- `rebootCollectionDisposedCopiesBound` (called from `rebootCollectionHolds`) reads every
  disposal row with a result for the machine through `scanResumeDisposal` (row ↔ command ↔
  result binding, copy budget) and requires the command's retirement to be the retirement row's
  receipt, pinned to the checkpoint's suspend manifest.

Neither change alters version 1 behaviour: a version 1 collection is skipped by the control-plane
binding and has no references on the node.

## Tests

All refusal tests assert the exact reason, so a weakened check that falls through to a later
check still fails its named test.

- **Binder (portable, `checkpoint_collect_disposal_binding_test.go`).** A fixture retires a
  never-launched resume, disposes it with a complete typed receipt, and collects after the exact
  version 2 retry. Accepted for the command and for the completed result. Named refusals:
  `missing`, `extra`, `duplicated`, `duplicated_disposal_of_attempt`, `invalid_receipt`,
  `foreign_checkpoint` (another machine's checkpoint), `foreign_profile`, `stale_retirement`
  (another retirement of the same attempt), `substituted_receipt` (another valid receipt of the
  same disposal), `version_1_with_receipt`, `invalid_result`, `invalid_command`,
  `invalid_references`. Version 1 without receipts is accepted unchanged. Each tamper fixture is
  asserted to be a self-valid typed receipt, so only the binding refuses it.
- **Store (`TestCollectionSnapshotVersionTwoBindsIntentReferences`).** A real
  `CollectAfterResumeDisposals` snapshot is accepted. Self-valid intents whose receipt digest,
  disposal operation or disposal time differ from the receipt's are refused.
- **Reboot inventory, Linux root, real executors.** The never-launched retirement executor and
  the disposal executor produce the history, the exact version 2 retry launches, and the real
  store retires and collects after the disposal (`inventoryCollectConsumed`, the v1 fixture body
  parameterized by the references).
  - `TestRebootInventoryAcceptsVersionTwoCollectionBoundToDisposal` (end to end): accepted, graph
    valid and replay-stable; edges collection → disposal receipt, retired intent →
    `.collected.json`, ownership → retirement receipt. The disposal receipt node's raw digest
    equals compact `json.Marshal` of the receipt, which is what the control plane recomputes.
  - `...WithSubstitutedDisposal`: all four collection records consistently name another receipt
    digest → `collection_resume_disposal_substituted`.
  - `...WithoutDisposalReceipt`: the copy is still quarantined but the collection claims a
    disposal → `collection_resume_disposal_missing`.
  - `TestRebootInventoryRefusesRetiredOwnershipWithoutCollection`: `RetireAfterResumeDisposals`
    without a collection stays refused.
- **Control plane, PostgreSQL 16.15** (`reboot_collection_disposals_integration_test.go`). The
  fixture runs the real admission, grant and completion path of a version 2 collection after a
  completed disposal. Tampering runs in a rolled-back transaction with
  `session_replication_role=replica`.
  - `TestRebootCollectedDisposalsBindTypedReceipts`: accepted with the inventory's node kinds and
    digests. Refused: graph missing the collection or disposal record, substituted collection or
    disposal content, foreign node owner, wrong node kind; database substituted receipt, missing
    receipt, and a transition predecessor disposal of the same attempt.
  - `TestRebootCollectedDisposalsVersionOneUnchanged`: a version 1 collection needs no graph record.
  - `TestRebootCollectionDisposedCopiesBindTypedReceipts`: accepted; refused for a result that is
    not its command's receipt, a command whose retirement is not the retirement row's receipt,
    and a retirement not pinned to the checkpoint's suspend manifest.

**Mutation checks.** Each check was disabled in turn in the container copy (`if false`), and the
named tests were run. All 26 were killed: 11 binder checks, 3 reboot-inventory checks (binding
call, `retired` gate, collected-ownership binding), the store snapshot check, 4 graph checks
(kind, owner, content; a missing node is the zero node), the database binder call, the transition
predecessor refusal, the version 1 skip, and the 3 disposed-copy checks. Two notes:

- Without the `retired` gate, the uncollected `retired` ownership is still refused later
  (`resume exit missing exact successor`). The test pins the gate's own reason.
- Without the control-plane binder call, the substituted-receipt case is still refused by the
  graph content digest. The missing-receipt case is the one that fails.

No existing validator was refactored, so no differential equivalence test was needed. The only
pre-existing check that changed is `ValidateCollectionSnapshot`, which gained one comparison that
is vacuous for version 1 (no references).

## Validation

Go 1.27.3 linux/arm64 in a bounded container (`--memory 2400m`, `/root` tmpfs 1.2 GiB with
`TMPDIR` under it, `CAP_DAC_READ_SEARCH`, `GOFLAGS=-p=1`, `GOMAXPROCS=2`, build cache in a named
volume). PostgreSQL 16.15 on tmpfs (`--memory 1200m`), in a separate phase. All containers, the
network and the volume were removed afterwards.

| Check | Result |
|---|---|
| gofmt; `go build ./...`; `go vet` for checkpoint, hostruntime and machines (also `-tags integration`, and `GOOS=darwin`) | Clean |
| `./internal/checkpoint` (all) | Pass |
| hostruntime `TestCollectionResumeDisposal\|TestCheckpointCollect\|TestCheckpointCollection\|TestRebootInventory\|TestRebootCollection\|TestResumeDisposal\|TestClaimedResumeRetirement` as root | Pass; new and touched tests also with `-race` |
| Full `./internal/hostruntime` as root, branch vs base `5ba0a638` | Identical 24-failure set on both (environmental arm64 host-generation and cold-recovery tests, plus the pre-existing `m3teardown` lock-guard finding). No new failure |
| `./internal/machines` unit | Pass |
| PostgreSQL `./internal/machines -run 'Reboot\|Retirement\|Collection\|Collect\|CheckpointResume\|Disposal'` | Pass; new tests and `TestRebootCollection*` also with `-race` |
| 26 mutations | All killed |

## Remaining gaps

- The transition group (including transition predecessor disposals as a reference source) and
  the ordinary cleanup group stay refused by the reboot inventory, so the control plane refuses
  them too. Binding a version 2 collection to a transition predecessor receipt needs that group
  first.
- Typed collection still does not cross-check the command's `resume_copies` against the graph's
  quarantined attempts (gap 3 of the families report). The plan now refuses an unbound disposal
  instead of silently excluding its copy.

## Review addendum (independent review, 2026-11-18)

- **Call-site coverage closed.** `reboot_collection_disposals_lineage_integration_test.go` builds
  the version 2 lineage under a `rebootCPFixture` owner, with a registered graph that carries a
  route for every incarnation, every checkpoint manifest (the collected one on its
  `.collected.json`), the completed collection and the disposal receipt.
  - `TestRebootRegistrationBindsVersionTwoCollectionDisposals` runs `RegisterRebootRoot`. It
    refuses a graph without the disposal receipt, a graph without the collection record, and a
    control plane whose typed receipt is gone. It accepts the exact lineage.
  - `TestRebootCollectionAdmissionBindsDisposedCopies` runs `AdmitRebootCollection` after a
    completed reboot retirement. A retirement row whose receipt differs from the disposal
    command's retirement passes registration and is refused by the plan. The exact lineage is
    admitted.
  - Disabling the call in `validateRebootOwnership` or in `rebootCollectionHolds` fails the
    matching test (both mutations killed).
  - In this lineage the disposed copy is the checkpoint's initial reservation
    (`additional_disk_mib = 0`). The test therefore pins the plan's refusal, not a changed copy
    exclusion.
- **Hardening.** A pending transition predecessor disposal (no result yet) of a retired attempt
  is now refused at registration, as a completed one already was. It still holds authority over
  the same copy. The `db_transition_predecessor_pending` case kills the reverted query.
- **Merged with #424** (ordinary-resume families). There were no textual conflicts. A collected
  checkpoint never reaches the ordinary ownership or terminal branches. An ordinary terminal on a
  collected checkpoint would point its edge at a missing `manifest.json`, so it is refused.
