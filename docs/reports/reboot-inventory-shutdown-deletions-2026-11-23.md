# Reboot inventory: persistent-shutdown and persistent-deletions — 2026-11-23

Scope: the gap found in the #595 review
([fleet-route-retention.md §7](../fleet-route-retention.md), merged `c28cb609`).
`inventorySupportedFamily` listed neither `persistent-shutdown` nor
`persistent-deletions`, so the reboot inventory refused any root holding either as
`unsupported_family` and the root could not be registered.

Branch `t3/reboot-persistent-shutdown-deletions`, from
`codex/network-retention-integration` at `c28cb609`. Host source and tests only. No
migration, control-plane, protocol or helper change.

**Release:** this is for the release after the M5 REV_S3 candidate. Merge only
after REV_S3 is frozen.

## Outcome

| Family | Before | After | Why |
|---|---|---|---|
| `persistent-shutdown` | refused, `unsupported_family` | **accepted** as the exact closure of a completed authorized stop; every other state refused with a typed reason | omission (below) |
| `persistent-deletions` | refused, `unsupported_family` | still refused, now with the typed reason `deleted_owner_history` | needs a control-plane owner class and a collection variant first (below) |

## Omission or intent?

- Both writers predate the reader. Deletion landed on 11 November (`1b46c1ef`, #34).
  Authorized stop with shutdown provenance landed on 13 November (`667d0877`). The
  first reader is from 15 November (`d004b33a`).
- The reader's own coverage table ([reboot-inventory-reader.md](../reboot-inventory-reader.md))
  lists **deletions** under "explicit refusal pending semantic adapters". That refusal
  was intended.
- The same table never names `persistent-shutdown`. Its `persistent` row says the reader
  accepts "completed stop and stop-intent records". But every stop since 13 November
  goes through `StopAuthorized` (the helper's stop handler,
  `internal/localhelper/runtime_stop.go:59`), which writes `persistent-shutdown` records
  first. So the reader claimed to accept completed stops while refusing every real
  one. That is an **omission**. No document, test or review records it as a decision.
- No guard caught it. The source-scan guard (`TestRebootInventoryHistoryFamiliesClassified`)
  only covers `checkpoint-resume-*`, `checkpoint-transition-*` and `ordinary-resume-*`
  names.

**Not Q1–Q11 territory.** The open questions of the
[multi-generation reboot contract](../design/multi-generation-reboot-contract.md) §9
cover transitions, generation sets, undelivered attempts and their releases. Neither
family here crosses a node generation. Step 6's "host `deletions` family closure" is
`checkpoint-transition-deletions`, a different family. It stays refused with
`transition_history_cross_generation`.

## persistent-shutdown: accepted shapes

The writer: `StopAuthorized` (`persistent_shutdown.go`) calls
`recordShutdown(phase, evidence)` before and while it shuts the guest down
(`persistentSession.Shutdown`, `persistent_shutdown_linux.go`). Only after that does
`stopLocked` write `persistent/<start>.stop-intent.json` and then
`persistent/<start>.stopped.json`. The stopped record carries the final evidence
`S` (`PersistentStatus.Shutdown`).

Each record is exclusive and fsynced before the next step. Any failed record write
returns before `stopLocked`. So a durable `stopped.json` carrying `S` means every
record the run wrote is durable, and it is the only terminal state.

**Directory.** `fleet/<owner>/persistent-shutdown` must be owned by UID 0 with mode
`0700`. This is what `recordShutdown` creates and requires. It may be empty: the
writer creates the directory before it writes the intent, and the guest is untouched
until the intent is durable.

**Files.** Each file is `<start>.<phase>.json`, where `<start>` matches the operation
pattern and `<phase>` is `intent`, `request` or `fallback`. Files are UID 0, mode
`0600`, single-link and at most 64 KiB. Each decodes strictly as
`shutdownRecord{version: 1, phase: <phase>, evidence}`. Each becomes an `intent` graph
node owned by the owner, with a `command_parent` edge to `fleet/<start>.json`.

**Binding.** `<start>` must have `persistent/<start>.stopped.json` in the same owner
directory. That record already passes the `persistent` adapter: the route is the
owner's, and the command, profile, runtime shape, network mode and `ValidObservation`
all match. `ValidObservation` includes `S.validFor(stopped)`. `S` must be non-nil. The
record set must then be exactly:

| Phase | When required | Evidence must equal |
|---|---|---|
| `intent` | always | `{version, stop_operation_id, start_operation_id, start_command_sha256, guest_boot_id}` of `S`, every other field zero |
| `request` | exactly when `S.request_sha256` is set | the intent plus `S.agent_epoch` and `S.request_sha256` |
| `fallback` | required for `forced_termination`; forbidden for `guest_shutdown_observed`; optional for `unconfirmed_exit` | `S` with `outcome = unconfirmed_exit`, `process_exited = false`, `exit_code` absent, `forced = false` |

Each rule follows the writer. The guest flags, epoch and request hash in the
fallback record are those already in `S`, because nothing changes them after the
fallback write. The filesystem proofs are absent from the fallback record, because
`validFor` allows them only for `guest_shutdown_observed`, which never takes the
fallback branch.

The adapter adds no claim. It does not infer guest acknowledgement, process death or
filesystem cleanliness beyond what `S` already records. The drain verifier
`VerifyCompletedShutdownHistory` is unchanged and stricter: it accepts only
intent/request pairs with `guest_shutdown_observed`, because it decides whether a
node can be drained.

### Refused states (typed)

| State | How it arises | Reason |
|---|---|---|
| records for a start with no `persistent/<start>.stopped.json` | `StopAuthorized` interrupted or failed after the intent: crash, journal error, backend error | `unfinished_shutdown` |
| records, and `stopped.json` without `S` | the stop was finished by another path (`Stop`, manager close) after a failed authorized attempt | `unfinished_shutdown` |
| records of a checkpoint-resumed or transition runtime | `stopCheckpointAuthorizedLocked` and the transition terminal stop end in `persistent-checkpoints/<id>.checkpoint-stopped.json`, which the inventory does not accept | `unfinished_shutdown`, or the earlier checkpoint or transition refusal |
| records from a first attempt that `S` does not cover | a first `StopAuthorized` journals the request (or fallback), the guest exits, host cleanup fails, so no stop is written; a retry on the same session sees the exit and completes with early-exit `S` (no request hash). The stop is terminal, but its records are not derivable from `S`. Fail-closed by design: accepting them would admit provenance `S` does not bind | `shutdown_record` |
| `stopped.json` with `S` and no records, or a required phase missing | records removed or lost | `missing_shutdown_provenance` |
| a phase present that `S` forbids (a fallback after `guest_shutdown_observed`, a request without a request hash) | substitution | `shutdown_record` |
| evidence, `phase` or `version` differs from the derived value | substitution | `shutdown_record` |
| unknown name, including the legacy-listed `.complete.json`, a nested file, or a record over 64 KiB | no writer produces it | `shutdown_record` |
| directory not root-owned `0700` | substitution | `shutdown_record` |
| record not root-owned `0600`, unknown JSON field, torn or empty file | substitution, or a crash during `writeExclusive` | generic `missing or substituted intent` / `invalid intent` |

### Control plane, retirement and collection

- **Registration.** A stopped machine keeps its reservation until it is deleted. The
  existing held-reservation query in `validateRebootOwnership` finds it, so no
  control-plane change is needed. The records are graph nodes of kind `intent`, a kind
  the control plane already accepts. A machine with an unfinished CP stop
  (`machine_stops.completed_at IS NULL`) is still refused by the CP busy query.
- **Retirement** binds the CP reservation and fence, not record kinds. It is
  unaffected.
- **Collection.** `collectionOwnerSubgraph` selects every node under
  `fleet/<owner>/` and the owner's routes. The new nodes and their route edges are
  inside that selection, so they are collected with the owner's storage. They add no
  cross-selection edge.
- **Bounds.** Each authorized stop adds 1–3 nodes and the same number of edges, which
  matches the #595 §7 estimate. Inventorying the family does not change the 16,384
  entry bound. These files were already counted by the walk before it refused.
- **Retired never-launched resumes.** `requireResumeNeverLaunched` still refuses any
  `persistent-shutdown` record of a retired attempt.

## persistent-deletions: why it stays refused

Only `PersistentManager.Delete` writes `persistent-deletions/<start>.{intent,receipt}.json`
(`persistent_delete.go`). It removes the whole chain's `persistent-disks` trees. The CP
completes the delete in `CompleteDelete` (`internal/machines/deletion.go`). That sets
`machine_reservations.released_at` and `compute_released_at`, and marks the machine
`deleted`. Before that, `machine_deletions.completed_at IS NULL` makes the CP refuse
the machine as busy. So every owner holding this family is one of two things:

1. a pending delete, which the CP already refuses; or
2. a deleted machine with **no held reservation**.

In case 2, `validateRebootOwnership` sends the owner to `rebootCleanedOwner`, which
requires an accepted ordinary source cleanup. A deleted machine has none, so it is
refused. Accepting the host family alone would therefore register nothing. It would
also leave a host shape that no CP rule binds.

What a deleted-owner class needs, and why it is not in this change:

- **CP class** (like 0067's cleaned owner, `reboot_cleaned_owner.go`). Machine
  `desired = observed = deleted`. `machine_deletions` completed on this node, with
  `create_operation_id` equal to the owner. Every incarnation on the old generation.
  Never reboot-fenced or collected. No held checkpoint.
  - Bind `receipt_sha256` to the raw digest of the host `…receipt.json`. The helper
    writes `json.Marshal(receipt)` with `writeExclusive`, and `CompleteDelete` hashes
    `json.Marshal(r)`, so the bytes are the same. This is the analogue of
    `RebootCleanedOwnerBinding.RecordSHA256`.
- **Open decision.** `CompleteDelete` leaves `disk_released_at` NULL (see
  [CKP-38](../security/findings-register.md#ckp-38)). The cleaned-owner rule and the
  collection reservation query both key on it. A reviewed rule is needed for what
  storage release means for an already-deleted machine.
- **Host closure.**
  - The intent equals the receipt (`retainedCount`'s rule).
  - The owner's deletion chain (`lineage.members`) is complete and every member is
    stopped.
  - Every member's `persistent-disks/<id>` is absent. Its prepared/launched records,
    routes and `persistent` history stay.
  - An intent without its receipt is an interrupted delete, and must refuse.
- **Collection.** A storage-only v2 variant with empty reservations, like
  `cleanedEmpty`. Its receipt must bind the deletion.

That is a new authority path across the CP, host and collection, with its own
migration-level review. It is out of scope for an inventory fix. Until then, the
typed refusal makes the reason visible. Operators can see which roots are blocked
only by deleted owners.

## Guard

`TestRebootInventoryPersistentFamiliesClassified` now classifies every
`"persistent-*"` literal in the runtime sources as exactly one of:

- **inventoried:** `checkpoints`, `disks`, `lineage`, `ownership`, `shutdown`;
- **refused by name with a recorded reason:**
  - `deletions` → `deleted_owner_history`;
  - `recovery` → `unsupported_family` (dead-owner recovery journal, no adapter);
  - `restarts` → `unsupported_family` (probed for absence only; no writer);
- **not an owner family:**
  - `network`, the root-level pool, validated by the network adapter;
  - `ready` and `block`, which are guest request IDs.

An unclassified new literal fails the test.
`TestRebootInventoryRefusesPersistentFamiliesByName` pins each refused family's typed
reason, both for an empty directory and for one with a record.

## Tests

All in `internal/hostruntime/reboot_inventory_shutdown_linux_test.go`. They need Linux
root.

- **`TestRebootInventoryAuthorizedStopClosures`** covers 7 writer branches: graceful;
  graceful with offline filesystem proofs; early exit; request then unconfirmed;
  fallback forced; request, fallback, unconfirmed; request (acknowledged), fallback,
  forced.
  - The records, stop intent and stopped record are written by the production
    `StopAuthorized`, `recordShutdown` and `stopLocked`. The backend follows
    `persistentSession.Shutdown`'s branches and journals through the production
    callback.
  - Each case checks the writer's exact record set, the node kind, owner, UID and
    mode, the route edge, and an unchanged read-only replay.
- **`TestRebootInventoryRefusesNonTerminalOrDifferingShutdownRecords`** has 24 refused
  shapes, each applied to an accepted closure that is first proven accepted. Each
  checks the typed reason and the path where one is defined.
- **`TestRebootInventoryAuthorizedStopCrashRows`** covers the crash and power-loss
  rows for the new reader path. It covers 4 branches (graceful, early exit,
  request+fallback forced, fallback forced).
  - It kills the production writer before each durable operation it performs (via
    the `durableHook` seam), then inventories the root.
  - Expected result: accepted while no record exists (a running owner, possibly with
    an empty directory), and once the stopped record's bytes are written. Refused as
    `unfinished_shutdown` from the intent's creation through the stop intent's
    creation. Refused (with `ErrRecoveryRequired`) until the stopped record is
    complete.
  - 14–24 kill points per branch (before each of its 13–23 durable operations, and none). Every kill is observed by the writer.
- `TestRebootInventoryPersistentFamiliesClassified` and
  `TestRebootInventoryRefusesPersistentFamiliesByName` (above).

Existing suites rerun:

- `RebootInventory*`, including the history-family guards, transition corpus,
  ordinary resume and cleanup, collections, qualification and network;
- `*Shutdown*`, `PersistentDelete*`, `RebootCollection*`, `RebootRetirement*`, and the
  durable-seam guards;
- `go build ./...`;
- `go vet` for hostruntime, serviceinstall and machines on Linux, and for hostruntime
  on Darwin;
- `gofmt`.

**Environment.** The lab gate was closed (M5 lab window), so all runs used one light
Mac Colima container: 4 CPUs, 4 GiB, `golang:1.27.3`, tmpfs `/root`, as root, not
privileged. Thirteen tests fail there, all at the retire step with "no such file or
directory", because `RetireRegisteredRoot` needs host cgroup paths:
`TestRebootRetirementExecutorDurableReceiptAndFence`,
`TestRebootRetirementCrashReplayAtJournalBoundaries` and 11 `TestRebootCollection*`
tests. The same 13 fail identically on the base `c28cb609` in the same container. They
need a host with the cgroup layout, and none touches this change. Every other selected
test passed.

### Mutations

23 mutants, each run against the focused tests: **22 killed, 1 equivalent**.

| # | Mutant | Result |
|---|---|---|
| M01 | family not in `inventorySupportedFamily` | killed (closures) |
| M02 | walk-time `deleted_owner_history` refusal dropped | killed (by-name) |
| M03 | adapter not called | killed (closures) |
| M04 | directory UID check dropped | killed (refusals) |
| M05 | directory mode check dropped | killed (refusals) |
| M06 | `complete` accepted as a phase name | **equivalent**: the phase is still not in the derived set, so it is refused as `shutdown_record` at the same path |
| M07 | 64 KiB record bound relaxed | killed (refusals) |
| M08 | stop-with-`S`-without-records check dropped | killed (refusals) |
| M09 | records accepted beside a stop without `S` | killed (refusals) |
| M10 | request never required | killed (closures) |
| M11 | fallback optional for `forced_termination` | killed (refusals) |
| M12 | fallback allowed after `guest_shutdown_observed` | killed (refusals)* |
| M13 | missing-phase loop dropped | killed (refusals) |
| M14 | record version check dropped | killed (refusals) |
| M15 | record phase check dropped | killed (refusals) |
| M16 | evidence equality dropped | killed (refusals) |
| M17 | intent derivation keeps the agent epoch | killed (closures) |
| M18 | fallback derivation keeps `process_exited` | killed (closures) |
| M19 | fallback derivation keeps `forced` | killed (closures) |
| M20 | fallback derivation keeps the exit code | killed (closures) |
| M21 | route edge dropped | killed (closures) |
| M22 | node kind `result` instead of `intent` | killed (closures) |
| M23 | request derivation drops the request hash | killed (closures) |

\* M12 survived the first run. The fallback injected after a graceful stop differed
from the derived fallback, so it was refused for the wrong reason. The test now writes
the exact derived fallback, so only the outcome rule can refuse it.

### Independent review additions

- **Host tests.** `TestRebootInventoryAuthorizedStopOfRestartedStart` stops a
  restarted start whose id differs from its owner's and requires each record's
  edge to go to that start's own route. `TestRebootInventoryRefusesAuthorizedStopRetriedAfterCleanupFailure`
  pins the retry row above with the production writer. New refusal rows: records
  beside a stop without `S` when the intent is the only record; all records removed
  after early exit and after forced termination; a record name that is not an
  operation id; a directory mode of `0500`; a nested empty directory (refused by the
  generic empty-descendant rule).
- **Control plane.** `TestRebootStoppedOwnerAuthorizedStopClaimedAndCollected`
  (`internal/machines`, integration) stops a machine through the real CP stop path
  with final evidence `S`. It then requires the following:
  - an open stop refuses registration;
  - the completed stop keeps the reservation, with compute released;
  - the owner registers as held, not cleaned, with `compute_released`;
  - retirement leaves `reboot_compute_release_receipt` NULL;
  - collection removes the shutdown records and releases the storage exactly once.

  Four CP mutants were killed: retirement always releasing compute, collection
  requiring a retirement receipt, the held query excluding compute-released rows,
  and the open-stop clause being dropped.
- **Mutations.** 14 more host mutants, all killed. The new tests above killed the 5
  that first survived (id pattern, start-route edge, weak directory mode,
  provenance required only for graceful stops, an intent-only record beside a stop
  without `S`).

## Not done here

- `persistent-deletions` acceptance: needs the deleted-owner class above
  ([CKP-99](../security/findings-register.md#ckp-99)).
- `.checkpoint-stopped.json` and checkpoint-resumed authorized stops, which are
  refused by the existing checkpoint phase rule.
- The root history budget at admission (#595 §7–§8). Inventorying this family makes
  the 16,384-entry bound the binding ceiling for stopped owners, as §7 predicted.
- Installed-node evidence. Like the other inventory adapters, this is temporary
  filesystem evidence only.
