# Checkpoint store: fsync-error injection and simulated power loss (M5-05)

Date: 2026-11-18 · Base: `codex/network-retention-integration` at `8e1c13cc` · Scope: source level, `internal/checkpoint` only, no lab access.

Follows PR #331, which covered the process-death matrix (24 SIGKILL cases). This PR adds I/O error injection and a crash-consistency (power-loss) harness at the same durable boundaries: publication, the five ordinary ownership steps, collection intent/unlinks/receipt. It also covers the checkpoint-store side of ownership transfer (transition claim, running, exit, retire).

## Defect found and fixed

**A replay reported success for state that was only in the page cache, and a replayed collection deleted payload before its intent was durable.**

Every write path does this in order: fsync the data, then rename or link it into place, then fsync the store-root directory. The replay paths that find an already-committed record returned success without any barrier. They are reached by a retry after a failed directory fsync, or by a restart after a writer died between the rename/link and the directory fsync. The affected paths were:

- `Publish` when the published directory already verifies;
- `RecordSourceExit`, `ClaimResume` (lookup), `RecordResumeRunning`, `RecordResumeExit` and `Retire` when the record already holds the requested transition;
- `Collect` when the receipt already exists;
- `Collect` when a collection intent already exists. It then unlinked every payload file and fsynced the checkpoint directory while the intent itself was still not durable. **A power loss could leave `memory.bin` (and the rest of the payload) deleted with no collection intent on disk.** That is premature memory-file collection, which M5-05 forbids.

Under Linux fsync semantics, a dirty dentry whose fsync failed may already have been dropped. A success reported from that replay could therefore be reverted by a power loss after the caller acted on it.

Fix (`store.go`, `ownership.go`, `collection.go`, +25 lines): each of those replay paths now issues a store-root directory fsync before it reports success. The pre-existing collection intent is made durable before any payload unlink. The record's file data is always fsynced before its rename or link, so the directory is the only barrier a replay can be missing. A failed barrier is returned; the call never loops on fsync. The transition ownership paths (`ClaimTransitionResume`, `updateTransition`) already had this barrier, and their matrix rows passed both before and after the fix. They serve as a control.

Revert sensitivity, observed with only the 25 fix lines removed:

| Test | Without fix | With fix |
| --- | --- | --- |
| `TestReplayReportsSuccessOnlyAfterADirectoryBarrier` | 6/6 subtests FAIL (`replay reported success without a directory barrier: []`) | PASS |
| `TestCollectReplayMakesIntentAndReceiptDurableFirst` | 2/2 FAIL (intent replay order was `unlink collect-payload:root.ext4, dirfsync collect-payload:root.ext4, …` before any root barrier) | PASS |
| `TestCheckpointPowerLossAtEveryDurableBoundary` | 7 ordinary steps FAIL, 15 violations / 479 states (e.g. `death@3 … collection-intent.json; replay then power loss: … 3 of 5 payload files collected without a durable collection intent`) | 0 / 461 |
| `TestCheckpointIOErrorInjectionAtEveryDurableBoundary` | 7 ordinary steps FAIL, 25 violations / 4 769 states (e.g. `EIO#2065 dirfsync publish-root before: retried … Publish reported success but the publication is not durable`) | 0 / 4 735 |
| transition rows (both matrices) | PASS | PASS |

## Seam (production change, behaviour unchanged when unset)

`internal/checkpoint/durable.go` adds `durableHook func(durableOp) error`, the same pattern as #331's `faultBoundary`. Wrappers `syncFile`, `syncDir`, `namespaceOp` and `durableWriter` replace the direct calls at every in-scope boundary: write, file fsync, directory fsync, rename, link, unlink, mkdir and rmdir. These cover Publish, the orphan-temp sweep, `writeOwnership`, `writeCollectionJSON`, the Collect unlink/rmdir path and `writeTransitionOwner`/transition replays. When the hook is nil, each wrapper returns the original call directly (`durableWriter` returns the `*os.File` itself). Proof:

- `TestDurableSeamIsOnlyInstalledByTests` parses every non-test file and fails on any assignment to `durableHook` or `faultBoundary`.
- `TestDurableSeamDefaultPathIsPassThrough` checks identity of the writer and identical errors for sync, dirsync and namespace operations.
- `TestDurableSeamObservingHookPreservesBehaviour` runs publish → retire with and without an observing hook. It shows identical files, modes and record bytes, and the exact boundary order.

## Harness

**Model** (`durable_model_linux_test.go`). Before each non-write operation the recorder snapshots the volatile tree, which is what survives process death. Its durable model changes only at successful barriers:

- a file fsync makes that inode's bytes durable;
- a directory fsync makes that directory's listing durable;
- a failed or injected-failure fsync makes nothing durable. Linux may already have dropped the dirty page.

For each point, the model enumerates the power-loss states POSIX allows:

- each directory's durable listing, plus any subset of its unsynced name changes;
- a rename is grouped as one atomic change. The grouping is by inode: any removal and addition of the same inode in one directory form one group. That is exact for a rename and would be optimistic for a link followed by an unlink of an already-durable name; no store writer does that (a temporary is never made durable before it is linked), so no reachable state is lost;
- subsets are exhaustive up to 6 groups;
- unsynced file data is lost, torn in half, or complete (one choice for all unsynced files of a state; each writer fsyncs a file before it creates the next, so at most one unsynced file is live on a success path).

Each state is materialised as a real tree (the 128 MiB memory artifact is written sparse) and reopened with the real `Store`. Inodes are pinned (`O_PATH`) during a trace so numbers are never reused. Provenance and collection intents store inode numbers, so the recorder keeps them with logical identities and rewrites them for the materialised inodes. This is a harness artefact, since real power loss keeps inode numbers.

**Invariants** (`durable_fault_linux_test.go`), checked in every state alongside an adjacent sibling generation (#331's fixture):

- The sibling verifies byte-for-byte unchanged, and pins never verify across generations.
- **Publish:** the generation verifies exactly, or replay republishes exactly, or fails closed with `ErrRecoveryRequired`. An unpublished stage never gains ownership or collection.
- **Ownership:** the record is exactly the prior or the next revision (no torn or mixed bytes). The payload verifies and `memory.bin` is present. Collection is refused until retired. Replay converges to the exact next bytes.
- **Claims:** `fresh` is true exactly when the claim was not durable. A second claim is lookup-only, and a second successor is refused.
- **Running:** a second runtime identity is refused, both ordinary and transition.
- **Collect:** a payload file may be missing only when the collection intent is present. Ownership is never changed. Collection converges to one receipt, and replay returns the same `CollectedAt`.
- **A step that reported success must be durable in every power-loss state after it.** This is the check that catches "success after failed fsync".

**Matrices:**

- **Power loss** (`TestCheckpointPowerLossAtEveryDurableBoundary`):
  - power loss at every operation of each step, 11 steps;
  - process death at every operation, then a restarted replay of the step on the volatile tree under the same durable model, then power loss at every operation of that replay or after it returned.
  - Total: 461 distinct states, 0 violations.
- **I/O errors** (`TestCheckpointIOErrorInjectionAtEveryDurableBoundary`), 179 injections:
  - EIO and ENOSPC before every write (first and second chunk per file, so the memory artifact is also torn mid-write), file fsync, directory fsync, rename, link, unlink, mkdir and rmdir;
  - EIO *after* each namespace operation took effect (ambiguous commit).
  - For each injection: the step must report an error; a same-handle retry must converge or fail closed; power-loss states at every point of the failed attempt and the retry must satisfy the invariants.
  - Total: 4 735 distinct states, 0 violations. 10 publish retries fail closed with `ErrRecoveryRequired`: a failure after the provenance record is durable fences the ID by design.

Runtime: about 26 s and about 141 s on the shared Colima VM (`golang:1.27.3`, 2.6 GB container cap, sparse tmpfs, 3 check workers).

## Ownership-transfer process death (task 3)

Reachable in this harness: the checkpoint-store side of ownership transfer. `ClaimTransitionResume`, `RecordTransitionRunning`, `RecordTransitionExit` and `RetireTransition` run through the same seam. Their process death at every operation (followed by replay and power loss), their power loss and their I/O-error rows all pass. A committed transition claim replays as lookup only, and a substituted command is refused.

Not reachable, and still pending:

- `internal/hostruntime` journals that drive the transfer (transition launch/terminal/cleanup managers, ordinary resume recovery/cleanup). They have their own durable writers outside `internal/checkpoint` and are not routed through this seam.
- ~~Checkpoint writers not routed through the seam~~: audited and fixed in review, see below.
- Helper/VMM boundaries under disk and network load, and real power cuts (lab gate).

## Residual assumptions and observations

- **Filesystem assumption.** The replay barrier issues a *new* directory fsync after an earlier one failed. That is sound where a metadata write-back failure is sticky: ext4/jbd2 and XFS abort or shut down, and btrfs aborts the transaction, so later fsyncs keep failing. A filesystem that silently discards a dirty directory entry after reporting an error and then lets a later directory fsync succeed is outside the model. Data barriers are never retried: a failed data fsync always aborts before the rename or link.
- **No per-handle latch.** Hostruntime callers open a new `Store` per operation, so poisoning a handle after a failed barrier would not stop a later handle from re-observing the state. The replay barrier is the defence that applies to that later handle.
- **Read-only APIs.** `Verify` and `Ownership` report the volatile view. Only a successful mutating call (or replay) is a durability statement.
- **Rename reported failed after it took effect.** An ambiguous publish-rename error leaves `published == false`. The deferred stage cleanup then unlinks the payload through the stage directory fd, which now names the published directory. The durable provenance record already fences the ID, so the retry fails closed (`ErrRecoveryRequired`) and nothing ever reported success. The matrix accepts this. Keeping the stage instead would block every later publication in the store (a stage name anywhere is refused), so the behaviour is left unchanged.

## Commands

```
git ls-files -z | COPYFILE_DISABLE=1 tar --no-xattrs --null -T - -cf - | docker run -i --rm --memory 2600m \
  --tmpfs /ckpt:rw,exec,size=2200m,mode=0700 -e AGENTS_CHECKPOINT_TEST_PARENT=/ckpt golang:1.27.3 \
  bash -c 'mkdir /src && cd /src && tar -xf - && go vet ./internal/checkpoint && go test -count=1 -v -run "TestCheckpointPowerLoss|TestCheckpointIOErrorInjection|TestDurableSeam|TestReplayReports|TestCollectReplay" ./internal/checkpoint'
```

## Results

- `gofmt -l internal/checkpoint`: clean; `go vet ./internal/checkpoint`: clean.
- New tests (both matrices, seam and replay tests): PASS (169.3 s).
- `go test ./internal/checkpoint/...`: PASS (230.0 s), including #331's `TestCheckpointProcessDeathAtEveryDurableBoundary`.
- `-race -p 1`:
  - new tests plus #331's process-death and orphan-sweep tests: PASS (341.5 s);
  - full package with only `TestOrdinaryReceiptStageRefusesSurvivingPayload` skipped: PASS (407.7 s).
- **Pre-existing OOM.** The full package under `-race` without the skip is OOM-killed by the 2.6 GB container cap at `TestOrdinaryReceiptStageRefusesSurvivingPayload/malformed/without-intent` after about 7 s. Base `8e1c13cc` is killed at the same test in the same way (verified with `git archive 8e1c13cc`). This is the pre-existing `-race` OOM the tracker notes for PR #331; this PR does not touch that test or its code.
- Not run: lab/hardware power cuts and the `internal/hostruntime` suites (no hostruntime code changed).

## Independent review (2026-11-18)

The fix, the model and the seam were reviewed against the code. The store-root directory is the right barrier for every replay: every record (provenance, ownership, intents, receipts) and the published generation directory are entries of the store root, and each record's data and each published directory's listing are fsynced before its rename or link. A failed barrier is always returned. The seam is exactly the original call when unset; hostruntime does open a new `Store` per operation, so a per-handle latch would add nothing. The ambiguous publish-rename path never reports success: the retry fails closed with `ErrRecoveryRequired` (the matrix asserts it).

The audit of the writers left outside the seam found the same defect in four more places, fixed here with revert-sensitive tests:

- `CollectOrdinaryTerminal` and `CollectTransition` acted on a replayed collection intent (payload unlinked, checkpoint directory fsynced) before the intent was durable. Their receipt replays already had the barrier.
- `RetireAfterResumeDisposals` reported an already-retired record without a barrier.
- `RetireDamaged` reported an already-retired record, or a retirement answered from collection metadata, without a barrier.

Each now fsyncs the store root first. Their payload unlinks, rmdirs and directory fsyncs, and the ordinary terminal publication's writes, fsync, rename and root fsync, now go through the seam. `TestUnroutedCollectReplayMakesIntentDurableFirst` (ordinary-terminal and transition intent rows) and `TestUnroutedRetireReplayReportsSuccessOnlyAfterADirectoryBarrier` (3 rows) fail with only the barrier lines removed, and pass with them. The receipt rows pass both ways and serve as controls.

Both matrices now also run `transition-collect` (after `transition-retire`) and `terminal-collect` (after an ordinary claim). The model rewrites inode references inside transition and ordinary-terminal intents. In every crash state, payload may be missing only with that collector's durable intent, a reported success has a durable receipt, ownership never changes, collection converges to one receipt time, and a terminal collection never yields fresh launch authority or a second successor. The transition ownership rows now also check that `CollectTransition` is refused until the retirement is durable.

`PrepareUnlaunchedRetirement` has no replay-success path (a changed record is `ErrConflict`) and writes through `writeOwnership`. `RecordUnlaunchedResumeRetirement` rewrites the record on replay, which includes the barrier. `LookupTransitionOwnership` is read-only, like `Ownership`; its result is not a durability statement despite its comment, and every action taken on it goes through a mutating call that barriers.

Review verification (`golang:1.27.3`, streamed source):

- `gofmt -l` and `go vet ./internal/checkpoint` are clean.
- New suites: PASS (231 s).
  - Power loss: 708 distinct states, 0 violations; `transition-collect` 152, `terminal-collect` 95.
  - I/O errors: 285 injections, 6 487 states, 0 violations; `transition-collect` 54/953, `terminal-collect` 52/799.
- With only the four review barrier lines removed, `TestUnrouted*` fails on 2 intent rows and 3 retire rows. The power-loss matrix fails `transition-collect` (8 violations) and `terminal-collect` (10 violations).
- `go test ./internal/checkpoint/...`: PASS (308 s).
- `-race -p 1` on the full package with only `TestOrdinaryReceiptStageRefusesSurvivingPayload` skipped: PASS (538 s).
