# M5 W6 M.3 diagnosis: r4's plan refused at the transition-cleaned drain, 2026-12-05

This diagnosis ran off-lab. No lab02 or lab01 action was taken, no lab02 file was read and nothing was
delivered. Nothing under any evidence `private/` path was opened, listed or hashed. The W6 evidence
used is `plan/output.txt`, `plan/payload.sh`, `plan.send.txt` and `runtime-a/output.txt` in
`~/.local/share/agents-cloud-tools/m5-lab02-w6-20261204/`, read with hex digests stripped.

The code was read at r4's source `56c0699c` and at `REV_S5` `209328d6`. The refusing code is unchanged on
the integration tip `947787a8`.

## Summary

- **Cause.** This is a product bug in the transition-cleaned drain verifier, in shared code. It is not
  newer strictness at `56c0699c`, and it is not a group or ownership mismatch.
  - `transitionCleanedStoreTerminal` (`internal/hostruntime/checkpoint_transition_drain.go:163`) calls
    `checkpoint.Reader.ReadPublicationMetadata` on every pin of the cleanup.
  - That covers the **typed pin**, the transition source capture that K.2 collected with
    `CollectTransition`.
  - For a **published** pin, that reader asks `collectionOwnershipMetadata`
    (`internal/checkpoint/integrity.go:272`) whether the pin is collected.
  - That function knows only the ordinary forms: ordinary-terminal, then ordinary
    (`collection.go:192-219`). It decodes `<id>.collected.json` as an ordinary `CollectionReceipt`
    (`readCollectionLocked`, `collection.go:154-160`).
  - A typed pin's `<id>.collected.json` is a v3 `TransitionCollectionReceipt`. Its `ownership` has
    `prior_ownership`, `transition`, … fields, which `Ownership` lacks.
  - `readCollectionJSON` decodes with `DisallowUnknownFields` and returns `checkpoint.ErrRecoveryRequired`
    (`collection.go:94-97`). `transitionCleanedStoreTerminal` returns it unwrapped (`:164-165`).
  - `serviceinstall` wraps it as "checkpoint history is not verified terminal", and r4 wraps that as
    "runtime workspace drain verifier refused". This is exactly the W6 line.
- **Why no test saw it.** Every drain fixture builds its checkpoints without publication provenance, so
  `ReadPublicationMetadata` returns `found=false` before it consults the collection forms. Those
  fixtures are `transitionFullCleanupFixture`, `transitionSuccessorChainFixture` and the two-owner
  fixture.
  - The installed helper publishes every capture through `store.Publish`
    (`persistent_checkpoint_manager.go:224` → `checkpoint/store.go:607` `publishProvenance`). So on lab02
    both pins carry `<id>.provenance.json`.
  - The check came in with G10 (#501, `aa0d00b8`, 20 November), together with the "Not covered by tests
    here" note in runbook M.0.
  - The helper never calls `ReadPublicationMetadata` on the K.2/K.3 path. Its own K.3 and shutdown
    passed, and only a drain verifier refuses.
- **Reproduced off-lab** (§3): the exact lab error, at both revisions, for both writers, with the
  verifier at egid 0 and at egid 61002. The single refusing read is `ReadPublicationMetadata` of the
  typed pin. The ordinary (successor) pin passes. Without provenance, the same stores pass every store
  check.
- **A second consumer.** r4's apply step 03 runs lab02's installed `/opt/agents-cloud/bin/vmctl node
  network-recover`. That is release A5's vmctl, built from `REV_S5`.
  - Its recover path calls `forwardingRuntimeDrained` → `drainedWorkspaceWalk` →
    `VerifyTransitionCleanedCheckpointHistory` (`serviceinstall/forwarding.go:277`, `:502` at
    `209328d6`). It is the same code with the same bug (runbook row 03: "release A's vmctl must contain
    this change").
  - At `56c0699c`, the non-cold `stepForwarding` first runs r4's own drain check
    (`m3teardown/apply.go:773`, `host_linux.go:405-406`). Only after that does it exec the pinned
    installed `VMCTL` (`apply.go:779`, `host_linux.go:413`). W6's plan prints this step-03 line
    (`plan/output.txt`).
  - So **an r4-only fix moves the refusal from M.3 to apply step 03**.
- **Recommended route: (b), widened.** The REV_S5-written store is legitimate and the helper on lab02
  needs nothing, so no REV_S6. The details are in §4:
  - a reviewed checkpoint/hostruntime fix on the integration branch, with a regression test that
    publishes provenance;
  - r4 rebuilt from that merge;
  - step 03 run with a vmctl built from the same merge and staged and pinned beside r4, instead of the
    installed A5 vmctl;
  - a pins PR whose `SUPERSEDED_SHA` gains `5146d79a…`.

  A lab02 observer (route c) is not needed to name the cause. §5 gives an optional confirmation
  observer.

## 1. Every source of "checkpoint store requires exact protected artifacts" on this path

The string is `checkpoint.ErrRecoveryRequired` (`internal/checkpoint/store.go:28`). hostruntime's own
`ErrRecoveryRequired` reads "smoke recovery required" (`journal.go:18`). No hostruntime code returns the
checkpoint sentinel itself (no `checkpoint.ErrRecoveryRequired` reference outside tests). So the refusal
is a `checkpoint`-package error that crossed `VerifyTransitionCleanedCheckpointHistory` unchanged. Every
explicit `return ErrRecoveryRequired` in the verifier's own body is the hostruntime one.

Calls in `VerifyTransitionCleanedCheckpointHistory` (`checkpoint_transition_drain.go:30-122`) that can
return the checkpoint sentinel, and what each checks:

| Step | Call | Checkpoint-package checks that refuse with the sentinel |
| --- | --- | --- |
| 1 | `readCheckpointCleanupFile(completed.json)` | none (hostruntime: 0600, uid = euid, nlink 1, size) |
| 2 | `readCheckpointAccountingProjectionBound` | store reads behind the projection: `OpenReader` (each path component uid 0 or euid, not group/other-writable), manifests, ownership records (`ownership.go:127`: 0600, uid = euid, nlink 1), typed ownership and collection receipts |
| 3 | `transitionCleanupCompletedAt` | as 2 (projection-bound) |
| 4 | `transitionCleanedStoreTerminal` (`:127-176`) | `OpenReader`; typed pin `ReadTransitionCollectionMetadata` (receipt v3 valid, owner record equal, payload directory absent; **no intent and no gid check on this path**); ordinary pin `ReadCollectionMetadata` (ordinary receipt, owner record, directory absent); **`ReadPublicationMetadata`** (`readProvenance`: `<id>.provenance.json` canonical, directory 0700 with uid = euid, the five files 0600 nlink 1 matching the directory's uid/gid; then `collectionOwnershipMetadata`, ordinary forms only); `checkpointDrainMetadataInventory` (exact file set: `.ownership.json`, `.collection-intent.json`, `.collected.json`, `.provenance.json` if published) |
| 5 | `transitionCleanedFamiliesTerminal` | quarantine inventories, `checkpointVerifyCollectionCompletions`, `transitionCollectedDisk`, `transitionCollectionsComplete`, `transitionCleanupPlansExpected` |

**Group checks** (the 61002 question). Several validators compare a recorded GID with the reader's
`os.Getegid()`:

- the transition collection intent: `collection_transition.go:47`, `:60`;
- the ordinary collection intent: `collection.go:58`, `:67`, `:80`;
- the ordinary-terminal intent: `collection_ordinary_terminal.go:57`;
- ordinary publication files: `collection_ordinary_publication.go:114`.

The helper runs `User=root Group=61002` (`serviceinstall/units.go:63-64`), and r4 runs as root:0. None of
these validators is reached for a completed collection: the readers return on the receipt before they
read the intent. The provenance check compares file GIDs only with the recorded directory GID
(`integrity.go:70`). The repro confirms this: with a writer at egid 61002 and the verifier at egid 0,
every store step passes once the typed-pin publication read is fixed.

## 2. Writer (`209328d6`) against verifier (`56c0699c`)

| File | `209328d6` → `56c0699c` |
| --- | --- |
| `hostruntime/checkpoint_transition_drain.go` | one line: `checkpoint.Open` → `checkpoint.OpenReader` (CKP-16 owner lock split) |
| `checkpoint/integrity.go` `ReadPublicationMetadata`, `readProvenance`, `publicationProvenance.valid` | receiver `*Store` → `*Reader` only |
| `checkpoint/collection.go` `collectionOwnershipMetadata`, `readCollectionLocked`, `readCollectionJSON` | unchanged (only the receivers of other methods and `withOwned` on mutations) |
| `checkpoint/collection_transition.go` readers | receiver change only |
| `serviceinstall/forwarding_runtime_linux.go` `drainedWorkspaceWalk` dispatch | unchanged (the new code adds the except-held, staged and residue variants) |

CKP-110 (#923), CKP-106 (#920), D2 (#874), #918, #929 and #932 do not touch the refusing read. Empirically,
`209328d6`'s own verifier refuses identically (§3). So route (b) as phrased in the brief, "verify a REV_S5
store with REV_S5-compatible rules", would not help: the REV_S5 rules refuse it too.

## 3. Off-lab reproduction

The work was done on the lab host (labci, `LABCI_PRIORITY=1`, runs `w6dx-*`, no `--privileged`; real
root in the container, `TMPDIR=/root/tmp`). The setup was a detached worktree at `56c0699c` with
`git archive 209328d6 -- go.mod go.sum internal` beside it, and a diagnosis-only test file in each tree
(`w6dx_diag_linux_test.go`, never committed):

- **`TestW6DXLifecycle`** builds the K.1 → K.2 → K.3 store exactly as
  `TestTransitionSuccessorLifecycleThroughCleanup` does:
  - G3-sized fleet;
  - successor ordinary resume with the launch replayed;
  - K.2 `CollectTransitionCheckpoint` with the successor running;
  - K.3 `StopAuthorized` and `CleanupTransitionCheckpoint`;
  - the helper shutdown, live and reopened.

  It runs under the writer's credentials (`setgid(61002)`, no supplementary groups, as
  `Group=61002`). It then adds the source's start record and writes nothing else.
- **Optionally (`W6DX_PROVENANCE=1`)**, before K.1, it writes each pin's `<id>.provenance.json` byte for
  byte as `checkpoint.publishProvenance` does inside `store.Publish`.
- **Verification.** It runs the verifier in process, then each revision's test binary as a subprocess,
  each at gid 61002 and at gid 0. The subprocess runs `TestW6DXVerify`, which calls
  `VerifyTransitionCleanedCheckpointHistory` and then each of its steps separately (§1 table). The
  subprocess reads the store in place, so the inode numbers recorded in the intents stay valid.

Results (go test exit codes captured per writer):

**Runs `w6dx-prov3` (baseline) and `w6dx-fix3` (prototype).** The store was built with every file
`root:61002` and mode `0600`/`0700`. The intents record gid 61002, as the helper writes them (640 `stat`
lines, all `gid=61002`).

| Writer | Provenance | Verifier `209328d6`, gid 61002 | `209328d6`, gid 0 | `56c0699c`, gid 61002 | `56c0699c`, gid 0 |
| --- | --- | --- | --- | --- | --- |
| `209328d6` | published (as on lab02) | **refused** ¹ | **refused** ¹ | **refused** ¹ | **refused** ¹ |
| `56c0699c` | published | **refused** ¹ | **refused** ¹ | **refused** ¹ | **refused** ¹ |
| `209328d6` | none (fixture default) | pass | pass | pass | pass |
| `56c0699c` | none | pass | pass | pass | pass |

¹ `VerifyTransitionCleanedCheckpointHistory: checkpoint store requires exact protected artifacts`, the
W6 inner error byte for byte. In every one of the 8 refusals, the step breakdown is the same:

```text
step=1 readCheckpointCleanupFile(completed.json)                 err=<nil>
step=2 readCheckpointAccountingProjectionBound                   err=<nil>
step=3 transitionCleanupCompletedAt found=true same=true         err=<nil>
step=4 open checkpoint-artifacts                                 err=<nil>
step=4b ReadCollectionMetadata(ordinary pin 22222222) collected=true valid=true integrity=false  err=<nil>
step=4c ReadPublicationMetadata(pin 22222222) published=true     err=<nil>
step=4b ReadTransitionCollectionMetadata(typed pin cccccccc) collected=true valid=true  err=<nil>
step=4c ReadPublicationMetadata(pin cccccccc) published=true     err=checkpoint store requires exact protected artifacts
step=4z transitionCleanedStoreTerminal                           err=checkpoint store requires exact protected artifacts
step=5z transitionCleanedFamiliesTerminal                        err=<nil>
ops: both source start records valid; the ordinary and the transition resume each have their exit
```

So the refusing read is `ReadPublicationMetadata` of the typed pin and nothing else. On that path:

- `collectionOwnershipMetadata` reads `cccccccc….collected.json` as an ordinary receipt.
- `readCollectionJSON` refuses the typed `ownership` fields (`DisallowUnknownFields`).

Every other store and family check passes. That includes the group checks with the verifier at gid 0.
Every writer run exited 0 (`WRITER_*_RC=0`).

**Prototype fix (§4.1) at `56c0699c`, `w6dx-fix3`.** It is the same K.1 → K.3 build, with the writer at
gid 61002. `VerifyTransitionCleanedCheckpointHistory` gives `err=<nil>` with the verifier at gid 61002 and
at gid 0, both published and unpublished (`WRITER_fix_P1_RC=0`, `WRITER_fix_P0_RC=0`). The typed-aware
4c gives `published=true err=<nil>` for both pins.

With the fix, the existing suites pass: `go test -run 'TestTransitionCleanedHistory|TestTransitionCollectionsComplete|TestTransitionSuccessorLifecycleThroughCleanup|TestTwoOwner' ./internal/hostruntime/`
→ `ok` (117 s, `DRAIN_TESTS_RC=0`). `go test ./internal/checkpoint/` (662 s) has exactly one failure:
`TestReaderHasNoMutations`, the CKP-16 allowlist of `*Reader` methods (`owner_lock_test.go:56`). It lists
the new `ReadTransitionPublicationMetadata`, which is read-only (`withLocked`, no `withOwned`). The fix
PR adds it to that list (`CHECKPOINT_PKG_RC=1` for this reason only). In the prototype tree,
`gofmt -l` lists `internal/checkpoint/integrity.go`. I did not check whether `56c0699c`'s file is already
listed, so the fix PR must run gofmt.

**One diagnosis-harness artifact, excluded.** The first runs (`w6dx-gid`, `w6dx-prov`) also stopped
later, at "smoke recovery required", in the source start-record check. The cause was the harness: it
wrote the start record with the default fixture shape's cgroup limits, while this lineage runs
`m5G3Shape`. The upstream lifecycle test sets `Evidence.CgroupLimits = runtimeCgroupLimits(shape)` for
the same reason. With the limits corrected (`w6dx-prov3`), the start-record check passes, and the table
above comes from that run. The earliest run (`w6dx-gid`, unpublished, all four verifier combinations)
also showed that egid alone changes nothing: no store step refused at gid 0.

**Independent re-run (review, `rv937-repro`).** The reviewer repeated the `w6dx-prov3` matrix: both
writers at gid 61002, published and unpublished, with both verifiers at gid 61002 and at gid 0. All
writers exited 0, and the results matched the table above. One extra verifier was added: a
checkpoint-package probe at each revision. On the published typed pin it gave:

- `readProvenance` → found, no error (the provenance is valid);
- `collectionOwnershipMetadata` → `checkpoint store requires exact protected artifacts`;
- `readTransitionCollectionLocked` → collected, no error;
- a strict decode of its `.collected.json` (receipt version 3, phase `transition_retired`) as
  `CollectionReceipt` → `json: unknown field "prior_ownership"`.

The ordinary pin (version 1, `retired`) passes `collectionOwnershipMetadata`. That pins the refusal to
the ordinary decode of the typed receipt, not to the provenance.

## 4. Recommended route

**(b), widened to both verifier consumers. No REV_S6.**

1. **Product fix** (reviewed PR on `codex/network-retention-integration`). Make the publication check
   transition-aware. The smallest form, prototyped and tested here (§3), is:
   - add `checkpoint.Reader.ReadTransitionPublicationMetadata(ctx, id, pin)`, which does
     `readProvenance`, then `readTransitionCollectionLocked`. It requires the typed receipt to be
     collected and the provenance manifest to equal the receipt's;
   - in `transitionCleanedStoreTerminal`, call it for typed pins (the branch that already calls
     `ReadTransitionCollectionMetadata`).

   An alternative is to teach `collectionOwnershipMetadata` the typed receipt. That is wider, because
   `ReadOwnershipMetadata` (`metadata.go:20`) shares it, so the narrow form is preferable.

   Regression tests:
   - a published variant of `TestTransitionCleanedHistoryIsTerminalDrainEvidence` and of the K.1 → K.3
     lifecycle, made either with `store.Publish` provenance or with this report's byte-exact writer;
   - verifier runs at a different egid from the writer;
   - a mutation that reverts the typed branch to `ReadPublicationMetadata` must fail them.
   - `TestReaderHasNoMutations` gains the new read-only method.
2. **r4 revision** built from that merge. M.1 builds it twice and gives a new `TEARDOWN_SHA`.
3. **Step 03's vmctl.** The installed A5 vmctl refuses the same store at `network-recover`. One of these
   must hold:
   - **(i)**, the smallest lab change: r4 runs step 03 with a vmctl built from the same merge, staged
     by `teardown-stage.sh` beside r4 (root `0500`, pinned SHA). The manifest binds it, and the
     binding is reviewed in the r4 PR. `VMCTL` (`m3teardown/spec.go:69`) and the plan's `vmctl sha256`
     binding change.
   - **(ii)** r4 does the forwarding rollback itself. That is more code and diverges from runbook
     row 03.
   - **(iii)** A new release, REV_S6, only to replace vmctl. That is disproportionate.

   Option (i) is recommended. Its review must check that step 03 then runs code other than the
   installation's and that nothing else in `network-recover` depends on the release (`complete.json`
   and the config SHA are read from lab02's files, not the binary).
4. **Pins PR:**
   - `SUPERSEDED_SHA` gains `5146d79a…`, which the W6 stage now holds;
   - the new `TEARDOWN_SHA`, plus the step-03 vmctl pin if (i);
   - the runbook M.0 "Not covered by tests here" note is narrowed.

   Then a resumed W6: A (read-only), no revoke (M5-H7 is spent) and no tunnel, then M.2
   `WHAT=replace`, then M.3.

**Residual risk.** The repro uses the fixture's store shape. lab02's store has the same record kinds,
plus whatever real VMM, network and qualification-lane state a fixture does not carry. After the fixed
read, the verifier's remaining checks passed on the published fixture (§3), but a second, lab-only
refusal further down cannot be excluded off-lab. The resumed M.3 is the proof. The resumed W6 should not
spend anything irreversible before the plan passes; M.3 is read-only.

## 5. Optional pinned read-only lab02 observer (route c, for confirmation only)

The cause does not depend on it. If the coordinator wants lab-side confirmation before the fix merges,
a separate reviewed observer should read only the following under
`<workspace>/fleet/1fa77f996d48bd20b243694bc062a517/`:

- `checkpoint-artifacts/`: entry names, and for each `<id>.*.json` the `stat` fields uid, gid, mode,
  nlink and size (no content, no hashes);
- for each `<id>.collected.json`, only the top-level `version` and `ownership.phase` values (expected:
  the typed pin `3`/`transition_retired`, the successor pin `1` or `2`/`retired`);
- `checkpoint-transition-deletions/completed.json`: only the `command.checkpoints[].checkpoint_id` list.

Expected confirmation: both pin IDs have a `.provenance.json`, and the typed pin's receipt is version 3.
Nothing secret is read. Manifests and receipts carry digests, so the filter must print only the named
fields.

## 6. Appendix: the prototype (not committed; for the fix PR's author)

At `56c0699c`. It is untested beyond §3, has no regression test of its own, and has had no mutation pass.

```diff
diff --git a/internal/checkpoint/integrity.go b/internal/checkpoint/integrity.go
index 8aa62fa0..ba196f56 100644
--- a/internal/checkpoint/integrity.go
+++ b/internal/checkpoint/integrity.go
@@ -293,6 +293,27 @@ func (s *Reader) ReadPublicationMetadata(ctx context.Context, id, pin string) (f
 	})
 	return
 }
+// ReadTransitionPublicationMetadata is ReadPublicationMetadata for a pin
+// collected by CollectTransition. Its <id>.collected.json is the typed
+// receipt, which the ordinary collection readers refuse (W6DX prototype).
+func (s *Reader) ReadTransitionPublicationMetadata(ctx context.Context, id, pin string) (found bool, err error) {
+	err = s.withLocked(ctx, func(root int) error {
+		p, ok, e := readProvenance(root, id, pin)
+		if e != nil || !ok {
+			return e
+		}
+		found = true
+		r, collected, e := readTransitionCollectionLocked(root, id, pin)
+		if e != nil {
+			return e
+		}
+		if !collected || r.Manifest.SHA256() != p.Manifest.SHA256() {
+			return ErrRecoveryRequired
+		}
+		return nil
+	})
+	return
+}
 func (s *Store) RetireDamaged(ctx context.Context, id, pin string, evidence DiskRecoveryEvidence) (out Ownership, err error) {
 	err = s.withOwned(ctx, func(root int) error {
 		if _, o, found, e := collectionOwnershipMetadata(root, id, pin); e != nil {
diff --git a/internal/hostruntime/checkpoint_transition_drain.go b/internal/hostruntime/checkpoint_transition_drain.go
index 3275fb19..8d86a94b 100644
--- a/internal/hostruntime/checkpoint_transition_drain.go
+++ b/internal/hostruntime/checkpoint_transition_drain.go
@@ -160,7 +160,11 @@ func transitionCleanedStoreTerminal(ctx context.Context, workspace string, c Tra
 				return ErrRecoveryRequired
 			}
 		}
-		published, e := store.ReadPublicationMetadata(ctx, pin.CheckpointID, pin.ManifestSHA256)
+		read := store.ReadPublicationMetadata
+		if _, typed := g.transitionOwners[s.Command.Source.SuspendOperationID]; typed {
+			read = store.ReadTransitionPublicationMetadata
+		}
+		published, e := read(ctx, pin.CheckpointID, pin.ManifestSHA256)
 		if e != nil {
 			return e
 		}
```

## 7. Evidence and cleanup

- **Evidence**, outside any `private/` folder: `~/.local/share/agents-cloud-tools/m5-w6-m3-diag-20261205/`.
  It holds:
  - the seven labci logs (`w6dx-gid`, `-prov`, `-prov2`, `-prov3`, `-fix`, `-fix2`, `-fix3`);
  - the three diagnosis test files and run scripts;
  - the prototype diff;
  - `SHA256SUMS`.
- **Superseded runs.** `w6dx-prov2` stopped in the harness (the start record directory) before any
  verification, and is superseded by `-prov3`. `w6dx-fix2` and `-fix3` were stopped by me with
  `docker rm -f` (exit 137) after their lifecycle and drain results were logged. That removed a
  duplicate of `w6dx-fix`'s checkpoint package run.
- **Lab host.** No `w6dx-*` container or `labci-w6dx-*` network remains. At most 3 `labci-run`
  invocations were alive at once. No `--privileged` container was needed or used.
- **Local.** The scratch worktrees `/private/tmp/claude-501/w6dx-56c` and `/private/tmp/claude-501/w6dx-fix`
  are removed. The prototype fix is not committed.
