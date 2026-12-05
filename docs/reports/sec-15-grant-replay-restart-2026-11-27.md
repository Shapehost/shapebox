# SEC-15: signed-grant replay across helper restarts (27 November 2026)

This report covers [SEC-15](../security/findings-register.md#sec-15) and threat model §5 item 9. It adds tests only. No replay
was accepted, so there is no product change. Status: partial. Part 1 is [#724](https://github.com/ccycv/agents-cloud/pull/724).
Part 2 ([#743](https://github.com/ccycv/agents-cloud/pull/743), section 5) covers the guest-session, retirement, snapshot and publication-restore grant kinds.
Part 3 ([#753](https://github.com/ccycv/agents-cloud/pull/753), section 6) covers the checkpoint preparation scopes and the executions they lead to.
Part 4 ([#779](https://github.com/ccycv/agents-cloud/pull/779), section 7) covers the grant families still untested after part 3.
Part 5 ([#859](https://github.com/ccycv/agents-cloud/pull/859), section 8) replays suspend, resume, discovery and the probes that parts 1 to 4 argued from code.

## 1. How a helper refuses reuse of a signed grant

| Mechanism | Where | Survives helper restart | Survives host reboot |
|---|---|---|---|
| Grants carry no nonce. Each grant binds scope, key, command digest, node, node generation and operation (plus exec, file or delete id) | `internal/executiongrant/grant.go:223` (`VerifyFor`), `:295` (exec), `:319` (file), `:247` (delete) | n/a (stateless) | n/a |
| Expiry is checked before any journal read | `internal/executiongrant/grant.go:215`; `internal/hostruntime/guest_exec.go:191`; `guest_file.go:211` | yes | yes |
| Current-generation binding for new capabilities | `internal/localhelper/runtime.go:256` (start), `runtime_exec.go:56`, `runtime_file.go:56` | yes (re-observed per request) | a reboot changes the boot id, so the generation changes |
| Delete has no current-generation check, by design | `internal/localhelper/runtime_delete.go:50` | relies on the journal | relies on the journal |
| One-shot exec/file: the intent is journaled before the guest send; a later request with the same id returns the result or an `intent_without_result` tombstone | `internal/hostruntime/guest_exec.go:234`, `:247`, `:293`, `:356`; `guest_file.go:249`, `:301` | yes | yes (the workspace is on `/var/lib/agents-cloud/...`, not tmpfs) |
| One-shot start: the history journal returns the recorded terminal record, and an unfinished intent is recovery-required | `internal/hostruntime/persistent.go:133` | yes | yes |
| One-shot delete: the intent binds the delete operation id, and the receipt is replayed | `internal/hostruntime/persistent_delete.go:126`, `:175` | yes | yes |
| Durability of every record above: `O_EXCL` create, data fsync, directory fsync; a failed write is truncated so it never decodes | `internal/hostruntime/journal.go:190` to `:225` | yes | yes |
| Checkpoint-transition preparation: an in-memory session with a random id, which the execution grant binds | `internal/hostruntime/checkpoint_transition_launch_linux.go:196`, `:215` | no: the session is lost on purpose, so the execution grant is refused | no |
| Checkpoint-transition execution: the authorization and the target route are journaled before launch; the launch compares the recorded authorization and takes a durable checkpoint claim | `checkpoint_transition_launch_linux.go:94`, `:282`, `:341`, `:361` | yes | yes |

In memory on restart: the manager session, the active runtime, `execActive`, the profile flock and the fleet's prepared
transition sessions are all lost. Nothing in memory is needed to refuse a replay.

## 2. Tests

The tests in `internal/hostruntime/grant_replay_restart_linux_test.go` are Linux tests that need root (lab container as root,
not privileged). They model a restart as a new `PersistentManager` (or `PersistentFleet`) that shares only the profile and
workspace with the old one. The live-session variants also give the new helper a running backend for the same start.

| Test | Grant kind | Replay | Expected and observed |
|---|---|---|---|
| `TestSEC15ExecGrantReplayAcrossHelperRestart` | exec | identical, in window, ×2 | recorded result; 0 sends to old or new backend; intent durable before the send |
| `TestSEC15ExecReplayAfterCrashAroundTheAction` | exec | crash after the intent and before the send, or after the send and before the result | `unknown`/`intent_without_result`; never resent |
| `TestSEC15ExpiredExecGrantRefusedAfterRestart` | exec | expired, consumed or fresh | `ErrInvalid`, no output, no intent |
| `TestSEC15FileGrantReplayAcrossHelperRestart` | file | identical, then expired | recorded result, 0 sends; expired gives `ErrInvalid` |
| `TestSEC15FileReplayAfterCrashBeforeTheAction` | file | crash after the intent | tombstone, 0 sends |
| `TestSEC15StartReplayAcrossHelperRestart` | start | after stop; crash after the intent | terminal record and no launch; `ErrRecoveryRequired` |
| `TestSEC15DeleteReplayAcrossHelperRestart` | delete | identical; another delete id; crash before the receipt | same receipt; `ErrProfileConflict`; completes once |
| `TestSEC15CheckpointTransitionGrantReplayAcrossHelperRestart` | checkpoint-transition preparation and execution | execution after restart; replayed preparation; preparation after the route is consumed | `transition_session`; new session id, still refused; `transition_route` |
| `TestSEC15TransitionLaunchClaimRefusesReplayAfterRestart` | checkpoint-transition execution | recorded authorization and another one on a fresh manager | `ErrRecoveryRequired`, 0 starts |
| `TestSEC15StopGrantReplayAcrossHelperRestart` (review) | stop | identical, ×2; another stop id | recorded terminal record with its shutdown proof, 0 backend calls; `ErrProfileConflict` |
| `TestSEC15ExecJobStartGrantReplayAcrossHelperRestart` (review) | exec-job start | identical start grant to a live session for the same guest; crash after the durable job intent and before the start frame | observes the running job; `job_not_found`; never a second `exec_job_start` frame |
| `TestTransitionLaunchCoreClaimsOnceAndRecordsExactExecution` (review addition) | checkpoint-transition execution | a valid, newly signed authorization for another session while the claim is still free | `ErrRecoveryRequired` at `manager_receipt`, 0 starts |

`internal/localhelper/grant_replay_generation_test.go` (`TestSEC15ConsumedGrantReplayToDifferentHelperGeneration`) covers
start, exec and file. A consumed grant replayed to a helper on a new generation (new boot id) gets 409 "runtime generation
changed" with 0 manager calls. On the same generation, the request reaches the manager, whose journal answers it.

Lab container (root, not privileged): vet passes for `localhelper`, `executiongrant` and `hostruntime`. All `TestSEC15*` tests
pass. The neighbouring `TestGuestExec*`, `TestGuestFile*`, `TestPersistentDelete*` and `TestPersistentTerminal*` tests pass, and
the full `localhelper` and `executiongrant` packages pass.

## 3. Mutants (14 of 14 killed after review)

| Mutant | Result |
|---|---|
| M1 exec: drop the consumed-record check | killed |
| M2 file: drop the consumed-record check | killed |
| M3 journal: no data fsync in `writeExclusive` | killed (durable-before-send trace) |
| M4 journal: no directory fsync in `writeExclusive` | killed |
| M5 exec: no grant check before the journal replay | killed (expired replay) |
| M6 file: no grant check before the journal replay | killed |
| M7 start: drop the terminal-history replay | killed |
| M8 delete: drop the delete-operation binding | killed |
| M9 transition preparation: drop the consumed-route check | killed |
| M10 transition launch: drop the recorded-authorization comparison | survived the first pass; killed after review. In production the comparison is redundant (the only caller writes the same authorization with `O_EXCL` just before it), so the review test calls the launch core with another valid authorization while the claim is still free |
| M11 exec route: skip the generation binding | killed |
| M12 file route: skip the generation binding | killed |
| M13 start route: skip the generation binding | killed |
| M14 `executiongrant.Verify`: drop the expiry check | killed |

Review pass (lab container as root, not privileged, `-timeout 4m` per mutant): 14 of 14 killed. M1 exec consumed check, M2
file consumed check, M3 no data fsync, M4 no directory fsync, M5 and M6 exec and file grant check moved after the journal
read, M7 to M9 exec, file and start route generation binding, M10 the recorded-authorization comparison, M11 the stop
operation binding of the historical stop replay, M12 the exec-job start journal lookup, M13 the start terminal-history replay,
M14 the expiry check in `executiongrant.Verify`.

## 4. Not covered after part 1

Part 1 did not cover the PTY, desktop, preview, file-stream, snapshot, publication-restore and retirement grants, or the
exec-job observe and cancel grants. Part 2 (section 5) covers them. What is still not covered is listed in section 7.

## 5. Part 2: guest-session, retirement, snapshot and publication-restore grants

The restart model and crash points are the ones from part 1. A restart is a new `PersistentManager` or `PersistentFleet`
over the same profile, workspace and fleet directory, with an optional live session for the same start. Crashes are
injected with `durableHook` at an exact journal boundary, or with the package's own per-call publish seam. Every replay
asserts that the action is not repeated: backend or guest frame counts, and byte-identical journal, disk and workspace
files before and after.

### 5.1 How each kind refuses reuse

| Kind | One-shot record | Where | Survives helper restart |
|---|---|---|---|
| exec-job observe, cancel | None by design: neither starts anything. Each binds one job id, and the durable start intent binds the command and the guest agent epoch. An unknown job gets `job_not_found` with no frame. Cancel is idempotent in the guest | `internal/hostruntime/guest_exec_job.go:170`, `:175`, `:258`, `:275` | yes (the intent is in the workspace) |
| exec retirement | The pending command is durable before any removal; the receipt is durable after it. The identical command returns the receipt; another command needs the previous receipt and a valid successor | `internal/hostruntime/guest_exec_retirement.go:202`, `:205`, `:236`, `:263` | yes |
| runtime (reboot) retirement | Root-owned recovery journal (root, intent, result). The grant and the current generation are checked before the lock or journal | `internal/hostruntime/reboot_retirement_authority.go:37`; `reboot_retirement_executor_linux.go` | yes: the call keeps no memory |
| snapshot create, delete | Paired-snapshot journal: `intent`, `ready`, `delete`, `deleted`. Ready returns the receipt without cloning; deleted returns the receipt without unlinking; another delete operation or a create after a delete is a conflict | `internal/hostruntime/persistent_snapshot_store.go:209`, `:212`, `:238`, `:241` | yes |
| publication restore (begin, write, seal) | Import status in the owner workspace. A prepared import returns the status; a write after the seal is refused. Begin is resumable by design (a crashed begin completes the same allocation) | `internal/hostruntime/publication_import.go:225`, `:263` | yes |
| PTY | None in the helper by design: it stores no terminal bytes or leases (`internal/hostruntime/guest_pty.go:13`). The guest PTY manager makes each request one-shot: an open id is used once, input and resize replay the recorded result for their writer lease and sequence, and a request for another agent epoch is refused. The helper refuses before the PTY frame when the guest agent epoch changed | `internal/guestprotocol/pty_linux.go:184`, `:270`, `:366`; `internal/hostruntime/guest_pty.go:102` | yes (the guest process outlives the helper) |
| desktop, preview | None in the helper by design. The guest bridge records each attachment id it opened and refuses a second open (`seen`). A renew must extend the recorded expiry, so the identical renew is refused. The identity binds the guest boot id and agent epochs | `internal/guestdesktopbridge/bridge.go:107`, `:199`; `internal/guestpreviewbridge/bridge.go:124`, `:246`; `internal/hostruntime/desktop.go:167`; `preview.go:118` | yes (the bridge is in the guest) |
| file stream | None in the helper by design. The guest journal per transfer id makes a write one-shot (the transfer must still be `intent`) and commit replays its receipt. A read is read-only and repeatable while the transfer is `prepared` | `internal/guestfilestream/engine_linux.go:645`, `:738`; `internal/guestfilestreambridge/bridge.go:291` | yes (the journal is on the guest disk) |

The kinds without a helper journal are bounded as follows:

- Lifetime. Desktop, preview and file-stream grants live at most 30 s (`internal/executiongrant/desktop.go:14`,
  `preview.go:14`, `file_stream.go:21`). PTY and exec-job grants live at most 90 s (`MaxLifetime`). Expiry is checked
  before the guest is asked.
- Binding. Each grant binds the request digest, node, node generation and start operation. The identities also bind the
  session or attachment id and the guest boot id and agent epoch. A restarted guest agent therefore refuses the old
  identity, and a rebooted host refuses at the generation check.
- What a reuse can do inside its window. A replayed desktop or preview open reaches the guest bridge, which refuses it:
  the `seen` set of attachment ids is never pruned while the bridge runs (after 1024 ids every new open is refused, so no
  id is recycled), and a restarted bridge has a new random agent epoch, so the old identity no longer matches. A
  replayed open therefore cannot attach to, or take over, the live session, and the identical renew is refused because
  it does not extend the recorded expiry. An identical PTY open is the reconnect case by design: it returns the same
  session and writer lease and starts nothing; another open id for the session is refused (`conflict`), and every
  input needs its own grant over its exact bytes and sequence. A replayed input, resize, write, commit, cancel or renew
  has no second effect. A replayed read or observe returns the same data the original grant was issued for, and the
  transfer or job stays bound to the same descriptor and command digest.
- Residual. A grant that leaks before its first use can be spent by whoever holds it first (the legitimate request then
  fails). That is grant confidentiality between the control plane, node agent and helper socket, not replay; the 30 s
  or 90 s lifetime bounds it.

### 5.2 Tests

`internal/hostruntime/grant_replay_restart_part2_linux_test.go` (Linux, root; lab container as root, not privileged):

| Test | Kind | Replay | Expected and observed |
|---|---|---|---|
| `TestSEC15ExecJobObserveAndCancelReplayAcrossHelperRestart` | exec-job observe, cancel | identical, ×2, after a restart without a live session and with one; crash after the start intent and before the start frame; expired | `ErrProfileConflict` with no frame; one status or cancel frame each and never a start frame; `job_not_found`; `ErrInvalid` with no frame; job journal unchanged |
| `TestSEC15ExecRetirementGrantReplayAcrossHelperRestart` | exec retirement | identical, ×2; crash before the receipt; another retirement of the consumed entries; expired | recorded receipt, nothing else removed; completes once; `ErrProfileConflict`; `ErrInvalid`; exec and retirement journals unchanged |
| `TestSEC15SnapshotGrantReplayAcrossHelperRestart` | snapshot create, delete | create ×2; delete ×2; crash between the delete intent and the deleted record; another delete operation; create after delete | ready receipt with no journal write; deleted receipt; completes once and writes `deleted` once; `ErrProfileConflict` ×2; the pair stays absent |
| `TestSEC15PublicationRestoreGrantReplayAcrossHelperRestart` | publication-restore seal, write | seal ×2; crash between the two prepared records; write grants after the seal | prepared status with no journal write; finishes the seal once; `ErrProfileConflict` and unchanged disks and workspace |
| `TestSEC15PTYGrantReplayAcrossHelperRestart` | PTY open, input | identical open and input ×2 to a restarted helper over the same real guest `PTYManager`; another open id; expired; a restarted guest agent | same session and lease; recorded input result, and the command wrote its marker once; refused; `ErrInvalid` with no frame; `ErrProfileConflict` and no PTY frame |
| `TestSEC15RebootRetirementGrantReplayAcrossHelperRestart` | runtime (reboot) retirement | identical ×2; after another generation change; expired | recorded receipt; refused; refused; recovery journal and retained graph unchanged |

The guest side has its own tests. `internal/guestfilestream/sec15_replay_linux_test.go`
(`TestSEC15FileStreamWriteReplayIsRefusedByTheGuestJournal`) checks that a write replayed for a staged transfer is
refused, also after the commit and by a reopened engine, and that the payload and published file do not change. Existing
guest tests: the desktop and preview bridge refuse to reopen an attachment and refuse a renew replay
(`TestBridgeCancellationJoinsBeforeSlotReleaseAndNoReopen`, `TestBridgeRenewExactLeaseAndRejectReplay`). PTY input retry
has one side effect, and an open identity replay is refused (`TestPTYReconnectRetainsCwdAndInputRetryHasOneSideEffect`,
`TestPTYSessionLimitAndOpenIdentityReplay`). The reboot retirement replays exactly after a real process death at every
journal boundary (`TestRebootRetirementCrashReplayAtJournalBoundaries`). Publication begin is reopened after a SIGKILL
(`TestPublicationAdmissionBeginSIGKILLReopenResumeAndAbort`).

`internal/localhelper/grant_replay_generation_test.go` now also covers exec-job observe and cancel, exec retirement, PTY
and snapshot create. A consumed grant replayed to a helper on a new generation is refused with 409 before the manager. On
the same generation it reaches the manager. Desktop, preview, file-stream and publication restore check the generation in
their own route tests (the `generation` scenarios). Snapshot delete, like delete, skips the current-generation check by
design (`internal/localhelper/runtime_snapshot.go:64`) and relies on its journal.

### 5.3 Lab results and mutants

Lab host, container run as root and not privileged (golang:1.27.3, 8 CPU, 12 GB). Vet passes for `localhelper`,
`executiongrant` and `hostruntime`. These pass: all `TestSEC15*` tests; the neighbouring hostruntime `TestGuestJob*`,
`TestGuestExec*`, `TestGuestFile*`, `TestPersistentDelete*`, `TestPersistentTerminal*`, `TestSnapshot*`, `TestPublication*`,
`TestRebootRetirement*`, `TestOwnedPTY*`, `TestTransitionLaunch*` and `TestAuthorizedStop*`; the full `localhelper`,
`executiongrant` and `docscheck` packages; `TestHostPathInventoryGuard`; and `guestfilestream` `TestSEC15*` and `TestEngine*`.

Mutants (`-timeout 4m` each): 14 of 15 killed, 1 equivalent.

| Mutant | Result |
|---|---|
| M1 exec-job observe and cancel ignore the durable start intent | killed |
| M2 `VerifyExecJobFor` ignores expiry | killed |
| M3 exec retirement: drop the recorded-receipt replay | killed |
| M4 `VerifyExecRetirementFor` ignores expiry | killed |
| M5 snapshot create: drop the ready-receipt replay | killed |
| M6 snapshot delete: accept another delete operation | killed |
| M7 snapshot create: accept a snapshot that has a delete record | killed |
| M8 publication seal: drop the prepared-status replay | equivalent in the first pass, killed after review (see below). The replayed seal recomputes read-only seals (`sealRetainedPair`), and the publication writer returns early for an identical record (`publicationAtomicWrite`). The test compares disk, workspace and journal bytes and sees no change |
| M9 publication write: accept a chunk after the seal | killed |
| M10 PTY: drop the helper's guest agent epoch check | killed |
| M11 guest PTY: drop the input sequence replay | killed |
| M12 exec-job route: drop the generation binding | killed |
| M13 PTY route: drop the generation binding | killed |
| M14 snapshot create route: drop the generation binding | killed |
| M15 exec-retirement route: drop the generation binding | killed |

Review of #743 (lab container as root, not privileged, `-timeout 5m` per mutant). M8 is not equivalent once the restored
disks change after the seal, which is what a running restored machine does: the mutant re-seals them and answers
`ErrRecoveryRequired`. `TestSEC15PublicationRestoreGrantReplayAcrossHelperRestart` now changes the restored root disk
after the seal and requires the replay to return the same prepared status, which kills M8. The PTY test now requires
the second open id to be a guest `conflict` with no writer lease (it accepted any helper error before). Reviewer
mutants, 11: 10 killed, 1 equivalent.

| Mutant | Result |
|---|---|
| R1 desktop bridge: drop the `seen` attachment check | killed (`TestBridgeCancellationJoinsBeforeSlotReleaseAndNoReopen`) |
| R2 preview bridge: drop the `seen` attachment check | killed (same test, preview) |
| R3 preview renew: drop the must-extend-expiry check | killed (`TestBridgeRenewExactLeaseAndRejectReplay`) |
| R4 desktop renew: drop the local deadline must-extend check | equivalent for replay: the identical renew is refused first by the must-extend-expiry check |
| R5 guest file-stream write: accept a transfer that is not at `intent` | killed (`TestSEC15FileStreamWriteReplayIsRefusedByTheGuestJournal`) |
| R6 guest PTY: accept another open hash for a live session | killed (`TestSEC15PTYGrantReplayAcrossHelperRestart`) |
| R7 guest PTY: accept a used open id for a new session | killed (`TestPTYSessionLimitAndOpenIdentityReplay`) |
| R8 publication write: accept a chunk after the seal | killed |
| R9 exec job: let observe or cancel of an unjournaled job reach the start path | killed (`TestGuestJobAuthorityAndBinding`) |
| R10 reboot retirement: verify the grant against the registered, not the observed, generation | killed |
| R11 publication seal: drop the prepared-status replay (M8) | killed by the new disk-change step |

## 6. Part 3: the checkpoint preparation scopes

Part 3 ([#753](https://github.com/ccycv/agents-cloud/pull/753)) covers the 11 preparation scopes and the executions they
lead to. Ordinary-resume recovery, recovery repair, disposal and cleanup preparation grants live up to 5 minutes. Transition
ambiguous, ambiguous disposal, disposal, predecessor disposal and terminal preparation, and resume disposal and resume
retirement preparation grants live up to 10 minutes (`internal/executiongrant/checkpoint.go:68`). No replay was accepted, so
there is no product change.

### 6.1 How a preparation refuses reuse

| Mechanism | Where | Survives helper restart |
|---|---|---|
| A preparation is an in-memory session with a random 16-byte id. It holds the owner flock until it is used or expires. The execution grant binds the preparation, so it binds the session id | for example `internal/hostruntime/checkpoint_transition_disposal_linux.go:173`, `:243`; `checkpoint_transition_terminal_session.go:156`, `:191`; `ordinary_resume_disposal_linux.go:174`, `:269` | no, on purpose. A restarted helper has no session, so every execution grant prepared before the restart is refused with `ErrRecoveryRequired` before any write |
| The execution looks up the session and requires the identical preparation, command and an unexpired preparation. The session is closed when its signed expiry passes | `checkpoint_transition_disposal_linux.go:258`; `ordinary_resume_disposal_linux.go:277` | n/a |
| A consumed operation has a durable result. A replayed preparation either refuses (the ordinary families need an explicit repair of the next generation bound to the last execution digest) or prepares a recorded-result replay (`existing_result_sha256`) that returns the recorded result and writes nothing | `ordinary_resume_disposal_linux.go:101` to `:106`; `checkpoint_transition_disposal_linux.go:182`, `:294` | yes (the result is in the owner workspace) |
| Request expiry: `ValidAt` refuses a request outside its signed window before any lock or read | each `...PreparationRequest.ValidAt`, for example `checkpoint_transition_disposal.go:57` | yes |
| Host compatibility: resume retirement and transition terminal preparation compare the current host observation (boot id included) with the recorded one | `checkpoint_resume_retirement_linux.go:209`; `checkpoint_transition_never_linux.go:193` | a reboot changes the boot id, so the preparation is refused |
| Generation at the route: the grant binds the generation of the machine being recovered, which after a reboot is a historical one. A current helper accepts it, because recovery has to work across a reboot. A helper started for historical recovery of one generation refuses every other generation before the manager | `internal/localhelper/runtime.go:100`; each preparation route, for example `runtime_checkpoint_transition_terminal.go:51` | yes |

### 6.2 Tests

`internal/hostruntime/grant_replay_restart_part3_linux_test.go` (Linux; lab container as root, not privileged).
`restartedCheckpointFleet` closes every prepared session of all 12 session kinds, releases the owner flocks and returns a fleet
that shares only the fleet directory, the owner workspaces and the configured recovery policies. Each step compares the type,
mode, size and SHA-256 of every file under the owner workspace and the fleet directory.

| Test | Scopes | Replay | Expected and observed |
|---|---|---|---|
| `TestSEC15CheckpointPreparationReplayAcrossHelperRestart` | all 11 | an expired request; an execution after its 3 s preparation lapsed; for retirement and terminal, a host with another boot id; an execution prepared before a restart; the identical preparation request replayed inside its window on the restarted helper; after the operation is consumed, both old executions and the identical preparation ×2 on another restarted helper | `ErrInvalid`; refused; refused; refused with no byte changed and no result; a new session id, and the old execution is still refused; refused or the recorded result, with no create, write, rename or unlink in the journal trace and the tree unchanged |
| `TestSEC15CheckpointPreparationReplayAfterCrashAcrossHelperRestart` | all 11 | a crash right after the first published record of the execution (an exclusive create, or the rename or link that publishes a staged record; the commit is ambiguous), then the identical preparation and execution on a restarted helper, then again on another one | the four ordinary-resume families (recovery, repair, disposal, cleanup) refuse with `ErrRecoveryRequired` and change nothing: a recorded execution is continued only by an explicit repair of the next generation. The other seven finish the same operation once without republishing the crashed record, and the next replay returns the same result and writes nothing |

`internal/localhelper/grant_replay_preparation_generation_test.go`
(`TestSEC15PreparationGrantReplayToAnotherGenerationAndAfterExpiry`) runs all 11 preparation routes. An accepted grant
replayed identically reaches the manager again: a preparation is not one-shot at the route, and it only opens a new
session. Replayed to a helper started for historical recovery of another generation (an unrelated digest and a rebooted
boot id), it is refused with 0 manager calls. The same historical generation reaches the manager. Once expired, it is
refused with 0 manager calls. The existing route tests already refuse an expired grant with a valid request
(`expired`) and a mismatched historical generation (`historical_wrong`) for both the preparation and the execution of each
scope.

A replayed preparation grant on a current helper after a real reboot is accepted by design. It changes nothing on disk,
and the execution still needs a fresh execution grant over the new session id. Resume retirement and transition terminal
also refuse at the host compatibility check.

### 6.3 Lab results and mutants

Lab host, container run as root and not privileged (golang:1.27.3, 8 CPU, 12 GB). Vet passes for `localhelper`, `executiongrant` and `hostruntime`. These pass: all `TestSEC15*` tests (localhelper 5 of 5 runs); the neighbouring hostruntime `TestOrdinaryRecovery*`, `TestOrdinaryRepair*`, `TestOrdinaryDisposal*`, `TestOrdinaryCleanup*`, `TestTransitionAmbiguous*`, `TestTransitionDisposal*`, `TestTransitionPredecessor*`, `TestTransitionNever*`, `TestTransitionDead*`, `TestResumeDisposal*`, `TestResumeRetirement*`, `TestCurrentRetirement*` and `TestTransitionLaunch*` tests; the transition-ambiguous sequence of `TestHostruntimeTransferPowerLossAtEveryDurableBoundary` and `TestHostruntimeTransferIOErrorInjectionAtEveryDurableBoundary` (its preparation helper was refactored); the full `localhelper`, `executiongrant` and `docscheck` packages; and `TestHostPathInventoryGuard`.

Mutants (`-timeout 4m` each): 12 of 12 killed, 9 in the first pass and 3 after the test was strengthened.

| Mutant | Result |
|---|---|
| M1 transition disposal: fixed session id | killed (the replayed preparation reused the session id) |
| M2 transition terminal: fixed session id | killed (same) |
| M3 ordinary recovery: fixed session id | killed (same) |
| M4 resume disposal: fixed session id | killed (same) |
| M5 ordinary cleanup: fixed session id | killed (same) |
| M6 resume retirement: skip the host compatibility check | killed (preparation accepted on a host with another boot id) |
| M7 transition terminal: skip the host compatibility check | killed (same) |
| M8 transition disposal request: drop the expiry from `ValidAt` | survived the first pass; killed after the fix below |
| M9 ordinary cleanup request: drop the expiry from `ValidAt` | survived the first pass; killed after the fix below |
| M10 transition disposal: drop the recorded-result replay in the execution | survived the first pass; killed after the fix below |
| M11 helper: accept any historical generation | killed (`TestSEC15PreparationGrantReplayToAnotherGenerationAndAfterExpiry`) |
| M12 transition ambiguous: fixed session id | killed (the replayed preparation reused the session id) |

The three survivors showed two gaps in the test, not in the product. The first "expired" request also started before
its command, so the request validity refused it for that reason and expiry was never tested on its own. The test now
sends a request that is valid apart from having expired (it starts after the fixture and lives 200 ms), which kills M8
and M9. The consumed replay accepted a refusal even when the replayed preparation announced a recorded result
(`existing_result_sha256`). For the seven scopes with that field, the test now requires the announcement and requires
the execution to return exactly the recorded result, which kills M10.

Review (independent, lab container as root, not privileged) made three test changes. The crash test now fixes the
outcome per scope: the four ordinary-resume families must refuse and the other seven must finish once (before, either
outcome passed). A refused replay after the crash must also write nothing to the journal. And the replayed preparation on the
restarted helper must leave the workspace and fleet directory unchanged. Before and after the change, all `TestSEC15*` tests
passed, with the 4 refused and 7 completed outcomes shown above.

Review read the generation binding and the preparations. A preparation only inspects: the ambiguous disposal preparation
runs its resource check with `drain` false (`internal/hostruntime/checkpoint_transition_ambiguous_drain_linux.go:55`), and
the other preparations compute an inventory and open a session. A destructive step runs only in an execution, and that needs
a fresh execution grant bound to the new session id. So accepting a replayed historical-generation preparation grant on a
current helper cannot repeat a destructive action or bring anything back. Its only effect is availability: a captured grant,
replayed inside its window on the root-owned helper socket, opens a session that holds the owner lock until that window ends
(at most 10 minutes).

Review mutants (`-timeout 280s` each): 6 of 9 killed. The 3 survivors are redundant checks, not gaps in the tests.

| Mutant | Result |
|---|---|
| R1 transition predecessor disposal: fixed session id | killed (the replayed preparation reused the session id) |
| R2 resume disposal execution: drop the preparation-expiry time check | survived, redundant: the session is closed when its deadline context ends (`checkpoint_resume_disposal_linux.go:240`), and the execution checks `closed` and `ctx.Err()` |
| R3 resume disposal request: drop the expiry from `ValidAt` | killed (expired request) |
| R4 transition predecessor disposal: no `existing_result_sha256` announcement | killed |
| R5 ordinary disposal execution: take any session, without the preparation comparison | killed (the old execution was accepted after the replayed preparation) |
| R6 helper transition terminal route: check the grant at its issue time, not now | survived, redundant: the route checks the request window first, and a request may not outlive its grant (`internal/localhelper/runtime_checkpoint_transition_terminal.go:84`, `:92`) |
| R7 ordinary repair request: drop the inner request window | survived, redundant: the bound preparation checks the same request again (`ordinary_resume_recovery_linux.go:238`) |
| R8 transition ambiguous disposal: no `existing_result_sha256` announcement | killed (`TestSEC15CheckpointPreparationReplayAcrossHelperRestart/transition-ambiguous-disposal`: the replayed preparation of a consumed operation announced no recorded result) |
| R9 ordinary recovery execution: take any session, without the preparation comparison | killed (`TestSEC15CheckpointPreparationReplayAcrossHelperRestart/ordinary-recovery` and `/ordinary-recovery-repair`: the old execution was accepted after the replayed preparation) |

The refactored `prepareTransitionAmbiguousWith` builds the same request (1 minute from now) and passes it on unchanged, so the
fault matrices that replay through it keep their behaviour. On the final head, review re-ran their transition-ambiguous
sequence: both matrices pass. The power-loss matrix covers 73 operations, 71 points and 92 power-loss states; the I/O-error
matrix covers 253 injections and 38,930 power-loss states, with 0 violations, 0 failing injections and every injection
reached. The neighbouring hostruntime tests listed above and all 19 `TestSEC15*` hostruntime tests also pass there (88
passed, the 5 skips are the `*CrashChild` subprocess helpers), with the full `localhelper`, `executiongrant` and
`docscheck` packages and `TestHostPathInventoryGuard`. The merge queue ran R8 and R9 in a Mac Colima container (root,
not privileged), leaving out the two `TestSEC15*` tests that fail there with `operation not supported` even without a
mutant; every remaining `TestSEC15*` test passes there unmutated. It ran everything else on the lab host, at the final
head's base merge.

### 6.4 Which check refuses an expired preparation

The #887 review found that removing the request-window check on the transition-terminal or ordinary-recovery preparation
route survived `TestSEC15PreparationGrantReplayToAnotherGenerationAndAfterExpiry`. That test's request and grant close
together, so the grant check refused the replay instead. Each preparation route has three checks before the manager: the
request's own window (`ValidAt`, 400 with the route's own message), the grant (`VerifyCheckpointFor`: signature, scope,
hash, node, generation, not-before and expiry; 403 `invalid preparation authority`) and that the request does not outlive
its grant (the same 403). The expired replay now has to be refused by the request window (400 with the route's message).
`TestSEC15PreparationRequestAndGrantWindowsRefusedByTheirOwnCheck`, in the same file, runs all 11 routes. Each case fails
exactly one check and passes the others, and must get that check's status and message with 0 manager calls. The cases
are: a request that has expired or is not valid yet while its grant is valid; a request that outlives a grant that is
still valid; and a grant that is not valid yet, has expired, or binds another generation while its request is valid.
Every case builds its own request and grant, and the only waits are 50 ms windows that close before one shared sleep.

An expired grant with a valid request cannot isolate the grant-expiry check. Such a request always outlives its grant,
so the outlive check refuses it too, with the same 403. That case only shows the refusal comes from the authority stage,
not the request window. The outlive check is proved on its own by the case with a grant that is still valid.

Lab container (golang:1.27.3, 4 CPU): gofmt and vet are clean; the full `localhelper` package passes with and without
`-race`; both tests pass 50 of 50 runs without `-race` and 30 of 30 with it, with no data race.

Mutants (`-run TestSEC15Preparation`, `-timeout 4m` each): 15 of 16 killed, 0 `[build failed]`.

| Mutant | Result |
|---|---|
| M01 transition terminal handler: request window → `Valid()` (the #887 survivor) | killed (expired replay got 403, not 400; a request not yet valid reached the manager) |
| M02 ordinary recovery handler: request window → `Valid()` (the #887 survivor) | killed (same) |
| M03 transition terminal request `ValidAt`: drop expiry | killed (an expired request with a valid grant reached the manager) |
| M04 ordinary recovery request `ValidAt`: drop expiry | killed (same) |
| M05 transition terminal request `ValidAt`: drop not-before | killed (a request not yet valid reached the manager) |
| M06 resume retirement handler: request window → `Valid()` | killed |
| M07 transition ambiguous disposal handler: request window → `Valid()` | killed |
| M08–M11 transition terminal, ordinary recovery, ordinary repair, resume retirement handlers: drop request-outlives-grant | killed, each (a request that outlives a valid grant was prepared) |
| M12 `executiongrant.Verify`: drop not-before | killed (a grant not yet valid was accepted) |
| M13 `executiongrant.Verify`: drop expiry | survived the preparation tests, redundant on these routes: the outlive check refuses every expired grant whose request is valid (see above). The full `executiongrant` and `localhelper` packages kill it (`TestGrantBindingExpiryAndSignature`, `TestCheckpointGrantsFenceOperationScopeIdentityAndExpiry` and 28 more) |
| M14 `VerifyCheckpointFor`: drop the generation binding | killed (a grant for another generation was accepted on a current helper) |
| M15, M16 transition terminal, ordinary recovery `verifyAt`: drop the historical-generation gate | killed, each (`TestSEC15PreparationGrantReplayToAnotherGenerationAndAfterExpiry`) |

## 7. Part 4: the remaining grant families

Part 4 ([#779](https://github.com/ccycv/agents-cloud/pull/779), built on #753) covers the families listed as untested after part 3: the checkpoint
executions outside the preparation families, snapshot export, publication-restore abort, reboot inventory preparation and
prepared retirement, reboot collection, qualification provenance acceptance and the warm file-stream lookup and release.
It adds tests only. No replay or cross-family grant was accepted, so there is no product change, no wire change and no
migration. Old and new control planes and nodes therefore keep exchanging exactly the bytes they did before: there is
nothing to negotiate in either direction (old CP with new node, new CP with old node).

### 7.1 How each family refuses reuse

| Family | Binding (all verified with `executiongrant`, exact scope) | One-shot mechanism | Survives helper restart |
|---|---|---|---|
| Checkpoint collect, cleanup, transition cleanup and collect, abort, cold recovery, cold disposal, cold launch and contained recovery | command SHA-256 (owner, machine and checkpoint pins inside), node, generation of the recovered machine, operation | an intent before the first destructive step and a completion record in the owner workspace or source owner; abort writes a durable fence on the resume it cancels | yes |
| Checkpoint suspend and resume | as above, plus the current generation and artifact digests at the route (`internal/localhelper/runtime_checkpoint.go:57`) | suspend and resume intents and receipts (`TestCheckpointManagerUncertainIntentNeverRepeatsCapture`, `TestCheckpointManagerResumeWithoutSuspendReceiptNeverClaims`); a reboot changes the generation, so the route refuses | yes |
| Checkpoint discovery, recovery probe, refusal probe and transition ownership observation | as above, plus a challenge id and request window | none needed: they only read (`TestCheckpointRecoveryProbeReadOnlyAndExact`, `TestCheckpointRefusalProbeDoesNotWriteAndRequiresMismatch`, `TestTransitionOwnershipObservationReadsGracefulAndServiceExitWithoutWrites`) | n/a |
| Snapshot export begin, read and release | begin and read: command SHA-256 and the current generation at the route; release: the terminal decision's hash | `preparing`, `prepared`, `closing` and `released` records in the fleet workspace; a read only reads the recorded pair | yes |
| Publication-restore abort | the abort decision's hash (spec and abort operation id) | closing record before removal, then a receipt | yes |
| Reboot inventory preparation and prepared retirement | command and graph SHA-256; the commit grant binds the envelope, which holds a random nonce | an in-memory session (like part 3); the retirement journal for the commit | the session does not, on purpose; the journal does |
| Reboot collection | the collection authority's hash, the current generation | collection intent, quarantine and result records in the recovery registry | yes (no helper memory) |
| Qualification provenance acceptance | the acceptance's hash, the capture's generation, the challenge id | one `O_EXCL` acceptance record per challenge | yes |
| Warm file-stream lookup and release | a request hash over scope, cleanup envelope and expiry, plus the transfer id, target node, generation and start | the guest transfer journal (`release.json`, `released.json`); lookup only reads | yes (helper keeps no state) |

### 7.2 Tests

| Test | What it checks |
|---|---|
| `internal/executiongrant/sec15_part4_test.go` `TestSEC15Part4EveryScopeIsRefusedByEveryOtherFamily` | every scope constant (the list is checked against the package source by `go/parser`), signed as a valid grant over the same command hash, node, generation and operation, is offered to each part 4 verifier; only its own scope is accepted. The same for warm lookup and release over their request hash and transfer id |
| `TestSEC15Part4GrantBindsExactlyItsOperation` | each part 4 verifier refuses another command hash, node, generation or operation, a payload changed after signing, another key, the grant at its expiry and before its issue time; warm cleanup refuses another transfer, target, node, generation, checkpoint chain or expiry |
| `TestSEC15Part4GrantJSONRoundTripKeepsSignedBytes` | a grant encoded and decoded again keeps exactly its signed bytes and still verifies. Refusing an unknown field or a second JSON value is each route's decoder, so it is tested at the routes (next row); review replaced a test of a decoder written in the test file, which no product mutant could fail |
| `internal/localhelper/grant_replay_part4_routes_linux_test.go` `TestSEC15Part4HelperRoutesBindExactlyTheirFamily` | 8 routes (checkpoint cleanup and collect, cold disposal, publication-restore abort, qualification provenance, warm release and lookup, snapshot export read): the own grant reaches the manager, and an identical replay reaches it again (the route is not one-shot; the journal is). At least 45 valid grants of other scopes over the same bound fields are refused with 0 manager calls. A body decoded and encoded again is accepted; an unknown field at the top level, in the grant or in the signed payload, or a second JSON value, is refused with 0 calls. An expired grant is refused. Snapshot export read also refuses the replay on a rebooted host; the historical routes never consult the current generation |
| `internal/hostruntime/grant_replay_restart_part4_linux_test.go` `TestSEC15CheckpointExecutionReplayAcrossHelperRestart` | collect then whole-machine cleanup, abort (also after a crash before the aborted record), transition cleanup, transition collect, cold recovery (added by review: the launch needs a VM, so the target's completed receipt is written by the fixture, as in `TestColdRecoveryReplayIsMarked`), cold disposal (also after a crash before the source receipt), cold launch recovery and cold contained recovery: on a restarted helper the identical execution returns the recorded result twice with no journal create, write, rename or unlink and no byte changed under the owner workspace and fleet directory; after a crash the replay finishes the same operation once. After abort, the fenced resume is refused; after a cold recovery family, a replayed cold recovery is refused |
| `TestSEC15SnapshotExportGrantReplayAcrossHelperRestart` | begin, read and release replayed on restarted fleets: the prepared status, the same bytes and the released status, nothing written; after release a begin or read replay and a release with another decision are refused with nothing changed |
| `TestSEC15PublicationRestoreAbortGrantReplayAcrossHelperRestart` | the identical abort returns the receipt with nothing changed; write, seal and start replays of the aborted restore and an abort with another operation id are refused |
| `TestSEC15RebootPreparationGrantReplayAcrossHelperRestart` | a commit prepared before the restart is refused with the registry empty; the replayed preparation gets another nonce; the old commit grant binds neither envelope, and a preparation grant is not a commit grant; after the retirement, a replayed preparation on another restarted helper leads at most to the recorded receipt, with the registry and the retained root unchanged |
| `TestSEC15RebootCollectionGrantReplayAcrossHelperRestart` | the identical collection returns the receipt with the registry and root unchanged; the same grant expired, on a later boot, and retirement, prepared-retirement or checkpoint-collect grants over the same authority are refused with nothing changed |
| `TestSEC15QualificationProvenanceGrantReplayAcrossHelperRestart` | the identical acceptance returns the recorded record with nothing written; once expired it is refused with `ErrInvalid`; another epoch is refused |
| `internal/guestfilestream/sec15_part4_warm_linux_test.go` `TestSEC15FileStreamWarmReleaseReplayReturnsTheRecordedReceipt` | the released transfer, replayed to the engine and to a reopened engine, returns the same receipt, lookup only reads, write and commit are refused, and the journal bytes are unchanged |

Argued from code and existing tests, not replayed across a restart here: suspend, resume, discovery and the probes (rows 2
and 3 of 7.1). Transition preparation and resume (`CheckpointTransitionPrepareScope`, `CheckpointTransitionResumeScope`)
are part 1.

### 7.3 Lab results and mutants

Lab host, container run as root and not privileged (golang:1.27.3, 8 CPU, 12 GB), 27 November 2026 between 15:37Z and
15:59Z, when the lab gate closed again for the next install window.

- Vet passes for `executiongrant`, `localhelper`, `hostruntime` and `guestfilestream`, and so does `gofmt` after one fix.
- The full `executiongrant`, `localhelper`, `guestfilestream` and `docscheck` packages pass.
- These new tests pass: `TestSEC15Part4EveryScopeIsRefusedByEveryOtherFamily`,
  `TestSEC15Part4GrantBindsExactlyItsOperation`, `TestSEC15Part4GrantStrictDecoding` (replaced by review, see 7.4),
  `TestSEC15Part4HelperRoutesBindExactlyTheirFamily`, `TestSEC15FileStreamWarmReleaseReplayReturnsTheRecordedReceipt`,
  `TestSEC15SnapshotExportGrantReplayAcrossHelperRestart`, `TestSEC15PublicationRestoreAbortGrantReplayAcrossHelperRestart`,
  `TestSEC15RebootPreparationGrantReplayAcrossHelperRestart`, `TestSEC15RebootCollectionGrantReplayAcrossHelperRestart`
  and `TestSEC15QualificationProvenanceGrantReplayAcrossHelperRestart`.
- In `TestSEC15CheckpointExecutionReplayAcrossHelperRestart`, the collect-and-cleanup, abort (both variants),
  transition-cleanup and transition-collect subtests pass.
- Every part 1 to 3 `TestSEC15*` test passes again on this head.
- These neighbours were seen to pass: `TestSnapshotExport*`, `TestPublicationImportAbort*`, `TestRebootPrepared*`,
  `TestRebootCollection*` (including the crash replay at every durable boundary), `TestQualificationProvenance*`,
  `TestTransitionFullCleanup*` and `TestTransitionSuccessorCollection*`.

The pass/fail listing of that neighbour run was truncated, and the gate closed before it could be rerun. So the
`TestCheckpointCollect*` and `TestCheckpointAbort*` neighbours have no recorded result on this head.

Not run in this container: the cold-disposal (both variants), cold-launch-recovery and cold-contained-recovery subtests.
They fail with `operation not supported`, as the existing
`TestCheckpointColdDisposalRemovesAllocatedDisksAndReplays` and `TestColdContainedRecoveryJournalAndPublicationReplay` do in
the same container. (Review found the cause: their fixture reflinks the disks, which tmpfs and overlay cannot do, even
privileged; see 7.4.)

Mutants: not run. Fourteen were prepared, covering the scope checks of the checkpoint, snapshot-export, reboot-preparation
and warm verifiers; the abort operation binding; the cleanup route's strict decoder (unknown fields and a trailing value);
the export-read generation check; a fixed reboot-preparation nonce; qualification expiry checked only after the record read;
export release with another decision; abort with another operation id; the collection grant checked at its issue time; and
the guest release without its recorded-receipt early return. The lab host first had less free disk than the runner's
threshold (116 to 117 GiB, threshold 120 GiB), and then the gate closed. Result: 0 of 14 run.

### 7.4 Review

Review of #779 confirmed that the diff against both the base and #753 changes only `_test.go` files and three documents.
It changed three things:

- `TestSEC15Part4GrantStrictDecoding` tested a decoder written in the test file, so no product change could fail it. It
  is replaced by `TestSEC15Part4GrantJSONRoundTripKeepsSignedBytes`. The refusal of unknown fields and of a second JSON
  value is bound at the 8 routes by `TestSEC15Part4HelperRoutesBindExactlyTheirFamily`.
- Cold recovery (`CheckpointColdRecoveryScope`) had no restart-replay test, and it was not in the list of items argued
  from code. The `cold-recovery` subtest now replays it on a restarted fleet: the recorded result twice, nothing written.
- The cold subtests did not fail for lack of privileges. Their fixture reflinks the disks, so they now use the existing
  copy fallback (`ckp100CopyWithoutReflink`); the replay behaviour under test does not depend on how the fixture disks
  were made.

Mac Colima, privileged container (golang:1.27.3, 4 CPU, 3 GB, `/root` on tmpfs), 27 November 2026 at about 16:30Z:

- Every subtest of `TestSEC15CheckpointExecutionReplayAcrossHelperRestart` passes: collect and cleanup, abort (both
  variants), transition cleanup and collect, cold recovery, cold disposal (both variants), cold launch recovery and cold
  contained recovery. `TestColdRecoveryReplayIsMarked` passes.
- `TestCheckpointColdDisposalRemovesAllocatedDisksAndReplays` and `TestColdContainedRecoveryJournalAndPublicationReplay`
  still fail with `operation not supported` in that container, because of the same reflink. This was already true before
  this PR.
- Three cold mutants, each removing the recorded-result early return:
  - Cold disposal: killed.
  - Cold launch recovery and contained recovery: equivalent. Without the early return, the call takes the journal replay
    path (`drained.json` is present). `writeColdRecoveryExact` finds identical bytes and writes nothing, and the call
    returns the prior receipt marked as replayed. The result is the same, with no write.

Not run on this head: the lab-host packages and vet, the `TestCheckpointCollect*` and `TestCheckpointAbort*` neighbours,
and 25 prepared mutants (the 14 of 7.3 and 11 from review: the warm-route and provenance-route decoders, the node and
generation checks of `VerifyCheckpointFor`, the issue-time skew, the warm transfer binding, the collect, abort-fence and
export begin and read replays, and the cold recovery replay). The lab gate was open from 16:16Z to 18:19Z, but the lab
host stayed at 108 to 109 GiB free, below the runner's 120 GiB threshold. The executiongrant test change was therefore
not compiled; it was checked by reading only.

## 8. Part 5: suspend, resume, discovery and the probes

Part 5 ([#859](https://github.com/ccycv/agents-cloud/pull/859), M7-03 exit-gate slice M7-S7) replays the grants that section 7.1
argued from code, with the restart model of parts 1 to 4. It adds tests only: no replay was accepted, so there is no product,
wire or migration change.

### 8.1 Tests

- `TestSEC15SuspendResumeAndDiscoveryReplayAcrossHelperRestart` (`internal/hostruntime`, root, the retained-source fixture of
  `TestSameProcessSuspendFaultedResumeRetireDispose`): the real `Suspend` publishes a checkpoint, then the helper restarts
  twice (`restartedCheckpointFleet`). After the first restart, an identical suspend returns the recorded receipt (manager and
  fleet routes) and never captures, with or without the retained source session. The restarted helper then takes the resume,
  which is claimed and refused at `backend_start` by the fixture's space fault, as on lab02. After the second restart, the
  identical resume is refused before its claim without the source session, and at `manager_claim` with recovery required
  when the source session is retained. Discovery is refused (`ErrProfileConflict`) because no source runs. No backend is
  reached, no hostruntime journal operation writes, and nothing changes under the workspace.
- `TestSEC15SuspendReplayAfterCrashNeverCapturesAgain`: a crash after the suspend intent, and one after the capture and the
  source exit but before the receipt. The replay goes to a restarted helper that holds a running, capture-capable session for
  the same start (the worst case). It is refused before the backend: no second Pause, snapshot or exit, no write.
- `TestSEC15CheckpointProbesReadOnlyAcrossHelperRestart`: the recovery probe, the resume refusal probe and the transition
  ownership observation, replayed twice to a restarted helper inside their window, return the same answer (every field but
  the observation time) and write nothing. The refusal probe leaves no abort record.
- `TestSEC15CheckpointSourceGrantReplayToAnotherGenerationAndAfterExpiry` (`internal/localhelper`): a discovery, suspend or
  resume grant reaches the manager on its own generation and is refused with `403` before the manager on a helper restarted
  on another generation (new boot id) and once expired. A restart on the same generation reaches the manager again, which
  decides from its journal (above).

### 8.2 Lab results and mutants

Lab host container as root (not privileged), `TMPDIR=/root/tmp` and a container machine-id: all four tests pass.
Mutants (each applied alone, the four tests above): 5 of 5 killed.

| Mutant | Killed by |
|---|---|
| `suspend` skips the prior-intent check (`if len(entries) != 0`) | `TestSEC15SuspendReplayAfterCrashNeverCapturesAgain` (a second capture) |
| `resume` ignores a claim that is not fresh | `TestSEC15SuspendResumeAndDiscoveryReplayAcrossHelperRestart` (not refused at `manager_claim`) |
| a replayed suspend with a receipt answers recovery required instead of the receipt | `TestSEC15SuspendResumeAndDiscoveryReplayAcrossHelperRestart` |
| `DiscoverCheckpoint` drops its running-state check | `TestSEC15SuspendResumeAndDiscoveryReplayAcrossHelperRestart` (the exited source is inspected) |
| `checkpointAuthorityAt` drops the generation comparison | `TestSEC15CheckpointSourceGrantReplayToAnotherGenerationAndAfterExpiry` |

## 9. Still not covered (why SEC-15 stays partial)

- A real host reboot on a lab host (LW13). The reboot case is argued from the persistent workspace and the boot-id generation
  change, and the generation change is tested for every route that binds it, now including discovery, suspend and resume.
