# Checkpoint exit proof and cancellation, 14 December 2026

[CKP-24](../security/findings-register.md#ckp-24) asks whether the executor
now supplies the process evidence and bounded input that the
[ownership foundation](m5-checkpoint-ownership-2026-11-14.md) expected.
The Linux executor observes its child and owns the capture files. The
store still trusts its caller. Cancellation is cooperative. A blocked
filesystem call has no demonstrated wall-clock bound.

## Process tests and fix

The [regression](../../internal/hostruntime/checkpoint_exit_boundary_linux_test.go)
uses the [owned child fixture](../../internal/hostruntime/checkpoint_retained_source_session_linux_test.go)
with real child processes, launch journals, process start ticks and Linux
pidfds. At `37fdbb742` it reproduced two failures. Revision `e67534cd8`
changes the [Linux executor](../../internal/hostruntime/checkpoint_backend_linux.go)
at lines 306–385.

| Case | Observed behavior and required result |
| --- | --- |
| Launch record names another live child | Before the fix a valid recorded PID and start ticks could be checked against one child while the session stopped and reaped another. The executor now requires the launch PID to match the child of the session command. Both children stay live on refusal. The residue observation stays undecided. |
| Cancellation during the last pidfd poll | The earlier entry check missed this cancellation and the executor stopped the child. It now rechecks immediately before stop. The child stays live and a fresh call proves exactly its exit. |
| Cleanup fails after reap | A nonempty fixture process list prevents completion. The executor now returns an empty identity on error and stores no exit evidence. |

The tests exercise the backend directly. They do not establish that a normal
launch writer creates mismatched records or that a public caller can supply
one. The conflicting record was deliberately constructed in a separate
protected fixture directory.

## Evidence chain at e67534cd8

1. [Persistent launch](../../internal/hostruntime/persistent_linux.go)
   lines 339–357 opens the pidfd for the command's child. The executor reads
   the launch record, checks it against prepared ownership, compares the
   child's PID and Linux start ticks, checks the cgroup device and inode,
   and checks pidfd liveness. [Probe errors](../../internal/hostruntime/pidfd_probe_linux.go)
   at lines 45–73 cannot establish an exit. The
   [residue observer](../../internal/hostruntime/checkpoint_suspend_recovery_live_linux.go)
   at lines 22–44 treats an unreadable child binding as unknown.
2. [The single waiter](../../internal/hostruntime/persistent_shutdown_linux.go)
   lines 17–48 reaps the owned child. [Stop](../../internal/hostruntime/persistent_linux.go)
   lines 530–628 waits up to two seconds after the first signal and five
   after escalation. It checks remaining cgroup members, network and
   namespace cleanup, retained disks and source artifacts before setting
   the stopped flag. The executor requires both reap and successful stop.
3. [Suspend](../../internal/hostruntime/persistent_checkpoint_manager.go)
   lines 211–298 retains intent before capture. Only after publication
   and successful exit does it hash the manifest digest, runtime identity
   and exit time, record source exit and settle any preceding resume or
   transition exit. The manager writes the suspend result last. Replay
   checks the stored source proof at lines 73–92.
4. [Ownership](../../internal/checkpoint/ownership.go) lines 33–40, 66–70,
   241–271 and 361–394 checks operation, command, boot, positive runtime
   fields, digest shape, ordering and exact replay. A recorded resume runtime
   must match. These checks do not independently observe process death.
5. [Ordinary stop](../../internal/hostruntime/checkpoint_stop.go) lines 77–135
   and [transition stop](../../internal/hostruntime/checkpoint_transition_terminal_stop.go)
   lines 55–103 check runtime identity and shutdown evidence before recording
   exit. Service shutdown uses the backend or an existing durable exit in
   [ordinary](../../internal/hostruntime/persistent_checkpoint_shutdown.go)
   lines 74–122 and [transition](../../internal/hostruntime/checkpoint_transition_terminal_shutdown.go)
   lines 32–72 paths.
6. [Recovery](../../internal/hostruntime/checkpoint_exit_recovery.go)
   lines 70–193 checks the prepared and launched identities and validates
   resources before intent, drains before a fresh receipt, then repeats
   the drain before ownership settlement. [Linux recovery](../../internal/hostruntime/persistent_recovery_linux.go)
   lines 61–73, 199–221 and 623–646 checks the host boot and helper absence
   and refuses a still-matching live process. A reused PID requires different
   start ticks. A failed process read other than absence fails the check.

## Cancellation boundaries

- [Capture](../../internal/hostruntime/checkpoint_backend_linux.go) lines
  209–269 and 299–304 uses pinned files, exact sizes, disk cloning and
  size-limited memory and state copies. [Store verification and publication](../../internal/checkpoint/store.go)
  lines 474–508, 599 and 646–665 check cancellation between reads and
  around provenance publication. These checks cannot interrupt a blocked
  read, clone or sync. The two process waits and the 15-second cleanup
  context do not bound every individual system call.
- Once stop starts, it must finish ownership cleanup or return an error.
  Cancellation after exit can leave the suspend intent for recovery.
  [Transition dead-owner settlement](../../internal/hostruntime/checkpoint_transition_terminal_dead.go)
  lines 98–140 decides cancellation at the completion stamp. An existing
  durable receipt uses the [separate 30-second allowance](../../internal/hostruntime/receipt_deadline.go)
  at lines 8–40 to finish bookkeeping.

## Reproduction and limits

Go 1.27.3 built the test binary for Linux arm64 with CGO disabled. A
disposable Alpine container ran as root with networking disabled and an
executable private tmpfs following the [test environment](../testing/hostruntime-test-environment.md).
All 24 selected tests passed three times with no skips. Native macOS arm64
and Linux amd64 vet passed. In a protected Linux test environment run

```sh
go test -p 1 -v -count=3 -timeout=3m ./internal/hostruntime \
  -run '^Test(CheckpointExitBoundary|PersistentSessionCheckpoint.*|CheckpointContextReaderCancellation|CheckpointLoadRequiresPausedOwnershipBeforeResume|CheckpointPauseAndSnapshotFailureIsFinalAndNamed|PersistentSessionOwner.*|PersistentSessionInspectProbeFailureIsNoExit|SuspendReceiptProof|DeadResume.*|TransitionDeadExecutor.*|TransitionGracefulStopBindsExactRuntimeAndReplays|TransitionServiceShutdownRecordsTypedExitOnly|SuspendFailureAfterIntentIsTypedAndRetained|SuspendFailureStagesAfterCapture|PidfdLivenessProbeIsTheOnlyPollGuard)$'
```

The child fixture uses sleep processes and a directory standing in for
cgroup files. Dead-owner tests inject resource proof callbacks. No lab
machine, Firecracker guest, live cgroup or installed helper was exercised.
A live drill is still needed for those claims. The tests give no guarantee
that arbitrary blocked input can be interrupted.

## Late reads and artifact syncs

On 25 December 2026 the [store](../../internal/checkpoint/store.go) and
[Linux capture reader](../../internal/hostruntime/checkpoint_backend_linux.go)
gained a cancellation check immediately after reading. A read can return
both bytes and an error. Go's `io.Copy` writes those bytes before processing
the error. When cancellation is observed, both readers now return zero
bytes and preserve any underlying error other than EOF.

All five [store subtests](../../internal/checkpoint/store_test.go) passed
under the race detector with no skips. Linux vet passed.

| Test | Cases | Observed result |
| --- | --- | --- |
| `TestStoreCancellationDuringCopyRemovesOwnedStaging` | Root read returns data alone, with EOF or with unexpected EOF after cancellation | No artifact write. The first two cases returned cancellation and the third preserved unexpected EOF. |
| `TestStoreCancellationAtArtifactSync` | Cancellation at successful root or final state file sync | Publication stopped before checking the next source or writing the manifest, respectively. |

In every case the durability hook recorded no further publication operations
after cancellation and the store directory was empty after cleanup. The
tests inject cancellation at return boundaries. They provide no timing
bound for a blocked system call. [Operational handling](../runbooks/checkpoint-fault-gates.md#blocked-checkpoint-io-ckp-24)
still needs an installed drill. CKP-24 remains open.

### Hosted Linux verification

At `d9d7e2d90` the [checkpoint job](https://github.com/Shapehost/shapebox/actions/runs/51773505757/job/160056275044)
recorded a pass for each of the five store cases above. The
[host runtime job](https://github.com/Shapehost/shapebox/actions/runs/51773505757/job/160056274694)
also passed the pre-cancelled read and all six cases of
[`TestCheckpointContextReaderAfterBlockedRead`](../../internal/hostruntime/checkpoint_backend_linux_test.go).
Each cancelled read produced zero destination writes, including the two
cases that preserved a source error. The live control copied all four
bytes in one write when the source returned data and EOF together.

The host runtime job skipped `TestTransitionSpawnGuardRefusalSettlesOnRealBoot`.
The reader fixture controls when the blocked read returns. It cannot
establish a kernel I/O deadline or a real boot outcome.
