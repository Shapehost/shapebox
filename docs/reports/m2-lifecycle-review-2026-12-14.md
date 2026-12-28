# M2-03 lifecycle evidence, 14 December 2026

**Keep M2-03 in progress.** The current database and worker tests cover
lifecycle replay and accounting. Two installed checks from the [November
audit](m0-m2-m4-exit-gate-audit-2026-11-30.md) remain open. A reviewer
needs a measured cancellation during a live launch and serial diagnostics
attributable to the tested runtime.

## Evidence by requirement

| Requirement | Evidence | Limit |
| --- | --- | --- |
| Create, stop and delete | The [R8 drill](r8-fresh-install-drill-2026-12-13.md) at `eb20ab604` recorded running generation 1, deleted generation 2 and no remaining VMM, namespace or matching link alias. | One nested installation. The separate post-resume snapshot stall remains recorded. |
| Cold start and replay | [Cold restart](m2-cold-restart-2026-11-11.md) and [running delete](m2-running-delete-2026-11-11.md) exercised retained images, stop before delete and replay after service restart. | Historical builds. Repeat with the selected release. |
| Idempotency, generation, assignment, commands and durable operations | [Create retries](../../internal/machines/create_retry_integration_test.go), [delivery](../../internal/machines/delivery_integration_test.go) and [restart](../../internal/machines/restart_integration_test.go) covered failed commit, lost reply, stale generation, mixed assignment, immutable receipt, historical replay and conservative reservation release. | Current PostgreSQL and synthetic node observations. Installed interruption and power-loss tests remain separate. |
| Bounded cancellation | The [persistent runtime](m2-persistent-linux-runtime-2026-11-07.md) survived disconnection after durable intent, replayed the same child and stopped a second guest during graceful shutdown. | Neither case demonstrates cancellation while a launch is in flight. |
| Serial diagnostics | Six Linux tests below covered retention across helper death, rotation, escaping, pruning and refusal of unsafe paths. The [December archive](m5-lab02-purge-l-w6-2026-12-06.md) recorded four console files. | The test producer was a shell child. The archive establishes file presence and modes only. |

## Current verification

All checks below used clean archives of
`44d9bbe80a6612312639a908773958247ee64fb5` and Go 1.27.3.

- The coordinator ran 14 PostgreSQL tests twice under the race detector
  on macOS ARM64. All 28 passed in 20.358 seconds without skips. The
  disposable loopback PostgreSQL 16.16 cluster was stopped and removed.
- The native race selection passed six hostruntime and two localhelper
  tests. Three historical console layout checks passed under each of
  two teardown profiles. One nodeclient test passed and seven failed
  because journal directories require Linux `openat2`. This combined
  macOS command exited nonzero.
- All eight nodeclient tests and all six [console tests](../../internal/hostruntime/console_tail_linux_test.go)
  passed without skips on Linux `6.8.0-100-generic` ARM64. The static
  binaries ran without race detection in a disposable Alpine container
  with networking disabled, read-only root, private tmpfs and an 850 MiB
  memory limit. No OOM occurred and the container was removed. The local
  image ID was `sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc`.

Use an isolated database for the first command. The second reproduces
the native selection including the platform restriction.

```sh
go test -p 1 -race -v -count=2 -tags integration -timeout=20m \
  -run '^Test(CreateCrashBeforeCommitLeavesNothingAndRetries|CreateRetryAfterCommitBeforeAck|CreateRetryAfterAckBeforeObservationAndStaleCommands|ReservationReleaseRequiresProvenTerminalState|DeliveryAckIsImmutableReceivedOnly|DeliveryRejectsChangedAuthorityAndCrossNode|CommandReceiptTupleCannotMixAssignments|CommandReceiptCommitConfirmation|StopDesiredAuthorityCompletionAndConservativeReservations|StopRejectsUnstartedAssignment|StopAndDeleteCommitConfirmation|ColdRestartIncarnationsComputeAndHistoricalIsolation|N3InterruptedCreateDeleteReplay|N3InterruptedCreateDeleteSettlementRetry)$' ./internal/machines
go test -v -p 1 -race -count=1 -run '^Test(GenerationChangeRejectsReplayWithoutRelaunch|LaunchStageMetricsFakeRun|LaunchStagesAreDiagnosticStages|PersistentBootEntersEveryLaunchStage|PersistentObservation.*|RuntimeRestartDispatchBindsRetainedPredecessor|RuntimeInspectStopPreserveOperationScope|ReceiveCommandPersistsBeforeAckAndRetriesAcrossRestart|DeletedObservationReceiptRequiresReleasedReservations|LifecycleReceivesStartsAndNeverResurrectsTerminal|LifecycleAssignmentFailureDoesNotStarveStop|AuthorizedStopRecoversLostCompletionReply|AuthorizedStopResumesLostHelperReplyWithFreshGrant|LifecycleRecoversStopAckBeforeHelperOrChangedDesired|LifecycleCommandsSerializeWithoutClientLock|M5ConsoleTail.*|CheckConsoleTailShape)$' \
  ./internal/hostruntime ./internal/localhelper ./internal/nodeclient ./internal/m3teardown
```

Build each Linux binary with `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -p 1 -c`
and an explicit output filename. Run with a [private temporary directory](../testing/nodeclient-test-environment.md)
on Linux.

```sh
./nodeclient -test.v -test.count=1 -test.timeout=3m -test.run '^Test(ReceiveCommandPersistsBeforeAckAndRetriesAcrossRestart|DeletedObservationReceiptRequiresReleasedReservations|LifecycleReceivesStartsAndNeverResurrectsTerminal|LifecycleAssignmentFailureDoesNotStarveStop|AuthorizedStopRecoversLostCompletionReply|AuthorizedStopResumesLostHelperReplyWithFreshGrant|LifecycleRecoversStopAckBeforeHelperOrChangedDesired|LifecycleCommandsSerializeWithoutClientLock)$'
./hostruntime -test.v -test.count=1 -test.timeout=3m -test.run '^TestConsole(TailSurvivesHelperDeath|TailRotationCapsAndEscaping|TailPrunesRuntimesAndOwners|TailRefusesUnsafeLocations|TailCreateRefusesPlantedSymlink|EscapeEveryByte)$'
```

## Remaining installed evidence

1. [Start](../../internal/hostruntime/persistent.go) and
   [restart](../../internal/hostruntime/persistent_restart.go) derive their
   launch contexts from the manager lifetime and use the earlier of the
   request deadline and 90 seconds. That deadline alone does not bound
   every wait or prove cleanup. During an authorized lifecycle run, record
   the operation, stage reached after spawn, cancellation source, deadline,
   observed return and cleanup times, durable state and replay outcome.
   Require verified exit before releasing compute. Preserve holds on
   ambiguity and verify that replay cannot launch a duplicate.
2. On the same build, match a known harmless guest marker to the correct
   runtime's [local console tail](../../internal/hostruntime/console_tail_linux.go).
   Verify escaping, restricted modes and rotation at 32 KiB per file,
   with at most two files per runtime. Report counts and a digest only.
   The tail is best effort. Host power loss can discard buffered writes.
   Keep the [LW4 interruption cases](../runbooks/lw4-create-family-kills.md)
   and the separately authorized power drill distinct from this evidence.

## Terminal journal publication and cleanup retry

At `f2cf76d611fd96df5289c3de86af67e6131b2d00`, 11 focused tests passed
three times on offline Colima Linux ARM64. The two
[regression tests](../../internal/hostruntime/persistent_terminal_linux_test.go)
use synthetic backends and Linux filesystem locks.

- With an occupied `.stopped.json`, failed startup, ordinary stop,
  authorized stop and cleanup after failed inspection all returned a
  publication error without a valid stopped observation. The manager
  preserved the existing file and replay required recovery.
- When the backend could not confirm exit, the manager returned both
  cancellation and cleanup errors, retained the session and profile lock,
  excluded a second owner and wrote no terminal record. A successful stop
  retry recorded a failed startup with verified cleanup and released
  ownership. Replay returned the same stop timestamp without relaunch.

These checks cover the manager's immediate result. The helper and node
client already suppress status on error. This drill did not demonstrate
premature compute release. A late close or directory sync failure could
still leave a readable record. Neither failure nor power loss was injected.
M2-03 still requires installed post-spawn cancellation and guest console
evidence as described above.

## Cancellation during launch record release

Before `07e7cccde`, canceling the launch context at the end of the
record release started a real test child. The regression test reaped it
and failed. [The launch helper](../../internal/hostruntime/persistent_linux.go)
now checks the context again after the filesystem work and before
calling `Start`.

On offline Linux ARM64, 16 focused hostruntime tests passed three times
each without skips. [TestGuardedSpawnCanceledDuringCommit](../../internal/hostruntime/persistent_unspawned_linux_test.go)
released the record, canceled the context and observed `context.Canceled`
with no child. It then called the same restoration helper used by the
launch error path and read back the original record.

Cancellation can still arrive after the final check. This fixture does
not measure cancellation after spawn, live VMM cleanup or client disconnect.
The installed M2-03 requirements remain open.

## Owned child cancellation and console attribution, 15 December

At `1c6ef7c3f`, the [Linux fixture](../../internal/hostruntime/persistent_console_linux_test.go)
combined an owned child, an injected cancellation during startup and
replay of the failed launch. A source check confirms that the persistent
boot code routes both output streams to the bounded serial writer and
selects the workspace and runtime before guarded spawn.

The fixture filled the first file with 32 KiB before spawning a shell
child. After seeing its escaped output from both streams under the expected
owner and runtime, the test checked the live pidfd, canceled the context
and supplied the resulting error to the manager's failed launch path.
The session signaled and reaped the child, synced two regular files used
as retained disks and verified both source files. The manager released
the lock and replayed the same stopped observation without launching
another child. No marker appeared in any of the three lifecycle records.
A sibling runtime and the same runtime name under another owner retained
their original tails.

The two mode-0600 files totaled 32,796 bytes after rotation. The 28-byte
escaped marker had SHA-256
`044328ab3cd2e2e285c5719d00565306285983cd831ae77c58c59050e83b4a5f`.
One run measured 840.795 microseconds from cancellation through manager
return. This is a fixture observation. It establishes no production
deadline.

On isolated Linux ARM64 with Go 1.27.3, both checks and eight existing
console and cleanup cases passed under the race detector. Both new
checks also passed 25 shuffled runs each. To repeat the focused tests
in the [Linux root fixture](../testing/hostruntime-test-environment.md),
run `go test -race -count=25 -shuffle=on -run '^TestPersistentConsole' ./internal/hostruntime`.

This test injects the cancellation error directly. It does not exercise
Firecracker, a guest, API cancellation propagation, real network or
cgroup removal, or reservation release. Both installed M2-03 checks
remain open.

At `7a1dc3790`, the [CI guard selection](../../.github/workflows/ci.yml)
included `TestPersistentConsoleBindingGuardBeforeSpawn` and excluded the
child process fixture. The local Linux ARM64 run recorded 65 passing
top-level guard tests under the race detector. The parser checks direct
assignments inside the guarded boot function. Replacing the stdout
assignment with a comment and adding the same assignment in an unrelated
function failed the guard.

The isolated shell child used an empty environment and `/bin/sleep`.
The ten focused cases and 25 shuffled repeats of the two new checks
passed again under the race detector. The two files had the same total
size and the marker digest matched the earlier run.

## Stop completion after rollback, 16 December

At `708361b8c`, a [rollback test](../../internal/machines/stop_shutdown_integration_test.go)
retained the stopped observation, rolled back completion, then changed the
pending stop revision to one. Resubmitting the same result released compute
and returned success despite the missing first transition.

First completion now locks the stop and checks the pending operation and
reservation before writing revisions one and two. The test changes the
project, request body, digest, observation, revision and three resource
quantities individually. Each refusal retains compute and writes no
transition or transition event. Restoring the original rows allows one
completion and an identical replay. The [running delete test](../../internal/machines/running_delete_integration_test.go)
also checks that a consistent request naming a different deletion fails.
Both a preexisting user stop and a stop created by deletion still work.

The following selection passed 14 top-level tests with Go 1.27.3 on
macOS ARM64 and a disposable PostgreSQL 16.16 cluster.

```sh
go test -tags=integration -race -v -count=1 \
  -run 'Test(Stop|Shutdown|RunningStop|RunningDelete|ConcurrentUserStop|ColdRestartIncarnations|TeardownOwnerImplicitStop|CandidateDeliveryObservation)' \
  ./internal/machines
```

The [Paris drill](r8-fresh-install-drill-2026-12-15-sixth.md) recorded
orderly shutdown and deletion and checked two console filenames.
The database test uses synthetic observations. It leaves installed
[interrupted shutdown](../security/findings-register.md#lnx-24),
[live launch cancellation](launch-cancellation-2026-12-16.md) and serial
content attribution open. It enables no retry.

## Restart and cleanup authority on 27 December

At `bef37f207` restart locks the retained reservation and completed stop
against the previous command and current machine assignment. Previously,
a changed charge could pass quota checks based on the old command, then
prevent delivery after the new incarnation committed.

The [reservation test](../../internal/machines/restart_integration_test.go)
at `9be76c860` changes CPU, memory, disk and disk release separately.
Each attempt must conflict without consuming the request key or changing
the hold. After repair, the same key must admit one deliverable successor
and replay its assignment.

Stop and delete also authenticate again immediately before signing. An
overlap certificate can expire while the node waits for a row lock.
The [expiry test](../../internal/machines/cleanup_grant_expiry_integration_test.go)
at `eff17f890` observes each machine and operation wait in PostgreSQL,
ends overlap, requires an empty unauthorized result and then verifies
the same pending cleanup with valid identity. Cleanup remains independent
of admission readiness.

Both named PostgreSQL tests await hosted execution. See also the
[launch and handoff cases](launch-cancellation-2026-12-16.md#final-inspection-and-restart-handoff-on-27-december).
Neither fixture establishes installed acceptance.
