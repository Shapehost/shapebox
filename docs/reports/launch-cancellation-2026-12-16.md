# Launch cancellation during artifact preparation, 16 December 2026

**[LNX-25](../security/findings-register.md#lnx-25) remains open.** At
`1f30703b4`, Linux fixtures verified where artifact preparation stops
when a launch loses its remaining time. The [failed Paris start](g2-lnx25-2026-12-15.md#evidence-and-decision)
predates these checks. A [later installed start](r8-fresh-install-drill-2026-12-15-sixth.md)
reached Running. Neither run tested this revision under cancellation.

## Copy and clone boundaries

The [artifact tests](../../internal/hostruntime/launch_artifact_cancel_linux_test.go)
reproduced two problems on the earlier `b4920adeb` source.

| Case | Earlier behavior | Result at `1f30703b4` |
| --- | --- | --- |
| Cancellation before copying | The copy created an empty destination. | The call returned `context.Canceled` without creating the file. |
| Clone returned success after the deadline | The timer advanced to root or data verification. | Both cases returned `context.DeadlineExceeded` in the clone step. The timer attributed one simulated second to cloning. |

The clone callback wrote fixture bytes to a real file and waited for a
synthetic deadline. The source and staged file retained the expected
bytes. This exercise used Go's simulated clock and a substitute for
`FICLONE`. It cannot measure physical clone latency.

The [copy](../../internal/hostruntime/runner_support_linux.go) and
[clone](../../internal/hostruntime/storage_linux.go) paths also check
cancellation after exclusive file creation. An empty disk left at that
point would fail the stop path's disk check. Before writing, the code
may remove the placeholder only if the open descriptor and directory
entry identify the same empty, singly linked regular file owned by the
effective user. It syncs the directory after removal. This relies on
the existing workspace lock.

Each of `root.ext4`, `data.ext4` and `vmlinux` exercised six cases.
The unchanged placeholder disappeared and the prelaunch disk check
accepted its absence. A replacement, nonempty file, hard link or
symbolic link remained in place for recovery. A missing entry preserved
the lookup error. All five exceptional cases returned both cancellation
and a recovery requirement. The clone callback never ran in these cases.

## Directory sync and launch order

The [directory tests](../../internal/hostruntime/launch_directory_cancel_linux_test.go)
exercised the [production loop](../../internal/hostruntime/persistent_linux.go)
on a temporary jail tree. Cancellation before entry attempted no sync.
Cancellation after the first, fourth and seventh successful directory
syncs stopped at the jail, an intermediate directory and the workspace
respectively. The last case caught cancellation before the caller could
advance to setup. An injected I/O error stopped the third attempt. A
successful run synced all seven directories in order. Invalid workspace
boundaries were rejected before any sync.

The [order guard](../../internal/hostruntime/persistent_create_interrupt_linux_test.go)
checks that the loop call precedes kernel intent, owner-lock inheritance
and network setup. This is a source check. The fixture did not create
kernel resources or launch Firecracker.

## Reproduction and limits

Go 1.27.3 cross-compiled a Linux ARM64 test binary on macOS ARM64. The
disposable Colima container ran as UID and GID 65534 with networking
disabled, all capabilities dropped, a synthetic machine ID and temporary
in-memory storage. The container received the binary and the Go source
files read by the order guards. Three shuffled runs passed 51 top-level
test executions with zero skips, including 54 placeholder subtests and
21 directory subtests across the three runs. Both Linux vet modes passed.

The equivalent package commands on an isolated Linux ARM64 worker are

```sh
export CGO_ENABLED=0 GOMAXPROCS=2
pattern='^Test(LaunchDirectorySync|LaunchArtifactCancel|Reflink|CanceledClone|PinnedCopies|LaunchStage|PersistentBootEntersEveryLaunchStage|CreateInterruptDriverMirrorsProductionOrder|PersistentDiskFlush|PersistentStopBeforeJailCreation)'
go test -count=3 -shuffle=1797395049374637284 -run "$pattern" -v ./internal/hostruntime
go vet ./internal/hostruntime
go vet -tags integration ./internal/hostruntime
```

Cancellation takes effect at checks between operations. An in-flight
system call can still outlast the deadline. The launch budget and grant
limits are unchanged. A clean compute stop alone cannot establish
the integrity of staged disks. A retained file may still need verification
or disposal. The installed drill must capture stage timings, rule out a
duplicate launch, account for retained disks and ownership during cleanup,
and verify resource release after deletion.

## Caller cancellation before helper dispatch

At `519be2393`, the start handler passed the HTTP request context to the
generation check before applying the grant deadline. With a 150-second
caller deadline, that check saw 150 seconds even though the grant expired
after 90. When a generation check or ownership inspection returned a
matching result after caller cancellation, both handlers still invoked
the test manager. This did not demonstrate a real VM starting or stopping.

Generation verification and launch now share the earlier deadline.
The start and authorized stop handlers check cancellation before preflight
or inspection and again before dispatch. The existing grant expiry checks
still apply. The [start tests](../../internal/localhelper/runtime_start_boundary_test.go)
and [stop tests](../../internal/localhelper/runtime_stop_boundary_test.go)
use simulated time, signed requests and managers that ignore cancellation.
A caller deadline during either check prevents dispatch. The last valid
instant before grant expiry still allows a call. Ten shuffled runs passed
under the race detector on Go 1.27.3 and macOS ARM64.

```sh
go test -race -count=10 -shuffle=on -run '^TestRuntime(Start|AuthorizedStop)' ./internal/localhelper
```

These checks cannot interrupt a blocking system call or establish what
happened after dispatch. No automatic retry or post-exit verification
attempt was enabled. Installed cancellation, cleanup and interrupted stop
recovery remain open.

## Restart and local snapshot restore routes

At `db70d1372`, cancellation inside the fleet capacity check still
allowed a restart route to reserve compute. A local restore published a
new route, a snapshot reference and an owner record. A restore retry
with a route already present also wrote the reference and owner record.

Restart and restore now recheck cancellation after admission and history
checks before publishing a route. The [Linux fixture](../../internal/hostruntime/fleet_route_cancel_linux_test.go)
verified that the stopped owner kept 768 MiB of disk with no added
compute. An already published restart retained its existing compute
reservation. A canceled restore left a prior route intact and wrote no
new reference or owner record. A fresh request using the same restore
specification reached reference publication and blocked snapshot deletion.

Three shuffled runs of the following selection passed on Linux ARM64
with Go 1.27.3. The isolated container ran as UID 0 for journal ownership
with no capabilities, network or host mounts.

```sh
go test -count=3 -shuffle=on -run '^TestFleetCanceled(CreateReservations|RestartRoute|SnapshotRestoreRoute)$' ./internal/hostruntime
```

The container could not change cloned disk ownership. The retry fixture
therefore stops before cloning. It covers neither an already prepared
disk pair nor a completed guest launch. An in-flight route write can
still finish after cancellation. Existing recovery rules apply.

## Unix socket disconnect during generation verification

The [Unix socket test](../../internal/localhelper/runtime_start_unix_test.go)
sends a signed start request over HTTP to the runtime handler. A real
client disconnect cancels the server request. When the start is the only
waiter, the verifier receives cancellation and the handler waits for
observer cleanup. The manager receives no start call.

To exercise sharing, an earlier generation check holds the verifier while
a start and a heartbeat queue for the next fresh check. Disconnecting the
start leaves the heartbeat able to complete. Disconnecting the heartbeat
leaves the start able to dispatch exactly once. Each case uses two checks
in total, including the initial one.

Ten shuffled runs passed with the race detector on macOS ARM64 using
Go 1.27.3.

```sh
go test -race -count=10 -shuffle=on -run '^TestRuntimeStartUnix' ./internal/localhelper
```

The test uses the production coalescer and HTTP handlers with a scripted
observer and a fake manager. The plain Unix listener does not exercise
Linux peer credentials, installed disk verification or VM cleanup.
HTTP carries the disconnect signal. The earlier deadline tests exercise
the grant and request clocks inside the handler.

## Disconnect during preflight and disk handoff

The [launch contexts](../../internal/hostruntime/launch_context.go) keep
the manager's runtime values and use the earliest of the request deadline,
service deadline and 90-second limit. A caller disconnect cancels profile
verification and initial disk sealing. The manager checks the request
directly before writing an intent, even if the cancellation callback
has yet to run. The same check follows restart disk handoff, before
the launch marker. An ongoing handoff retains the original service
and deadline limits. An already committed launch still records its outcome.

At `511de63d0`, a Linux ARM64 test disconnected during the first of
two file copies. Both successor files verified. The retired handoff had
no launch marker and the next preparation reused the pair without another
copy. This fixture uses ordinary copies instead of XFS reflinks.
[Shutdown tests](../../internal/hostruntime/persistent_shutdown_linux_test.go)
canceled the caller during file, job and exec drain. No shutdown intent
was published and the existing recovery fence continued to refuse replay.

The first combined run could not create the inventory fixture under a
read-only home directory. With a temporary in-memory home, three shuffled
runs passed all 27 top-level executions across the nine selected tests.
The container had no network, capabilities or host mounts. It was removed.
The two context tests also passed ten race-enabled runs on macOS ARM64.

```sh
pattern='^Test(FleetCanceled(CreateReservations|RestartRoute|SnapshotRestoreRoute)|AuthorizedStopCancellationDuringGuestDrain|PersistentLaunchContexts|PersistentLaunchBudgetNotRenewed|RestartDisconnectDuringHandoff|RestartHandoffPreservesBothRetainedImages|RestartPartialPairRebuildAndCommittedRetirementRecovery)$'
go test -count=3 -shuffle=on -run "$pattern" ./internal/hostruntime
```

This does not prove that cancellation can interrupt an in-flight write.
Installed guest launch, exit recovery and physical reclamation remain open.

## Cancelled repair of an incomplete restore route

At `2ea23adfb`, a cancelled restore returned cancellation but removed
the zero-length route before reaching admission. The [regression test](../../internal/hostruntime/persistent_snapshot_restore_liveness_linux_test.go)
failed when it inspected the missing file. The same revision passed ten
shuffled race runs each of the Unix disconnect, launch context and launch
budget tests on macOS ARM64.

At `77e39ccaf`, restore checks cancellation after taking the fleet lock
and validating the request. It checks again immediately before unlinking
a torn route. The test exercised both checks, found the empty file still
present and completed replay with a fresh context. Once unlink begins,
directory sync still runs to completion.

Three shuffled runs of both tests below passed on Linux ARM64 with Go
1.27.3. The isolated container used a temporary filesystem and copied
the small disks because cloning was unavailable. The image had no machine
ID. Neither selected test required host generation observation. The
container was removed. Installed recovery remains open.

```sh
go test -count=3 -shuffle=on -run '^Test(SnapshotRestoreTornRouteRemovedOnlyBeforeLaterRecords|FleetCanceledSnapshotRestoreRoute)$' ./internal/hostruntime
```

## Combined verification on 17 December

At `337b0796a`, after integrating the #1218 merge, three shuffled
race-enabled runs on macOS ARM64 passed all nine executions of
`TestPersistentLaunchContexts`, `TestPersistentLaunchBudgetNotRenewed`
and `TestRuntimeStartUnixCancellation`. A test overlay put the temporary
Unix socket under the job's scratch directory.

The Linux ARM64 run combined the nine tests from the disconnect and
handoff section with `TestSnapshotRestoreTornRouteRemovedOnlyBeforeLaterRecords`.
Three shuffled runs passed all 30 executions without skips. This isolated
container used temporary storage and only the CHOWN, DAC_OVERRIDE and
FOWNER capabilities for fixture ownership. It had no network or host
mounts and was removed. The handoff test calls the preparation helper
directly. A full manager retry, installed cancellation and physical
reclamation still need evidence for LNX-25.

## Manager retry after disconnect

On 25 December the [handoff fixture](../../internal/hostruntime/persistent_restart_test.go)
added three calls to `PersistentManager.Restart` after disconnect during
the first copy. Each uses a fresh manager over the retained workspace.
The exact command must reach profile validation, where the fixture's
zero UID prevents launch. A different command digest or another successor
must fail the lineage check first. All three must release the workspace
lock, preserve both disk identities and hashes and leave the predecessor
as the only runtime history entry.

The [Linux runner](../../scripts/lab/stop-verification-joint-test.sh)
requires those results alongside the original cancellation cases.
At `73789f714` the [isolated Linux job](https://github.com/Shapehost/shapebox/actions/runs/51735507223/job/159934108786)
passed `retry`, `changed_command` and `other_successor`. The exact retry
stopped at profile validation as expected. Successful admission, a real
VM restart and installed cleanup remain open.

## Interrupted create on 26 December

At `71c6c0cfc` the [offline review](../../scripts/lab/r8_create_review.py)
accepted data verification time during the Firecracker copy and an initrd
copy as the longest interval during the root clone. Both would require
work after the reported interruption. The reviewer now rejects both.
A temporary comparison fed 156 simulated Go timer events and their
legacy projections to the reviewer. All passed across four timing
patterns at all 19 stops without an initrd and 20 with one. This checks
rounding and ordering with a simulated clock.

The helper checks the deadline when workspace creation returns, before
the kernel copy starts. Copy and clone check again after changing file
ownership and before changing mode. A blocking call can still overrun.
The launch timing race tests passed and the Linux tests compiled.
At `7abeef95d` the [Linux job](https://github.com/Shapehost/shapebox/actions/runs/51899626723/job/160459800342)
passed both executable and disk cases. The separate opt-in
`TestTransitionSpawnGuardRefusalSettlesOnRealBoot` was skipped.
The two completed cases check
that cancellation preserves the original mode using the same owner.
They cannot independently confirm the ownership syscall ran.

The [reservation test](../../internal/machines/start_retry_integration_test.go)
passed three race runs on PostgreSQL 16.16. Both a rollback and a lost
commit reply returned an empty grant. Retrying the acknowledged create
preserved the receipt and reservation. Fresh authorization succeeded
before the running observation and was refused afterwards. Stop
completion released compute and delete completion released disk.
Replaying deletion preserved the release time. The observations were
synthetic. The original timeout remains unexplained and installed
launch, cleanup and resource absence still need independent evidence.


## Ownership boundary on 26 December

At `86f1135cd` the disk clone path checked the deadline after verification,
then updated the stage timer before changing ownership. Cancellation
during that update could still reach the ownership syscall. The shared
metadata helper now checks the context on entry and again between the
ownership and mode changes. This cannot interrupt a syscall in progress.

The [Linux fixture](../../internal/hostruntime/launch_artifact_cancel_linux_test.go)
cancels during the transition from root or data verification to setup.
It uses a small synthetic clone and requires the same root-owned inode
and mode afterwards. The two other cases change both UID and GID on a
private file. They cancel when the open descriptor first shows the new
owner and require the original read-only mode to survive. Hosted results
are pending. These checks do not prove installed cleanup or real reflink
performance.

The clone path also checks the context after recording the transition
to cloning, either file sync and verification. Cancellation before
cloning invokes the existing empty-file identity and cleanup checks.
The fixture closes a test descriptor at each sync boundary and moves
a synthetic disk before verification. A late sync or verification
would return a file error instead of cancellation. The launcher checks
again before opening the jail directory after the final setup transition.

## Final inspection and restart handoff on 27 December

At `d969b8565` create and restart check the service context and absolute
deadline after the last backend inspection. The final local checks can
finish after the deadline even when inspection returns success. On expiry
the manager follows the existing live launch cleanup path. An unconfirmed
stop keeps ownership. A client disconnect alone after durable intent still
allows an on-time launch to settle.

At `4d9cc9fca` restart checks cancellation before copying and changing
metadata, before the directory sync and before advancing preparation,
successor and retirement work. Once removal begins it must finish recording
its outcome. A syscall or journal sync already in flight can finish late.

The isolated [Linux job](../../scripts/lab/stop-verification-joint-test.sh)
requires the following results. Hosted execution remains pending.

- [TestPersistentLaunchFinalInspection](../../internal/hostruntime/launch_context_test.go)
  rejects successful inspection after expiry or service shutdown and
  preserves an on-time result after client disconnect.
- [TestFailedLiveLaunchCleanupRetry](../../internal/hostruntime/persistent_terminal_linux_test.go)
  retains the owner lock through failed cleanup and retries the stop.
- [TestRestartDeadlineDuringHandoff](../../internal/hostruntime/persistent_restart_deadline_linux_test.go)
  expires the request or service deadline during each disk copy. The late
  clone must retain its test mode, both predecessor seals must survive,
  and retry must rebuild both disks before retiring the old owner.

L04 still needs a measured installed launch, cancellation, cleanup and
independent resource inventory under the approved workload.
