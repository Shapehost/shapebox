# Interrupted class (ii) upgrade review

The [private classifier](../../internal/serviceinstall/upgrade_interruption.go)
identifies the next evidence to inspect for one unfinished attempt in the
[offline journal format](node-service-upgrade.md#linux-journal-scan-for-offline-fixtures).
It returns no executable plan, rollback permission, new receipt or replacement
authorization. Every outcome leaves the installation and its journal untouched.
The grant remains consumed from intent onward.

The caller supplies an independently authenticated installation history up
to the last settled receipt, the complete enumeration of one additional
directory, the reviewed plan digest, the node identity and the verified
historical observation at intent. The prior history's pending status applies
only to that settled prefix. The caller must establish the current reopen
and pending marker states separately. Failure to establish absence is never
proof of absence.

| Last durable stage in [§3.4](node-service-upgrade.md#34-apply-class-ii-the-other-classes-are-subsets) | Evidence to inspect |
|---|---|
| 2, intent | Reconcile staging and preserve the staged release. |
| 3–4, staged or admission closed | Verify admission and the actual node, helper, frozen tasks and drain state. The node stop may have finished before its record was written. |
| 5–10, helper quiescent through helper verified | The helper stop may already have begun. Inspect backups and compare live files with both recorded forms. Retain for operator review if helper startup writes state or the old release falls below the applicable data floor. Count possible target startup from `swapped`, even if `helper_started` is missing. |
| 11–14, reopen intent through completed without a receipt | Retain for operator decision. The node may have admitted work. The reopen record alone is sufficient even before the pending write. |

A torn reopen record, pending evidence before reopen, unknown marker state,
missing stage, unrecognized file or invalid chain returns
`ErrRecoveryRequired` with no suggested inspection path. Preserve any
reopening evidence even when malformed. A terminal receipt belongs to
[settled replay](../../internal/serviceinstall/upgrade_plan_replay.go).
A rollback already in progress has a [separate diagnostic](#interrupted-rollback).

Settled replay reconstructs the target installation for both completed
and rolled-back attempts. Even a rollback immediately after intent must
describe a change that could have passed proposal review. For example, a
retirement policy that pins the old helper can prevent replacement. Replay
keeps the original installation pins after a valid rollback.

For a target with `helper_start_writes_state: true`, settled replay also
refuses a `rolled_back` receipt from `helper_quiescent` onward. The helper
stop may already have completed even if the stop record is missing. A
signed receipt alone cannot establish that the old helper stayed running.
The [history tests](../../internal/serviceinstall/upgrade_plan_archive_test.go)
check both successor proposals and signed histories at the records before,
at and after quiescence. These are offline checks with synthetic evidence.

## Shared service directories

Two installations with different DATA directories still manage the same
systemd units. [Installation](../../internal/serviceinstall/apply.go)
and [teardown writes](../../internal/nodeteardown/apply_linux.go) take
the exclusive DATA lock first and the system unit directory lock second.
Both locks are nonblocking. If the second lock is busy, the caller must
retry after the competing operation finishes. A teardown check or a
repeat read of a completed receipt needs no unit lock.

The [stopped interruption diagnostic](../../internal/serviceinstall/upgrade_interruption_release_linux.go)
also locks the forwarding configuration directory before its first
issuer request. It checks the original directory pins around the service
observation and before returning success. A changed pin or observed loss
of a lock requires recovery. The caller retains the original DATA lock.

Directory locks coordinate participating writers. Direct systemd commands,
independent freezer writers and mount changes still require external
control. This diagnostic grants no authority to restart a service, apply
a teardown plan or change a retained archive.

## Locked Linux review

The [private Linux reader](../../internal/serviceinstall/upgrade_interruption_linux.go)
checks the exclusive installation lock through Linux file descriptor information
before and after review. The caller must protect the DATA path and keep the
same lock continuously. The reader checks the named directory against the
historical installation identity, compares two bounded scans of the installation,
the entire upgrade journal and the pending marker, and rejects changes in
contents or file stamps. A pending marker must identify exactly the interrupted
plan and authorization and contain no terminal fields.

The inventory witness must cover the last settled receipt. The issuer chain
must include the exact signed grant for the interrupted attempt as well as
previous grants. From the first intent record, a valid signature and a retained
grant with the same ID but different bytes are insufficient.
The caller supplies the reviewed digest and independently trusted historical
observation. The reader verifies signed release archives and checks authority
at the original intent time. That historical check conveys no current authority.
Ordinary planning still refuses an unfinished directory, including one with a
completed stage but no receipt.

The [classifier tests](../../internal/serviceinstall/upgrade_interruption_test.go)
and [Linux tests](../../internal/serviceinstall/upgrade_interruption_linux_test.go)
use synthetic evidence. The Linux tests use temporary directories, local
witnesses and signed test releases. They cover lock ownership, interruption
after a rollback, pending marker transitions, cancellation and replacement of
files with identical bytes.

The [locked interruption tests](../../internal/serviceinstall/upgrade_interruption_risk_linux_test.go)
check helper startup writes and the current data floor at quiescence. They
also check the target rollback floor on either side of the swap and confirm
that reopen intent takes precedence. At reopen intent and at completion
without a receipt, the reader accepts a matching pending marker and refuses
a well-formed completion report for the same plan and authorization. Each
case checks that ordinary replay stays closed and the evidence is unchanged.

Active recovery checks the same [rollback decision](../../internal/serviceinstall/upgrade_interruption.go)
before inspecting a stopped swap or sampling the running candidate's
resources. A signed startup writer or a data floor above the installed
release blocks both paths. The candidate's own rollback floor applies
from `swapped` onward because startup can precede `helper_started`.
The [journal writer](../../internal/serviceinstall/upgrade_reopen_linux.go)
checks the authenticated predecessor again before recording rollback
intent. Independently, the [stage observer](../../internal/serviceinstall/upgrade_stage_observer_linux.go)
requires both an allowed stage (`swap_intent` or `helper_started`) and
the same rollback decision before it consults a service guard. Passing
these checks alone gives no authority to stop a service or replace a file.

The [stopped swap tests](../../internal/serviceinstall/upgrade_restore_linux_test.go),
[running candidate tests](../../internal/serviceinstall/upgrade_candidate_restore_linux_test.go)
and [observer tests](../../internal/serviceinstall/upgrade_stage_observer_linux_test.go)
use signed fixtures. They check that a refusal leaves the journal and
service files unchanged, with no recovery callbacks. The stopped swap
fixture also demonstrates that a higher candidate floor alone does not
block restoration before the candidate can start.

The journal review cannot detect evidence removed before observation.
The optional [file comparison](#backup-comparison-under-the-installation-lock)
requires a separate observer. Service health, workspace safety, installed
crash drills and a recovery procedure remain outstanding.

## Backup comparison at swap intent on 16 December 2026

At `65a9174c6` the [S08 test fixture](../../internal/serviceinstall/upgrade_backup_forms_test.go)
compared synthetic backups and current file contents after `swap_intent`
and before `swapped`. The classifier had to permit backup inspection.
Each backup had to match the installed bytes, mode and root ownership.
Each current file had to match either the installed or the projected
replacement form. The staged executable has its own new destination and
was outside this comparison.

Each run classified all eight combinations for the helper unit, node unit
and preflight file, plus all sixteen combinations with the forwarding
unit. These combinations test file recognition independently of write order.
All 46 refusal cases returned `ErrRecoveryRequired` without a partial result.
They covered missing, extra, misplaced or changed files, wrong permissions
or ownership, replacement bytes presented as backups, changed preflight
input, an incompatible data floor, a pending marker and other journal
stages. The checks left both input inventories unchanged.

Go 1.27.3 on macOS ARM64 passed 174 top-level upgrade test executions
across three shuffled race runs in 20.907 seconds with no skips. Both
vet configurations passed. To reproduce the recorded shuffle, run from
the repository root.

```sh
go test -race -v -shuffle 1797394698357037000 -count=3 ./internal/serviceinstall -run '^TestUpgrade'
go vet ./internal/serviceinstall
go vet -tags integration ./internal/serviceinstall
```

The test used in-memory file observations. It did not inspect a live
installation, establish exclusive service ownership or restore files.
It grants no rollback authority. S08 still requires the installed
[recovery checks](node-service-upgrade.md#recovery-outcomes-required-of-s08).

## Backup comparison under the installation lock

At `d47151839`, the [private Linux reader](../../internal/serviceinstall/upgrade_interruption_linux.go)
can request a file observation after both witness checks and a second
lock check. The caller must independently identify, pin and protect the
files throughout the review. The [comparator](../../internal/serviceinstall/upgrade_backup_forms.go)
requires every backup to match its original bytes, mode and root ownership.
It applies the following rules to the current files when the classifier
allows inspection.

| Last durable stage | Required current files |
|---|---|
| `helper_quiescent` or `helper_stopped` | All original |
| `swap_intent` | Each original or replacement |
| `swapped`, `helper_started` or `helper_verified` | All replacement |

The result identifies which files match the replacement. It cannot
establish write order. Any missing or unrecognized file, failed observation,
cancellation, detected lock loss or change detected by the final journal
scan discards the entire result. The caller must retain the lock continuously
between checks. Ordinary replay still refuses an
unfinished attempt.

The [combination tests](../../internal/serviceinstall/upgrade_backup_forms_test.go)
checked 144 stage and file combinations across both forwarding modes.
The [locked tests](../../internal/serviceinstall/upgrade_backup_forms_linux_test.go)
used disposable Linux journals and synthetic file observations. All 12
top-level tests matching `^TestUpgrade(BackupForms|Interrupt)` passed
three times on isolated Linux ARM64. The native macOS ARM64 upgrade suite
passed once with the race detector. No installed observer, rollback
authority or live service recovery was exercised.

## Release files during interrupted staging

At `2dd4dab6d`, the [Linux reader](../../internal/serviceinstall/upgrade_interruption_release_linux.go)
checks the installed agent and proposed replacement against the authenticated
digests. The caller must protect and independently pin the installation's
`/opt` directory and continuously hold the DATA lock. Each release directory
must contain exactly one root-owned, singly linked, mode 0555 agent file.

Before `staged.json`, the target directory may be absent or contain the
complete replacement. After that record, the replacement must be present.
An empty directory, partial agent, wrong digest or changed identity leaves
the attempt unresolved. A complete target without a staging record still
requires review. These reads cannot establish which process owns the
runtime and never start, remove or reuse an executable.

## Checking agents and backups in the same review

The [locked backup comparison](../../internal/serviceinstall/upgrade_interruption_linux.go)
now requires the pinned `/opt` directory as well as the DATA lock. It takes
the initial release identities before contacting either witness. Once the
witnesses and interrupted plan agree, the reader verifies both executable
digests before requesting the backup and current file inventories. It
checks both identities again after the observation. The caller must protect
the release tree and file inventories throughout. Any failed check discards
the entire comparison.

Previously the [Linux fixture](../../internal/serviceinstall/upgrade_backup_forms_linux_test.go)
returned a valid comparison in six cases at `swap_intent`. Either agent
could be absent, have the wrong bytes or be replaced with an identical
copy during file observation. The first four cases now stop before the
observer runs. Both replacements invalidate the result. A missing
`/opt` pin also stops the review. The tests used temporary release trees
and synthetic service files. They establish neither exclusive ownership
of the runtime nor permission to roll back.

## Interrupted rollback

The [rollback reader](../../internal/serviceinstall/upgrade_backup_forms.go)
accepts a single canonical `rollback_intent.json` after `swap_intent`,
`swapped`, `helper_started` or `helper_verified`. Stage 8 can fail before
the swap record is durable. The intent must name the same plan, original
receipt and authorization as its immediate predecessor and include the
digest of that exact record. The forward prefix must independently pass
the historical authority, helper write and applicable data floor checks.
Reopening evidence, a pending marker or an incomplete scan stops review.

Each live unit and preflight file may now match either recorded form.
A true result for a path means replacement bytes remain there. Every
original backup must still be present with its original contents, mode
and ownership, even when the live file already matches the original.
The [Linux reader](../../internal/serviceinstall/upgrade_interruption_linux.go)
checks both agents and the installation lock around the observation.
Changing the rollback intent, even by replacing it with identical bytes,
invalidates the entire comparison.

A match describes file contents only. It cannot prove the order of
renames, exclusive runtime ownership, health or a successful rollback.
No service action or journal mutation follows.

## Settled rollback with retained intent

The [offline reader](../../internal/serviceinstall/upgrade_plan_replay.go)
accepts a retained rollback intent only as the final stage of a
`rolled_back` receipt. The same four predecessor stages apply as for
[interrupted rollback](#interrupted-rollback). The intent must link to the
last forward record, and the receipt must list the intent and bind its
exact digest. The journal must contain exactly the listed stages, plan
and receipt. A missing, torn, unlisted or repeated intent stops replay.
Any reopening evidence also stops rollback replay. Earlier synthetic
receipts listing only forward stages remain readable when no extra record
exists. Never remove a retained record to obtain that form.

The [signed history checks](../../internal/serviceinstall/upgrade_plan_archive_test.go)
still apply the local and target floors and the helper write policy.
A successful rollback preserves the installed release and consumes the
original authorization. The retained target cannot be staged again.
A different successor still requires its own authorization. These checks
establish journal consistency only. Installed recovery must independently
verify both services and the actual restored files before issuing a receipt.

## Helper startup observations

The [Linux fleet fixture](../../internal/serviceinstall/helper_serve_linux_test.go)
starts the in-process helper twice with a persistent fleet, an explicit
base profile and no guests. It waits for a successful metrics request on
the Unix socket, verifies the fleet workspace and samples it before
startup, while serving and after shutdown. The first run creates the
fleet directory and profile binding. The second reopens this initialized
workspace. Both sockets must disappear after each shutdown.

The [snapshot](../../internal/serviceinstall/helper_workspace_linux_test.go)
includes the root, relative names, empty directories, modes, UID, GID
and streamed file bytes. Use an exclusively held fixture with trusted
ancestors. Limits are 16,384 entries including the root, depth 64 and
128 MiB of regular files. Unsupported objects, hard-linked files and
detected changes during reads invalidate the observation. Samples cannot
exclude a write reverted between observations.

The [signed fixture](../../internal/serviceinstall/helper_declaration_linux_test.go)
checks the expected manifest, version, epoch floor, executable and
compatibility record. A false write declaration rejects the observed
initialization and permits the unchanged restart. The signed executable
is synthetic. It does not identify the running test process.

To repeat, use a disposable Linux root container with a private writable
/run and the [protected fixture environment](../testing/hostruntime-test-environment.md).
Keep the container's own account files readable. An empty mount over
`/etc` prevented the helper from opening `/etc/passwd`. The fixture
sets its temporary socket directory to mode 0700 because the default
container umask previously left that directory too permissive.
Set TMPDIR to /root/tmp and SHAPEBOX_TEST_POLICY_ARTIFACTS to /root/pins.
Use root-owned mode 0700 directories and root-owned mode 0600 copies of
the pinned Firecracker and jailer. Run the Linux serviceinstall test binary
with the following options and require nine passes without skips.

```sh
./serviceinstall.test -test.count=3 -test.shuffle=on -test.v \
  -test.run '^TestHelper(ServeDrainedFleet|WorkspaceObservations|StartupSignedDeclaration)$'
```

The [CI archive fixture](../ci.md#linux-amd64-archive-test) now includes a tracked
test declaration. U1 still requires a release declaration and a rehearsal
with the exact authenticated candidate, installed command, delegated
cgroups and applicable runtime lanes on a representative drained workspace.

## Stopped node and running helper on 17 December 2026

At `63b8c1db3` the [Linux reader](../../internal/serviceinstall/upgrade_process_linux.go)
uses the original helper digest at `admission_closed` and the target digest
at `helper_started`. It reads the systemd units, node memory properties,
boot ID and host memory for the two resource observations. When the plan
manages forwarding, both samples must show the original static unit as
active and exited with no main process or overrides.

The caller must hold the DATA lock, protect the host namespaces and provide
an independent observation of the original process. A PID descriptor checks
for exit during each sample. The reader compares start ticks, all four user
and group IDs and the running executable before and after hashing the
installed file. These samples cannot exclude an intervening exec that
restores the same state.

The Linux ARM64 fixture ran a disposable copy of sleep as root with group
61002. The first run refused the positive case with a different observer
group. Matching the observing thread's filesystem group in the fixture
allowed the procfs read. The reader refused a different group, wrong digest,
cancellation, process exit and a byte-identical replacement at the release
path. The replacement independently passed release file verification.
The two journal stages used synthetic unit and cgroup observations, including
22 forwarding cases. All nine executions passed without skips and both
ordinary and integration-tagged package vet checks passed.

```sh
./serviceinstall.test -test.count=3 -test.shuffle=on -test.v \
  -test.run '^TestUpgrade(StoppedResourceContinuity|HelperStart|HelperProcess)$'
```

Actual systemd observations, the helper socket generation probe, exclusive
service ownership and installed interruption and rollback drills remain
open. This private reader grants no authority to restart a service.

## Reading backup and live files on 17 December 2026

At `3a3a84b1f` the [Linux reader](../../internal/serviceinstall/upgrade_form_files_linux.go)
takes three directory descriptors from the reviewer. The reviewer must
independently bind them to the intent backups, systemd unit directory and
service configuration for this installation, and protect them throughout
the locked review. The diagnostic uses a flat backup directory containing
exactly the original unit files and preflight file under their basenames.
It does not define a new journal format or create backups.

The two private directories require mode 0700 and the unit directory
requires 0755. All three must be distinct and owned by root with group
root. Each unit must retain mode 0644 and the preflight file mode 0600.
The reader limits each file to 16 KiB, checks ownership and a single link,
and refuses changed identities or content between two scans. It reads
only the expected names in the shared directories.

On Linux ARM64 the [reader tests](../../internal/serviceinstall/upgrade_form_files_linux_test.go)
covered 31 cases per run. The [locked review](../../internal/serviceinstall/upgrade_backup_forms_linux_test.go)
used disposable files at forward swap intent and after a rollback intent
following the swap. Each accepted a mixed inventory and refused incorrect
backup bytes, a damaged unit and malformed preflight contents. Replacing
a file with an identical copy between scans failed independently in all
three directories. Three shuffled runs passed all 15 top-level executions
without skips. Package vet passed with and without the integration tag.

```sh
./serviceinstall.test -test.count=3 -test.shuffle=on -test.v \
  -test.run '^TestUpgrade(FormFiles|FormReplacement|BackupFormsLocked|BackupForms|RollbackForms)$'
```

The caller still needs independently protected installation and backup
pins. No installed interruption, recovery write or restart was exercised.

## Helper identity between observations on 17 December 2026

Independent review of `63b8c1db3` found that a process could execute an
identical replacement between observations while retaining its PID, start
ticks and digest. At `075c1c7fa` the reader also carries the executable
device, inode, change time and size through the comparison. Admission
requires the original executable identity. After helper startup the new
identity must stay constant across both observations.

The process fixture compared the observed identity with the actual
installed file in its temporary directory. The two synthetic stages
rejected inode and change-time drift on the second observation and
missing identity evidence. All nine executions of the three stopped-node
tests passed without skips, along with both package vet checks.
Independent review confirmed the correction. This is a sampled check.
Installed ownership and recovery still require a live rehearsal.

## Checking the helper socket on 17 December 2026

At `336a9fa33` the Linux [probe client](../../internal/localhelper/client_linux.go)
can require the independently observed helper PID as well as root UID.
It compares both kernel credentials on the Unix connection that carries
the HTTP request. Existing callers still use their original UID checks.

The [fixture](../../internal/localhelper/client_process_linux_test.go)
kept the original process alive while a second process under the same UID
bound the socket name. The replacement saw EOF before any HTTP bytes.
The public probe accepted a root listener with the expected PID and
rejected a non-root listener with the correct PID. The non-root run used
the internal transport with the test UID to exercise replacement too.
Five tests passed three times each as root and as a non-root user on
Linux ARM64. Both Linux vet checks and a macOS compile check passed.

A listener PID alone cannot prove executable or start-time continuity.
The installed probe still needs to run as the permitted node UID between
process observations. The stopped-node reader does not invoke it yet.
A successful probe cannot establish a running node generation or
authorize a restart.

## Node account and observation window on 17 December 2026

At `7190b9e4e` the [stopped-node comparison](../../internal/serviceinstall/upgrade_continuity_linux.go)
requires one probe between two validated process and resource samples.
The first sample supplies the PID. The response must match the boot,
configured DATA path and observation interval. Both samples and the
probe share a 30-second limit and the original grant and certificate
deadlines. A blocked preflight demonstrates a responding helper only.

The synthetic comparison tested 12 probe refusals at each of the two
journal stages. A missing observer stopped the first scan. Probe errors,
cancellation, grant expiry, stale or future timestamps, a different boot
or path and invalid protocol fields stopped the second scan.

A separate [Linux fixture](../../internal/serviceinstall/helper_node_probe_linux_test.go)
ran the helper server as root and the probe as UID and GID 61002 with
no supplementary groups. The server refused the root client. The node
client rejected a wrong PID and accepted the actual helper response
through the same timestamp, boot and DATA checks. The socket was removed.

The first container prohibited execution of the temporary process fixture.
With an executable private temporary filesystem, all four tests passed
three times each on Linux ARM64 without skips. Both package vet checks
passed. The real socket test used a preflight-only configuration. The
comparison used a synthetic observer. The installed launcher, systemd
ownership, generation, interruption and rollback remain unverified.

## Launching the node probe on 17 December 2026

At `8a751432a` the [stopped reader](../../internal/serviceinstall/upgrade_process_linux.go)
selects the [launcher](../../internal/serviceinstall/upgrade_probe_linux.go)
directly. The launcher opens the running CLI through `/proc/self/exe`,
checks the root-owned file and executes the descriptor as UID and GID
61002 with no supplementary groups and an empty environment. The
[child](../../cmd/shapebox/upgrade_probe_linux.go) accepts a single
decimal helper PID and contacts only the installed helper socket.
It returns a bounded observation with the boot ID, DATA path, timestamp
and preflight status. The parent still checks the observation window
and the second process and resource sample.

The [fixture](../../internal/serviceinstall/helper_node_probe_linux_test.go)
used a separately compiled Linux CLI descriptor and a preflight-only
helper in a disposable container. It refused a group-writable CLI,
a wrong PID and cancellation. The valid response passed the stopped
reader's checks and contained no extra host details. The child tests
also refused malformed arguments and root execution. All six tests
passed three times each on Linux ARM64 without skips. Vet passed for
both packages and the integration-tagged installer. Both packages
compiled on macOS. No test container remained.

The fixture supplies the descriptor directly. Selecting the running
CLI in an installed review, establishing exclusive systemd ownership
and demonstrating recovery after interruption remain outstanding.
No upgrade or rollback operation was enabled.

## Stopped observation under the DATA lock on 17 December 2026

At `ecd7ad052` the [interruption reader](../../internal/serviceinstall/upgrade_interruption_linux.go)
can request a stopped-node observation after the two witnesses and both
executable hashes have passed. Only `admission_closed` and
`helper_started` qualify. The original executable must retain the identity
recorded at intent even when the target helper is running. The reader
rescans the journal before the observation and checks the lock on both
sides. It discards the result on a final release or journal mismatch.

The [locked fixture](../../internal/serviceinstall/upgrade_stopped_locked_linux_test.go)
used a test observer. At each eligible stage it checked the accepted case
and twelve refusals. Adjacent stages, unissued authority, wrong executable
contents, identical replacement of the original executable before review
and journal replacement during the last witness read never reached the
observer. Observation failure, cancellation, lock loss and replacement of
the journal or active executable during observation discarded the result.

All 26 cases passed three times on Linux ARM64. Six top-level tests
passed three times each without skips, including interruption, resource,
backup and rollback comparisons. Both package vet checks passed. The
test did not run the installed wrapper against systemd. The diagnostic
does not authorize a service transition or establish exclusive ownership.

## Workspace drain around the node probe on 17 December 2026

At `cd1a3e57b` the [workspace reader](../../internal/serviceinstall/upgrade_workspace_probe_linux.go)
checks the installed smoke profile against its original digest. It holds
the profile, workspace and any binding open through the probe. An explicit
runtime profile needs an existing binding, including on an empty fleet.
Legacy profiles retain the existing unbound workspace rules.

On each side of the probe the reader checks runtime drain and fleet
compatibility with the installed capacity. The fleet verifier retains its
route durability barriers. The reader neither creates a binding nor takes
the helper's workspace lease.

The [Linux fixture](../../internal/serviceinstall/upgrade_workspace_probe_linux_test.go)
used a test probe and an unavailable original profile path. It rejected
missing or conflicting inputs, unresolved checkpoints, unaccounted
runtime state, cancellation, probe failure and identical file replacements.
Adding a run inside an existing directory left the workspace root unchanged.
The second drain scan rejected it. Fourteen cases passed three times each
alongside the profile and stopped-resource tests. Both vet checks passed.

These samples cannot establish continuous exclusive ownership. A frozen
task inventory, live systemd observations and installed interruption and
rollback drills remain outstanding.

## Helper descriptor inventory on 17 December 2026

At `60b515f44` the [Linux reader](../../internal/serviceinstall/upgrade_frozen_linux.go)
opens a fresh view of a held task directory. A worker can unshare its
descriptor table, so checking the leader alone could miss a KVM device.
The reader requires the leader and exact supervisor membership for every
thread. It counts shared descriptors once per thread and refuses more
than 512 threads or 16,384 entries in total. It checks both the link
target for VM and vCPU names and the referenced character device for
the supplied KVM device number. Unreadable entries require recovery.

The [fixture](../../internal/serviceinstall/upgrade_frozen_linux_test.go)
used synthetic task directories and the device number of /dev/zero.
It accepted both limits together, refused one extra descriptor or task,
and found a device alias added to a worker after the first scan.
All 21 cases passed three times on Linux alongside stopped-resource and
workspace checks. Both default and integration vet checks passed.

On 23 December the [target check](../../internal/serviceinstall/upgrade_kvm.go)
also began refusing anonymous KVM device handles. Linux 6.12 uses the
[driver name](https://github.com/torvalds/linux/blob/v6.12/virt/kvm/kvm_main.c)
for these handles. A worker can retain `kvm-vfio` or `kvm-arm-vgic-v3`
without a VM or vCPU name on that descriptor. The portable test covered
both anonymous inode formats and ordinary non-KVM targets. The expanded
per-thread fixture cross-compiled for Linux ARM64. Execution of those
new cases on Linux remains outstanding.

This isolated reader cannot establish that the helper is frozen. Stage 5
still needs a caller holding the installer lock to verify the real device,
procfs, process identity and frozen cgroup membership around the scan,
then thaw before the binding drain and authorization checks. No installed
service was frozen or restarted.

## Frozen helper observations on 17 December 2026

At `732780dc9` the [read-only observer](../../internal/serviceinstall/upgrade_frozen_groups_linux.go)
checks the helper subtree on both sides of the descriptor inventory.
Only the helper has a freeze request. Its supervisor and both empty
workload groups inherit the frozen state. The slice and any stopped
node group must remain thawed. The reader compares the helper inode
with the generation and all seven directory identities across the scan.
The installed path checks the original executable and process start
on both sides of the task scan and checks the KVM device again.

The [fixture](../../internal/serviceinstall/upgrade_frozen_groups_linux_test.go)
substituted an inventory callback in a synthetic hierarchy. All 25 cases
passed three times, including an extra process, a replaced supervisor
and a cleared request while the frozen event still read 1. The thawed
reader, workspace and task tests passed alongside both vet checks.

This verifies the group checks only. The installed path still needs
a rehearsal with real procfs, KVM and systemd. The caller must own
the freeze and DATA lock, verify admission closure and guarantee thaw
on failure. A successful sample cannot prove uninterrupted ownership
or authorize a stop, upgrade or rollback.

## Forward freeze sequence on 17 December 2026

At `a36b517bc` the [coordinator](../../internal/serviceinstall/upgrade_freeze_window_linux.go)
checks the original installation path, device, inode and exclusive DATA
lock around each step. It requires checks on both sides of recording
intent. Cancellation at the last lock check leaves the request unissued
and skips cleanup. Once the request starts, even an error can mean it
took effect. Cleanup checks ownership and attempts thaw under a separate
30-second deadline, including after cancellation or panic. If ownership
is uncertain the coordinator refuses further operations. The binding
drain and fresh authorization checks follow confirmed thaw.

The [sequence fixture](../../internal/serviceinstall/upgrade_freeze_window_linux_test.go)
passed 31 cases and the cancellation regression three times. The
[lock fixture](../../internal/serviceinstall/upgrade_freeze_locked_linux_test.go)
passed 19 cases three times with real directory locks. The freezer,
ownership witness and service operations were callbacks. Both vet
configurations passed.

This forward sequence cannot be inferred from a journal found after
interruption. Installed use still requires independent exclusion, a
durable intent outside the exact v1 record set, recovery of an uncertain
request and real freeze, thaw and post-thaw checks. No installed writer
or service restart is enabled.

## Freeze intent file on 17 December 2026

At `f0aebfc0a` the [file writer](../../internal/serviceinstall/upgrade_freeze_record_linux.go)
requires an independently protected, empty attempt directory outside
DATA. The caller must provision it durably and supply the validated
intent bytes. The writer exclusively creates one root-owned 0600 file,
syncs the file and directory, then reads it back through the pinned
directory. It returns an open file and the original identity only after
all checks succeed. The caller must close the file after the last check.

The [Linux fixture](../../internal/serviceinstall/upgrade_freeze_record_linux_test.go)
passed 25 cases three times. A directory opened with O_PATH let creation
succeed but refused the directory sync. The writer returned no pin and
preserved the file. A second write failed. Replacing the original inode
with identical bytes also failed verification. Both vet checks passed.

This tests file operations on a disposable filesystem. It does not
demonstrate crash persistence. The forward path still needs a validated
binding to the installation and closed admission, independently enforced
freezer ownership, a provisioned location and a recovery procedure. No
record is added to the v1 journal. Never infer ownership from a file left
by an interrupted attempt.

## Forward freeze binding on 17 December 2026

At `5d1fa0310`, the [private forward path](../../internal/serviceinstall/upgrade_freeze_binding_linux.go)
checks the signed grant against the reviewed plan and compares the locked
journal with the independently authenticated snapshot before publication.
The publisher must add exactly one new attempt through admission closure.
The [prefix check](../../internal/serviceinstall/upgrade_freeze_prefix_linux.go)
checks all four linked records, prior file identities and pending marker
absence. A retained attempt cannot serve as the new publication.

A fresh nonce binds the external intent to the node, installation plan,
DATA identity, prior receipt, reviewed plan, authorization, generation,
boot, cgroup, executable and helper process. The open file and journal
are checked again after the ownership observation before thaw. A changed
pin overrides an ordinary drain refusal. The initial elapsed time and
fresh clock readings both limit forward progress. Cleanup retains its
independent deadline.

The [fixture](../../internal/serviceinstall/upgrade_freeze_binding_linux_test.go)
passed 26 cases three times on Linux ARM64, including a new attempt after
rollback, replacement files with identical bytes, cancellation and expiry. Nine
top-level tests ran three times without skips. Both vet checks passed.
The fixture simulates publication, process ownership, freezer operations
and drain. Installed provisioning, exclusive control, live verification
and interruption recovery remain open. No retained file authorizes thaw.

## Binding drain on 17 December 2026

At `ea39b75cb`, the [forward adapter](../../internal/serviceinstall/upgrade_forward_workspace_linux.go)
holds the installed smoke profile, workspace and existing profile binding
through the freeze window. The [shared reader](../../internal/serviceinstall/upgrade_workspace_probe_linux.go)
checks each parent path and compares named and open file identities.
The two admission checks verify the pins before freeze. Cleanup remains
independent of workspace stability.

After thaw the ordinary drain verifier runs without exemptions. A retained
checkpoint and an active runtime have distinct refusal reasons. A second
scan after generation revalidation detects new nested work even when the
workspace directory stamp has stayed constant. Such a change requires
recovery.

The [Linux fixture](../../internal/serviceinstall/upgrade_forward_workspace_linux_test.go)
passed 24 cases three times on ARM64. Cases included a parent directory
made writable, an ancestor replaced by a symlink, file substitution during
the admission check, cancellation and nested activity during revalidation.
All ten selected tests ran three times without skips. Both vet checks
passed. The workspace scans used real files. The freezer, admission and
generation callbacks remain simulated. Continuous exclusion, live
qualification and installed recovery remain open.

## Forward observations on 17 December 2026

At `0e2ccb420` the [private adapter](../../internal/serviceinstall/upgrade_forward_workspace_linux.go)
pins the unified cgroup root and release directory. It supplies the
service observations, frozen task inventory and node-account probe.
The caller still has to publish the reviewed attempt, exclude competing
freezer operations, establish ownership and perform freeze and thaw.

The [comparison](../../internal/serviceinstall/upgrade_forward_observe_linux.go)
retains the first stopped unit state and seven group identities through
both admission checks, both sides of frozen inventory, thaw and the
post-drain probe. It checks the original PID, start ticks, executable,
boot, memory and forwarding state. A service change during either drain
requires recovery even if the workspace reports a named refusal.

The socket probe runs only after thaw and must report passed preflight.
Its child deliberately omits host details. A separate local installer
observation checks the current machine, DATA mount, artifacts, memory
and remaining certificate lifetime. Full generation measurement still
requires a running node after startup.

The [observation fixture](../../internal/serviceinstall/upgrade_forward_observe_linux_test.go)
passed 41 cases and the [workspace fixture](../../internal/serviceinstall/upgrade_forward_workspace_linux_test.go)
passed 26 cases, each three times on Linux ARM64. Eleven tests passed
three shuffled runs without skips. Both vet checks passed. The fixtures
used regular files and simulated services, freezer operations and host
observations. No installed unit was stopped, frozen or restarted.

## Forward freezer control on 17 December 2026

At `5ffd73ad6` the [private adapter](../../internal/serviceinstall/upgrade_forward_workspace_linux.go)
checks the original unified cgroup mount, installed executable, PID,
start time and supervisor membership. The caller must independently
exclude competing writers for the entire operation and supply fresh
ownership checks. No installed caller supplies this authority yet.

The [descriptor checks](../../internal/serviceinstall/upgrade_freezer_pin_linux.go)
compare the helper group, request and event files with fresh lookups
under the pinned root. The [controller](../../internal/serviceinstall/upgrade_freezer_control_linux.go)
requires a thawed group with no pending request. It attempts one write,
then waits for the matching event before inventory. Cleanup has a
separate deadline. A failed freeze write may have taken effect, so
cleanup can clear a still-pending request only with fresh ownership,
the original DATA lock, intact intent and unchanged journal. Neither
a retained intent nor a frozen event identifies the writer.

The first publication test exposed a clock gap. A grant that expired
during the ownership check could reach publication. The corrected
[binding](../../internal/serviceinstall/upgrade_freeze_binding_linux.go)
samples the wall clock again while retaining the original monotonic
deadline. It checks the grant before publication and before freezing.
Expiry alone still allows verified cleanup and blocks forward progress.

All 14 selected tests passed three shuffled runs on Linux ARM64 without
skips. Each run covered [31 descriptor cases](../../internal/serviceinstall/upgrade_freezer_pin_linux_test.go),
[27 transition cases](../../internal/serviceinstall/upgrade_freezer_control_linux_test.go)
and [15 journal cases](../../internal/serviceinstall/upgrade_freezer_binding_linux_test.go).
Both vet configurations passed. The tests used regular files, real
fixture locks and simulated kernel events and ownership. No live freezer
was touched. Exclusive service control, kernel behavior, recovery after
process loss and installed upgrade and rollback remain unverified.

## Loss of freezer ownership on 17 December 2026

At `3ca93ed8e` the [controller](../../internal/serviceinstall/upgrade_freezer_control_linux.go)
permanently gives up its claim for this attempt if ownership verification
fails, the request contradicts the expected value or the state read fails.
A later matching request could belong to another writer. The controller
must leave it untouched for recovery. Cancellation while waiting for an event
still permits a fresh bounded cleanup check. If cancellation interrupts
an ownership check and the verifier returns an error, the attempt loses
thaw authority. Leave the request in place for operator recovery.
After a potentially blocking ownership check the controller reads the
request and event again.

Fourteen Linux ARM64 tests passed three shuffled runs without skips.
The 29 controller cases included a transient verification failure and
a request that disappeared and returned. Neither permitted thaw.
The 19 binding cases included independent request and event changes at
publication and final review. Both vet configurations passed.

The fixtures simulated kernel state. Sampling cannot detect another
writer who changes and restores state between reads. An installed caller
must independently exclude other writers throughout the attempt and
cleanup. Installed interruption and rollback remain open.

## Stopped services during rollback review on 17 December 2026

At `7cadeb3fd`, the [locked diagnostic](../../internal/serviceinstall/upgrade_rollback_services_linux.go)
combines the authenticated rollback intent, original and target agents
and backup comparison with simultaneous requirements for both stopped
services. The previous resource diagnostic requires a running helper
and cannot establish this condition.

The [unit reader](../../internal/serviceinstall/upgrade_rollback_units_linux.go)
requires loaded, inactive and dead units with the expected fragments
and enablement. A pending job, activation source, drop-in, main process
or control process blocks review. Managed forwarding must remain active
and exited. Each observation needs a positive state transition timestamp.
Missing history after a reload prevents a match.

The [cgroup reader](../../internal/serviceinstall/upgrade_rollback_groups_linux.go)
requires the same unified hierarchy and a thawed system slice. Each
retained group must be empty and thawed, without a pending freeze or
child groups. An empty systemd group path requires absence of the group
itself under the verified parent. The reviewer compares boot, transition
times and directory identities across the file scan and confirms the
files again after the second observation. Failure withholds all forms.

The 24 December revision checks the opened freeze request and event
files against the [freezer file rules](../../internal/serviceinstall/upgrade_freezer_pin_linux.go).
Each must be a regular file owned by root with group root, one link
and no group or other write permission. This applies to the system
slice and both services. A current value of zero alone cannot exclude
another writer. The earlier run below predates these checks.

On Ubuntu 24.04, systemd delegated the helper directory to root with
group 61002. The helper's `supervisor`, `smoke` and `persistent`
directories and their own freeze and event files inherited this group.
The [running observer](../../internal/serviceinstall/upgrade_running_linux.go)
accepts group 0 or the configured service group on that helper directory.
The three children must match their parent. A child freeze or event file
read during observation must match its directory and remain a single-link
regular file owned by root, with no group or other write access. The
helper's own request and event files still require group 0. The freezer
pins the directory group and rechecks it before using the controls.
The hierarchy root, system slice, node and forwarding groups retain
group 0. After both services stopped in the VM, their groups were absent.
The empty retained helper case has separate fixture coverage.

Ten selected Linux ARM64 tests passed three shuffled runs without
skips. Each run included 37 unit cases, 37 group cases and 46 locked
backup cases. The latter covered a restart, a boot change, a displaced
group, a queued job, loss of the DATA lock and late file replacement.
Default and integration vet passed on Linux ARM64.

The tests used synthetic systemd responses and regular files on
disposable storage. They exercised the observation inside the locked
review. The installed entry point and real cgroup behavior remain
unverified. Sampling cannot establish exclusive service ownership.
No unit was changed and no rollback was attempted.

## Final rollback comparison on 17 December 2026

At `980836be6` the [rollback diagnostic](../../internal/serviceinstall/upgrade_rollback_services_linux.go)
retains the first unit, cgroup and file observations until the journal
and release identities have been checked again. It samples both
services and their groups a third time, compares the live files and
backups against the first scan, then repeats the journal, release
and DATA checks. All three samples share the review deadline.

The [directory checks](../../internal/serviceinstall/upgrade_rollback_roots_linux.go)
compare held directories with newly opened protected paths, including
mount IDs. The caller still chooses and protects the backup directory.
The installed wrapper also checks the cgroup hierarchy and verifies
the original exclusive DATA lock after checking the paths.

Twelve Linux ARM64 tests passed three shuffled runs without skips.
Each run included 18 directory cases and 56 locked backup cases.
Ten cases disrupted the final sample. Replacing a backup, a live
unit, the rollback intent or the target agent with identical bytes
withheld the result. A reboot, changed service timestamp, queued job,
different cgroup, lost lock or cancellation also withheld it.
Both vet configurations passed.

The tests used disposable files and injected unit and group observations.
They did not run the installed wrapper against live services. Sampling
cannot rule out a change reversed between reads. Exclusive ownership,
installed interruption and rollback evidence remain open.

## Linux host observations on 17 December 2026

The read-only host tests ran three times as an unprivileged user on
Linux ARM64 with systemd 255. The [unit test](../../internal/serviceinstall/upgrade_rollback_units_host_linux_test.go)
used the same command and parser as the installed diagnostic. It read
an inactive enabled service and an active exited oneshot. A timer
triggering the third service prevented acceptance. Only a separate
in-memory control removed the timer field.

The [cgroup test](../../internal/serviceinstall/upgrade_rollback_cgroup_host_linux_test.go)
read the real unified root and system slice twice. Neither Shapebox
group existed. A different device and each claim of a present group
were rejected. No cgroup was created, frozen or removed.

On 25 December the [rollback review](../../internal/serviceinstall/upgrade_rollback_services_linux.go)
extended all four observations to the managed forwarding cgroup. The
oneshot stays active and exited. Its group must be empty and thawed if
reported, or absent when systemd reports no path. Unmanaged forwarding
is excluded. The earlier host run covered only the node and helper.
The revised host test also requires the group for
`shapebox-network.service` to be absent on the disposable host.

The [forward freeze](../../internal/serviceinstall/upgrade_forward_observe_linux.go)
and [stopped review](../../internal/serviceinstall/upgrade_continuity_linux.go)
also compare the managed forwarding group separately from the seven
resource groups. Both check the original system slice even for absence.
A reported group must keep the same inode and remain empty and thawed
at each observation. The synthetic checks cannot establish continuous
state between samples.

To repeat on a compatible Ubuntu test host, check the three expected
unit states in the test first. Do not change service state to match
the fixture.

```sh
SHAPEBOX_TEST_ROLLBACK_HOST_READS=1 go test -tags integration -count=3 -v \
  -run '^TestRollbackHost(Groups|Units)$' ./internal/serviceinstall
```

The [isolated entry test](../../internal/serviceinstall/upgrade_rollback_entry_linux_test.go)
used a separate container with no network or systemd. The read-only
root had private temporary mounts for the installed paths. A synthetic
rollback intent and two release files passed the file comparison.
The stopped-service diagnostic refused the wrong directory before
any issuer reads. With the correct paths it made four issuer reads
and withheld all results. The test checked the DATA lock, journal,
releases, backups and live files again after refusal.

Run `bash scripts/lab/rollback-entry-test.sh CONTEXT` with a local
Docker context and the pinned Alpine image already present. The
[runner](../../scripts/lab/rollback-entry-test.sh) streams only the
test binary and removes the container on exit.

Neither test ran a Shapebox service. An installed interruption with
exclusive service ownership, real backup custody, rollback and
generation verification after restart remains open.

## Excluding forwarding recovery during rollback review

Forwarding preparation and recovery use the configuration directory
lock. They can run independently of the DATA lock. Recovery expects
inactive services, so stopping the services alone leaves this operation
available during rollback review.

The [stopped rollback reviewer](../../internal/serviceinstall/upgrade_rollback_services_linux.go)
checks the existing DATA lock and takes the configuration lock on a
fresh descriptor before the first issuer challenge. Contention returns
a recovery refusal immediately. The reviewer keeps the lock through
the final checks, verifies the caller's directory and the locked
descriptor against the protected path and mount, and checks the original
directory stamp and exclusive lock. It closes only its own descriptor
on return. Keep this review offline. A boot unit that prepares forwarding
would also encounter contention during review.

In the [isolated Linux test](../../internal/serviceinstall/upgrade_rollback_entry_linux_test.go)
a competing configuration lock caused refusal before any issuer read.
During both issuer challenges the forwarding preparation and recovery
entry points encountered lock contention using a separate DATA root.
The original configuration digest survived and a new caller acquired
the lock after refusal. The [directory tests](../../internal/serviceinstall/upgrade_rollback_config_linux_test.go)
also covered a lost or downgraded lock, directory replacement, changed
contents and loss of the original pin.

This excludes cooperating forwarding operations during review. It does
not control direct service manager commands, namespace changes or other
writers. The caller still needs exclusive service control. The diagnostic
grants no permission to restore or start services.

## Service checks after file confirmation on 17 December 2026

At `8900ddd91` the [rollback diagnostic](../../internal/serviceinstall/upgrade_rollback_services_linux.go)
takes a fourth sample of both units and cgroups after confirming the
backup and live files. It compares this sample with the first under
the original deadline. The journal, release and DATA checks still run
after the last service observation.

The [fixture](../../internal/serviceinstall/upgrade_backup_forms_linux_test.go)
changed the helper transition timestamp or group identity at the fourth
sample. It also dropped the DATA lock or cancelled the context during
the last group read. Each case returned a recovery refusal with no file
results. All 60 locked backup cases passed three shuffled Linux ARM64
runs. Unit and group observations were synthetic. A transition that
begins after sampling still requires exclusive service control.

The fourth service sample can itself block. The diagnostic now compares
the pinned files against the first scan again after that sample. A
replacement with identical backup bytes or an in-place change to the
helper unit or preflight configuration must return no file results.
The comparison still requires exclusive service control.

## Cooperating service operations on 17 December 2026

At `9bfb8177d` [installation and replay](../../internal/serviceinstall/apply.go),
[teardown writers](../../internal/nodeteardown/apply_linux.go) and
[stopped rollback review](../../internal/serviceinstall/upgrade_rollback_services_linux.go)
take an exclusive nonblocking lock on the system unit directory after
DATA. The diagnostic then locks the forwarding configuration directory.
It compares the caller's pins with independently locked descriptors and
checks the mount, directory identity and exclusive lock at each root
check. DATA and configuration still require mode 0700.

In the isolated rollback fixture an installer using another DATA root
blocked review before the first issuer read. Conversely, both issuer
challenges found the unit and configuration locks held. A competing
installer released its own DATA lock after refusal. Both shared paths
were available after the diagnostic refused for missing systemd.
The teardown fixture checked contention before a fresh write and on
resume, exclusive ownership before the receipt, release after interruption
and success, and read-only checks during contention.

These locks coordinate callers sharing the same directory inode.
Direct systemd commands, other writers and mount changes still require
external control. Installed rollback remains unverified.

## Transient freezer read failure on 22 December 2026

At `12e4dbdf5` the [controller test](../../internal/serviceinstall/upgrade_freezer_control_linux_test.go)
returned a read error on the second sample after the freeze write.
Both bits indicated a completed freeze. The controller required recovery,
skipped inventory and refused both cleanup and a later attempt to claim
ownership and thaw. The only write was the freeze request.

Fourteen Linux ARM64 tests passed three shuffled runs. A temporary Go
overlay that returned the error without recording lost ownership allowed
cleanup to thaw. The new test detected the extra write. This fixture uses
simulated state. Exclusive control of installed services remains open.

## Coordinating node trust changes on 25 December

[Trust staging](../../internal/nodeclient/trust_stage.go) now takes
the same exclusive directory lock as an upgrade review when the node
CA is in the installed configuration directory. Apply refuses contention
before reading the installed CA, identity or rebind record. It retains
the lock through publication and synchronization of both files.
A repeat of an already applied step must also acquire the lock.
Read-only planning remains available.

Only operations using the same directory inode participate. The lock
does not exclude a direct service manager command, a different CA
directory or an independent writer. Continue to require exclusive
operator control and a fresh installed review.

## Configuration ownership during teardown

A writing [teardown](../../internal/nodeteardown/apply_linux.go)
takes DATA, the unit directory and the live configuration directory in
that order. It retains the descriptors through receipt publication,
including when the configuration directory changes name. An installation
that never created configuration can lack the directory. Resume can
also recognize the planned directory at its archive destination by
identity. Read-only checks and completed receipt verification need no
new writer locks.

[Forwarding recovery](../../internal/serviceinstall/forwarding_teardown_lock_linux.go)
borrows the original exclusive lock. It checks the named directory and
mount, the descriptor's exclusive lock and the original directory stamp
before rollback writes. Standalone preparation and recovery take their own
lock and verify it against the current directory before reading the
configuration. A lock on a directory that teardown already archived
cannot authorize work against its replacement. Preparation rechecks
ownership before creating journal directories, recording intent, each
sysctl write and completion. Loss after a write leaves the intent for
recovery.
After taking the configuration lock, the trust staging command compares
the state and configuration paths with its original descriptors. This
prevents a paused command from writing through a directory that teardown
already moved. Independent writers and namespace changes still require
external control. The inventory authorization requirement is unchanged.

## Process death during a journal append

The [supervisor](../../internal/serviceinstall/upgrade_journal_exit_linux_test.go)
prepares a single attempt and releases the installer lock. A separate
[writer](../../internal/serviceinstall/upgrade_exit_writer_linux_test.go)
takes that lock and calls the production append function. It pauses before
creation, after the write, after file sync or after directory sync. The
supervisor checks that a second installer cannot take the lock, kills the
writer with SIGKILL and reacquires the lock after exit.

The Linux runner requires 92 journal append cases. Each row below runs at all four
boundaries. Each restart checks the visible bytes, pending marker,
interruption diagnosis, ordinary replay refusal and unchanged journal
after review.

| Record | Append positions | Cases |
| --- | ---: | ---: |
| Plan, thirteen forward records and compact receipt | 15 | 60 |
| Rollback intent after swap intent, swap, helper start or helper verification | 4 | 16 |
| Full success and failure receipts after swap intent or helper start | 4 | 16 |

The two full receipt paths use the legacy source fixture. Before the
append, the reader must verify the rollback intent chain. Once the receipt
is visible, the reader must reject an intent-only interpretation. A failure
cannot settle the attempt. A valid success receipt still lacks the new
witnessed head required for ordinary replay.

Six additional cases exercise the [reopen writer](../../internal/serviceinstall/upgrade_reopen_linux.go)
through [pending marker publication](../../internal/serviceinstall/upgrade_pending_publish_linux.go).
Each starts after helper verification. The writer appends and syncs the
reopen intent before staging the marker. The supervisor kills it at one
of the following points and checks the named files again after review.

| Last operation before process death | Expected marker location |
| --- | --- |
| Write, file sync or staging directory sync | Staging only |
| Rename, agent directory sync or final staging directory sync | Agent state only |

All six require the exact reopen intent and marker bytes. Even when the
agent has no marker yet, recovery must retain the reopened attempt for
operator review. Ordinary replay and automatic rollback remain unavailable.

The [terminal writer](../../internal/serviceinstall/upgrade_terminal_exit_linux_test.go)
has twelve process death cases. The supervisor confirms the exclusive
DATA lock before killing the writer and reacquires the same directory.
It checks the completed receipt and the following files before and after
journal review.

| Last operation | Agent state | Staging |
| --- | --- | --- |
| Receipt sync | Pending marker and acknowledgement | Empty |
| Terminal write, file sync or staging sync | Pending marker and acknowledgement | Terminal marker |
| Exchange or either directory sync | Terminal marker and acknowledgement | Pending marker |
| Retirement or either directory sync | Terminal marker | Pending marker and acknowledgement |
| Cleanup or final staging sync | Terminal marker | Empty |

Only the last row permits review with the matching terminal report.
Ordinary replay must refuse all twelve cases.

A separate [observation writer](../../internal/serviceinstall/upgrade_rollback_cold_test.go)
exits without publishing its digest after writing, syncing the file or
syncing the directory. The reader rejects missing and incorrect digests,
then reopens and syncs the record against the digest of an independent
publication. A repeated write must leave the original record intact.

The kernel remains running and can retain unsynced writes. These fixtures
cannot prove persistence after power loss, recovery of live services or
safe execution of the complete upgrade command.

## Interruption while publishing the original service files

The [backup supervisor](../../internal/serviceinstall/upgrade_backup_exit_linux_test.go)
starts a separate writer in a disposable root-owned Linux fixture.
It checks that the writer exclusively holds DATA, the unit directory
and the configuration directory before sending SIGKILL. After observing
the signal exit it reacquires all three locks and checks the live files
and the backup directory.

| Managed forwarding | Backup order | File boundaries | Directory sync |
| --- | --- | ---: | ---: |
| On | Network, helper, node, preflight | 8 | 1 |
| Off | Helper, node, preflight | 6 | 1 |

Each file has two cases. The first stops after writing and setting the
mode, before file sync. The second stops immediately after file sync.
The final case stops after syncing the backup directory. The supervisor
expects exactly the files written through the selected boundary, with
the original contents and modes and the identities reported by the writer.
The live originals must remain unchanged. Even a complete set left by
the final case must refuse another publication in that directory before
any new sync. The supervisor repeats the inspection after refusal.

The [Linux runner](../../scripts/ci/service-lock-tests.sh) requires each
named pass. This covers process death with a running kernel. A power loss
or a live service handoff requires separate evidence.

## Directory checks before rollback intent

After a stopped swap fails, the writer must hold the original locked
unit and configuration directory descriptors before recording rollback
intent. Reopening the same paths can reproduce the file inventory while
failing the replacement writer's descriptor check. In that case the
writer returns `ErrRecoveryRequired` with the swap journal unchanged.
The Linux suite requires both `TestRestoreStoppedSwap/units_pin` and
`TestRestoreStoppedSwap/config_pin`. Each compares the interrupted files,
backups and journal again and checks that no reload occurred.

## Fleet exclusion before delegated setup on 26 December

The installed [helper command](../../cmd/node-agent/helper.go) now
routes a configured fleet through
[NewDelegatedPersistentFleet](../../internal/hostruntime/fleet.go).
Previously, the helper could create cgroup directories, move itself
to the supervisor group and enable controllers before discovering
that another helper held the host-wide fleet identity lock.

The new path takes that lock before delegated setup. It checks the
reboot recovery fence again under the lock and verifies the original
open file description, named inode, owner, mode, link count and reserved
identity range around preparation. The fleet receives the same descriptor
without an unlock and reacquisition. A startup refusal closes it.
Historical recovery still skips cgroup preparation.

An older running fleet already holds this lock. An older binary starting
during an upgrade can still attempt setup before it checks the lock.
Single-manager helpers and smoke-only profiles do not use the fleet
identity range. The installer must still exclude competing service
starts and independent cgroup changes throughout the handoff.

## Stopped fleet handoff on 26 December

The [installer](../../internal/serviceinstall/upgrade_start_window_linux.go)
pins the existing fleet identity file before stopping the source helper.
The [pin](../../internal/hostruntime/fleet_handoff_linux.go) checks the
mount, inode, metadata and reserved identities each time the installer
checks independent service exclusion. After a successful stop, the
installer must acquire the original file's exclusive lock without waiting
before it can record the stop or swap files. The same rule protects
restoration after stopping a failed candidate.

## Helper startup admission on 26 December

The [dispatch checks](../../internal/serviceinstall/upgrade_fleet_window.go)
keep the installer claim through the start request. While it holds the
lock the installer binds a root-only [Unix socket](../../internal/hostruntime/fleet_start_gate_linux.go)
at `/run/shapebox-fleet-start.sock`. A separate bounded systemctl call
waits for readiness. Only the installer thread checks the lease.

1. Before attempting the lock the helper connects to the socket. The
   installer checks the peer PID and credentials, the pinned executable
   and boot, the [activating unit and running start job](../../internal/serviceinstall/upgrade_activating_linux.go)
   and the original supervisor. An older helper that only attempts the
   lock cannot cause its release.
2. The installer releases once and sends a fresh challenge. The helper
   acquires the original lock without waiting and echoes the challenge.
   The installer repeats the activation checks and verifies that the same
   process holds that exact lease before permitting delegated setup.
3. The helper acknowledges the grant. After the start job succeeds the
   installer removes only the original socket. The running observation
   must match the admitted invocation and process. Restoration uses a
   fresh socket and the original executable.

An uncertain admission or failed job leaves the socket for recovery.
Do not remove it or retry a start to bypass a failed review. Ordinary
starts check absence on both sides of lock acquisition. The socket is
volatile across reboot. It cannot replace the persistent journal or
independent control of systemd, namespaces and the freezer. A legacy
competitor may still race the released lock. Loss of the expected holder
blocks the grant. Require support in both releases before an installed
attempt. Installed rollback remains unverified.

## Running fleet holder on 26 December

[Installed preflight](../../internal/serviceinstall/upgrade_installed_preflight_linux.go)
now pins the existing lease before the node stop. It checks the source
process during proposal review and again after the drain check. The same
descriptor stays open through the writer's terminal review.

[HeldBy](../../internal/hostruntime/fleet_holder_linux.go) checks the
expected helper's descriptor table while a pidfd tracks its lifetime.
It requires one descriptor for the canonical file, matching mount,
device and inode on both sides of the descriptor information read, and
a granted exclusive whole-file lock naming the expected PID. The scan
refuses more than 16,384 descriptors or over 4 KiB of lock information.
The scan skips a vanished descriptor and still requires one matching
lease. Other read errors cause a conservative refusal. The final result
also requires the original deadline, roots and independent exclusion.
The installer also checks start ticks, executable identity and credentials
before and after each scan.

A successful claim after stop clears the old process binding. The first
observed candidate or restored helper must hold the original lock before
a generation probe can count, even when the probe fails. Subsequent
authority checks retain that binding. These samples cannot close the
interval between releasing the lock and observing the restarted service.
Independent service exclusion remains necessary throughout.

## Installer supervisor lifetime on 26 December

The independent launcher creates a private Linux
[packet socket pair](../../internal/serviceinstall/upgrade_supervisor_linux.go)
for one reviewed plan and boot. It queues the plan digest, boot ID and
expiry before starting the installer. Only the child endpoint goes into
the installer. The launcher must close its copy of that endpoint after
start, retain its own endpoint through cleanup and close it immediately
if it loses service control. Cancellation of the launcher lifetime
also closes its endpoint asynchronously. The launcher must close it
synchronously before relinquishing control. The channel carries no
administrator session.

The [installer](../../internal/serviceinstall/upgrade_installed_preflight_linux.go)
consumes both inherited descriptors even on refusal. It requires the socket
creator and packet sender to be its direct root parent, pins that process
with a pidfd and checks both descriptors without waiting. Unexpected
traffic, disconnect or parent exit invalidates the attempt. Checks bracket
the independent service authority callback and verify the original DATA
lock. They run again after releasing the fleet lock before either helper
receives permission to prepare delegated cgroups. The final result also requires successful descriptor cleanup.

The launcher's deadline must cover the entire forward deadline plus
the existing 30-second freezer cleanup budget. Only the deferred owner
and thaw checks can use a separate deadline after cancellation. They
still require the same live supervisor and independently verified
ownership. If a freezer call returns late, cleanup gets only the time
remaining before supervisor expiry, capped at 30 seconds.
No new freeze, dispatch or journal advance is permitted by
that cleanup scope.

A live parent can be stalled. The channel cannot establish that the
launcher inhibits other systemd jobs, direct starts, namespace changes
or freezer writes. Provisioning that control, running the independent
launcher and proving installed recovery remain open.

## Launcher rehearsal on 26 December

The [Linux launcher](../../internal/serviceinstall/upgrade_launcher_linux.go)
opens its own executable through procfs. Both processes compare the
inherited descriptor with their running executable. The launcher checks
the original device, inode, change time, size, mode, owner and link
count again after the child exits. Only the executable and the child
endpoint are added to the standard streams. The child has an empty
environment, no supplementary groups and a fixed working directory.

The [child](../../internal/serviceinstall/upgrade_launcher_child_linux.go)
requires the direct parent to be running the same image before and
after its bounded reply. The parent compares the reply with the
reviewed digest, boot, deadline and PID from the launch. It refuses
an unsuccessful exit or any diagnostic output and waits for every
started child. The forward exchange has at most 30 seconds.

The rehearsal and private installed attempt share one acceptance
function. Each consumes an executable descriptor and the channel.
A pidfd stays live across exec, so every subsequent channel check also
compares both running executables with the original device, inode,
change time and size. An image mismatch permanently invalidates the
channel, including for thaw.

The parent rejects late success. It allows up to 30 additional seconds
for cleanup before killing a stalled child, bounded by the original
supervisor deadline. Revoking supervision ends that interval immediately.
The read-only rehearsal itself has no freezer authority.

This [operator check](../operator/upgrade.md#check-the-local-supervisor-channel)
cannot enter the installed writer. That path still requires a trusted
launcher with independent control of the service manager, namespaces
and freezer, separately reviewed inputs and installed interruption tests.

## Conflicting systemd jobs on 26 December

Every private installed upgrade [start or stop](../../internal/serviceinstall/upgrade_unit_job.go)
requests `--job-mode=fail`. A conflicting pending job must survive the
request. The installer sends the command once and propagates failure
to the existing recovery checks. It preserves the helper readiness
allowance, the node start limit and the caller's stop deadline.

Systemd can merge compatible jobs. The flag cannot prevent a later
request, a direct start or a separate freezer write. Independent
service control remains required throughout the attempt. The installed
unit restart policy and ordinary installation commands are unchanged.

### Restored helper continuity through registration on 26 December

The [modern rollback dispatch](../../internal/serviceinstall/upgrade_restore_dispatch_linux.go)
checks the stopped node before contacting the coordinator, after registration
and listener setup, and after publishing the selector. For resource envelopes
each check uses the restored writer's continuity callback. It checks the
agent lock, helper start and cgroup identity on both sides of that callback.
Before unlocking it rechecks the selector and journal prefix, including
when the selector changed during the last resource scan.

A missing callback, cancellation or changed observation stops dispatch.
These checks do not authorize an envelope installation. A full generation
is still required before release. Safe treatment of failed stopped stack
probes and installed interruption evidence remain open.

## Failed helper continuity on 26 December

The active [writer](../../internal/serviceinstall/upgrade_writer_stack_linux.go)
retains its first target process and resource hierarchy while the node
is stopped. The [candidate stop](../../internal/serviceinstall/upgrade_candidate_restore_linux.go)
requires that same hierarchy before and after the rollback intent write
and during both final live helper samples. The writer supplies the
expected journal snapshot to each check. The only allowed advance is
from `helper_started` to an authenticated `rollback_intent` linked to
that exact prefix. Ordinary target review still rejects rollback tails.

A missing sample, a changed invocation, a replaced cgroup or uncertainty
after appending intent stops recovery before dispatch. The existing
stopped-stack digest has no independent negative result that identifies
a failed candidate. Even a well-formed digest from the original generation
cannot authorize a stop. Installed envelope apply remains disabled.

## Candidate guest limits on 26 December

The read-only [candidate probe](../../internal/serviceinstall/upgrade_probe_linux.go)
uses a fresh 32-byte challenge. The node-account child contacts the root
helper at the reviewed PID and uses the existing fixed socket. The
[helper](../../internal/hostruntime/candidate_limits.go) derives its stack
digest and effective runtime profile from one stopped policy observation.
It returns the three guest limits produced by the same calculation used
during cgroup setup. These are prospective values. They cannot establish
the live resource hierarchy or current enforcement.

For class (ii) the profile is unchanged. The [comparison](../../internal/serviceinstall/upgrade_candidate_limits.go)
requires the signed target transition, exact stopped stack, original
device, replacement inode, same profile and matching challenge. It
compares memory plus overhead in bytes, CPU quota at a 100000 microsecond
period and the PID limit. Only a different complete set of values within
the supported shape bounds indicates incompatible guest limits.
Malformed values, unsupported periods, changed identities and transport
failures yield no verdict. The original stopped stack protocol remains
available for source and restored helpers.

The [private writer](../../internal/serviceinstall/upgrade_helper_health_linux.go)
checks the target stack and guest limits inside one bounded service
and resource observation window. A missing candidate route stops
verification with no recovery verdict. Only an incompatible result with
intact authority and continuity can identify a failed candidate for the
separate recovery checks. A restored source uses the existing stack
protocol. The installed entry point still refuses envelopes. Verify
release support and test interruption under exclusive service control
before enabling it. Full running generation and independent heartbeat
checks remain required.

## Cgroup identities through controlled startup on 26 December

The [writer](../../internal/serviceinstall/upgrade_writer_stack_linux.go)
keeps the stopped helper's original hierarchy across the change in
journal phase. The [transition check](../../internal/serviceinstall/upgrade_continuity_linux.go)
compares all seven group identities and the separate forwarding group
with fresh reads through the original cgroup root. The pending marker
and journal belong to the start writer at this point.

The node group may appear if it was absent throughout the stopped
checks. If it already existed it must retain its inode. Once running,
the controlled node must be the sole member of that group. The helper
supervisor must retain its original process and inode. The persistent
and smoke groups must remain empty until release. Forward and modern
rollback observations repeat these checks on both sides of the full
generation probe. Release permits qualification to populate workload
groups. The existing process and generation checks continue afterwards.

## Release qualification before shutdown on 26 December

The independent installation owner must review evidence for the
ordered pair of releases before supplying the [support pins](../../internal/serviceinstall/upgrade_envelope_support.go).
Version 1 requires controlled startup, stopped stack observations and
full running generation checks on both binaries, marker-free rollback
on the source and challenged limits on the candidate. Keep the review
digest independent of the proposal. Never execute an unqualified
candidate on the installation to discover its capabilities.

Compute SHA-256 over ASCII `shapebox/upgrade-envelope-support/v1`,
one NUL byte and five consecutive lowercase 64-character SHA-256
values in order. Use source manifest, source agent, target manifest,
target agent and the reviewed evidence file. The source manifest
comes from authenticated history, which may have advanced since install.
The grant and signed target must agree. Recheck the same value before
intent publication, while staging before shutdown and after thaw.

This comparison assumes trusted provisioning of the review digest.
It cannot authenticate the reviewer or establish observed behavior.
No release pair has been qualified here. Both installed holds remain.

## Independent rollback journal review on 26 December

The [observer reader](../../internal/serviceinstall/upgrade_restore_prefix_linux.go)
uses its own DATA and service-agent descriptors while the supervisor
protects the writer's locks and stopped services. It copies issuer and
catalog pins and rows before callbacks. Both witnesses must authenticate
the install, settled attempts, consumed grants and reviewed plan. Only
rollback intent immediately following swap intent or helper start is
eligible. The reader checks the entire journal again, including file
identity, and rejects pending, acknowledgement and reopen records.

This reader supplies one input to the future stopped observer. Independent
capture must still supply the historical proof, stage times, backup and
executable identities. Journal file times cannot establish those facts.
The installed path still lacks a supervisor proving exclusion and a
producer binding the restored identity and generation to the restart.

## Deriving a stopped rollback registration on 26 December

The [observer constructor](../../internal/serviceinstall/upgrade_restore_capture_linux.go)
takes independent stage observations and the fleet sample captured
before shutdown. At admission closure the supervisor must pin the agent
directory, identity file and content digest while the writer owns the
stopped agent. The observer reopens the identity under that protection,
checks its certificate against the enrolled node and derives the next
sequence. It closes the file and clears the private bytes before any
witness callback.

The constructor verifies the restored helper invocation, stopped stack
and resource continuity, derives the expected generation from the new
helper cgroup inode and rechecks the journal and restored forms. It
receives no proposed registration. The operator must still confirm the
running restart independently. A supervisor must supply exclusion,
trusted stage times and captured file identities before either installed
listener can use this path. No installed hold changes.

## Two rollback readiness signals on 26 December

Before shutdown, the invocation listener checks the running source
against its own fleet lease and signals source capture. Only then can
the supervisor proceed to shutdown. On forward success it must cancel
the waiting listener. On rollback, each supervisor waits independently
for the stopped observations. Neither wait may depend on the operator
connection, selector publication or node dispatch.

The [installed inputs](../../internal/serviceinstall/upgrade_restore_input_linux.go)
freeze issuer, catalog, enrollment and CA pins before waiting. A single
wait can supply stage evidence and original file identities. Its result
has no registration, fleet sample, enrolled certificate or CA field.
Each path uses its original source sample, real helper probes and the
authenticated journal prefix to derive the registration. The invocation
listener can then answer the coordinator's separate readiness request.
The coordinator checks this response before contacting the installer.

The supervisor still needs to capture stage events and enforce service
exclusion for the lifetime of the attempt. The entry points remain
internal. Installed resource-envelope upgrades remain disabled.

## Synchronous rollback stage observation on 26 December

The [supervisor](../../internal/serviceinstall/upgrade_stage_observer_linux.go)
takes only a stage name from the writer. It reads the reviewed plan from
its own DATA descriptor and reserves the intent time before publication.
The durable intent must confirm that reservation. Later times follow
the corresponding appends. The [writer](../../internal/serviceinstall/upgrade_stage_clock_linux.go)
checks each new sample against its local UTC clock and the previous
stage, with ownership checks around the call.

Each append must preserve the install records, prior attempts, earlier
stage files and attempt directory identity. The observer pins the node
identity at admission closure. Rollback intent after swap intent
or helper start closes the UTC timeline. The supervisor must still
observe the restored helper dispatch and confirm health before making
the timeline available. Both consumers get independent
copies and check the same journal before and after authenticating the
prefix. File timestamps cannot supply missed events.

Before starting the restored helper, the writer rechecks stopped units
and authority after the supervisor responds. The final writer check and
supervisor release share the remaining helper budget. The supervisor
checks exclusion and identity on both sides of each journal scan and
samples the monotonic clock again after the last scan. A lost guard,
clock regression or expired budget withholds the timeline even when
the helper passed its health check.

Modern preflight requires the clock. Installed operation still needs
supervisor provisioning, continuous exclusion, protected replacement
files and installed dispatch and interruption tests.
Stage capture alone grants no restart or release authority.

### Retaining the intent reservation

Before replying to `plan`, the installed supervisor stores the reserved
UTC time in a [private observation](../../internal/serviceinstall/upgrade_intent_archive_linux.go).
The record binds the node, plan, admission ticket digest, observation digest
and historical proof digest. It contains no credentials. Keep this archive
in a separate, persistent, root-owned mode 0700 directory outside DATA.
The owner lock and `service-attempt.pending` retain their existing formats
and lifetimes. No archive operation can clear the pending attempt.

The supervisor creates `<plan>.intent` exclusively, syncs the file and
directory and sends a commitment to the exact bytes and file identity
over the authenticated custody channel. For an installed launch this
commitment also covers the exact bytes and post-write identity of
`service-attempt.pending`. The record itself identifies the empty slot.
The occupied stamp detects a later change to the same inode, including
a rewrite that preserves its contents but changes its metadata.
An independently provisioned custodian selects the node, plan and
`intent.` role. Its version 3
`<plan>.intent.pin` has a separate name and operation from operator
confirmation and rollback health. Use a dedicated authenticated peer
for this role and grant publication only to the designated supervisor.
The [listener](../../internal/serviceinstall/upgrade_listener.go)
selects `ServeIntentPin` before accepting the peer. Configure a separate
read-only `IntentPinClient` identity for recovery. Each publication
or read uses a fresh mutually authenticated connection.
Preserve the pin against deletion and rollback. Every read checks the
custodian before and after opening the protected file. A missing pin,
uncertain sync, lost reply or changed evidence stops the exchange.
Never recreate a pin from local evidence.

For same-boot diagnosis after supervisor loss, the independent owner
must retain its original directory, lock and empty-slot pins, launch
scope, trust digest and reviewed observation. Supply fresh exclusion
checks and an irrevocable loss signal. The [occupied-slot reader](../../internal/serviceinstall/upgrade_owner_readback_linux.go)
takes the service owner lock before DATA and refuses either busy lock.
It reconstructs the expected claim from the original pins and checks the
occupied record across the signed review. It never uses local bytes to
select the installation or supply authority. An unbound intent pin cannot
satisfy this review. A launch deadline cannot authorize a new attempt.

The reader reconstructs the historical proof, checks the signed issuer
and inventory histories,
then confirms custody and the unchanged locked journal and releases.
A reservation alone cannot prove that the writer appended intent.
Only the existing interruption classifications are available. No
classification authorizes dispatch, retry, rollback or settlement.

The signed transport fixtures discard the supervisor's historical
proof before inspecting staged releases. A lost custody reply leaves a
plan without an intent. The [supervisor exit drill](../../internal/serviceinstall/upgrade_stage_supervisor_exit_linux_test.go)
also ends the supervisor process after it acknowledges staging and
reaps the simulated writer. A separate reader opens the archive,
reacquires the DATA lock and checks the signed journal with an
independently held pin. Withholding that pin prevents diagnosis.
The additional `signed_owner_exit` case needs a private disk-backed
`/root` and `SHAPEBOX_TEST_STAGE_OWNER=1` in the same isolated harness.
It uses the launch lease and persistent pending slot. It checks contention,
lost exclusion, a copied slot and a same-byte rewrite. The drills use
fixture service ownership and private sockets. They cover neither an
in-flight writer at supervisor death nor host power loss. Production custody
and persistent storage across host failure still need verification.
Installed launch remains disabled pending owner exclusion, trusted
provisioning and an installed recovery drill.

### Comparing the installed source under a writer reservation

The same owner harness runs the [reserved process cases](../../internal/serviceinstall/upgrade_writer_intent_process_linux_test.go).
Both signed fixtures declare that helper startup writes state. The
parent verifies the proposal and reserves the original slot, holds
DATA during the comparison and starts a separate test process. Both
endpoints read protected copies of the releases and verify the
versioned archive names. The child has no signing key.

`writer_process_ok` checks agreement. `writer_process_drift` changes the
child's modeled process identity. `writer_process_loss` changes the
parent's sample after the probe. Both changes require recovery. All
three cases require child exit, refusal of a second attempt even through
a copied handle, an unchanged occupied slot, unchanged installation files
and no change to the journal. Service identities are modeled. This
exercise does not publish an intent or stage a release.

### Writing one intent in an isolated fixture

The [journal fixture](../../internal/serviceinstall/upgrade_writer_journal_peer_fixture_linux_test.go)
starts with a new reservation. A separate owner signature binds the
occupied record to the reviewed transport, an independent archive and
four distinct TLS certificate pins. The original slot and its admission
stay unchanged. Neither the reservation nor the comparison ticket can
replace the second signature.

Comparing the decision leaves the reservation unspent. The supervisor
then [claims the attempt](../../internal/serviceinstall/upgrade_writer_journal_claim_linux.go)
under the same lifetime lock as the comparison probe. It checks the
occupied slot, archive and both endpoint identities around the live
source check. A refused claim spends the attempt. A competing claim
cannot end the first one. This check grants no installed launch authority.

The [two custody processes](../../internal/serviceinstall/upgrade_writer_journal_process_linux_test.go)
use different client and server identities. They generate their own
test keys and exchange only public certificates over private sockets.
Each request opens a fresh mutually authenticated loopback connection.
The recovery process refuses publication while the store is empty.
The publisher permits one publish followed by two reads and exits
before recovery reads the record. Both processes use the same private
disk volume. This exercises process separation on a single test host.

The [test child](../../internal/serviceinstall/upgrade_writer_journal_child_linux_test.go)
takes its own DATA lock and publishes the exact plan and backups.
The supervisor verifies the child and files, samples the time itself
and retains the observation before returning that time to the child.
The child appends a single linked intent and stops. A separate reader
checks the protected copies, original signatures and custody proof
after exit. A different occupied owner fails even for identical bytes.
Repeating the launch or the final inspection also fails.

Canceling the exchange before retention leaves the plan and backups
with no intent. The supervisor reaps the child. Neither a second request
for the timestamp nor a second launch is allowed. The occupied slot
remains in both cases. These [container tests](../testing/upgrade-installed-helper.md#rehearse-a-journal-write-in-a-disposable-container)
use modeled services. They do not authorize a live writer or establish
recovery after a host failure.

### Identifying an interrupted rollback under an occupied slot

The [owner reader](../../internal/serviceinstall/upgrade_owner_readback_linux.go)
keeps forward and rollback diagnosis separate. The forward reader
refuses a rollback intent. The rollback reader recovers the original
observation time under independent custody, opens the backup directory
for the reviewed plan under locked DATA, then locks the unit and
configuration directories. Its installed path needs stopped-service
observations and a stable cgroup hierarchy.

The [rollback comparison](../../internal/serviceinstall/upgrade_rollback_services_linux.go)
checks issuer history, the linked rollback intent, both agent releases,
the original backups and the installed files. It repeats the custody
challenge after the first service observations. Service states, groups,
files, executable identities, journal and locks are checked again before
return. A true entry means that the target file remains. A false entry
means the live bytes match the original. A failure discards the entire
map. Neither result authorizes a restart or release of the slot.

The opt-in [writer interruption test](../../internal/serviceinstall/upgrade_owner_rollback_linux_test.go)
uses the `signed_owner_rollback` case in the same disposable harness.
It preserves the staged writer's signed plan, releases, timestamp and
backups. It simulates the intervening service journal entries, swaps
the actual fixture files and exits a separate restore writer after
the helper rename. A fresh read must identify the original helper and
the two remaining target files. The installed reader refuses without
a service manager. Only the diagnostic with fixture unit and cgroup
observations may return the expected comparison. This leaves real
service transitions, restored health, reboot and power loss open.

### Comparing a completed upgrade with an occupied slot

After the original supervisor exits, the
[completion reader](../../internal/serviceinstall/upgrade_owner_completed_linux.go)
can check the same boot under the original owner lock and then DATA.
The caller must authenticate the reporter and retain the original
report bytes, signed history, inventory digest and intent commitment
independently. The final proof must preserve the observation and the
original intent time. The reader confirms custody during both issuer
checks, compares the marker and journal again and requires completion
before the original forward deadline.

The [fixture](../../internal/serviceinstall/upgrade_owner_completed_linux_test.go)
uses a real occupied slot, writer and observer with modeled timestamps.
It checks that a second review sees the same records and that late loss
of ownership or custody prevents a match. It leaves service health and
control-plane acceptance unproven. A matching local result leaves the
marker and reservation intact.

### Diagnosing an unverified node under an occupied slot

A node can fail verification after admission may have reopened. Preserve
the pending marker, reservation, failure receipt, backup files and both
releases. Keep recovery under the original owner's control. Treat service
health and admission as unknown.

The [failure reader](../../internal/serviceinstall/upgrade_owner_unverified_linux.go)
requires independent digests of the source manifest and the exact
`node_unverified` receipt. It takes the owner lock before DATA and then
locks the unit and configuration roots. It checks the reservation, signed
histories, journal and installed forms before confirming intent custody
again. The last observed stage must precede the original forward deadline.
Changing the receipt, losing the owner or replacing the receipt with the
same bytes fails the review. An ordinary interrupted prefix, a rollback
failure and a successful completion have separate readers.

The [disposable fixture](../../internal/serviceinstall/upgrade_owner_unverified_linux_test.go)
uses a real occupied slot after supervisor loss and models the later
service stages. A match identifies the retained failure only. It grants
no authority to restart, roll back, retry, acknowledge or free the slot.

### Delivery to independent readers

The installed supervisor observes backups and original files with the
published plan, checks both executables when staging completes and
keeps their identities through rollback. Live files can change during
the swap. After restoration and reload the dispatch boundary requires
the originals again and records the new file identities. The final
release checks those identities again.

The [reader](../../internal/serviceinstall/upgrade_restore_input_linux.go)
waits for the reviewed plan under a deadline. Terminal failure wakes
waiters without exposing a partial journal. After sending the forward reply the
supervisor retires the waiting listener without publishing a rollback.
A failed send still requires recovery. Each reader receives a
private copy of the timeline and journal and uses its own directory
descriptors to reopen backups, hash both executables and compare
restored files. It repeats the identity checks after deriving the
registration. The supervisor retains the original directory descriptors
and excludes namespace changes throughout.

The [installer channel](../../internal/serviceinstall/upgrade_stage_channel_linux.go)
uses a second Linux sequence packet socket. The inherited image and
one-packet supervision channel remain separate. The launcher retains
the child until it finishes serving requests. Each exchange checks
the sending process, executable identities, reviewed plan, boot,
attempt nonce, sequence and expiry. The writer names a stage. Only
the supervisor supplies wall time or the dispatch boundary. A verified
forward append retires unused readers. A lost acknowledgement after
release requires recovery because a reader may already have the result.

Each process retains its own observer. Before shutdown the invocation
listener and the installer-side operator reader must each bind a live
source capture. The installer compares the launcher's digest with its
own and the locked helper identity. The digest includes the executable
stamp, PID, start ticks, invocation, boot, plan, installation, generation
and capacity. Capture times can differ. The writer also checks the
source against its current service observation.

The installer-side observer reopens each append before the writer can
advance, using the supervisor's times and monotonic boundary. Each
observer releases only its own readers. Once the parent publishes,
loss of the reply or a failed local check requires recovery. Neither
side can retract evidence seen by the other.

At `swapped` both [observers](../../internal/serviceinstall/upgrade_stage_observer_linux.go)
use the original plan and helper preflight from their own catalog to
check every backup and replacement against the reviewed release. They
retain the [file and directory identities](../../internal/serviceinstall/upgrade_form_files_linux.go)
through `helper_started` and either `helper_verified` or the rollback
intent. Replacing a unit or preflight with identical bytes during that
window requires recovery. A failed swap before the `swapped` record
can still leave a mixture of original and replacement files. The
restored helper requires the complete original inventory at its start
boundary. These observations still require continuous service exclusion.

After `swapped`, the supervisor records a separate monotonic start time
for the candidate. The installer checks that time against its own clock
and rechecks the owner, files, journal and stopped units before dispatch.
The [fleet gate](../../internal/serviceinstall/upgrade_fleet_window.go)
requires live supervision before and after releasing its lock and again
when dispatch returns. Both observers charge the start, health checks
and final `helper_verified` acknowledgement to the same 60 seconds.

The private channel finishes in 12 exchanges on forward completion,
11 on rollback before a completed swap and 14 on rollback after a
candidate start. Rollback readers receive only the restored helper's
start time. A stale boundary, missing observer, lost supervisor or
out-of-order request requires recovery.

The [signed transport test](../../internal/serviceinstall/upgrade_stage_bridge_linux_test.go)
executes two Linux processes with independent observer descriptors.
The launcher checks the signed fixture against the issuer and inventory
before exec. The child reads a separate public copy, checks the admission
ticket and takes the fixture DATA lock. It publishes the plan, backs up
the original units and preflight, then records intent. Both observers
reopen those files and check the same reserved time. The intent-only
case closes the channel there. The [staging cases](../../internal/serviceinstall/upgrade_stage_bridge_release_linux_test.go)
extract both signed fixture agents and bind the original executable
identity before the initial exchange. No fixture agent is executed.

The child copies and syncs the candidate before appending `staged.json`.
Both observers check the release files and the linked journal record.
A forced failure of the final releases directory sync leaves a complete
candidate file and only the plan and intent records. A lost supervisor
reply after the append leaves all three records, with both observers
still at intent. After child exit the parent reacquires DATA and checks
the interrupted attempt against the signed histories. A missing stage
record requires inspection of staging. A recorded stage requires inspection
of admission, even when the acknowledgement was lost. All cases stop
before closing admission and withhold rollback evidence.

The test uses disposable files, a synthetic service owner and a simulated
running helper. Installed launch, independent operator and listener access
to the observed files, continuous service exclusion, trust provisioning
and the installed interruption drill remain open.

## Parent supervision on 27 December

The private [launch scope](../../internal/serviceinstall/upgrade_launch_scope_linux.go)
binds the signed proposal and canonical host observation to the node,
installation, generation, DATA identity, ordered services and deadlines.
It checks rollback eligibility even if the candidate could have started
before its journal entry. The independently supplied grant must match
this scope. A matching proposal alone cannot prevent service starts.

The [parent](../../internal/serviceinstall/upgrade_parent_linux.go)
retains its executable and supervision socket through child exit. A
failed stage exchange closes the stage socket. The child can still
ask for bounded thaw while ownership remains intact. Loss of ownership
cancels the child lifetime even during a blocked exchange. Retirement
requires the child to have been reaped. A clean child exit cannot turn
a refused exchange into successful admission.

The Linux tests use synthetic grants. Actual exclusion must come from
an independent owner that can prevent competing starts and notify the
launcher immediately if its authority is lost. No installed command
or external enforcement mechanism is enabled by these changes.

The [private Linux child](../../internal/serviceinstall/upgrade_installed_child_linux.go)
requires independent provisioning. The parent and child each derive a
fixed-size [admission ticket](../../internal/serviceinstall/upgrade_launch_scope_linux.go)
from the reviewed scope and their own [observer trust](../../internal/serviceinstall/upgrade_installer_observation_linux.go).
It covers the node CA, enrollment, catalog and issuer history. Stdin
carries only the version and comparison digest. A bare scope, extra
byte or missing EOF fails admission. The ticket cannot supply keys,
select a path, grant service authority or extend a deadline.

The child checks the executable on descriptor 3,
the direct launcher on descriptor 4 and a separate, idle stage socket
on descriptor 5. It checks the trust digest again after the blocking
exchange and compares its own reader and writer before consulting a
TLS signer or the service owner. It rechecks the stage connection after
each review and requires owner approval before inspecting DATA. The
later `begin` exchange still compares the live helper and fleet identity.
Reused close-on-exec descriptors stay with their local owners.

The [pipe tests](../../internal/serviceinstall/upgrade_installed_pipe_probe_linux_test.go)
use synthetic identities and stop at admission. A refusal sends neither
a stage request nor a receipt. The CLI exposes only the supervisor
rehearsal. Independent service exclusion, rollback observation and
control-plane settlement still require installed verification.

For forward completion the parent retains the journal observed through
`helper_verified` and the eight times it issued through `helper_started`.
After child exit it compares the installation, prior attempts, directory
identity, immutable records and timestamp prefix against the published
receipt. It checks the marker, acknowledgement absence and linked records,
then repeats the scan after the owner callback. Any mismatch requires
recovery. The parent leaves all evidence in place. It records UTC
immediately after waiting for the child, before checking ownership again.
The last ordered stage must be at or before that observation. A backward
clock step can require recovery. This upper bound cannot independently
establish later stage times, service health or control-plane settlement.

## Parent ownership during launch

The Linux parent opens an existing single-link, empty, root-owned
`service-owner.lock` with mode 0600 under the pinned root-owned 0700
directory. It takes an exclusive nonblocking lock and keeps the descriptor
out of the child across exec. The parent holds the lease through reap and
terminal receipt checks. Independent owner cancellation and authority
checks remain mandatory. A lost lease invalidates the outcome.

Before starting an installed child, the supervisor also claims the
[host attempt record](../../internal/serviceinstall/upgrade_owner_attempt_linux.go).
The independent owner must provision a separate empty, single-link,
root-owned 0600 file named `service-attempt.pending` beside the lock
on persistent storage. The supervisor never creates or truncates that
file. It refuses tmpfs and ramfs at dispatch. The owner must verify the
mount and persistence across boots, including for a replacement supervisor.

Under the lease, append the reviewed plan and observation digests,
the admission commitment, node, installation, generation, DATA identity,
units, deadlines and original directory, lock and slot identities.
Sync the file and directory. Reopen by name and compare the entire
record and its identity before exec and on subsequent lease checks.
A missing slot, partial record, failed sync or changed identity requires
recovery. Releasing the kernel lock on process death leaves a written
record in place. A fresh supervisor must refuse it for every plan.

Keep the record through reap, receipt verification and retirement.
Neither deadline expiry nor a successful local receipt permits reuse.
A later attempt requires independent reconciliation of the previous
outcome against control-plane evidence, including the recorded restart
for rollback, and explicit owner provisioning of the next slot.
No automatic reset or reconciliation command is available.

While the lifetime is active a separate goroutine checks the descriptor,
path and exclusive lock every 100 ms. It can cancel the child and signal
a blocked owner callback even when the lifetime mutex is held. Retirement
joins the monitor. A callback must still honor cancellation. Sampling
can miss a change reversed between checks, so the owner must report
every loss independently.

Only launchers using the same inode participate. Installed acceptance
still requires evidence that service manager restarts and other launch
paths cannot bypass the owner, including after interruption. The fixture
does not provision or activate that control.

## Effective launch policy on 27 December

During helper activation and running service observations the reviewer
requires the effective systemd service type, notification access, user,
group and delegation policy. The helper uses notify, main, root, group
61002 and delegation. The node uses simple, no notification access,
UID and GID 61002 and no delegation. Missing or conflicting fields
invalidate the observation. Both units must report `Restart=on-failure`,
`RestartUSec=10s` and `KillMode=control-group`. Require the effective
five starts per five minutes on both units (`StartLimitBurst=5` and
`StartLimitIntervalUSec=5min`). A zero restart count
only describes the period already observed. The restart delay and stop
scope govern subsequent behavior. The node must also report exit code 77 alone in
`SuccessExitStatus` and `RestartPreventExitStatus`. The helper reports
both sets empty. Neither unit may force a restart for any exit status.
Missing fields prevent confirmation. These settings prevent an automatic
restart on a verified node revocation under the reviewed policy. An
installed revocation and restart drill remains necessary. Delegation enabled alone cannot identify
the controllers or prove exclusive service ownership.

The [notify helper dispatcher](../../internal/serviceinstall/upgrade_gate_dispatch.go)
also refuses an observed start completion before the second process and
authority check succeeds. On systemd 255 a skipped `ExecCondition` can
return zero from a blocking start while the service remains inactive.
Cancel a waiting admission even on that successful exit. Otherwise the
installer could wait for an unrelated later start. The
[disposable guest probe](../testing/upgrade-systemd-guest.md) exercises
this case on a temporary unit. The installed units have no such condition.
This check concerns the helper, which waits for permission before it can
signal readiness. The simple node service can become active before it
performs any work. A compatible job can also merge into the requested
start, so a successful dispatch cannot identify the original caller.

The effective stop timeout must match the installed unit, 30 seconds
for the node and 40 seconds for the helper. Require `SendSIGKILL=yes`
and `RemainAfterExit=no`. Stop and restart must send SIGTERM (15)
without an additional SIGHUP. The final signal must be SIGKILL (9).
A different final signal can leave an unresponsive process alive.
Both process descriptors remain open across the health and executable
checks. After the final helper query, poll both descriptors together.
An exit invalidates the sample even if the earlier node query succeeded.
The sample cannot exclude an exit after the poll. Checking the kill mode alone could accept a
unit with no final kill or an unlimited stop timeout. A stop request
still needs independent confirmation.

The hosted probe loads a temporary inactive node unit to check systemd
the five-start policy without starting a process under the node UID. A separate
helper probe uses a sleeper awaiting readiness. It keeps a one-start cap,
checks that production policy refuses it, then substitutes five only in
the parser sample. The live helper probe checks a populated,
thawed cgroup before stopping the unit. After stop it checks for
inactive and dead state, no main or control PID, no pending job and
zero restarts. The cgroup must be unpopulated and thawed or absent
under the system slice. Installed observation
and restart exclusion still require the approved host.
