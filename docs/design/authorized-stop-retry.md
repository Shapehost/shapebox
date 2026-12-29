# Retrying source verification after an authorized stop

**Owner decision for [LNX-24](../security/findings-register.md#lnx-24), 16 December 2026.**
One additional source verification requires fresh, single-use control-plane
approval. The original helper must never repeat guest shutdown. Automatic
retry remains disabled pending installed timing and recovery tests.
The private approval mechanism has no delivery route. It covers one
ordinary persistent guest whose original helper still owns the session.
It excludes checkpoint paths, helper replacement and reboot.

## Why ordinary redelivery cannot settle this case

The [Paris drill](../reports/r8-fresh-install-drill-2026-12-15.md#step-7-failed-during-stop)
observed a requested VMM exit, shutdown intent and request, no terminal
and a pending stop. The cause of the first failure remains unknown.

1. With no saved status, the [node](../../internal/nodeclient/lifecycle_stop.go)
   requests another signed grant for the same stop. The
   [helper](../../internal/localhelper/runtime_stop.go) verifies it, calls
   `Inspect`, then verifies the grant again before dispatch. Ordinary
   [session inspection](../../internal/hostruntime/persistent_linux.go)
   requires a live pidfd and a running VMM. Cleanup closes the pidfd before
   checking the two source images. An inspection error can therefore end
   a retry at HTTP 409 before the manager sees it. Keep this check for
   ordinary inspection. Never return the saved running observation as live.
2. The [manager](../../internal/hostruntime/persistent_shutdown.go) fences
   publication before writing shutdown intent. When the backend fails,
   the manager discards its returned evidence and retains the fence. A
   [same-process test](../../internal/hostruntime/persistent_shutdown_fence_linux_test.go)
   exercises exact redelivery, another stop ID and repeated close after
   post-exit failure. Even successful physical cleanup cannot supply the
   missing authorized terminal.
3. A deadline log cannot identify a safe retry. The
   [paired verifier](../../internal/hostruntime/generation_disks.go)
   preserves both worker results after joining them. Generation and
   smoke checks still report abnormal exits first, then root before data.
   The [persistent stop check](../../internal/hostruntime/persistent_source_linux.go)
   reports a source timeout only when its shared budget expired and each
   worker either succeeded or returned the exact context deadline error.
   A mismatch, read error, cancellation or abnormal exit on either disk
   excludes that classification. A wrapped or joined worker error also
   excludes it. The [Linux tests](../../internal/hostruntime/persistent_source_linux_test.go)
   cover both disk orders.

   The [backend](../../internal/hostruntime/persistent_shutdown_linux.go)
   can still join a failed journal write with a source timeout. Checking
   only `errors.Is(err, ErrPersistentSourceTimeout)` therefore cannot
   establish that the timeout was the sole shutdown failure.

## Proposed protocol

### Retain one eligible result

Only the original backend can mark a failure eligible, under the manager
mutex. Require a completed request journal barrier, guest acceptance,
drain and sync, an observed zero exit of the owned child, no forced signal
or fallback, verified network and cgroup removal and successful sync of
both retained disks. Require a valid `guest_shutdown_observed` result
bound to this start, command, guest boot and stop. Preserve the exact
original filesystem evidence, including absence. Guest sync alone cannot
earn a filesystem proof.

Require separate outcomes for both source reads after both workers join.
The only permitted failure is expiry of the local verification budget.
Disallow unresolved cancellation, panic, read error, digest mismatch,
failed provenance write and any other cleanup error. If a worker stopped
before completing, require proof that its only interruption was that
budget. Missing attribution leaves the operation fenced.

Retain a private, immutable copy of the result, the original manager and
session identity, workspace lock and pinned jail identity, owner route,
profile and prepared and launched ownership bindings. Bind the exact
shutdown intent and request, including agent epoch and request digest.
Keep the active observation unchanged. This state must never be recreated
from a journal, PID, path, log line, timeout string or client input.

### Admit one bounded attempt

Use the existing authorized-stop endpoint. Before ordinary live inspection,
allow a dedicated manager operation to check for a retained candidate.
An explicit absence of any unfinished stop selects the existing flow.
An ineligible unfinished stop or any lookup error refuses the request.
Never fall through from a refused retry to generic stop or guest shutdown.

- Require the [separate approval](#single-use-approval) for this post-exit
  attempt. An ordinary stop grant or a later redelivery of one does not
  authorize retry. Preserve the start command's original generation
  across readiness drift.
- Hold fleet then manager locks across selection, validation and commit.
  Recheck authority after waiting for locks and immediately before the
  first terminal write using the helper's verifier and current time.
  The original authorization cannot extend the new grant's deadline.
  Bound the attempt by the caller, grant expiry and cleanup budgets.
- Require the same open manager, uncancelled service, original session,
  unreleased lock, pinned workspace and jail, unchanged route and
  matching durable start history. Exclude checkpoint activity, successor
  launches, deletion, ownership recovery, reboot fences, guest operations,
  and any conflicting or partial terminal. A close or generic cleanup
  attempt invalidates eligibility before touching resources.
- Under the pinned directories, reread and match the exact shutdown phases
  using [inventory rules](../../internal/hostruntime/reboot_inventory_shutdown_linux.go).
  Recheck resource absence without signaling, deleting or adopting any
  object. Verify both retained disks against prepared identity, size,
  ownership, mode and link count, then sync both. Verify both complete
  source digests afresh and join both workers. Sync the workspace.
  Do not repeat the guest RPC, wait, signal, network removal or cgroup
  removal. Refuse on identity changes or unexpected resource reuse.

### Publish once

Keep the fence until the bound terminal is durable. Use the existing
exclusive lifecycle writes and file and directory barriers under the
owner lock. Write the ordinary stop intent without shutdown evidence and
a single stopped record carrying the original evidence. Once publication
starts, finish its durability barriers even on caller disconnect. On
ambiguous write or sync failure retain ownership, refuse further automatic
attempts and preserve all records. Never overwrite an existing terminal.
Only after success release the session and lock and return the exact
durable status. A lost response must replay that status with its original
timestamp. No cleanup path may produce a second outcome.

For this retry require nonempty bound shutdown evidence. Save status,
report it, submit the identical status to `CompleteStop`, then persist
the completion. Require matching operation and machine, held reservations
and replay of the same receipt. Deletion remains a separate operation.

## Existing stop checks verified offline

The [node](../../internal/nodeclient/lifecycle_stop.go) now compares an
embedded shutdown stop ID with the stop outbox ID on the helper reply
and every replay. Historical terminals without shutdown evidence remain
valid on the ordinary path. The [Linux test](../../internal/nodeclient/lifecycle_stop_shutdown_linux_test.go)
supplies a structurally valid shutdown for the same start and another
stop. Before the node check, the injected helper callback and pending
outbox both reached the observation endpoint. A completed outbox returned
the conflicting proof directly. The ordinary helper transport already
rejects this mismatch. The test bypasses it to exercise the node check.

All three cases now refuse the conflicting proof. A separate lost-reply
test reopens the node twice and compares the full shutdown status,
including the original timestamp. It observes one helper call, one
report and two identical completion submissions to a simulated control
plane. It leaves absent filesystem evidence absent.

A [lost observation reply test](../../internal/nodeclient/lifecycle_stop_shutdown_linux_test.go)
simulates acceptance before the node receives the receipt. After reopening,
reconciliation sends the same report key, timestamp and shutdown evidence
and saves the original receipt. Another restart submits one completion
with the same proof. A final reopen returns the saved result. The simulated
receipt asserts held reservations. This test does not check database state.

A separate [PostgreSQL test](../../internal/machines/stop_shutdown_integration_test.go)
loses the driver acknowledgement after each successful commit. It verifies
that the applied observation leaves compute reserved. Completion releases
compute once and keeps the machine reservation. Exact retries return the
stored receipts, with one completion audit event and no extra operation
transitions or outbox events. A one-nanosecond change to the terminal
timestamp fails before and after completion. These store calls use
synthetic shutdown evidence and do not exercise installed delivery.

The [runtime observation outbox](../../internal/nodeclient/runtime_reports.go)
can survive a restart independently of the stop outbox. The control
plane keeps the first applied stopped status and requires that exact
status at completion. Before saving or submitting a pending stopped
observation, the node checks the corresponding stop under the existing
lifecycle lock. A shutdown must name the same stop when an intent exists.
If the stop already has a terminal, the entire serialized status must
match, including its timestamp and any optional shutdown evidence.

The [Linux replay tests](../../internal/nodeclient/runtime_report_stop_linux_test.go)
reproduced eleven conflicts across stop redelivery, pending observation
drain and fresh lookup. Each previously reached the simulated control
plane. All now fail before submission, preserving existing records.
Queued running observations, matching historical terminals without
shutdown evidence, exact shutdowns and observations without a stop
intent still replay once. An observation already accepted by the control
plane cannot be corrected by this check.

The [helper tests](../../internal/localhelper/runtime_stop_boundary_test.go)
reject an untrusted signer and separately signed changes of node,
generation or start before inspection. With a simulated clock and a
matching inspection, dispatch succeeds one nanosecond before grant
expiry and fails at expiry. These tests cover ordinary dispatch only.
They do not exercise a second source read, revalidation at publication
or a real post-exit recovery. LNX-24 remains open.

## Single-use approval

The [control-plane check](../../internal/machines/stop_verification.go)
authenticates the node certificate and checks the original command and
generation. It locks the current machine, pending stop, operation and
held reservation. The pending operation must belong to the machine's
project at revision zero with no observed result. Its desired state and
request digest must match the machine ID encoded by
[stop admission](../../internal/machines/stop.go). The held CPU, memory
and disk quantities must match the original start command.
A stopped observation, completion, deletion, reboot
fence or ongoing checkpoint collection blocks approval. The control
plane can check the pending stop but cannot independently attest to
the helper's local timeout or guest request.

The [signed request](../../internal/executiongrant/stop_verification.go)
binds the node, generation, start operation, command digest, stop ID,
shutdown request digest and a fresh 256-bit challenge under a dedicated
Ed25519 signing domain. The [helper](../../internal/hostruntime/stop_verification_linux.go)
holds a single challenge in memory on the original session. It checks
the original manager, workspace lock object, observed shutdown, sole
timeout and process state. Only the original shutdown return may supply
the candidate. No request or journal can reconstruct a lost challenge.

When creating a challenge, the private helper code copies the exit code
and any paired filesystem evidence. It keeps missing proofs absent.
It saves a local SHA-256 digest of the running observation and shutdown
result serialized together. Before consuming an approval it recomputes
that digest from the current observation and retained result, validates
the result and compares the stop ID and request digest with the approval.
The control plane signs the request and challenge. The local digest
cannot attest to the journals or physical resources.

The fleet first reads and syncs its route records and directory under
the fleet and manager locks. It saves the original route metadata and
lock identities before returning a challenge. If this comparison fails,
the helper retires the slot without returning a challenge.

On delivery the helper spends the slot before repeating that comparison.
Another signature over the same challenge cannot reset it. Generic
cleanup retires the slot even if cleanup fails. The approval must be
issued at or after challenge creation and be valid at consumption.
The caller deadline, approval expiry and local 90-second challenge
lifetime each constrain the cutoff. Clock disagreement can cause refusal.
The 90-second ceiling follows the execution-grant limit and does not
set the disk-read budget.

The [Linux test](../../internal/hostruntime/stop_verification_linux_test.go)
raced sixteen deliveries against one session. Exactly one consumed the
slot. A newly signed replay and an ordinary stop redelivery failed.
A second Linux test changed
the caller’s exit code and filesystem evidence after challenge creation.
The retained result stayed intact. Changes to the running timestamp,
profile digest, retained filesystem proofs, stop ID or request digest
prevented consumption, including adding or removing a valid proof pair.
An observation that could not be serialized produced no challenge.
The [PostgreSQL test](../../internal/machines/stop_verification_integration_test.go)
accepted the pending stop and refused a changed binding, an observed
terminal, completion and revocation. Eight additional database cases
changed the project, desired state, request digest, observed result,
revision or one of the three resource quantities. Each previously
returned a signed approval. Each now returns a conflict and no approval.
Restoring the original rows permits the pending request again.
These earlier tests used separate fixtures. The [joint test](#one-approval-across-processes) connects them.
They do not retry disk I/O, publish a terminal or establish eligibility
of any installed failure.

## Private journal comparison

The [read-only check](../../internal/hostruntime/stop_verification_journal_linux.go)
uses the original session and workspace lock. It opens both journals
under that descriptor and compares four records with the bytes the
ordinary writers produce. The start intent and started status must match
the retained running observation. The shutdown intent and request must
match the original exit evidence, including the agent epoch and request
digest. Any extra phase for this start, even an empty stop intent or
terminal, prevents a match. Records for other starts require separate
history review.

A second read compares the workspace, journal and record metadata with
the first read, excluding access times. This detects identical replacements
between checks. It cannot prove identity before the first read or exclude
a later change. The caller must retain the original pin throughout the
attempt. There is no runtime caller.

The [Linux cases](../../internal/hostruntime/stop_verification_journal_linux_test.go)
use a simulated guest and real temporary journals. They cover missing
and conflicting records, changed bindings, duplicate JSON fields, links,
directory exchange during inspection and session replacement. Each scan
syncs both files in each journal and then its pinned directory. The test
injects an error at each of these six barriers and requires immediate
refusal. No check writes a record, spends approval, retries guest disk
reads or clears the fence.
Reboot inventory still refuses an unfinished shutdown.

## Retained disk and directory comparison

The [private ownership check](../../internal/hostruntime/stop_verification_owner_linux.go)
compares the original helper's in-memory prepared record with the running
observation, both profiles, the locked workspace and the retained jail
descriptor. It checks the workspace name for drift and walks beneath the
lock to the work directory, jail and both disks without crossing mounts or
following links. Each disk must be the prepared device and inode with
the recorded size, runtime UID and GID, mode 0600 and a single link.
Metadata-only descriptors avoid disk reads and device I/O.

Two walks must agree. Keep the first observation under the original lock
and compare it again after blocking work. The comparison ignores access
times. It can detect metadata changes between reads but cannot prove
contents, exclude a later swap or establish uninterrupted ownership before
the first read. No runtime path calls it or spends a retry.

The [Linux fixtures](../../internal/hostruntime/stop_verification_owner_linux_test.go)
exercise the unchanged pair and refusal after directory, descriptor,
profile, metadata or session changes. Cases include identical replacement
files, exchanged disks, a FIFO, links and a replacement work directory
containing the original jail. These are temporary files and a simulated
guest. Installed recovery remains open.

## Checking both observations under the same lock

The [combined comparison](../../internal/hostruntime/stop_verification_binding_linux.go)
requires the caller to keep the manager mutex and original workspace lock.
It checks both disks and their directories before and after each journal
scan, including the first scan. Both checks must see the same workspace.
A later comparison uses the original observations and requires the same
manager, session, lock, attempt, request, evidence digest, creation time
and spending state. A match does not establish approval or freshness.
The comparison cannot rule out a change after the last observation.

The [Linux test](../../internal/hostruntime/stop_verification_binding_linux_test.go)
uses a simulated guest and real temporary files. It changes disk metadata
or the challenge during the last journal directory sync on both the
initial scan and the recheck. Each change causes refusal. The other cases
cover session and manager replacement, lock and attempt changes, an
identical replacement record and changed evidence. All 15 cases passed
three times on isolated Linux ARM64. The comparator has no runtime caller.
It never requests shutdown, spends an approval or clears the fence.

## Checking the saved launch

The [private comparison](../../internal/hostruntime/stop_verification_launch_linux.go)
reads the prepared and launched records under the original lock before
and after each lifecycle and shutdown journal scan. It compares the
prepared bytes with the retained record and validates the launch against
its digest. Both files must have canonical contents. Their metadata and
directory must stay unchanged, and all three syncs must succeed per read.
A never-spawned marker conflicts with a launch.

The launch PID must agree with the retained child process and its saved
proc path. The check never looks up an exited process by PID. It compares
the same command and process objects across reads. The [launch writer](../../internal/hostruntime/persistent_ownership_linux.go)
keeps the original launch record by value after its durable write and
final live pidfd check succeed. The first comparison and every recheck
require that exact record, including the process start ticks, executable
device and inode, and launch timestamp. A restarted helper cannot recover
this private copy from the journal.

The [Linux fixtures](../../internal/hostruntime/stop_verification_binding_linux_test.go)
use temporary records and a simulated child. They cover a wrong prepared
digest, missing or replaced records, a failed directory sync and replacement
of the process object with the same PID. At `853faf747`, the first scan
accepted three individually changed records with the same PID and
prepared digest. The new cases require refusal when the start ticks,
executable inode or launch time changes or the retained copy is missing.
Each refusal keeps the original shutdown fence without spending approval
or repeating shutdown. All 15 launch cases passed three times on isolated
Linux ARM64. The fixture supplies the in-memory copy and does not
exercise a live Firecracker launch.

### Replaying the launch writer with a real child

The [opt-in launch test](../../internal/hostruntime/stop_verification_live_linux_test.go)
uses the test executable as a disposable child. The container root stands
in for the jail and the prepared disk identities are fixtures. The child
has a real pidfd, process start ticks, executable, network namespace and
cgroup membership. Without a prepared journal the writer refused to
retain a launch. With that record present it published the launch and
retained the same value. After the child exited, both journal reads
matched the retained Go value including the UTC timestamp. Three Linux
ARM64 runs passed. No VMM, guest, disk retry or control plane ran.

Use a local Linux ARM64 Docker engine with cgroup v2 and the cached image
below. The container runs as UID 0 for journal ownership with all Linux
capabilities dropped. Only the disposable container creates the file at
`/firecracker`. No host path is mounted.

```sh
(
  set -eu
  d=$(mktemp -d)
  trap 'rm -rf "$d"' EXIT
  GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -tags launchfixture \
    -c -o "$d/host.test" ./internal/hostruntime
  docker run --rm --pull=never --init --network none --cap-drop ALL \
    --security-opt no-new-privileges --memory 1g --cpus=2 \
    --tmpfs /root:exec,size=200m,mode=0700 -e TMPDIR=/root -i \
    debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e \
    sh -ec 'test ! -e /firecracker
      cat >/firecracker
      chmod 500 /firecracker
      head -c16 /dev/urandom | od -An -tx1 | tr -d " \n" >/etc/machine-id
      exec /firecracker -test.run "^TestStopVerificationLiveLaunch$" \
        -test.v -test.count 3 -test.timeout 1m' <"$d/host.test"
)
```

## Syncing the retained disk pair under one approval

The [private Linux barrier](../../internal/hostruntime/stop_verification_sync_linux.go)
requires the existing manager under the fleet lock, then consumes a
signed approval under the manager lock before rechecking the saved route,
checking journals or opening disks. A slot retired by cleanup cannot authorize
a sync. The helper holds both regular files open under the original jail
descriptor. It compares their metadata and rechecks the owner, launch
and journals before the first sync, between syncs and after the second.
Every liveness check compares wall time with the signed issue and expiry
times as well as the local challenge and caller deadlines. A clock step
cannot extend the signed window or restore elapsed local time.
If cancellation or expiry occurs during a blocking call, the helper
refuses the result once the call returns. A failure after consumption
leaves the challenge spent and the unfinished shutdown fenced.

The [fixture](../../internal/hostruntime/stop_verification_sync_linux_test.go)
uses a disposable signing key, simulated time, two local files and a
simulated guest. It checks the ordered sync targets, rejection of a
different challenge, expiry, cancellation, disk replacement, changed
launch evidence, sync failures and replay. Run on disposable Linux as
root with permission to change fixture ownership and take the network
transaction lock in a disposable /run.

```sh
go test -count=3 -shuffle=on -run '^TestStopVerificationDiskSync$' -v ./internal/hostruntime
```

After both syncs, the helper reads both source images under the earlier
of the signed deadline, caller deadline and ordinary source budget.
It joins both workers before returning, checks the retained pair again,
then syncs the pinned operation directory and locked workspace. A change
during either directory sync refuses the result. The successful fixture
measures one complete read of each small source. Separate cases change
each source after the retained disk syncs and verify that neither
directory barrier runs.

This method has no runtime caller and publishes no stop result. The
approval is spent even if the source comparison fails. Future publication
must remain within this attempt and deadline. It cannot consume the
approval again.

## Rechecking the original helper and released resources

At `3033d5c3c`, the [resource check](../../internal/hostruntime/stop_verification_resources_linux.go)
compared the current boot, helper PID and start ticks with prepared
ownership. It required absence of the operation's cgroup and network
namespace before disk sync, after reading the sources and after syncing
the workspace. An isolated owner with a shared pool must have no records
for this operation. A restricted owner needs its own released allocation,
including matching intent, active and release bytes. The claim cannot
postdate preparation. The check compares the journal on both sides of
kernel observation and does not remove a reused link or namespace.

Fifteen Linux ARM64 tests covering the source and stop checks passed
three shuffled runs. They included 17 resource cases, 22 disk cases and
six independent clock comparisons. The fixtures use a real helper
process identity, temporary journals and simulated network observations.
The checks cannot exclude changes between observations. They provide no
live guest, network enforcement or shutdown timing evidence.

## Comparing the original fleet route

The [private comparison](../../internal/hostruntime/stop_verification_route_linux.go)
covers a first ordinary start. Hold the fleet mutex and then the original
manager mutex throughout the comparison. The check uses the existing
manager and locked directories. It scans the durable routes and compares
the exact original start, command, network mode, runtime identity and
profile. It refuses restore manifests, successor routes, manager changes,
checkpoint activity and byte-identical route replacement after the
initial comparison. A change
to the enclosing directory metadata can also refuse the comparison.

The [Linux fixture](../../internal/hostruntime/stop_verification_route_linux_test.go)
uses temporary locks and a simulated shutdown. Cancellation and closing
the runtime lock during the final directory open initially passed. Both
now refuse. The fixture cannot prove the identity lease on an installed
host, exclude intervening changes between reads or establish the absence
of every conflicting journal. This check has no production caller, spends
no approval and cannot publish a terminal.

### Rechecking the same route during storage verification

The storage comparison now retains one route pin across both disk syncs,
the joined source reads and both directory syncs. It checks the named
route around journal comparisons. The final durable fleet scan runs
while both disk descriptors are open. Disk and journal checks follow
that scan because a disk can change while the scan blocks. After closing
the descriptors the helper checks the route name and deadlines again.

Three shuffled Linux ARM64 runs passed all ten untagged stop verification
tests, including 29 disk sync cases per run. The fixture refused a
checkpoint, a successor, byte-identical route replacement after the root
or workspace sync, a disk change during the final route scan and cancellation
or expiry during that scan. The simulated guest received one shutdown
request. Re-signing a spent challenge did not permit another attempt.
Even a successful comparison left the shutdown fenced. This rehearsal
did not measure installed timing or issue a terminal.

## Remaining limits

- Before connecting the private methods in production, exercise launch retention on a
  live guest and verify owner routing, network and cgroup absence, disk
  sync, source hashes and workspace sync. Verify approval
  delivery and the private publication barriers with the installed
  helper and its current key source.
  Select the retry delay and deadline from installed measurements. The
  [current budgets](../../internal/hostruntime/persistent_source_linux.go)
  allow 20 seconds for both reads within 23 seconds from backend Stop
  entry. They do not bound every blocking syscall. Retain the fence on
  exhaustion. Avoid repeated hashing on every delivery.
- A restarted helper lacks the original session and exit evidence.
  [RecoverStopped](../../internal/hostruntime/persistent_recovery.go)
  constructs an owner-loss receipt from the started status. It cannot
  reconstruct the authorized shutdown phases. Require a separate design
  for durable recovery, including exclusion of conflicting owner-loss
  publication, before permitting any restart repair. Preserve both disks
  and all journals meanwhile.

## Verification required before enabling recovery

| Exercise | Required result |
| --- | --- |
| Inject only a local source timeout after a confirmed exit, then redeliver through the helper | Ordinary Inspect still fails. Exactly one guest request, two fresh source reads on retry, one bound durable terminal and an accepted reboot inventory. |
| Combine a root deadline with a data mismatch, panic, cancellation, journal failure or failed sync | Refusal even when the outward error includes the timeout sentinel. No terminal or lock release. |
| Change each signed field, use an expired or untrusted grant, expire it while queued or during verification | No new publication. An exact authorized delivery alone can proceed. |
| Race concurrent deliveries, close, route replacement, session replacement or helper loss | One serialized outcome at most. Stale sessions cannot act. Generic cleanup cannot settle an unfinished stop. |
| Swap either disk, directory or journal, introduce a link, reuse a network resource or add a successor | Refuse without touching the replacement. Keep original ownership and evidence. |
| Interrupt every lifecycle publication barrier, lose the helper reply, restart the node before and after each outbox write | Ambiguous publication stays fenced. A proven terminal replays unchanged. The control plane commits once with reservations held. |
| Run a disposable installed drill with a controlled interruption and a separate normal [R8 run](../runbooks/r8-fresh-install-drill.md) | Record sanitized stage timing, attempt counts, stop watch, durable records, exact completion, authorized delete and independent cleanup. A normal stop alone cannot prove recovery. |

## Ownership while the approval is pending

At `7fc6f5b66` the private helper records the original command, process,
prepared and launched ownership, jail descriptor number and network
object at challenge time. After spending a valid approval it compares
them again before storage verification and through the final route
check. Seven queued substitution cases refused before durable I/O.
The fixture still sent one shutdown request and rejected replay.

The first Linux container lacked the protected temporary directory and
process environment. The second lacked a writable runtime directory for
the network lock. With those supplied, an assertion incorrectly counted
the queued network case as work-directory sync because its name ended
in `work`. Matching the complete `_after_work` suffix fixed the fixture.
All ten selected Linux ARM64 tests passed three shuffled runs with
36 disk sync cases per run. Linux used an isolated network and disposable
files. The descriptor number and recorded device and inode do not prove
continuous descriptor ownership. No installed timing, production retry
or terminal publication was established.

## Route changes during approval and the last fleet scan

At `7fc6f5b66`, replacing the route with identical bytes or replacing
the identity lock while awaiting approval still allowed workspace sync.
Changing the cgroup name during the final fleet scan allowed success.

At `9e1aea70b`, both replacements consumed the signed approval and
stopped before disk sync. A checkpoint present during the initial route
check prevented challenge creation even after the checkpoint cleared.
The helper checked released resources again after the final fleet scan,
refused the changed cgroup and kept the shutdown fenced. These checks
compare observations and cannot establish uninterrupted ownership.

All 11 stop verification tests passed three shuffled Linux ARM64 runs
with the launch fixture enabled. Each run included 39 disk cases. The
combined suite used a disposable container with no network or host
mounts. Disk ownership fixtures required file ownership and access
capabilities. Separately, three race-enabled PostgreSQL 16.16 runs of
the [approval test](../../internal/machines/stop_verification_integration_test.go)
passed, including all eight changes to the pending operation and its
reservation. The database stopped. These earlier runs did not deliver an approval
between processes or enable production retry.

## One approval across processes

From the repository root, run
`bash scripts/lab/stop-verification-joint-test.sh LOCAL_CONTEXT` as a
non-root user with PostgreSQL 16 tools, Go and the pinned Alpine image
already available in a local Docker context. The [runner](../../scripts/lab/stop-verification-joint-test.sh)
creates a private Unix socket database and a Linux container without
network or host mounts. It requires the named tests to pass and removes
the disposable resources on exit. The runner builds only the Linux child
with the dedicated `stopverificationjoint` tag. The database parent uses
`integration` so PostgreSQL package discovery stays separate from the
privileged helper environment.

The [Linux fixture](../../internal/hostruntime/stop_verification_joint_linux_test.go)
retains one helper session through a simulated shutdown and source timeout.
The [parent](../../internal/machines/stop_verification_joint_integration_test.go)
reconstructs the shutdown digest and checks the full challenge before
requesting a signature against the pending stop. Only the public key,
fixture identifiers, scenario selection, challenge, timing and approval
cross the test pipes.
The helper refuses a modified approval without spending the attempt.
It spends the exact approval once, syncs both files, checks both sources,
syncs the work directory and workspace, checks the fleet route again
and refuses replay. The guest received one shutdown request. PostgreSQL
still reported a pending stop and all reservations held.

Two cases interrupt the approval transaction before the helper receives
a reply. One rolls back and the other commits but loses the acknowledgement.
Both must return a commit error and an empty approval. The parent checks
the pending stop and all reservations before requesting approval again
for the same challenge. Only the confirmed reply crosses the pipe.
The helper must finish verification once and refuse replay. This retry
is possible only while the original challenge remains live and unspent.

The additional interruption case uses its own pending stop and child.
It cancels the verification context after the work directory sync,
before the workspace sync. Both source reads must have succeeded.
The attempt stays spent, even when the child presents the same valid
approval with a live context. The parent requires the interruption
marker and a successful child exit before checking that the operation
remains pending at revision zero with compute and disk reserved.
This exercises cancellation within a running process. Recovery after
process loss still needs installed evidence.

A third child exercises the last fleet directory sync with the context
still live. After both disk syncs and both directory barriers, the
helper reads the route during enumeration and again during confirmation.
The fixture permits the first fleet directory sync and injects a failure
at the second. Both route file syncs must have succeeded. The approval
stays spent, the guest sees one shutdown and PostgreSQL must retain the
pending stop and reservations. The successful case requires both fleet
directory syncs to complete.

The first run refused an approval dated 1.69 ms before the challenge.
The fixture now waits up to one second for the slower clock before
requesting or checking a signature. It never rewrites signed times.
A separate deterministic case verifies that even a valid signature dated
one millisecond too early cannot spend the attempt or start storage I/O.
Production time checks are unchanged.

The [database tests](../../internal/machines/stop_verification_race_integration_test.go)
also exercise lost commit acknowledgements, both orderings of approval
and stopped observation, and commit or rollback of reservation changes
and node revocation. They verify lock waits through PostgreSQL and require
an empty approval on error. Approval before a stopped observation can
succeed. Approval after that observation must fail. This ordering still
requires a fresh publication check. The fixture does not establish
installed timing, key rotation, production delivery or terminal publication.

### Caller cancellation during approval

The database fixture also holds the machine, reservation or node row
in a separate transaction. It waits for PostgreSQL to identify the
blocked approval, cancels only the caller and requires an empty approval
and a cancellation error while the blocker is still active. After rolling
back the blocker, it checks that the original stop remains pending at
revision zero with compute and disk reservations intact. A fresh approval
for the same challenge must verify and leave those records unchanged.
The fixture exercises the private database method without dispatching
a shutdown or spending a helper attempt.

## Stop verification and retention on 17 December 2026

At `4bfa44eeb` the final route comparison syncs the file and then the
pinned fleet directory. The fleet route inventory classifies this as
an unaliased owner check. A retired alias counts even if the live route
is the only entry for this owner. The [route test](../../internal/hostruntime/stop_verification_route_linux_test.go)
refused a retired alias introduced during the last directory sync, as
well as failed file and directory syncs.

The network reader requires the original released claim under the
pool lock. If retention has already removed it, the reader refuses
verification. Absence alone cannot establish release.

The three source checks for journal barriers, route indexes and pool
readers passed on Linux ARM64. The disk and joint approval fixtures
also passed again. Production retry remains disabled.

## Ownership during ordinary stop publication

A verified guest shutdown alone cannot release the workspace lock. The
ordinary authorized stop must create its own lifecycle intent, complete
backend cleanup and sync the terminal record before replacing the active
observation. An existing intent or terminal, a cleanup error or a failed
directory sync leaves the session fenced. A visible file after a failed
sync cannot establish durability. Closing the manager can retry physical
cleanup but cannot repeat the guest request or settle the operation.

The [Linux regression cases](../../internal/hostruntime/persistent_terminal_linux_test.go)
exercise that boundary in one manager. They grant no restart repair or
automatic retry and do not establish installed recovery after power loss.

## Journal continuity and applied stop reports

For an ordinary authorized stop the manager keeps the pinned workspace
and lifecycle directory open. After backend cleanup and again after
syncing the terminal, it compares the directory's device and inode with
the entry beneath that workspace. A mismatch leaves the original
observation, session, ownership lock and unfinished shutdown in place.
The [Linux scenarios](../../internal/hostruntime/persistent_terminal_linux_test.go)
move the journal immediately after the successful intent or terminal
directory sync. They require the replacement to remain empty and the
original evidence to survive redelivery and close. These checks cover
the two boundaries. They cannot exclude changes after the final check.

The [node report writer](../../internal/nodeclient/runtime_reports.go)
keeps the first stopped status with an applied receipt. This includes
a receipt recovered while flushing a pending observation. An exact
repeat needs no new report. A different timestamp or a later running
lookup requires investigation before any replacement. A prior running
report or an unapplied receipt can still be superseded.

The [PostgreSQL test](../../internal/machines/stop_shutdown_integration_test.go)
submits a stop one nanosecond later and a running report under fresh
keys after the original shutdown was applied. Both receive replayable
receipts with `applied=false` and the machine remains stopped. Completion
refuses the changed status and accepts the original. The original
observation still replays after completion. These paths do not grant
another shutdown or enable source verification retry.

## Private publication exercise

The [Linux method](../../internal/hostruntime/stop_verification_publish_linux.go)
requires a fresh stop grant and separate verification approval under
one current key. The caller must serialize key rotation with publication.
The same call must complete disk and source verification before either
exclusive write. After each directory sync the helper reads back the new
bytes, checks the earlier records and compares the named directory with
its held descriptor. After the last readback sync for each write, it
checks the original launch and shutdown records again, including their
file identities. It also checks the session, workspace and disk ownership
before proceeding. Disconnect after intent creation does not cancel
the remaining barriers. An uncertain outcome keeps the unfinished
shutdown and original owner. Generic close cannot repeat verified cleanup.

The [fixture](../../internal/hostruntime/stop_verification_publish_linux_test.go)
models a post-exit timeout. It checks key changes, mismatched authority,
cancellation, expiry, failure at each write barrier and same-inode changes
before the first file stamp. No product caller invokes this method.
The fixture cannot prove installed timing, delivery across a helper
boundary, reboot inventory acceptance or recovery after a lost reply.

The [published scenario](../../internal/machines/stop_verification_joint_integration_test.go)
requests a second stop grant after the challenge and obtains the separate
approval against the pending PostgreSQL stop. The isolated Linux child
checks each write and sync descriptor, then queries ordinary authorized
stop history through a fresh manager. It requires the exact timestamp
and proof on replay and refuses another stop ID. The parent still requires
a pending operation and all reservations. No terminal report travels to
the control plane in this scenario.

The completed scenario first submits the original running status from
the isolated child to PostgreSQL. Only after admission does the parent
return a stop ID. The child walks the released owner under the fleet
lock, decodes all four lifecycle records, checks their contents and uses
the shutdown inventory reader to require both provenance edges. It also
checks refusal when no terminal accompanies the shutdown records. The
fixture lacks the pinned runtime binaries needed for full graph validation.

The parent compares the returned terminal to the original running status
and request, checks the pending reservation, then observes and completes
the stop twice. The second calls must replay the original receipts.
The database must show one compute release, retained disk, two transitions
and two runtime observations with matching event counts. This scenario
uses a seeded node certificate and fixture pipes. It does not exercise
live enrollment, the node outbox or a production retry endpoint.
