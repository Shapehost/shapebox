# Joint SQL and Linux inventory review, 16 December 2026

**Three runs at `b7061bc71` passed the full suite**, including a single
signed review of four disk owners across two snapshot histories.

**Three combined ARM64 runs passed** at
`233904529f9bacbd08770ba98683b31c1942bcca`. Each ran the initial boot,
restart and ordinary snapshot with a restored fork. The Linux reviewer
compared the exact inventory body and Ed25519 signature from PostgreSQL
against the journals of the same disposable workspace. The earlier three
runs at `9f308b018cb622bb7e9a76a58cacbb915251755a` covered only the initial
boot and restart.

**The warm checkpoint case passed** at
`1fe56a8296b1c13dbb3343519b9d166b092402c7`. This later case covers a
resumed source and its restored fork in one signed review. The original
create operation still owns the disks after the resume.

## Reproduce

Use `b7061bc71` for the full suite, `1fe56a829` for the warm case or `233904529` for the earlier
three-case suite. Run as a non-root user from the checkout.
The [runner](../../scripts/lab/teardown-joint-test.sh) needs Bash, Git,
tar, Go 1.27.3 with dependencies available and a working host race detector,
and PostgreSQL 16 tools (`initdb`, `pg_ctl`, `createdb`) on PATH.
The Docker CLI must resolve `colima` to a local Unix socket. The running
Linux engine must already have
`alpine@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc`.
The runner accepts ARM64 or AMD64 images and never pulls one.

```sh
scripts/lab/teardown-joint-test.sh colima
```

Check for `PASS` on `TestTeardownJointOrdinaryInventory/single`,
`TestTeardownJointOrdinaryInventory/restart`, their parent and
`TestTeardownJointPairedInventory`. For the warm case also require
`TestTeardownJointWarmInventory`. The full suite must also pass
`TestTeardownJointFourOwnerInventory`. The host runs the SQL test with
race detection. The two Linux binaries are
cross-compiled with the integration tag and CGO disabled.

The runner creates a private PostgreSQL cluster under `/tmp` with TCP
disabled. Each case starts a separate container with no network, a
read-only root, two CPUs, a 1 GiB memory limit and disposable tmpfs mounts.
It streams the binaries and test data into the container. No host paths,
Docker socket, database URL or SQL signing keys enter the container.
Exit handlers remove the test containers, stop PostgreSQL and remove
the temporary directory.

## Evidence shared across the processes

The [Linux fixture](../../internal/hostruntime/teardown_joint_linux_test.go)
creates a synthetic qualification bound to its workspace. The
[SQL test](../../internal/machines/teardown_inventory_joint_integration_test.go)
uses that receipt and artifact policy to admit a machine. The store issues
the command IDs and digests. Linux returns the running observation, then
uses the runtime stop and deletion writers for the authorized operations.
SQL records those same observations and receipts.

| Case | Disk owner | Final operation |
| --- | --- | --- |
| `single` | Original create | The original boot stops and is deleted. |
| `restart` | Original create | SQL admits generation two after the first stop. Linux hands off both retained disks, reports a distinct boot, stops again and deletes the restarted head. |
| Paired snapshot | Original create and distinct restored fork | Linux stops the source, captures root and data, restores and stops the fork, deletes fork and source, then deletes the snapshot. |
| Warm capture | Original create and distinct restored fork | Linux records a suspend and resume, stops the resumed head, captures its disks, restores and deletes the fork, completes checkpoint cleanup and deletes the snapshot. |

The restart uses the [disk handoff](../../internal/hostruntime/teardown_restart_linux_test.go)
with a test copy function and two 32 KiB fixture disks. The SQL test checks
the original owner, final head and exact digests of the final stop and
deletion. Both sides can wait up to five seconds for clock skew before
reviewing an observation or signed issuance. The timestamps remain intact.

The Linux planner supplies the sealed installation plan digest before
signing. In the initial boot and restart cases, a
[restricted SQL reader](../../internal/machines/teardown_inventory_export_integration_test.go)
reconstructs assignments from audit rows. The test process signs the
inventory and answers witness challenges with separate temporary keys.
The [node comparator](../../internal/nodeteardown/teardown_joint_linux_test.go)
reads the local terminal evidence independently and verifies the accepted
qualification. It checks the signed bytes, owner list and digests of the
assignment checkpoint, inventory request and filesystem graph.

## Initial boot and restart checks

- The successful review holds one exclusive DATA lock across the initial
  planner build and rebuild. It checks three local walks, three distinct
  witness challenges, four checkpoint reads and five drain checks.
- A second review replays the last valid witness response against a fresh
  nonce without contacting the witness again. It refuses before the first
  local walk.
- A third review gets a **fourth genuine witness response**. Only the local
  deletion digest in a copy of the observation has changed. The valid
  witness response cannot make that substituted digest match the export.

Both refusals return zero review evidence. The test checks lock release
after each review and verifies that the signed input and retained workspace
remain unchanged.

## Ordinary capture and restored fork

The [paired SQL test](../../internal/machines/teardown_inventory_joint_pair_integration_test.go)
authorizes capture after the source stops. Linux checks the capture command
against the local qualification and disk owner, then checks the shutdown
journal under the snapshot lock. The fixture writes the snapshot intent and ready records.
The fleet snapshot call reads back the ready result. Restore uses a new
machine and operation with the same snapshot and manifest. Each run used
two 32 KiB fixture disks, root and data, with byte copying. The test
supplies synthetic spool contents, filesystem cleanliness and shutdown
evidence. It does not establish guest consistency or production reflink
behavior.

The SQL test compares both owners’ stop and deletion digests with the
Linux responses. It checks the signed snapshot binding, capture and
snapshot deletion command digests, fork command and restore specification
against the delivered operations. The two owners are ordered by original
operation ID. Both are identified by snapshot and restore journals, so
the comparator exchanges a plan digest, signed review and completion
digest without an assignment checkpoint or witness challenge.

The paired comparator checks the following under the installer DATA lock.

- The stable comparison performs three local walks, three authority
  observations, two planner builds and five drain checks. It returns the
  same signed bytes and verifies the owner list, request and graph digests.
- Exchanging the source and fork deletion digests in a copy of the
  observed terminals leaves the signed input intact. Review refuses after
  the first authority observation, before the first comparison walk.
- Reporting the administrator disabled at the third authority observation
  causes refusal after two comparison walks, before the planner rebuild.

Both refusals return an empty plan and empty review evidence. Each case
releases the lock. A separate planner run confirms the original blockers
for `paired-snapshots` and `snapshot-restores` remain in place. The fixture
checks the retained workspace and signed bytes for changes.

## Warm checkpoint, capture and restored fork

The [SQL test](../../internal/machines/teardown_inventory_joint_warm_integration_test.go)
authorizes discovery, suspend and resume. The
[Linux fixture](../../internal/hostruntime/teardown_joint_warm_linux_test.go)
checks discovery against the original running observation and qualified
artifacts. It publishes a full local checkpoint with zero-filled root,
data, memory and state files. The checkpoint store records the transitions
using simulated guest observations and exit evidence. SQL checks that the
generation-two resume has a new assignment and retains the original
machine, node generation, predecessor command and disk owner.

Linux captures the stopped resume’s root and data disks. The fork uses
this offline snapshot, separate from the retained execution checkpoint.
An earlier run correctly refused restore under a 3072 MiB fleet disk
limit. The two machine reservations of 768 MiB each and the
1728 MiB checkpoint already exceed that limit before counting the snapshot.
For the passing run, Linux qualified a synthetic 4096 MiB fleet disk
limit and SQL configured capacity from that same envelope. These figures
describe admission reservations. The fixture still uses 32 KiB disks.

After the fork stops and is deleted, SQL authorizes cleanup with the
checkpoint ID and manifest digest. Linux checks that the cleanup command
names the original disk owner and the resumed operation and command.
The comparator verifies the graph edge from the owner’s completed cleanup
to the resume’s stopped record. The signed source terminal binds the
**full stopped status** and the **full checkpoint cleanup result**.

The warm case repeats the stable comparison, exchanged deletion digests
and administrator revocation checks above, with no assignment witness.
It also changes one local source field at a time while keeping the SQL
export intact.

- Substitute the shutdown evidence digest for the stopped status digest.
- Substitute the inner deletion receipt digest for the cleanup result digest.
- Substitute the original disk owner operation ID for the resumed head ID.

Each substitution fails after one authority observation and before any
comparison walk or planner rebuild. Each returns an empty plan and empty
review evidence. The test verifies lock release, unchanged planner blockers,
unchanged signed bytes and an unchanged workspace.

## Four owners in one review

The same qualified fixture hosted a stopped source and its restored fork,
then a checkpoint-resumed source and its restored fork. PostgreSQL signed
one export for both deleted snapshot histories. Linux verified the two
pairs under one DATA lock. All four owners had journal evidence, so this
case did not need an assignment witness. Exchanging stop or deletion
evidence between owners failed, as did loss of administrator authority.
Both planner blockers remained in place.

Each of the three runs used byte copies for four disks because the
temporary filesystem lacked writable clone support. These runs cover
the comparison path only. Standard CI skips the opt-in joint tests.

## Separate candidate plan comparison

The full suite passed three more times with [the plan comparison](../../internal/nodeteardown/inventory_plan_binding.go)
from `44daf623f`. Each stable paired case supplied the synthetic request
independently to the planner under a new lock. The resulting candidate
matched the workspace identity, both digests and the rest of the blocked
plan. The original preview remained blocked. The fixture establishes
agreement across the two reads. It cannot guarantee that authority
remains current between them or at apply.

In a separate PostgreSQL 16 race test at `335dea143`, restoring a live
reference for either fork during signing withheld the result. A second
review refused each changed history before calling the signer. After
restoration the original four-owner history passed again.

## Limits

The store, audit rows, journal writers, filesystem inspection, installer
lock, drain checks and planner rebuild run against disposable resources.
The launch, shutdown backend, qualification, host facts, service states,
enrollment and operator decision are simulated. The SQL test controls the
inventory signing key and supplies the trusted scope over test pipes.
For the two single-owner cases it also derives the audit anchor and tip
from its own database and controls the witness key. Independent key
custody and production transport remain untested.

The warm history covers one simulated resume. These runs do not
establish guest memory restoration or multiple restarts.
No guest boot, installed systemd workflow, destructive teardown or purge
was exercised. A successful preview grants no deletion authority.

## Fleet coverage at the final comparison

At `e4c29cd39`, the [paired reader](../../internal/nodeteardown/inventory_paired_linux.go)
enumerates owners independently of the signed inventory and repeats the
comparison after the graph walk. A partial set of valid receipts previously
passed the terminal comparison. The locked fixture now adds a late owner
to the mixed history and requires refusal.

At `e8be60f97`, each terminal observation also compares the fleet directory's
device, inode, modification time, change time and sorted names before and
after reading the journals. The name comparison covers coarse timestamps.
The limit of 2,048 directory entries includes routes. The reader still
requires a drained workspace and a continuously held installation lock.

The full joint suite above passed three times at this revision, including
the four-owner case. The Linux fixture used byte copies where reflinks
were unavailable. All three alias runs passed separately under
`bash scripts/lab/teardown-alias-test.sh colima`. The 32 preserved archive
markers remain untouched. INS-46 still requires independent authority and
an installed rehearsal.

## Authority changes during locked inspection

At `f3f8614df261aa350b2e475ba26a9efa682ce8a9`, three consecutive runs
of `bash scripts/lab/teardown-joint-test.sh colima` passed the five Linux
scenarios above. Use this revision for the additional checks below.
The cold fixtures copied disk bytes because FICLONE was unavailable.

The parent generated a separate Ed25519 key before starting the child.
The child received its public key in the process environment, separately
from the inventory pipe. The database, signing keys and the simulated
witness stayed with the parent. Both ordinary scenarios required three
fresh signed [authority responses](../design/teardown-freshness.md#rechecking-both-administrators-during-node-review)
during a successful review. Each response covered a distinct challenge
and the approved inventory. The assignment witness was still required.

After checking a replayed witness response and an altered deletion
digest, each scenario began another review under the installation lock.
After the first successful inspection, the parent changed exactly one
row in the disposable database before answering the next challenge.

| Scenario | Change | Result |
| --- | --- | --- |
| Single boot | Removed the second approver's platform administrator role | No signed response and no preview |
| Restart | Restored the original machine's released disk reservation | No signed response and no preview |

In both cases the child stopped before another witness request, released
the lock and retained the original signed bytes unchanged. The paired,
warm and four-owner fixtures exercised their existing journal checks.
They do not exercise this ordinary assignment refresh. The test parent
controls both the database and the witness. Independent custody, live
transport, installed review and permission to remove data remain open.

## Paired export after audit commit

At `df5d4b763`, the [paired-only release](../../internal/machines/teardown_inventory_paired_release.go)
verified both active administrators, the original inventory and the
witnessed audit prefix before requesting approval. It required the next
audit event to match both approvals. A restricted reader checked that
successor against the witness. The issuer then reconstructed the exact
inventory in a new snapshot at that tip. The assignment head stayed
empty because the journals already identified every owner.

Five selected PostgreSQL 16 tests passed with race detection. The seven
paired release cases covered success, missing or stale witness responses,
administrator demotion, a restored reservation, a changed scope revision
and an extra audit event. Refusal after commit retained the event and
returned no inventory. The joint test also passed all five scenarios
using isolated Linux ARM64 children. Cold fixtures copied disk bytes
because the test filesystem did not support reflinks. The test parent
controlled both approval keys and the external witness simulation.
No production endpoint or deletion authority was enabled.

## Paired authority during locked inspection

At `0b01a433c`, the [joint PostgreSQL fixture](../../internal/machines/teardown_inventory_joint_integration_test.go)
and [Linux comparator](../../internal/nodeteardown/teardown_joint_linux_test.go)
passed single boot, restart, paired snapshot, warm and four-owner cases.
The database ran on a private socket. Cold fixtures copied disk bytes
because reflinks were unavailable. For each of the last three cases,
the Linux child held the DATA lock while it obtained three fresh signed
responses. Replaying a prior signature failed before the first graph
walk. In a separate attempt the parent removed the second administrator's
role after the first graph walk. The issuer returned no signature and
the child returned no preview. The original signed inventory and blocked
plan remained unchanged. Earlier journal comparison cases still exercise
their original offline path.

All eight selected PostgreSQL integration tests passed with race detection.
Five node and message tests passed three shuffled runs with race detection,
including 20 paired cases per run. These checks cover only the
[private comparison](../design/teardown-freshness.md#paired-histories-without-ordinary-assignments).
The same test parent controls the database, signers and witness.
Production key custody, authenticated delivery, installed tests and
freshness at apply time remain open.

## Installation review integration on 17 December

At `5fd8ec6e0` the joint runner passed the ordinary, paired, warm and
four-owner tests. Eight PostgreSQL 16.16 tests passed three shuffled
runs with race detection. They covered separate administrator approvals,
mixed snapshot ownership, issuer snapshots, revalidation windows and
paired release. The disposable servers stopped after the runs.

The first standalone Linux run lacked the reboot contract fixture.
After including the tracked JSON at its package-relative path, all three
node tests passed three times. They checked required inventory authority,
unused requests and paired revalidation. The paired message test, four
administrator audit guards and five race-enabled CLI audit checks passed.
Thirty Python tests covered boot summaries, baseline replay and restart
cleanup.

These checks used synthetic histories. They do not assign the retained
archives to an installation or authorize any teardown. Original evidence,
independent custody and installed revalidation are still required.

## Locked installation checks during enrolled handoff

At `aa74970a7` the runner passed seven scenarios with race detection on
the PostgreSQL side. Require explicit passes for
`TestTeardownJointEnrolledOrdinaryHandoff` and
`TestTeardownJointEnrolledPairedHandoff` in addition to the five earlier
scenarios. The machines package took 16.375 seconds. The disposable
database stopped. Cold disk fixtures used byte copies because the
workspace lacked reflink support.

Each new case used its own ticket, certificate and
[Linux directory fixture](../../internal/nodeteardown/teardown_enrolled_joint_linux_test.go).
The child used the reserved node ID and held the original DATA lock.
It reconstructed the installation on each request while the parent
checked enrollment, history, two administrator approvals and one audit
export. A stable refresh succeeded. Changing the completion journal
during the next signature withheld the response. Another refresh failed
before signing. The child returned no plan and reacquired the lock after
review.

The baseline came from disposable files created after qualification.
The child received the node ID and test commands. It did not receive
the signed inventory or reproduce the SQL workload locally. The parent
controlled both the witness and signing keys. These cases do not prove
historical custody, ownership of retained archives or readiness to apply.

### Installation baseline before redemption

At `3af9bc6dc` all seven scenarios passed in 16.688 seconds with the
host race detector. PostgreSQL stopped. The new enrolled cases now
capture the plan, intent, completion and DATA identity under lock after
the ticket reservation and before redemption. The Linux child releases
that lock. After redemption the parent waits for a new locked comparison
against the retained pins before qualification. The review lock stays
held until the final refusal. This replaces the late baseline in the
previous run. The two processes still share a test operator and the
fixture uses the reserved ID in a simulated agent identity. Durable
independent custody and installed verification remain open.

## Exact plan comparison across locked reviews

At `213ec491a` all seven joint scenarios passed in 17.630 seconds with
the host race detector. PostgreSQL stopped. The node teardown and
teardown proof packages also passed with race detection on macOS.
Integration vet passed for machines and node teardown on macOS.

The paired, warm and four-owner cases each compared the
[canonical plan and signed export](../../internal/nodeteardown/inventory_plan_evidence_linux.go)
under a second DATA lock after the first review released its lock.
The SQL approval used the Linux fixture's plan file, intent and completion
hashes. The comparison covered the exact body and signature, approval,
audit successor, response key and candidate plan including its workspace
request and graph. Changing the body, signature, approval, second
administrator, successor or response key broke equality. Removing the
refresh key failed the comparison.

Each of those three scenarios sent nine distinct challenges. Two locked
reviews each used three fresh responses. The second review requested one
more after comparing the plan and final graph, then checked the lock.
A separate replay failed locally. Another review obtained one response,
then lost the second administrator and received no signature on its
second challenge. The blocked plan stayed unchanged.

This is an in-memory rehearsal of the
[owner rule](../design/teardown-inventory-issuer.md#binding-and-freshness-before-apply).
The workspace uses a disposable tmpfs host digest and simulated enrollment.
The separate pre-redemption cases above do not run the same workspace.
The test parent operates the witness. No durable binding, independent
authority, installed apply or archive change was exercised.

## Inventory-backed v1 apply refusal

At `487421d67` the [Linux apply path](../../internal/nodeteardown/apply_linux.go)
checks the reviewed runtime object's inventory evidence under the DATA
lock. Version 1 cannot distinguish a manually supplied request from one
derived from an approved export. Both lack the signed binding and fresh
control-plane check. The [operator instructions](../operator/node-teardown-apply.md#inventory-authority)
cover the hold, including an interrupted attempt with no request on retry.

Ten selected Linux ARM64 tests passed three shuffled runs in disposable
containers. An earlier invocation lacked the v3 contract fixture. The
repeat included it and verified the typed v3 refusals. The
[apply cases](../../internal/nodeteardown/inventory_apply_linux_test.go)
checked six journal states with and without a request, in check and apply
modes. Fresh, creating, committed and partially executed attempts refused
with `inventory_authority_required`. A valid completed receipt returned
`already_applied`. An invalid receipt required recovery. Every combination
preserved the filesystem snapshot and service and rollback call counts.
An unused request still allowed an empty workspace check. Ordinary
drain-verified teardown and idempotent rerun also passed.

All seven joint scenarios passed with race detection on the PostgreSQL
side in 18.771 seconds. The paired, warm and four-owner cases each
submitted an independently rebuilt, applicable v1 candidate to check.
Each refused on inventory authority. PostgreSQL stopped. This is a
refusal test. Product issuance, durable signed plan binding, fresh
authorization at apply and installed L14 remain open.

## Plan-specific control-plane response

At `15d62065d` the seventh challenge in each paired, warm and four-owner
case used a [distinct signing message](../../internal/teardownproof/paired_plan.go).
The node compared its current locked review with the retained candidate
and rechecked the pinned workspace path and DATA lock after the reply.
A detached review and a changed plan stopped before requesting a signature.

The [issuer](../../internal/machines/teardown_inventory_paired_revalidation.go)
checked the approved export signature digest, original plan file, intent,
completion, DATA identity and response key. Altering any one of these
six inputs stopped before signing. The node supplies the candidate,
request and graph digests. The control plane binds those three values
to the observation without independently validating the filesystem.
The existing two-administrator and witnessed history checks bracket
signing. An ordinary preview signature cannot satisfy this challenge.

All seven joint scenarios passed in 19.476 seconds with race detection
on the host. The private PostgreSQL server stopped. The teardown proof
and node teardown packages passed with race detection on macOS, including
the signing format, changed pins and replay checks. Integration vet
passed on macOS for machines and node teardown.

The fixture uses the same simulated enrollment and tmpfs identity as
the preceding comparison. It does not persist a new plan format, supply
independent signing custody or authorize an apply. Version 1 inventory
plans still refuse execution.

## Reload after the review writer exits

At `360263269` the paired, warm and four-owner fixtures retained a
[private record](../../internal/nodeteardown/inventory_plan_record_linux.go)
containing a versioned header, a 32-byte
[review digest](../../internal/teardownproof/paired_plan.go) and the canonical
candidate plan. The digest covers all nine plan fields and the expected
authority observation. The record carries no signed inventory body,
administrator approvals or usable challenge response. The normal v1
decoder rejected it.

A [separate writer](../../internal/nodeteardown/inventory_plan_restart_linux_test.go)
received the bounded bytes on stdin and wrote a new file on private
tmpfs. After the writer exited the parent verified the single link,
root ownership, mode 0600 and exact bytes. It cleared its candidate and
comparison result. Under a new DATA lock the parent compared an external
file hash and reconstructed the review from the current observations.
The plan-specific challenge still had to succeed.

The [record tests](../../internal/nodeteardown/inventory_plan_record_linux_test.go)
rejected substituted plans, malformed bytes and changed authority,
installation or workspace pins. The locked reload returned no plan or
evidence for a wrong external pin, a changed review digest even with a
recalculated file hash, or a different original DATA identity. None
reached the final challenge.

All seven joint scenarios passed in 18.807 seconds with the host race
detector. PostgreSQL stopped. Both Go packages passed race tests on
macOS and integration vet for Linux ARM64. The parent retained the
external hash, original installation inputs and signed inventory.
The writer exited, while the reviewer remained running. The test does
not cover reviewer restart, independent custody, disk durability after
power loss, production output or apply.

## Reload after the reviewer exits

At `75ccaeb69` the [Linux supervisor](../../internal/hostruntime/teardown_joint_linux_test.go)
waited for the first reviewer to exit successfully and checked the workspace
before starting a second process. It checked the workspace again after
that process exited. The paired, warm and four-owner cases each required
two passes. The initial attempt refused a directory created with default
permissions. The supervisor now sets mode 0700 before either reviewer runs.

The [second reviewer](../../internal/nodeteardown/joint_install_restart_linux_test.go)
read the original installation plan from private tmpfs and reconstructed
the fixture's host observations without installing or enrolling again.
The [SQL supervisor](../../internal/machines/teardown_inventory_joint_integration_test.go)
compared the installation identity with the original before returning
the same approved export and the digest saved after the first three
challenges. The second reviewer took a new DATA lock, repeated the three
checks and reopened the record. Challenge seven bound the plan. The
last two challenges exercised loss of the second administrator's authority.
The disposable container owned cleanup of the paired installation.

The seven scenarios in [the joint runner](../../scripts/lab/teardown-joint-test.sh)
passed in 17.794 seconds with the host race detector and disposable
PostgreSQL 16.16. PostgreSQL stopped. Integration vet passed for hostruntime,
nodeteardown and machines targeting Linux ARM64. The fixture copied cold
disks because its filesystem lacked FICLONE. The SQL supervisor and
workspace stayed alive. Independent custody, power loss, installed
recovery and apply remain unverified. No archive was changed.

## Authority changes during plan signing

At `816703e9f`, the [issuer test](../../internal/machines/teardown_inventory_joint_integration_test.go)
kept the previously accepted plan binding and changed one fixture role.
The warm case demoted the requester. The cold pair and four-owner cases
demoted the second administrator. Each case checked two timings.

| Role change | Signer calls | Returned evidence |
| --- | ---: | --- |
| Before the plan request | 0 | Conflict, no observation or signature |
| While signing the response | 1 | Conflict, no observation or signature |

After each refusal the test restored the fixture role and verified a
fresh signature over the same plan and a new nonce. These probes ran
in the SQL supervisor separately from the node's nine exchanges. Under
the DATA lock the [node test](../../internal/nodeteardown/teardown_joint_linux_test.go)
also refused a previously valid plan response on a new challenge and
a simulated connection loss. Neither case contacted the SQL supervisor.

All seven joint scenarios passed in 19.111 seconds with the host race
detector. PostgreSQL stopped. Linux ARM64 integration vet passed for
machines and nodeteardown. This checks the private responder and reviewer.
Installed apply stays disabled for inventory-backed plans.

## Fleet changes during plan confirmation

At `285db79a5` the private [plan comparison](../../internal/nodeteardown/inventory_plan_evidence_linux.go)
retained a copy of the terminal observations for the lifetime of the locked
review. Before and after the signed response it enumerated the fleet again,
reread terminal receipts through the original descriptor and checked that
the workspace name still resolved to that root. The final checks covered
the installation lock, context deadline and signed time window.

The paired fixture now uses eleven exchanges. Six reconstruct the two
reviews across restart. An extra owner present before confirmation stopped
the request locally. Challenge seven succeeded with the original fleet.
For challenge eight the disposable child introduced the extra owner after
receiving a fresh signature and before returning it to the reviewer. The
reviewer refused. After the fixture removed only that extra directory,
challenge nine succeeded with a fresh nonce and identical plan binding.
The last two exchanges retained the administrator demotion test.

All seven joint scenarios passed in 19.133 seconds with the host race
detector and disposable PostgreSQL 16.16. PostgreSQL stopped. The paired
revalidation and clock tests passed three times with the race detector.
Linux ARM64 integration vet passed for machines and nodeteardown.

These observations do not establish continuous exclusion of concurrent
writers. They do not reconstruct every graph, journal or trust input
around the final request. Installed proof and independent custody remain
open. Inventory-backed apply stays disabled. No retained archive was used.

## Rebuilding the plan around the response

At `cde8d09f1` the [private confirmation](../../internal/nodeteardown/inventory_plan_evidence_linux.go)
rebuilt the blocked plan and repeated the [paired history scan](../../internal/nodeteardown/inventory_paired_linux.go)
before and after the signed response under the original DATA lock.
Each repeat checked the installed profile, service state, drain, runtime
trust, accepted qualification, owner journals, terminal records, request,
graph and snapshot and restore evidence. It compared the request and graph
digests and the snapshot and restore indexes against the third verified
walk. The original three-walk limit remains in place.

The paired fixture used thirteen exchanges. Challenge ten returned a
fresh signature while the fixture moved the final deletion record's
modification time before its intent. The file contents, inode and fleet
membership stayed unchanged. The terminal comparison passed. The blocked
plan rebuild refused before the next scan. The first test run expected
one additional scan and failed its count assertion. The revised test
checks the precise rebuild boundary and runs the scan separately on the
same changed history. That scan also refused. Restoring the timestamp
allowed challenge eleven to pass. The final two exchanges exercised
administrator demotion.

The seven joint scenarios passed in 20.074 seconds with the host race
detector and disposable PostgreSQL 16.16. PostgreSQL stopped. Linux ARM64
integration vet passed for machines and nodeteardown. This fixture uses
the previously supplied installation plan and digest. It does not reopen
the original protected plan file or establish atomicity with a later
apply operation. Independent custody and installed recovery remain open.
Inventory-backed apply stays disabled.

## Reopening the original installer plan

At `c5c1ca755` the operator supplies the plan path. Under the DATA lock
the reviewer pins the protected file and parent directory and reads the
file around the history checks on both sides of the signed response.
It compares the installer encoding, original file hash and parsed plan
digest. The plan limit is 16 KiB. Checkpoint witnesses retain their
1 KiB limit.

The paired fixture rejected compact JSON before issuing a plan challenge.
During exchange twelve a replacement file with identical bytes failed the
identity check. Restoring the original and requesting a fresh response
passed at thirteen. Exchanges fourteen and fifteen tested administrator
demotion. All seven joint scenarios passed in 21.370 seconds with the
host race detector and disposable PostgreSQL 16.16. PostgreSQL stopped.
The three Linux checkpoint tests and Linux ARM64 integration vet for
machines and nodeteardown passed.

The descriptor covers one confirmation. This leaves independent custody,
installed recovery and a fresh check immediately before apply unproven.
Inventory-backed apply stays disabled.

## Original plan commitment held by the supervisor

At `e4d067283` the first reviewer sent a separate commitment over all
nine plan fields to the SQL supervisor. The second reviewer could not
supply that reference through the challenge. The issuer checked the
reference before and after each witnessed SQL scan on both sides of signing.
The paired fixture refused changes to individual fields, absent or
unreadable custody, and drift during signing. A change visible only on
the second read stopped signing. A change visible only on the fourth
read prevented release of the signed response.

The six top-level joint tests passed in 21.877 seconds, including the
ordinary restart case. The host used the race detector. PostgreSQL 16
stopped after the run. Linux ARM64 integration vet passed for machines,
nodeteardown and hostruntime. The supervisor kept the reference in
memory. Durable independent custody, recovery after process loss and
the fresh locked check at apply remain open. No retained archive was
accessed and inventory-backed apply stays disabled.

## Signed custody file after a separate host writer exits

The next [paired fixture](../../internal/machines/teardown_inventory_joint_integration_test.go)
keeps the fifteen reviewer exchanges. The SQL supervisor receives the
first review record digest and original plan commitment. It passes both
pins and a digest of the expected paired observation to a
[one-shot host writer](../../internal/machines/teardown_inventory_custody_integration_test.go).
The writer signs those three fields with a disposable Ed25519 key, writes
through an exclusively created descriptor, syncs and closes the file,
and returns the public key separately. The supervisor waits for a successful
exit, syncs the directory and verifies both pins on readback. Once the new
Linux reviewer identifies the original installation, it receives the
approved review and the reloaded record digest. The commitment stays on
the supervisor side.

Each custody check around the witnessed SQL scans reopens the host file
without following a final symlink. The reader checks owner, mode 0600,
single link, file identity, exact length, signature and observation scope.
The fixture requires refusal for a wrong key or scope, a missing file,
a byte-identical replacement and an altered commitment. Truncation during
signing must suppress the response. The positive controls restore the
original file and signed bytes and request fresh challenges.

The earlier timings cover in-memory custody. This extension samples the
file at each read. The live supervisor still supplies the trusted key,
scope and file identity. Recovery after supervisor loss, power failure,
independent custody and a fresh locked check immediately before apply
remain open. Inventory-backed apply stays disabled. This fixture grants
no authority to access or change retained archives.

With the signed file, all six top-level tests in
[the joint runner](../../scripts/lab/teardown-joint-test.sh) passed in
22.405 seconds of Go test time with the host race detector, PostgreSQL 16
and disposable Linux ARM64 fixtures. PostgreSQL stopped afterward.
Linux ARM64 integration vet passed for machines and nodeteardown.

## Authority changes during custody reads

At `2dd059d06`, the [issuer](../../internal/machines/teardown_inventory_paired_revalidation.go)
repeats the witnessed inventory comparison after the last custody read
on each side of signing. A custody lookup can take time even when it
returns the original commitment. The prior check could reach the signer
after the installation identity changed or an administrator lost authority.
When either change occurred on the fourth read, the issuer returned a
signed response.

The joint regression changes the DATA identity or demotes one reviewer
on read two or four, while keeping the custody bytes valid. The paired,
warm and four-owner fixtures reproduced all four cases before the fix.
Afterward, a change on read two prevented signing. A change on read four
discarded the signature. Each refusal returned no observation. Restoring
the original state allowed a fresh challenge to succeed.

## Fresh reader with independently supplied reference data

At `95e4f9bd1`, the [custody message](../../internal/teardownproof/paired_custody.go)
binds the digest of the typed observation, the review record digest, the
plan commitment and the public key under a separate signing domain.
The writer sends its public key and the digest of the entire signed
envelope to the supervisor separately from the file. The supervisor
compares the recovered values with the first locked review.

A [new process](../../internal/machines/teardown_inventory_custody_integration_test.go)
receives the original observation, expected file path, device and inode,
verification key and envelope digest. It must recover both pins from the
signed file. The host checks both values before returning the record
digest to the restarted Linux reviewer. A changed envelope digest and
a byte-identical file at a different inode both produced explicit refusal.

All six top-level joint tests passed in 28.062 seconds of Go test time
with the host race detector, disposable Linux ARM64 fixtures and PostgreSQL
16.16. The server stopped afterward. The live supervisor remains the
source of trust. This run cannot establish independent durable custody,
recovery after supervisor loss or atomicity across the database and
filesystem. Apply stays disabled. A fresh check under the original DATA
lock immediately before apply is still required.

## Recovery after the custody supervisor exits

At `220539fbe`, a disposable supervisor starts the writer and waits for
it to exit. The supervisor stores a [reference](../../internal/teardownproof/paired_reference.go)
separately from the signed envelope. It binds the original observation,
custody public key, envelope digest, device and inode. The supervisor
syncs both files and their directories, checks both recovered values
against the first review and returns only the reference digest to the
test harness. The supervisor exits before the recovery reader starts.

The harness supplies the original observation, both file paths and the
retained digest. The new reader opens the reference and checks it against
that digest before and after reading the envelope. Neither file supplies
its own trust anchor. The reader refused changes to the key, envelope
digest or inode and a truncated reference. Even with a recomputed
reference digest the changed fields failed the envelope or file check.
Restoring the original reference allowed a fresh challenge to succeed.

The six joint tests passed in 29.561 seconds of Go test time with the
host race detector, disposable Linux ARM64 fixtures and PostgreSQL 16.16.
The database stopped afterward. The harness simulated the witness on the
same host and the SQL issuer stayed live. This was an orderly process
exit. Independent off-host custody, power loss, issuer recovery and
fresh verification under the original DATA lock before apply remain
open. Inventory-backed apply stays disabled.

### Changes during custody recovery

At `f91cbeec5` the [fixture reader](../../internal/machines/teardown_inventory_custody_integration_test.go)
kept its original descriptor open while reopening the named envelope
after the second reference check. It compared device and inode, checked
ownership, mode, size and link count around the second read, compared
all bytes and checked the named identity again before returning both
values. These are separate observations. They cannot establish continuous
custody or an atomic snapshot of both files.

With the final envelope comparison omitted in a temporary test overlay,
the stable control passed but the reader returned values after an
identical replacement, an in-place byte change, a mode change and removal.
The first overlay used a different checkout path from the Go package
and did not reproduce the failures. The corrected overlay used the Go
package path. With the comparison enabled, all five cases passed three
shuffled runs under the race detector. Each changed file returned a
conflict and two zero values. All six joint inventory tests then passed
in 29.000 seconds of Go test time. The Linux fixture copied cold disks
because its filesystem lacked reflink support. No installed archive or
independent witness participated.

### Issuer recovery during locked review

On 17 December at `914efc4eb`, the [joint test](../../internal/machines/teardown_inventory_joint_integration_test.go)
saved the [issuer record](../design/teardown-freshness.md#paired-issuer-record)
separately from the node’s locked review record and signed custody envelope.
After the first three walks the parent discarded its in-memory responder
and signed export. It required the restarted Linux reviewer to identify
the original installation and checked the reloaded review digest against
the first one. It reopened the issuer record using an independently held
digest, recovered both approvals and required two new witness challenges
before returning the original inventory. Subsequent plan checks used the
recovered responder, including the administrator demotion cases.

The cold pair, warm pair and four-owner cases exercised this path. All six
top-level joint tests passed with the host race detector in 29.793 seconds
of Go test time. The Linux ARM64 fixtures copied cold disks because
reflinks were unavailable. The shared reader also passed three shuffled
runs of the separate issuer restart, paired revalidation and custody
replacement tests on PostgreSQL 16.16. Both disposable databases stopped.
The test containers were removed.

The parent retained the database pools, trust pins and signing authority.
The Linux reviewer restarted. The control-plane process stayed alive.
Independent custody, power-loss recovery and the final locked check on an
installed system remain open. No teardown was authorized.

### Fresh issuer processes for Linux plan challenges

At `d4bff9526` on 17 December the [joint inventory test](../../internal/machines/teardown_inventory_joint_integration_test.go)
passed the Linux reviewer’s exact nonce and plan to a new issuer process
for each of seven plan challenges per paired scenario. The responder
opened separate PostgreSQL pools for the issuer and restricted reader,
recovered the signed inventory and approvals, and verified the custody
files four times. Each answer required ten fresh witness challenges.
The parent checked the signature and waited for successful process exit
before returning the response to Linux. No database URL, issuer file
path or administrator signature went to the Linux fixture.

Cold, warm and four-owner tests passed in 5.23, 8.92 and 10.91 seconds
respectively. Each also launched an eighth responder after one administrator
lost access. All three refused the unchanged plan before signing. These
fixtures exercise both administrator positions across the three runs.
The six joint tests took 32.903 seconds. The separate restart, revalidation
and custody replacement tests passed three shuffled runs under the race
detector. Both disposable PostgreSQL servers stopped and all test
containers were removed.

The parent still holds signing authority and simulates the witness.
The direct negative checks for altered fields still run in that parent.
This exercise grants no authority to apply a plan, change retained history
or treat the test witness as independent.

## Paired installation identity on 17 December 2026

At `e7f5d5196` the [paired reviewer](../../internal/nodeteardown/inventory_plan_evidence_linux.go)
reconstructed the original installation's DATA digest from the installer
snapshot and compared it with the live host under the exclusive lock.
It checked the completed journal, enrolled node, decision and workload
teardown status on reopening the record and on both sides of the fresh
plan challenge. The ordinary version 1 apply check still refused the
inventory-backed plan.

The [Linux fixture](../../internal/hostruntime/teardown_joint_linux_test.go)
used a private temporary filesystem under `/var/lib` for paired, warm and
four-owner histories. The handoff stayed on a separate private filesystem.
In each case the [second reviewer](../../internal/nodeteardown/teardown_joint_linux_test.go)
received a test record containing an incorrect DATA identity with a matching
commitment and recomputed file digest. Both reload and confirmation refused
it before the first plan-specific challenge. The original record passed.

The six top-level tests in [the joint runner](../../scripts/lab/teardown-joint-test.sh)
passed in 32.341 seconds with the race detector on the host. The disposable
database stopped and the containers were removed. Independent review
confirmed the test scope. The original tuple came from a synthetic installer
snapshot. Production still requires independent historical custody and
fresh approval checks for each installation under the DATA lock at apply.
No retained history was changed and no apply authority was granted.

## Holding the paired review file on 17 December 2026

At `adbc338f8` the [reviewer](../../internal/nodeteardown/inventory_plan_evidence_linux.go)
held the operator-selected record and installer plan open across the
signed challenge. A missing record or wrong digest stopped the review
before the challenge. In the paired, warm and mixed cases, replacing the
record with an identical copy after signing stopped the second workspace
check. Restoring the original required a new signed response. Demoting
one administrator still blocked confirmation.

Nine Linux checks passed, including the record size boundary and growth
cases. All six joint tests passed in 34.846 seconds with PostgreSQL 16
and the host race detector. The three paired scenarios received 27
plan-specific signatures in total. The disposable database stopped and
no test container remained. These tests used fixture installations and
test signing keys. They establish neither independent custody of the
operator pin nor installed teardown authority.

## Reopening the plan under lock on 17 December 2026

At `eefb6990d` confirmation derives the candidate plan and approval
binding from the open record itself. The caller supplies the path,
independently retained digest and original installation. It cannot
substitute a previously decoded plan.

The [Linux fixture](../../internal/nodeteardown/teardown_joint_linux_test.go)
wrote two invalid records, each with a matching file digest. One had a
damaged commitment and the other claimed a different DATA identity.
Neither triggered a plan challenge. Replacing the record with identical
bytes during the first workspace rebuild also stopped the request before
signing. The unchanged record passed after restoration.

All six joint tests passed in 35.280 seconds with the host race detector
and disposable PostgreSQL 16. The server stopped and the containers
were removed. Independent review found no blocker for this diagnostic.
The fixture supplies the original installation and digest. Independent
custody and installed apply checks remain outstanding.
