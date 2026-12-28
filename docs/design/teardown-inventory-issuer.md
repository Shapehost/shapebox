# Issuing teardown inventory for INS-46

**Proposal against `129bd531b`. [INS-46](../security/findings-register.md#ins-46) remains open.**
The [December drill](../reports/r8-fresh-install-drill-2026-12-13.md#final-cleanup-and-open-finding)
left four deleted machines, two deleted disk pairs and a retired checkpoint.
[Option C](teardown-inventory-request.md) still covers ordinary retained workspaces.
A `paired-snapshots` directory requires inventory even after drain succeeds.

[Teardown](../../cmd/shapebox/teardown.go) and the
[diagnostic](../../cmd/reboot-inventory-inspect/main.go) consume a
[RecoveryInventoryRequest](../../internal/hostruntime/reboot_inventory.go).
The [retirement](../../internal/hostruntime/reboot_retirement_authority.go) and
[collection](../../internal/hostruntime/reboot_collection_linux.go) constructors
already require a registration and graph. Neither can bootstrap this request.
A SHA-256 pin detects changed bytes. It cannot authenticate their origin.

## Offline preview against `513ad500d`

The [preview](../../internal/nodeteardown/inventory_issuer.go) tests one part
of the proposal with [synthetic inputs](../../internal/nodeteardown/inventory_issuer_test.go).
It has no production caller. Only the test signs exports. Its output contains
sorted v2 qualification-lane owner claims, the full old generation and scope
pins. It lacks the root, fleet profile and limits needed for an inventory request.

The experiment makes three assumptions.

1. A separate authenticated channel supplies the current platform-admin
   identity and disabled status, trusted Ed25519 public key, exact export
   digest, node, install-plan digest, review challenge and snapshot revision.
   The verifier checks these before returning any claims. The export and
   reviewed decision must match their exact typed Go JSON encodings.
2. The snapshot revision changes on every relevant history or hold change.
   A new review rotates the challenge. The test allows at most five minutes
   from issue, excluding the expiry second. Rechecking identical inputs in
   that interval is possible. There is no persistent replay protection.
3. Independent readers have already verified the accepted generation and
   complete local owner histories. The preview checks the enrolled lab
   decision, node, host, install plan and single generation. It matches
   each deleted and released machine to one local project, machine, original
   owner, current head, stop digest and delete digest. Omissions on both
   sides are undetectable.

### Private database signing review

The [control-plane review](../../internal/machines/teardown_inventory_review.go)
and node verifier use one [typed encoding](../../internal/teardownproof/claims.go).
The private signed format is now `shapebox-offline-teardown-inventory-v2`.
It binds `QualificationChallengeID` and `QualificationReceiptSHA256` from
the selected accepted row or retained anchor. A renewal can share a host
generation with another acceptance. The node checks the challenge against
its independent selection and the paired reader checks the digest against
the signed acceptance and original receipt stored on the node.
Both sides must use v2.
The verifier rejects v1 exports, which must be reviewed and signed again.
This change leaves the inventory request and paired proof versions unchanged.

The review first reads a trusted scope, checks the administrator and validates
the complete database history. Both sides use the same [paired proof checks](../../internal/teardownproof/paired.go)
to bind deleted snapshots and local forks to the source project, machine
and manifest. The [mixed fixture](../../internal/machines/teardown_inventory_mixed_integration_test.go)
checks a signed snapshot and restarted fork against an earlier database read.
The node still needs the independent locked graph and journal comparison.

The reviewer checks cancellation and expiry before passing a copy of the
encoded claims to the trusted internal signer. It verifies the signature
against the independently pinned key, refreshes the entire scope and then
starts a new read-only database transaction. This order catches a disabled
administrator, lifted cordon or restored reservation during the refresh.
Both projections must encode to identical bytes. The result stays internal
until the [two administrators approve the export](#two-administrators-for-each-export). The reviewer checks
cancellation, clock rollback and the five-minute deadline again before
returning. The [transaction tests](../../internal/machines/teardown_inventory_signed_integration_test.go)
also cover changed scope fields, wrong keys and signer buffer reuse.
The external scope and database observations are separate. A later change
can still invalidate a successful review.

Only fixtures provide the signer and revision source. Identical repeated
reads cannot detect an intervening change that was reversed without a revision
advance. There is no live disclosure path, authenticated installation ledger,
persistent challenge store or authorization to apply.

### Offline paired comparison

The [signed proof set](../../internal/teardownproof/claims.go)
adds version 1 deleted snapshot bindings, canonical capture and delete
command hashes and local restore bindings. Each restore must name a distinct
fork owner in the source project and match its snapshot manifest. The
owner-only preview refuses paired exports. The paired verifier requires this
section and checks the signature and scope before invoking the local reader.
It compares complete sets by snapshot and fork operation ID. Authority
reads before each of three walks must agree on every field, including
the signing key, admin status, challenge, export digest and snapshot revision.
Failure to refresh, clock rollback and expiry refuse the preview.
Each walk receives a fresh copy of the signed scope and must match the
signed snapshot and fork sets. On Linux the original root descriptors
remain open, drain and receipt checks run on each walk and the validated
graph digest must stay identical. The [last walk](teardown-freshness.md#inputs-and-sequence)
follows both the final authority challenge and the installation plan rebuild. A source consistently
serving stale data can still pass. Replay within an unchanged review
remains possible.

The [Linux reader](../../internal/nodeteardown/inventory_paired_linux.go)
requires independent owner observations and a verified complete installation.
The private [descriptor capture](../../internal/nodeteardown/inventory_root_linux.go)
runs after the planner checks retention, before it releases the DATA lock.
The reader checks drain and owner receipts. Before constructing the graph it
compares the exact signed subset of snapshot sources and local forks with
[claims derived from the deleted journal](../../internal/hostruntime/deleted_snapshot_owners.go).
The graph copies project and machine IDs from the request, so checking the
graph alone cannot establish those identities. The local walk uses a duplicate
of the pinned workspace descriptor. It collapses repeated captures of one
owner and rejects conflicting identities or cyclic fork ancestry. A machine
without a local capture or fork still needs independent evidence.

The independent authority also selects one historical qualification challenge
and its execution public key. Both values must survive the refresh. The
[trust check](../../internal/nodeteardown/inventory_qualification.go) requires
a matching installed node ID and a unique active or retained verifier in
the pinned runtime trust file. The [descriptor reader](../../internal/hostruntime/accepted_generation_linux.go)
checks the signed acceptance, capture, original lane intent, receipt and
workspace identities. All three reads must produce the generation digest in the
signed claims. Missing or pruned history blocks the preview. This verifies
one historical acceptance and cannot establish current authority.

On 14 December the [locked fixture](../../internal/nodeteardown/inventory_checkpoint_review_linux_test.go)
used [synthetic qualification records](../../internal/nodeteardown/inventory_checkpoint_qualification_linux_test.go)
bound to its actual temporary workspace and lane. Both walks checked the
historical generation through the pinned descriptor. Replacing the lane
receipt after the first walk caused refusal on the second. The stable
case retained the blocked plan and released the DATA lock. All 16 cases
passed three times in a disposable Linux ARM64 container with networking
disabled and temporary storage. The positive case supplies a test reader
for the snapshot index. The installed comparator continues to refuse the
fixture. This provides no installed authority or L14 credit.

On each locked read, before graph construction, the
[terminal reader](../../internal/hostruntime/teardown_terminal_linux.go)
uses only the ordered owner IDs to locate journals below the pinned workspace.
Each owner must have exactly one complete deletion pair. An ordinary intent
and receipt must be byte-identical and name the same head as their filenames.
For a warm resume, the cleanup intent and completed result select the head.
The [record checks](../../internal/hostruntime/teardown_terminal.go) bind the
stopped runtime to the command and profile and require deletion at or after
the stop. The warm result must also pin the resumed checkpoint manifest,
which supplies the project, machine, node and generation.

The preview compares each observed head and both canonical record digests
with the independent owner evidence. Ordinary records alone cannot identify
a project or machine. The graph, lineage, drain and receipt checks still
apply. The [Linux fixtures](../../internal/hostruntime/teardown_terminal_linux_test.go)
cover ordinary, restarted and warm heads, changed bytes and conflicting
journals. A failed read returns no partial set.

For ordinary owners outside the verified capture and fork set, the
[assignment check](../../internal/nodeteardown/inventory_assignments.go)
requires a separate SHA-256 pin from the authenticated authority. A plain
[create command](../../internal/machines/command.go) omits the project.
The installed journal preserves only the command digest. An independent
assignment ledger would need to retain project membership at assignment,
machine ID, original disk owner, and each successor operation and command
digest. It must track the final head even after deletion. Deriving the
pin from the reviewed export or graph would defeat this check.

The pin covers canonical Go JSON for [Assignments](../../internal/teardownproof/assignments.go) in struct
field order, scoped to the node, install plan and accepted generation.
Entries are ordered by original owner operation ID. Each locked read
combines the claimed project and machine with the locally observed owner,
head and command hash and compares the digest for the exact remaining set.
An empty set requires an absent pin. A verified warm manifest independently
covers a warm owner. The [refresh tests](../../internal/nodeteardown/inventory_issuer_test.go)
reject a changed pin or command. Only fixtures supply the ledger digest.
The [shared vector](../../internal/teardownproof/assignmenttest/vector.go)
covers one plain creation and one restart. The challenged producer
reconstructs the exact digest from a mixed audit history. The signed
preview exercises both comparisons in a different owner order, alongside
a separate synthetic capture and fork. Re-signing a different project or
head still fails when the independent assignment digest stays fixed.

The reader builds a v2 request in memory from the pinned profile, runtime capacity
and authenticated claims. The reviewed planner decision must pin the exact
decision bytes checked by the preview. For each owner, the signed stop and
deletion digests must match the locked graph's raw terminal records for the
same project, machine and head. Warm resumes use the checkpoint stop record
and completed checkpoint cleanup result. The reader also compares the graph
with the independent deleted snapshot journal under the workspace identity.
Export and import-abort records and remote restores are outside this experiment.
No request is emitted.

### Assignment history and the missing trust anchor

The [machine lineage](../../migrations/0014_machine_incarnations.sql),
operations, command acknowledgements and reservations are inputs to the
[issuer](../../internal/machines/teardown_inventory_deletion.go). Querying
those same joins again provides no independent evidence of project ownership.
For admissions after [audit genesis](../../migrations/0078_audit_events.sql),
the [offline producer](../../internal/machines/teardown_assignment_audit.go)
can reconstruct a nonempty ordinary assignment set without the export.

1. Verify every audit row from sequence one through an independently pinned
   sequence and hash. Select successful node-authenticated `machine.delete`
   events for that node. Match each completion to a unique user delete
   admission in the same project, including owners covered by the journal.
   A capture requires a completed stop and a matching node completion.
   A local restore must follow that capture in the same project and precede
   admission of snapshot deletion. Require matching snapshot delete admission
   and node completion. Each local fork must finish stopping before its own
   deletion. The snapshot can be deleted earlier once its reference is
   released. Set those owners aside for the independent locked journal check.
2. Walk [create](../../internal/machines/admission.go), stop and
   [restart](../../internal/machines/restart.go) admissions in sequence.
   Each restart needs a matching node stop completion for its predecessor.
   Deletion can find a machine already stopped, inherit a pending stop or
   request an implicit stop. Any requested stop must complete before deletion.
   The project must agree throughout. Ordinary assignments must be unique
   and restarts must retain the original template and artifact manifest.
3. [CompleteDelete](../../internal/machines/deletion.go) records the typed
   receipt hash in the audit event. Verify `machine_deletions.runtime_receipt`
   against it, then bind the final command to the receipt. Each restart
   commits to its predecessor and original owner. Recompute the command
   hashes from revision-zero `operation.requested` payloads in `outbox_events`.
   Missing preimages or an unsupported lineage refuse the entire digest.
   The offline reader checks the exact lower-case keys of the supported
   audit details, deletion receipts and v1/v2 commands, including nested
   templates and artifact manifests. It rejects duplicate or case-variant
   keys and null values before typed decoding. Database JSON object order
   and spacing do not affect the comparison. A template ID in the admission
   does not independently prove the contents of the template.

For explicit stops the inventory reader compares the machine ID, exact
desired state and SHA-256 of the canonical stop request. A [delete-triggered
stop](../../internal/machines/teardown_inventory_implicit_integration_test.go)
has a second field identifying the deletion. It is valid only on the
incarnation that deletion targets. The request digest, deletion ID and
idempotency key must agree. A spontaneous stop without a request remains
a distinct case. A resumed machine with a checkpoint reservation cannot
take the ordinary deletion path. Its stop must follow the explicit
request, including admission before the applied observation.

The [PostgreSQL fixture](../../internal/machines/teardown_assignment_audit_integration_test.go)
uses real admission and deletion writers and simulates pinning its head.
[Mutation tests](../../internal/machines/teardown_assignment_audit_test.go)
include a rewritten chain. The [audit verifier](../../internal/audit/verify.go)
alone reports an unanchored tail. A writer can rehash a suffix and reset
the database head. An independent append-only service must retain the
sequence and hash with node, installation and generation scope, verify
continuity and authenticate the current tip for the review. Retain the
receipt and command payloads through review. No such service or production
reader is connected. Earlier actions have no audit backfill. Missing owners,
including those predating the chain, cannot pass the node's exact comparison.
The producer alone establishes neither completeness nor freshness.

The [assignment reader](../../internal/machines/teardown_assignment_read.go)
pins the four tables used for authorization, node state and command
evidence in each repeatable-read transaction. A zero-row query takes
reader locks with the existing column grants. The reader then compares
each resolved table identity with the permanent table in the expected
schema. The [PostgreSQL check](../../internal/machines/teardown_assignment_tables_integration_test.go)
confirmed all four locks, release at commit and refusal of a temporary
table with the same name. The reader holds no lock across witness calls.

### Challenged assignment head

The [private verifier](../../internal/machines/teardown_assignment_authority.go)
requires an independently pinned Ed25519 witness key and a previously
authenticated audit sequence and row hash for the same node, install
plan and generation. These pins must come from outside the database and
the teardown export. Use a dedicated witness key separate from the
inventory signer and the execution authority.

The verifier sends the node ID and a fresh random 32-byte challenge.
The witness selects its own current tip. The signed message concatenates
`shapebox/teardown-assignment-head/v1\x00` (ending in one NUL byte),
the raw challenge and compact Go JSON for `teardownAssignmentAnchor`.
Its fields in order are `NodeID`, `InstallPlanSHA256`, `GenerationSHA256`,
`Seq` and `Hash`. The hash is a 32-element byte array. This private
format is separate from the [proposed audit checkpoint](audit-log.md).

The full chain must contain the retained point and end at the signed tip.
After reconstructing the assignment digest, the verifier repeats the
challenge with a new nonce and requires the same tip. A failure returns
neither head nor digest. The offline node authority carries both as
[AssignmentHead](../../internal/teardownproof/assignments.go). A nonempty
value requires a positive sequence, nonzero row hash and matching node,
installation and generation. The [preview](../../internal/nodeteardown/inventory_issuer.go)
compares both values across the two authority observations. A changed
sequence or row hash invalidates the review even when the assignment
digest stays fixed. This is a private authority input. The v1 challenge
encoding and the signed v2 inventory export remain unchanged.

[Offline tests](../../internal/machines/teardown_assignment_authority_test.go)
use disposable keys. They exercise replayed challenges, a changed tip,
key substitution and disagreement with the retained point. Fresh replies
cannot detect a witness serving stale storage above the retained point,
or changes after the last reply. This exercise assumes immutable review
inputs. It adds no signing service, key rotation, external storage or
live transfer of witnessed heads to the locked node preview.

### Locked workspace descriptor capture

The private Linux preview inspects a plan blocked solely on inventory for
`paired-snapshots` and optionally `snapshot-restores` for local forks. The plan
retains these blockers. The preview discards it. Ordinary planning and apply
do not invoke this review.

The planner's exclusive DATA descriptor must match the directory reopened
through protected ancestors, the host observation and the live mount ID.
The workspace must descend from DATA by 1–32 components. Each directory is
opened relative to its parent with `openat2` beneath that descriptor, refusing
symlinks and mount crossings. The reader records device, inode, owner, group,
mode and filesystem type for the v1 descriptor. The original descriptors stay
open through the final walk comparing the descriptor hash and mount. All
observations reject nested mount points and require stopped agent and helper
units. The graph reader retains its independent generation and filesystem
identity checks.

[Portable tests](../../internal/nodeteardown/inventory_root_test.go) cover
scope, blocker and service policy. The [Linux fixtures](../../internal/nodeteardown/inventory_root_linux_test.go)
exercise root-owned directories, lock contention, replacement and the
unchanged plan. Two observations cannot exclude transient changes or replace
coordination with writers. Installed execution, a trusted assignment ledger
for ordinary owners outside the snapshot journal, authenticated export and
revalidation at apply remain open. INS-46 and L14 stay held.

## Proposed lab issuer

Revisit option A **only where the planner requires inventory**. Build a platform-admin
export on the control plane (CP) and a Linux root composer on the stopped,
cordoned installation. Both are missing. Keep administrator credentials off
the node. Transfer the private export with a separately verified digest from
the authenticated admin session. Refuse a missing or mismatched pin.

### 1. Export one node's claims

The [candidate query](../../internal/machines/teardown_inventory.go) reads
one cordoned node across projects. It checks admin status, machine and
compute release, original owner, current head and the intervening lineage
against one supplied generation hash. It rejects canceled transitions,
cross-node histories and partial results. The [PostgreSQL test](../../internal/machines/teardown_inventory_integration_test.go)
includes a second project with unfinished work.

The private [terminal projection](../../internal/machines/teardown_inventory_evidence.go)
returns the accepted generation and one proof per original disk owner only
after the transaction commits. For a restart it retains the latest head
separately. The stop digest covers the compact JSON of the typed status,
including a spontaneous stop. Ordinary deletion hashes the delete receipt.
A warm resume hashes the entire checkpoint cleanup result for deletion.
Its stopped status must carry the matching shutdown operation and preserve
all startup evidence from the resume receipt. Acknowledgments, applied
observations and stop records must identify the same machine and node.
These digests must match the independent local files byte for byte.
Snapshot capture and deletion command hashes and original fork bindings
travel together when present. The query orders owners by original operation
ID, snapshots by snapshot ID and restores within each snapshot by operation ID.
PostgreSQL tests cover the original owner, restarted fork, resumed stop and
complete cleanup record. This projection does not sign, publish or authorize
a teardown.

Only the locked offline preview can compare a restarted local fork. The
[Linux fork reader](../../internal/hostruntime/teardown_fork_linux.go)
walks from the deletion head to the original restore. Every generation
requires an authorized stop. Each restart must preserve the route profile,
clone both disks into distinct files and retain all five handoff records.
For a restarted fork the reader checks the writer's exact JSON encoding and
operation-prefixed filenames. A bare phase suffix alongside a valid record
also fails. From the original restore through the last restart, preparation
and launch must fall between that generation's start and stop, in order.
The [preview fixture](../../internal/hostruntime/teardown_restart_linux_test.go)
checks these refusals with a synthetic launch and a real journal handoff.
The plan and apply reader still requires a direct fork. Reboot registration
rejects a deletion receipt under the restore owner even when the filename
names a later head.

In that same read-only, repeatable-read transaction the query recovers the
historical generation from an accepted receipt or a compacted anchor. It
checks every live receipt for the node and hash against its digest and
challenge ID. Every accepted row for that pair must match the validated
generation's typed JSON exactly under PostgreSQL JSONB equality. The
[history tests](../../internal/machines/teardown_inventory_qualification_integration_test.go)
cover missing evidence, bad receipts, renewals and conflicting anchors.
This proves historical acceptance only.

In the same snapshot the [ordinary deletion checks](../../internal/machines/teardown_inventory_deletion.go)
require a successful create and any subsequent successful starts. Every
command must match its incarnation, acknowledgment and predecessor chain
back to the original disk owner. The last applied report for each incarnation
must prove successful startup and a stop on the deleted profile. Stop
revisions must increase in generation order. The create request must name
the recorded template and the restart and deletion requests must name the
same machine. Each requested stop must have a
matching completed receipt and successful operation. Only the head can stop
spontaneously without a stop request. Its report must immediately precede
deletion in observed revision order. The query checks the completed deletion
against the successful delete operation, head command and stored receipt
digest using the existing deleted-owner binding.

The [restart tests](../../internal/machines/teardown_inventory_restart_integration_test.go)
exercise missing and corrupted evidence. The [snapshot walk](../../internal/machines/teardown_inventory_snapshot.go) checks the source, capture and deletion receipts, released reservations and outstanding references. Each [local fork](../../internal/machines/teardown_inventory_restore.go) must appear exactly once as a deleted owner. Restarts preserve the restore identity. The [mixed test](../../internal/machines/teardown_inventory_mixed_integration_test.go) checks concurrent changes under repeatable read.

The [checkpoint verifier](../../internal/machines/teardown_inventory_checkpoint.go)
checks each suspend, resume, attempt, acknowledgment and released hold from
the original create through a linear warm resume history. The last resume
must have a completed stop and checkpoint deletion. A stop observation alone
leaves the stop operation pending. Reboot registration still refuses this
terminal case.

At `9f452aea8`, a deleted capture from a stopped warm resume passed
the snapshot and checkpoint checks separately. The combined owner walk
refused it because the capture selected ordinary deletion, while the
checkpoint query excluded all snapshot sources.

At `85671f6f6`, the private SQL review sends a checkpoint owner through
the checkpoint verifier even when it supplied a snapshot. Every source
row must have a verified deleted pair. Each capture must name the original
disk owner and the final warm resume, including its command, generation
and assignment. The verifier checks the stop request digest, completion,
shutdown evidence and both checkpoint disk sizes. On the database clock
the capture command cannot precede stop completion. On the node clock
the manifest must fall between the stop and cleanup.

The private review also checks the ordering enforced by the writers.
[Stop completion](../../internal/machines/stop.go) reads the applied
observation before recording completion. Each snapshot operation records
its request after issuing the command and before completion. On the database
clock, capture must be ready by admission of checkpoint deletion.
[Capture completion](../../internal/machines/snapshot_delivery.go) locks
the stopped machine for sharing, while [checkpoint deletion](../../internal/machines/checkpoint_cleanup.go)
takes an exclusive row lock and changes its desired state. The independent
snapshot pair can be deleted before or after its source machine.

The verifier recomputes the original request hashes from compact JSON.
Checkpoint deletion targets `machine_id`. The snapshot request's `target`
is the source machine for creation and the snapshot ID for deletion.

This path rejects a checkpoint owner that is itself a restored fork,
captures from earlier incarnations, retry and cold recovery histories,
and reboot retirement. The transaction also rejects unreleased machine,
snapshot, checkpoint, cold source, retry copy, staging and remote publication
holds, outstanding transfers, imports and unfinished collector assignments.
The [16 December test](#warm-snapshot-sql-review-on-16-december-2026)
covers one capture from one warm resume.

The private [assignment review](../../internal/machines/teardown_inventory_assignment_review.go)
combines the signed database review with a separate reader that refreshes
the witnessed assignment head. The issuer compares ordinary assignments
from the inventory transaction with that head before signing and again
before returning the original bytes. Journal-only review requires a paired
history with no ordinary assignments. Live transfer, independent custody
and freshness through apply remain open.

### Installation boundaries after reinstall

**Owner decision, 16 December 2026.** Keep each installation separate.
Use only that installation's original, verified DATA directory under
its exclusive lock as the trusted parent for the review. Each export
requires its own [two-administrator approval](#two-administrators-for-each-export)
and audit event. Never reuse either approval across installations.

Require independent attribution of every retained record to the original
node and installation. A matching hostname, path or repeated plan digest
alone cannot establish that attribution. A later installation cannot adopt
older records. If any record is unassigned or ambiguous, preserve it and
block teardown. Separate reviews cannot be combined into an authorization
to clear mixed history. This decision permits no archive changes.

The [retained history comparison](../../internal/nodeteardown/retained_review_linux.go)
requires an independently retained installation plan, installation
record and workload decision for each receipt in witness order. Under
the DATA lock it checks the canonical installation plan bytes, plan
digest and original DATA identity. Each receipt must match its own
plan file, intent, completion and enrolled node. The exact compact
decision must bind that installation, machine and node and record
workload completion. A lab decision accepting loss is insufficient.

Missing or exchanged evidence blocks comparison before the first
witness challenge. A longer signed history requires a new complete
set of evidence. The [single-installation reader](../../internal/nodeteardown/retained_readback_linux.go)
uses the same plan checks and refuses additional journals.
Between two witnessed heads the locked reviewer requires an independent
disclosure check for each original installation in order. It rechecks
the lock around each call and compares the archives and journals again.
A missing check or any refusal stops the review. The [control-plane comparison](../../internal/machines/teardown_retained_disclosure.go)
selects an independently retained record by its position in the complete
history. It checks the count, teardown plan and receipt digests and the
local installation before reading the approval evidence for that position.
The installer plan and qualification receipt cannot substitute for these
two teardown digests.

The enrolled Linux fixture sends its verified teardown journal digests
before the locked comparison. The PostgreSQL fixture holds the original
signed inventory, both approvals, enrollment evidence and witnessed
history. These tests use synthetic local workspaces and fixture custody.
The [two-installation test](../../internal/machines/teardown_retained_disclosure_integration_test.go)
uses a single [Linux child](../../internal/nodeteardown/retained_pair_joint_linux_test.go)
and two disposable PostgreSQL databases. Each reserved node ID binds
its original installer files before ticket redemption. The parent keeps
the signed disclosures and records the child’s original teardown digests
before the locked traversal. It compares both positions in order and
then exchanges only the audit rows at the second and first positions in
separate trials. Each exchange must stop the review at that position.

The child generates both journals in temporary storage. It first checks
that the earlier records block a second teardown, then isolates those
fixture files to construct the second example. It restores the pair
before review and checks that the review leaves the records unchanged.
The pipe between test processes does not establish independent custody
or a deployed transport. Installed histories remain unverified.

The [historical disclosure check](../../internal/machines/teardown_inventory_successor.go)
compares one independently pinned installation and enrollment with
the exact signed inventory and both administrator signatures. Supply
the complete audit history retained at disclosure and the independently
authenticated successor for that installation. The verifier checks the
chain from its first row through the pinned successor and requires the
last row to be the matching disclosure event. Do not select a convenient
prefix of a later history. This private comparison checks the event
against the original approval window. It cannot confirm present access,
replace a fresh control-plane check or authorize changes to archives.

The [export verifier](../../internal/machines/teardown_inventory_approval.go)
requires deletion and reservation release for every machine. It checks
project, machine and operation identifiers and both stop and delete
digests. A machine may have the same owner and head operation, but
neither operation may appear in any other row, in either role. A
machine may appear only once. The node still compares each row with
its local evidence.

The private issuer currently receives the installation digest from its
trusted scope. It cannot infer an installation from machine rows alone.
Require independent installation and enrollment evidence before enabling
delivery. The 32 retained markers remain outside this approval.

The [offline enrollment comparison](../../internal/machines/teardown_installation_audit.go)
covers one reserved ticket and one unchanged node certificate. It checks
the issuing administrator, reservation, lifetime, redemption, CSR digest
and certificate against independent inputs. The selected qualification
must match the challenge, generation and receipt and precede every
reconstructed machine admission. A later renewal for the same generation
can coexist with that challenge. Recompute the assignments from genesis
against the same witnessed audit head.

The [mixed history fixture](../../internal/machines/teardown_installation_audit_test.go)
checks 23 cases. A final rotation originally passed because its actor used
the predecessor certificate. The comparison now refuses rotation and
recovery redemption for this node. Three shuffled race runs of the
machine package's teardown unit tests passed. These synthetic rows cannot
establish custody of the original directory. Before use, reconcile the
consumed ticket, authenticate the witness head, bind those inputs to the
locked installation and supply independently verified digests at each
refresh. The comparison has no live caller.

The private v2 approval statement requires five SHA-256 digests in the
review scope. They cover the exact plan file, installation intent,
completion record, original DATA identity and enrollment evidence.
Both signatures cover all five values. The audit event and subsequent
revalidation bind the statement through its digest. Neither a missing
digest nor a previous signature for another installation is acceptable.
The original DATA identity must come from the locked host and directory
under the [installer identity rules](../../internal/installer/host_identity.go).
The fixtures supply synthetic values. Deriving these digests from
independently verified installed records remains open.

On 16 December, ten focused tests passed with race detection on
PostgreSQL 16.16. Changing any one of the five digests invalidated each
administrator's old signature. Both ordinary and paired reviews withheld
the response when the completion digest changed during signing. The
[joint fixture](../../scripts/lab/teardown-joint-test.sh) passed ordinary
start and restart, paired, warm and four-owner comparisons on Linux
ARM64. The temporary filesystem used byte copies for cold disks because
it lacked reflinks. No installed teardown or archive adoption ran.

The [original installation comparison](../../internal/nodeteardown/inventory_installation_linux.go)
checks the exact installer plan bytes, enrolled node and completed journal
against independently retained inputs under the ordinary planner's DATA
lock. It rechecks exclusion before rereading the journal after the final
planner reconstruction. The DATA digest covers the original path and
snapshot identity, including the original boot, mount and device numbers.
A new boot may renumber the device or mount when machine, filesystem UUID
and inode still agree. On success the comparison returns the matched node, plan digest,
journal hashes and original DATA digest. Failure returns an empty value.

The [Linux fixture](../../internal/nodeteardown/inventory_installation_linux_test.go)
passed 19 cases and a separately encoded Python digest example in three
shuffled runs. The fixture used a real directory lock, synthetic host
observations and a simulated prior boot. No service was installed. The
private comparison still needs an independent source for the original
records, enrollment reconciliation and integration with both approval
refresh paths. It cannot authorize removal or account for the 32 markers.

The [enrollment digest](../../internal/machines/teardown_enrollment.go)
uses the issuing administrator's inspection of the original consumed
ticket. Run that inspection outside the inventory transaction. Require
the independently retained issuance details, signed certificate request,
certificate fingerprint and selected historical qualification. The
digest includes the expiry and consumption instants in microseconds and
the observed revocation state. A subsequent revocation changes the digest.
The audit tip is bound separately because the export advances it.

The [PostgreSQL test](../../internal/machines/teardown_enrollment_integration_test.go)
used disposable issuance, redemption and revocation with a synthetic
qualification. Changing the challenge in both the scope and the pin
originally let the old receipt pass. The evidence now retains the node
and challenge selected by the database lookup and refuses that change.
Twelve focused tests passed with race detection on PostgreSQL 16.16.
The digest alone cannot verify the witnessed chain or the original
directory. Joining those observations at each approval refresh, including
the paired-only history, and installed verification remain open.

### Cold snapshot history for one installation

At `9228ff300`, the paired comparison ignored a successful stop from
the reviewed node when its target had no deletion record. At `2d9edc063`
the shared lifecycle reader requires that stop to match a reviewed
machine. The paired fixture refused the unassigned stop and accepted
an unrelated node's stop for an unrelated machine. Ten selected tests
passed under the race detector on PostgreSQL 16.16 at `b5aac0323`,
including both the ordinary assignment and paired enrollment histories.
This does not establish installed ownership or permit removal.

The [private comparison](../../internal/machines/teardown_paired_audit.go)
replays the chain from genesis to a supplied witness tip. It checks the
selected enrollment and qualification before comparing machine owners,
projects, operations, capture sources and fork origins. Snapshot completion
rows commit to results, so the comparison uses reconstructed result hashes
and keeps command hashes separate. A paired-only history cannot stand in
for an ordinary assignment. Checkpoint activity involving the reviewed
node or machines requires separate review.

The initial PostgreSQL fixture at `92f90f5ab`
used restricted-reader rows from a mixed-owner rehearsal. The original
chain lacked enrollment and failed comparison. A simulated enrollment
and qualification prefix with a recomputed witness passed. The test
also refused conflicting snapshot results, warm activity, damage and
checkpoint holds at revocation. Fifteen focused tests passed with race
detection on PostgreSQL 16.16. This fixture supplies neither an independent
witness nor an independent stop digest. Both approval refreshes still need
to join the original locked directory with issuer evidence for that same
installation. No archive or removal authority changed.

### Comparing installation evidence at each refresh

The [private source](../../internal/machines/teardown_installation_source.go)
checks the independently retained review revision before and after each
comparison. It requires the [local observation](../../internal/teardownproof/installation.go)
to match the node, plan digest, file hash, intent, completion and original
DATA identity. It reconciles the consumed ticket again using the selected
qualification. A previous match cannot carry a later call through revocation.

Three shuffled Linux ARM64 runs passed all 19 original installation cases,
including empty output on failed comparisons. The PostgreSQL 16.16 race
run passed 15 selected tests. The enrollment test used a real disposable
ticket with simulated local and qualification observations. Ten repeat-read
cases refused changed inputs, cancellation or observer failure. A separate
read after revocation also failed.

These tests exercised the two ends separately. The observer still needs
authenticated transport, a live directory lock and fresh issuer reconstruction
against the independently witnessed history. Before export that history ends
at the approved tip. After export it must include the exact authorized
successor. Neither approval path currently invokes this source in production.
Each installation requires a separate two-admin review. The same
administrators may review another installation, but approvals cannot
carry over. Unassigned history blocks teardown.

### Enrolled node handoff on 16 December 2026

The [disposable node](../../internal/machines/teardown_enrolled_node_integration_test.go)
now obtains a ticket, redeems a signed certificate request and uses the
returned certificate for the heartbeat, challenge, qualification and
lifecycle calls. The qualification receipt describes a simulated host.
The application writes the complete audit chain in PostgreSQL. The
restricted reader observes that chain without inserting an enrollment
prefix. The owner projection now uses the issued challenge ID. Its old
fixture constant rejected the enrolled node.

The [ordinary](../../internal/machines/teardown_ordinary_enrolled_integration_test.go)
and [cold snapshot](../../internal/machines/teardown_paired_audit_integration_test.go)
cases each check the enrollment and local pins across signing, two
administrator approvals and handoff. Each export produced exactly one
authorization event. Revalidation succeeded with stable observations.
Changing DATA identity during signing withheld the response. Another
request with that changed identity failed before signing.

The cold case also removes issuance, redemption and qualification acceptance
one at a time from copies of the history. Each copy passes lifecycle and
chain validation under its recalculated tip, then fails enrollment review.

Sixteen selected tests passed with race detection on PostgreSQL 16.16.
The signing keys, directory observation, guest and external witness are
fixtures. The witness signs the database tip for this exercise. This
does not establish independent custody, installed ownership or permission
to adopt or remove any retained record.

### Two administrators for each export

The owner requires **two distinct active platform administrators** to
approve each combined export. The requesting administrator can supply
one of the approvals. Both must approve the same export. Keep the
candidate and all project history internal until the [release check](../../internal/machines/teardown_inventory_approval.go)
succeeds. The original signed inventory review alone cannot authorize
disclosure. This private path has no live endpoint.

Before opening either the assignment or inventory snapshot, check any
attached request against the pinned requester. It must identify that
administrator and carry session authentication with a 32-character
lowercase hexadecimal session ID. The second approver cannot substitute
their session for the requester's. Private offline reviews may omit the
request context. A request carrying session attribution must use the
[session approval round](../../internal/machines/teardown_sessions.go).
There is no public export endpoint. Its future handler must authenticate
each request independently and enforce the existing browser protections.

1. Select one installation and cordoned node. Supply the two registered
   administrator identities and their Ed25519 verification keys through
   independently trusted configuration. Neither key can be the inventory
   signing key. Never take trust pins from an approval.
2. Both administrators sign the same domain-separated statement. It
   binds the two identities and keys, schema, installation plan, node,
   generation, historical qualification, inventory verification key,
   challenge, snapshot revision, independent audit tip, assignment
   digest where required and hashes of the exact inventory and its
   signature. The signed inventory carries a validity window of at most
   five minutes.
3. Rebuild the signed bytes from a fresh read-only repeatable-read
   snapshot, including ordinary assignment coverage. Check the original
   inventory signature and both approvals. In a separate write
   transaction, lock both active platform administrator rows and recheck
   the cordon. On that same connection require `fsync` and
   `full_page_writes` enabled and `synchronous_commit` set to `on` or
   `remote_apply`. A role or session can override a cluster default.
   Record `node.inventory.export` against the approved audit
   sequence and hash. The [recorder](../../internal/audit/record.go)
   compares the expected head while holding the existing chain lock and
   checks database time when advancing it. A changed head or expired
   approval withholds the bytes.
4. Only release the exact reviewed bytes after commit. The event records
   the requester, second administrator, node, challenge and digests of
   the install plan, inventory and approval statement. The committed
   event consumes the approved head even if delivery fails. Obtain a
   fresh review and two new approvals for another export. The event
   records authorization to disclose and cannot prove delivery.

The [PostgreSQL test](../../internal/machines/teardown_inventory_approval_integration_test.go)
uses a mixed ordinary and paired history, local signing keys and a
fixture audit head. It rejects a missing signature, shared identity or
key, scope changes, inactive administrators, missing assignments and an
unconfirmed tip. A second approver's session or malformed request metadata
also blocks disclosure. A session with asynchronous commits returns no inventory
and leaves the audit head unchanged. After the setting is restored,
concurrent attempts yield one release and one event.
The test grants no deletion authority.

#### Approval sessions on 26 December

The issuer supplies the two registered keys and the exact statement.
The collector receives a copy and submits the two detached signatures
separately. Each submission needs an authenticated platform administrator
whose identity and session match that request. Each slot accepts one
signature. Neither slot can borrow the other session. The issuer seals
one snapshot under the original requesting session. It holds no database
connection while waiting. The offline signing callback cannot substitute
for the collector on a request.

For a session export the final transaction also pins the installation's
`auth_sessions` table. It holds both matching rows for share through the
audit append. Each session must still belong to its administrator, remain
unrevoked and have the same expiry. The earlier of the two expiries and
the inventory deadline limits the audit commit and return of the bytes.
An audit request alone cannot authorize release. The assignment reader
needs no new permissions.

The [integration fixture](../../internal/machines/teardown_sessions_integration_test.go)
seeds two session rows to keep the reviewed audit head stable and uses
the authentication service to resolve each token. It supplies test keys
and checks the resulting event.

The optional [HTTPS collector](../../internal/httpapi/teardown_approval.go)
accepts one active review for at most five minutes. The issuer distributes
the exact statement separately. Each [administrator client](../../internal/userclient/teardown_approval.go)
checks its current session and posts a detached signature and statement
digest once to `/v1/admin/teardown-approval`. A successful reply confirms
only that submission. It contains neither inventory nor permission to
delete. A lost reply leaves acceptance unknown. When configured, each
session's creation time plus `max_auth_age` also limits the final commit.

The [HTTPS fixture](../../internal/machines/teardown_https_integration_test.go)
enables the collector before serving and logs in both administrators.
Normal startup leaves it disabled. Independent signing custody, trusted
statement distribution and installed review remain open.

#### Independent review before online collection on 27 December

The private [approval reader](../../internal/machines/teardown_approval_review.go)
takes its own installation scope, administrator keys, retained witness
and database readers. It verifies the issuer's signature using the
pinned public key. It uses the signed issuance second to rebuild the
five-minute window and compares the entire inventory with two fresh
reads of the witnessed history. Both the restricted reader and the
inventory snapshot must agree on the audit tip. Paired-only history
has no ordinary assignment head.

The reader computes the statement digest from the reconstructed bytes
and the original signature. The requester and second administrator
each need a separately provisioned delivery callback. Each must return
an acknowledgement matching its administrator ID, pinned public key
and the reconstructed digest. The reader repeats the comparison after
each delivery and after both signatures are sealed. Failure during the
first delivery blocks the second. Both acknowledgements must pass before
either administrator receives an offer. They do not replace signatures. These checks hold no database connection while
waiting for commitment or submissions. An abandoned collection cannot
accept later signatures. The issuer still checks both sessions in the
final disclosure transaction.

In the [HTTPS fixture](../../internal/machines/teardown_https_integration_test.go),
each recipient runs in a separate process. A private Unix stream carries
one freshly challenged commitment. The recipient checks its configured
actor and public key and retains the digest in memory before replying.
The sender checks the entire acknowledgement, EOF and successful child
exit. No statement, session or signing key crosses that stream. The
supervisor still supplies both pins. Neither independent enrollment nor
durability across process exit follows from this exchange.

The HTTPS fixture supplies test custody and reader inputs. Operational
provisioning and independent delivery to each administrator remain open.
The collector stays disabled at startup. Inventory-backed apply remains
blocked.

#### Signing a reviewed export on 26 December

Give each administrator the complete statement separately from the
independently reviewed SHA-256 digest. The operator must obtain the public
key locally and keep the signing key with its custodian. Computing the
digest from the received bytes alone cannot establish approval.

The [operator client](../../internal/userclient/teardown_approval.go)
checks the authenticated administrator before signing and again before
submission. The [signing helper](../../internal/machines/teardown_sign_approval.go)
accepts at most 16 KiB, checks the digest and canonical v2 statement,
and matches the account and public key to the same approval slot. The
callback receives a copy of the complete statement. The helper verifies
the returned signature against the original bytes. A changed session,
cancellation or lost administrator rights prevents submission. An accepted
signature still requires the other administrator and the final issuer
transaction.

#### Refreshing ordinary assignments after an export

The export event advances the audit chain even when assignments stay
unchanged. For ordinary and mixed histories, a private
[comparison](../../internal/machines/teardown_inventory_successor.go)
can refresh the assignment head within the original approval window.
The issuer reserves space for the new event by refusing approval at the
16,384-row review limit.

Supply the approved predecessor as the independent retained pin. Recheck
both signatures and the signed inventory. Use a witness key distinct from
the administrator and inventory keys. The restricted reader checks the
complete chain in two read-only snapshots, with two fresh witness
challenges outside the transactions. Both snapshots must show both
administrators still active, the node still cordoned and exactly one new
event. Check its predecessor hash, time, actor, node, challenge and exact
canonical details. Accept session attribution with a well-formed session
ID or offline attribution (`none`) with no session ID. Reject a node
certificate in either case. This historical check does not require the
original session to remain active.
The witnessed tip must match the new head and the
reconstructed assignment digest must remain unchanged. An unrelated audit
append requires a new review. This comparison returns only a head and
cannot repeat disclosure or authorize removal.

The [mixed-history PostgreSQL test](../../internal/machines/teardown_inventory_successor_integration_test.go)
simulates independent publication using a fixture key and a database tip.
It refuses a missing event, stale or incorrect tip, missing approval,
substituted approving administrator, demotion during witness review and
a later unrelated event. Production still requires authenticated key
custody, independent publication and authenticated transfer to the node.
A database rollback must be checked against the external witness before
accepting approvals. Paired-only histories have no ordinary assignment
head to refresh.

#### Approved handoff to the read-only comparator

The private [handoff](../../internal/machines/teardown_inventory_handoff.go)
keeps the original inventory inside the issuer until the audited release
and successor comparison both succeed. It covers ordinary assignments
and mixed histories. Before requesting signatures on the scoped digest
statement, the issuer checks both administrator accounts in one read-only
snapshot of the pinned installation. It closes the transaction before
contacting the approval service. The [handoff tests](../../internal/machines/teardown_inventory_handoff_integration_test.go)
cover two separate decisions. A disabled second administrator prevents
the request. Demoting that administrator during approval prevents release
even with both signatures. Neither case records an export event.

Both signatures must verify before the issuer rechecks the
witness and external revision and conditionally appends the event. The
same witness key covers the four initial challenges, the check after
approval and the two challenges for the new head. The restricted reader
has no write grants.

The issuer refreshes the external revision after the last witness
challenge and before the reader's final snapshot. It then rebuilds the
inventory against the new head. In that same repeatable-read inventory
snapshot the issuer checks that both administrators remain active and
that the audit head and final event still have the witnessed sequence
and hash. This also applies to both reconstructions during nonce review.
A [split-snapshot test](../../internal/machines/teardown_inventory_revalidation_integration_test.go)
retains the successful reader result while demoting the second administrator
or appending an unrelated event. Both changes withhold the inventory,
as does a different hash at the same sequence. The restricted reader
still verifies the full chain. The assignment reader alone cannot
observe a restored disk reservation. The [refusal tests](../../internal/machines/teardown_inventory_handoff_integration_test.go)
restore that reservation, disable the second administrator, change the
revision or withhold the witness response after commit. Each leaves one
event, no returned bytes and no reusable approval. A missing signature
or changed revision before commit leaves no event.

The [portable node tests](../../internal/machines/teardown_inventory_bridge_integration_test.go)
compare the exact released bytes and use the successor for fresh node
challenges. The [isolated Linux runner](../../scripts/lab/teardown-joint-test.sh)
passed single and restarted ordinary histories with this flow. The paired,
warm and four-owner fixtures also passed the two-signature release check.
Those three use journal evidence without an ordinary assignment head.
All five cases used disposable PostgreSQL 16.16 databases and local
fixture keys. The simulated witness follows the database tip. These
tests cannot establish independent publication, production transfer,
apply-time freshness or permission to delete anything.

#### Rechecking an approved export during node review

The issuer retains the original candidate, approvals and independent
witness pin in memory. A private [read-only responder](../../internal/machines/teardown_inventory_revalidation.go)
accepts a fresh 32-byte nonce from the node. Its
[signing message](../../internal/teardownproof/revalidation.go) binds
the nonce, both administrators, node and installation, generation,
challenge, revision, inventory verification key, qualification ID and
receipt digest, export and approval digests, witnessed successor and
original validity window. Pin the response key independently. The issuer
rejects reuse of the export, administrator or witness keys for this role.

Before and after signing, the issuer checks the committed audit event
against the restricted reader and witness, refreshes the external scope
and reconstructs the exact inventory in a read-only snapshot. An
unrelated audit append or changed evidence withholds the reply. The
signer runs outside SQL. A separate [PostgreSQL test](../../internal/machines/teardown_inventory_revalidation_integration_test.go)
demotes the second administrator or restores a disk reservation during
signing. Neither reply leaves the reviewer. A later challenge also
refuses before signing. One export event remains throughout.

The reply cannot extend the inventory lifetime or authorize another
export. It establishes an observation at review time. It cannot freeze
state after the final read or authorize apply. Journal-only histories
without ordinary assignments need a separate authority protocol.
Independent key custody, installation-specific trust pins and production
transport remain open.

### Request fields

| Request field | Authoritative source and checks |
| --- | --- |
| `NodeID` | Exact `nodes.id` selected by the administrator. Require the same node throughout every join. |
| `Owners` | All projects' `machines` on that node, including released and deleted machines. Map original `operation_id`, `project_id`, `id` to `owner_operation_id`, `project_id`, `machine_id`. Sort by owner, require 1–1024 unique owners and unique machines. Check `machine_incarnations` lineage and disk-owner commands. A fork has its own owner. A restart head or resume operation cannot replace the original owner. |
| `OldGeneration` | Resolve the one generation hash required by those incarnations, snapshot sources and checkpoints. Use [historical qualification readers](../../internal/machines/qualification_anchors.go) for accepted `node_qualifications.receipt.host_generation` and compacted `node_qualification_anchors.host_generation`. Verify live receipt digest and challenge ID, strict generation decode, validity, hash and exact accepted pair. Preserve the full value. Reject missing or conflicting evidence and histories requiring multiple generations. |
| `Version`, `GenerationWorkspaceRole` | For this installation issue only `2`, `qualification_lane`. The [lane binding](../../internal/hostruntime/reboot_generation_role.go) checks the derived profile, lane inode and artifacts. Never substitute the current boot, rewrite a lane into a fleet generation or send v3 fields. |

Include a separate, versioned set of expected IDs and digests for comparison
during composition. The request has no fields for these proofs.

- Require deleted machines and released `machine_reservations`. Match
  [machine_deletions](../../internal/machines/reboot_deleted_owner.go) to
  the current head, successful operation, stop and delete receipts.
- For a checkpoint delete, match `machine_checkpoints` suspend, resume and
  cleanup commands and receipts to the resumed head's `machine_stops` receipt,
  local exit proof and released `machine_checkpoint_reservations`. Require
  retired checkpoints. The [registration rule](../../internal/machines/reboot_checkpoint_deleted_owner.go)
  requires another suspend after resume and rejects a stopped successor.
  The private SQL verifier handles that terminal case for teardown only.
  The installed path still needs independent confirmation of the local records.
- Match [disk_snapshots and snapshot_operations](../../internal/machines/snapshot_delivery.go)
  to source owner, start command, project, manifest, disk size and completed
  capture and deletion results. For capture and deletion, require the
  [request timestamp](../../internal/machines/teardown_inventory_snapshot.go)
  to fall between operation admission and completion. The snapshot row
  must be created between capture admission and the capture request.
  Verify the source stop request digest, its last applied observation
  for that incarnation and the compute release receipt. Database times
  must place stop admission before or at the request, the observation
  between request and completion, and completion at or before capture
  issue. Later machine starts have their own observation history.
  Equal timestamps are valid at database precision. A contradiction
  blocks the whole inventory. Require released snapshot reservations and
  no live restore or transfer references. Bind each [fork](../../internal/machines/reboot_restore.go)
  to its restore command, machine and `snapshot_restore_references` row.

### 2. Compose and verify on the node

Under the [planner's DATA lock](../../internal/nodeteardown/planner_linux.go),
check the original protected install plan with
[ParsePlan and the install journal validators](../../internal/serviceinstall/teardown_view.go).
Match the observed host and DATA identity, enrolled `service-agent/identity.json`
node ID, export and [reviewed decision](../../internal/nodeteardown/decision.go).
Require `typed_teardown_completed` for this proof.

- Read `FleetProfile` from the exact `SmokeProfile` pin using the planner's
  `profileBytes`. The private comparator [checks the original profile bytes](../../internal/inventorycodec/decode.go)
  before constructing the request. It rejects duplicate names, case aliases
  and invalid UTF-8, including inside nested artifacts. Re-encoding a decoded
  profile would lose evidence of repeated fields.
  Take `FleetLimits` from `Plan.Config.Runtime.Capacity`, checked
  against installed `helper.json`. Exclude the qualification reserve.
- Use the [original verified DATA](#installation-boundaries-after-reinstall) as `Root.AllowedParent` for this teardown review only.
  Capture a [version 1 descriptor](../../internal/hostruntime/reboot_retirement.go)
  through the pinned fleet workspace, component by component without following
  links. Record path, live device, inode, UID, GID, mode and filesystem type
  from open descriptors. Refuse nested mounts, aliases and identity changes.
  Preserve the reader's [filesystem checks](../../internal/hostruntime/reboot_device_linux.go).
- Run drain and [workspace attribution](../../internal/nodeteardown/workspace_linux.go).
  Require exact coverage between export, graph and independent
  [VerifyDeletedSnapshotHistoryAt](../../internal/hostruntime/deleted_snapshot_evidence_linux.go)
  evidence for each pair. Reject missing, extra, pending
  or ambiguous records. Fleet names and an empty active list prove nothing.
  The local paired reader now checks the terminal fork and warm-stop
  evidence. [Its locked entry point](../../internal/hostruntime/reboot_inventory_linux.go)
  requires the same DATA path and inode as the caller's exclusive lock.
  A second independent lock on the directory would conflict with the installer.
  This path covers paired teardown only. The issuer must keep the original
  descriptor open until the read finishes.

The diagnostic and both teardown commands now use a
[shared decoder](../../internal/inventorycodec/decode.go). Teardown accepts
at most 4 MiB. The diagnostic retains its 8 MiB limit for each request and
current observation. Each file must contain one UTF-8 JSON object with
exact, case-sensitive field names and no repeated members at any level.
The decoder rejects unknown names, case aliases, duplicates spelled with
JSON escapes and nesting deeper than 64 levels below the root. Both paths
check the SHA-256 of the original bytes before decoding. The reader still
decides version support and returns typed refusals for version 3.

The [private paired preview](../../internal/nodeteardown/inventory_paired_linux.go)
composes compact v2 JSON with operation-sorted owners on each of three
walks. It compares the SHA-256 of those exact bytes across walks, uses
the teardown decoder and requires a lossless round trip before inspecting
the decoded request. The graph digest is checked separately. The private
[plan comparison](../../internal/nodeteardown/inventory_plan_binding.go)
retains the two digests, workspace identity, blockers and original plan
digest. It compares a separately built candidate with the exact request
and graph evidence. Removing only its workspace object and retention row
on a copy and restoring the blockers must reproduce the original digest.
The preview emits no request and never clears its blockers.

A [Linux parent check](../../internal/nodeteardown/inventory_output_linux.go)
tests an unused name outside the installation and workspace. It pins the
root and each protected directory, then rechecks identities and absence.
It requires a trusted root descriptor, authenticated exclusion paths,
`openat2`, mount IDs, procfs and a single writable ext4, XFS, Btrfs or
tmpfs mount for the output path. DATA and the workspace must exist. The
check compares each protected tree’s device and inode with every output
ancestor, including a bind mount’s original directory under another name.
It refuses nested mounts under protected trees and checks that optional
installation roots stay present or absent across both walks. For an
absent root it pins the nearest existing ancestor. It rejects every
direct output in that directory, including unrelated sibling names.
Use a separate protected directory for proposed output. The unit fixture uses a private
tmpfs directory and simulated mount paths. The separate
[Linux alias fixture](../../scripts/lab/teardown-alias-test.sh) mounts three
subdirectories of one disposable volume a second time. Run
`bash scripts/lab/teardown-alias-test.sh CONTEXT` with a local Docker
context, the pinned Alpine image cached and volume subpath support.
The [test](../../internal/nodeteardown/inventory_alias_linux_test.go)
checks that each pair has the same inode on distinct mounts. It covers
output through the original DATA directory and its descendants, an absent
optional root and a sibling, a mount crossing and two independent names.
One case reproduced a missed nested mount when the bind source
contained a nonbreaking space. The [parser](../../internal/nodeteardown/production_linux.go)
now uses ASCII spaces as field separators and preserves literal Unicode
whitespace in both paths. The recovery case checks that a previously safe
name becomes unsafe when its ancestor aliases an allowed recovery parent.
All nine cases passed three times on Linux ARM64. The fixture checked
for unexpected output and removed the volume.
With the production root descriptor, `/` must itself be writable and the
output must share its mount. Exclusions cover DATA, the workspace and
the fixed [installation paths](../../internal/nodeteardown/output_linux.go).

The private preflight expects an already verified inventory under the
install lock. On every walk it compares the named DATA directory with
the borrowed descriptor, checks that their mount IDs match and probes
for the caller’s exclusive lock. It validates the install plan, matches
its digest to the verified preview and reads the workspace from the
pinned smoke profile.

For paired history, the planner keeps the reviewed workspace and its
ancestors open until the locked callback returns. The paired preflight
requires a separately supplied candidate matching the review, the same
blocked plan digest and blockers, and the same workspace path. Each walk
checks the reviewed and newly opened workspace against the recorded
identity and mount. Ending or repeating the review invalidates the old
pin. The ordinary preflight refuses paired evidence and blocked plans.
The [paired tests](../../internal/nodeteardown/inventory_output_paired_linux_test.go)
use a synthetic comparison and real directory descriptors on tmpfs.
They cover workspace replacement before and after pinning, changed
permissions and link count, altered plan evidence and lock loss. The
joint SQL fixture deliberately uses a read-only root, so it cannot
exercise a successful output check. These separate observations do not
freeze workspace contents or establish freshness after the callback.

When [reboot recovery](../../internal/serviceinstall/reboot_recovery.go)
is configured, the state directory and every allowed parent must exist.
Each walk compares their inodes, owners, groups, permission bits and
filesystem identities against copies of the plan records. The installer’s
XFS stamp rules apply across reboots. The registry may already contain
entries. The [recovery tests](../../internal/nodeteardown/inventory_output_recovery_linux_test.go)
use a private directory on `/dev/shm` and cover plan substitution,
missing directories, changed metadata, replacement, loss of the exclusive
lock and installations without recovery.

The preflight remains disconnected from issuance. Before enabling a
writer, authenticate and exclude other external inputs. A successful
lookup cannot reserve a name or authorize a write.

Output remains future work. Emit only the deterministic request, at most
4 MiB, via [exclusive protected output](../../internal/nodeteardown/output_linux.go)
under trusted parents outside installation and workspace trees, root-owned
`0600`. Report counts and exact-byte SHA-256 only. The current v1 plan binds
the request and graph digests. [Check and apply](../operator/node-teardown-apply.md#inventory-authority)
refuse inventory-backed plans. A future implementation must require
identical `--inventory-request` and `--inventory-request-sha256` inputs
at all three stages and enforce the binding and freshness rule below.

### Inventory-backed v1 refusal on 16 December

At `3db3d977c`, three shuffled Linux ARM64 runs covered six synthetic
[journal states](../../internal/nodeteardown/inventory_apply_linux_test.go).
Each exercised check and apply, with and without the inventory request.
Fresh, creating, committed and partial runs refused under the DATA lock
without changing fixture state. A completed receipt verified without
resuming work. An invalid receipt required recovery.

The [joint rehearsal](../../scripts/lab/teardown-joint-test.sh) passed
all five PostgreSQL and Linux scenarios in 13.076 seconds of Go test
time. In the paired, warm and mixed cases, the independent planner built
an applicable candidate and check refused it for missing authority.
The parent controlled signing and witness responses. No installed plan
was applied. The test database stopped and the containers were removed.

### Binding and freshness before apply

On 16 December 2026 the owner required the teardown plan to bind the
exact signed export, the original installation and the reviewed workspace
history. Immediately before apply, while holding the exclusive DATA lock,
obtain a fresh control-plane check that both approving administrators
remain active platform administrators and that the reviewed history
remains unchanged. The decision grants no authority to alter archives.

For verification, vary the signed body and signature separately. Keep the
request and graph constant while substituting another installation or
approval. Exercise loss of either administrator, a changed history,
an expired or replayed response, an unreachable authority and loss of
the original lock. Each case must stop before any mutation. A response
from plan or check cannot be reused at apply.

The private [retained record check](../../internal/nodeteardown/inventory_retained_linux.go)
requires the caller to hold DATA continuously. It repeats the history review
and challenges the [issuer](../../internal/machines/teardown_inventory_paired_revalidation.go)
with a fresh nonce. The final [signed message](../../internal/teardownproof/qualified_client.go)
uses a distinct pre-apply purpose over the same qualified commitment.
Even identical nonces and record bytes cannot make a plan response valid
for that purpose. The issuer checks both administrators and custody on
each side of signing.

The [separate responder fixture](../../internal/machines/teardown_inventory_paired_process_integration_test.go)
takes its purpose from the supervisor through a separate pipe. The node
request cannot select it. Only a qualified client can use the pre-apply
purpose. A missing or unknown purpose stops the exchange before custody
requests or database access. The responder retains the selector and
original files through the last witness comparison. These private checks
do not create a durable authorization or enable mutation.

For ordinary assignments, the [private pre-apply observation](../../internal/nodeteardown/inventory_assignment_plan_linux.go)
requires a caller-held exclusive DATA lock. It freezes the selected file
and verifies the requested digest. Before contacting the authorities,
the hostname confirmation must match the locked host and the selected
file digest must match both the rebuilt canonical plan and the plan
digest in the independently pinned record. Check-only and resume
requests refuse. The review also checks the installer plan and the
local workspace graph.
The issuer checks both administrator accounts and compares the witnessed
history and retained files before and after signing. The [assignment
message](../../internal/teardownproof/assignment_plan.go) uses a separate
purpose from plan confirmation. The fixture selects that purpose independently
of the node request. This path returns only a comparison result. It cannot
turn a saved plan into permission to apply or modify any archive.

At `93aa14024f387b2a6d1e07182c37a45861b5048b`, the [hosted joint inventory job](https://github.com/Shapehost/shapebox/actions/runs/51776922075/job/160067115886)
logged 732 PASS lines with no skips or failures. For both `restart=false`
and `restart=true`, `TestTeardownJointOrdinaryInventory` verified three
fresh responses while the caller held the exclusive DATA lock. A wrong
hostname or a different plan with a recomputed digest failed before
either authority was contacted. The fixture used disposable records.
Installed custody, apply, receipt verification and reinstall remain open.

The [private comparison](../../internal/nodeteardown/inventory_plan_binding.go)
checks the candidate against the blocked plan, request and workspace graph.
For a [paired pre-apply comparison](../../internal/nodeteardown/inventory_retained_linux.go),
the caller must already hold the exclusive DATA lock before filesystem
and host observations. The reader freezes the proposed plan bytes,
checks the requested digest and hostname confirmation, and compares
the exact bytes with the candidate in the independently pinned record
before contacting the authority. Check-only and resume requests refuse.
The reader holds that file through the fresh comparison, then checks
its identity and the lock again. It never writes a teardown journal.

The current v1 plan does not bind the exact signed export. The
[preview refresh](teardown-freshness.md) does not cover apply.
[Check and apply refuse inventory-backed v1 plans](../reports/joint-inventory-2026-12-16.md#inventory-backed-v1-apply-refusal)
even after an interruption. Completed receipt verification remains
available. Keep inventory-backed apply disabled until both requirements
are implemented and verified on an installed candidate.

## Decisions and release gates

- Verify deployment of the two-administrator export and transfer contract
  against the [installation boundaries](#installation-boundaries-after-reinstall).
  Refuse unresolved prior-install history. The existing CLI cannot enforce
  issuer provenance or freshness. Implement and test the [owner rule](#binding-and-freshness-before-apply)
  before enabling apply. A signed CP readiness statement remains T5.
- Test admin denial, cross-project completeness, compacted qualifications,
  conflicting generations, swapped node, changed profile or limits, mount
  substitution, duplicate keys and pin drift. Reproduce the mixed drill with
  both forks. Remove one receipt, alter a successor, leave a reference live
  and interrupt cleanup independently. Each must refuse without mutation.
  Keep ordinary teardown passing and reboot registration and v3 refusals intact.
- [L14](../plans/completion/delegation.md#l14) requires a disposable installation,
  product-issued input, applicable plan, check, apply, verified receipt,
  unchanged workspace and reinstall. No hand-built request, deleted history
  or loss override counts. Apply remains `lab_drill` and `cp_unverified`.
  Inventory grants no purge, recovery, resource release or production authority.

## Full paired comparator rehearsal on 15 December 2026

The [runtime fixture](../../internal/hostruntime/teardown_comparator_linux_test.go)
created a temporary source and fork, paired deletion history and a signed
qualification acceptance. The [comparator fixture](../../internal/nodeteardown/teardown_comparator_linux_test.go)
used the runtime workspace while the parent still held its files. The
child checked both mutation descriptors against single-link workspace
files. It read the graph, service drain, journal, trust and qualification
evidence under an exclusive DATA lock.

With the initial test from `8f6c4aeb9` (same files published at `b61afeb83`) on the earlier `0fc98fd00` code,
changing either the qualification receipt or the deleted snapshot record
during the last authority observation failed to produce the required
refusal. The stable controls ran two local walks instead of the expected
three. The fix in `a73e9f6c7` repeats the complete comparison after the
plan callback, before final checkpoint confirmation.

At `7a8042554` three runs passed all five cases each. Stable history
succeeded before and after the probes. A substituted signed deletion
digest and both late record changes produced empty previews and errors.
Both planner blockers remained. Each case closed the lock and reacquired
it exclusively. The parent compared paths, modes and contents after
restoration. File timestamps changed. All 18 cases of the separate locked
review fixture also passed three times.

The two static ARM64 Linux test binaries ran side by side in an offline
disposable container with a read-only root, private temporary storage,
and a separate empty root-owned mode 0700 tmpfs at
`/etc/shapebox-services`. Only in this isolated environment, the parent
ran `TestTeardownPreviewFixture` with `SHAPEBOX_TEST_ISOLATED_TEARDOWN=1`.
The child removed the two configuration files. The workspace lacked
writable clones and used byte copies. The container lacked a machine ID.
Host identity, service state, plan, plan revalidation, authority and keys
were synthetic. No independent witness participated in the full comparator
test. Changes between observations or after the last check remain possible.
This exercise grants no installed teardown or apply authority.

### Signed capture and fork comparison

The [offline comparator test](../../internal/nodeteardown/teardown_comparator_linux_test.go)
on `d11f934e6` plus this test change adds four independently re-signed
substitutions. Each changes the capture receipt digest, fork command
digest, fork specification digest or the manifest digest shared by both
records. The last case preserves agreement between the signed records.
All four reached the first local drain under lock and returned an error
with no preview before another authority observation. A fifth case returned
false from the final plan check after three authority observations and
two walks. The comparator stopped before a third walk. Both planner
blockers remained in every case.

Go 1.27.3 built the two Linux ARM64 test binaries with cgo disabled.
The isolated Alpine fixture above passed all ten cases three times
without skips. Linux ARM64 vet passed for `internal/nodeteardown`.
The container had no machine ID and used byte copies. This fixture has
one source and one fork. It does not cover the full two-fork mixed
installation, independent signing custody or real service and plan
changes. INS-46 still requires a trusted issuer and installed L14 evidence.

### Ordinary and warm forks under the same lock

The [paired fixture](../../internal/hostruntime/teardown_comparator_linux_test.go)
now exercises both the single-fork control and the retained history shape
from the [December incident](../reports/r8-fresh-install-drill-2026-12-13.md#final-cleanup-and-open-finding).
One source stopped without a resume. The other stopped after one warm
resume. Their two deleted snapshots, two local forks and four terminal
owners share a qualification generation. The comparator matches each
fork to its snapshot ID and reads the warm checkpoint cleanup history.

In the mixed case the signed omission removes only the warm fork proof.
The other substitutions target the warm pair while preserving the first.
Every omission and digest substitution returned an error and empty preview
on the first walk. Stable controls before and after the probes completed
all three walks. Both inventory blockers remained in every case.

This is still an offline fixture. The store and journals are local, but
guest execution, service state, host identity and signing authority are
synthetic. The test removes no installed records, enables no applicable
plan and provides no L14 receipt or reinstall evidence.

Go 1.27.3 built the Linux ARM64 tests on `55ab6896f` with these fixture
changes. In the isolated Alpine environment above, 11 comparator cases
per history passed three times each (66 executions). `TestTeardownWarmStop`
and `TestTeardownWarmMixed` each passed three times, including the refusal
of recovery registration. Nothing skipped. Linux ARM64 vet passed for
hostruntime and nodeteardown. The workspace used byte copies and lacked
a machine ID.

## Private request comparison on 15 December 2026

On the shared decoder at `f31abb6bd` with these changes, the
[request pin fixture](../../internal/nodeteardown/inventory_paired_request_linux_test.go)
checked the exact digest, detached nested fields, three-walk limit and
11 rejection cases. The full comparator also changed the pinned runtime
capacity before walk two or three. Each substitution returned an error
and an empty preview at the affected walk. Stable controls finished all
three walks. Both inventory blockers remained.

The isolated Linux ARM64 setup above ran the pin test and both comparator
histories three times. All 33 rejection cases and 78 comparator cases
passed without skips. Linux ARM64 vet passed for nodeteardown. The
workspace used byte copies. Service state, installation authority and
keys remained synthetic. No installed plan, output file or apply
authorization was produced.

## Independent journal observations on 15 December 2026

The [Linux journal reader](../../internal/nodeteardown/inventory_journal_linux.go)
derives the local owner list from deleted snapshots and their forks
under the DATA lock. It reads the accepted generation and terminal
receipts through a duplicate of the pinned workspace descriptor. The
signed export supplies no owner IDs to that read. A substituted
qualification receipt returned no records. The comparator still checks
installed trust and repeats its own journal reads during each walk.

Both fixture histories passed three times with Go 1.27.3 on isolated
Linux ARM64 (78 comparator cases). The six protected CLI input cases
also passed on `6f7926553`. These checks used private temporary files
and synthetic authority. The [retained review](teardown-freshness.md#rebuilding-local-history-on-17-december-2026)
now uses this reader. Installed teardown and reinstall still need
independent evidence.

## One-use review rehearsal

The [test-only challenge store](../../internal/nodeteardown/inventory_one_use_test.go)
uses the [mixed signed inventory](../../internal/nodeteardown/inventory_issuer_test.go)
and a temporary directory outside the workspace. A trusted issuer first
records a digest under the review challenge. The digest binds the exact
inventory body, independent assignment checkpoint and decision, the
administrator, node, plan, generation, qualification selection, snapshot,
three public keys and issue and expiry seconds. The fixture assumes
authenticated delivery and a trusted clock. It checks the inventory
signature and requires an enabled platform administrator.

Only after successful issuance does a claimant compare the digest and
create a separate spent marker with exclusive creation. The challenge
alone determines both filenames. Changing an ordinary owner's project
changes the assignment checkpoint even with an identical witnessed audit
tip. That substitution fails both reissuance and claim. The original
binding remains usable once. Expiry during a claim leaves the marker in
place even though the claim fails.

Exactly one of 16 simultaneous claims succeeded. A new test process
refused replay with a completed marker and with an empty marker modeling
an interruption just after creation. The tests use synthetic keys and
local storage. They do not establish survival of power loss, storage
rollback or deletion of the marker. Run the portable checks with

```sh
go test -race -count=3 -run '^TestInventory(IssuerPreview|WitnessSource)$' ./internal/nodeteardown
```

The claim produces no preview or request. It cannot replace current
authority checks, witness challenges or the locked local comparison.
The planner remains disconnected. Independent persistent custody,
installed teardown and reinstall are still open.

## Mixed PostgreSQL history and node comparison

At `84b9c93359671e39212fdd13cbadda77ad4c06e7`, the [integration
fixture](../../internal/machines/teardown_inventory_bridge_integration_test.go)
passed the exact body and detached signature to the portable node verifier.
The issuer used the restricted audit reader. One simulated witness answered
four issuer and three node challenges against the PostgreSQL tip. Twelve
negative cases rejected changed evidence, changed scope and zero keys.
All 21 top-level tests selected by the command below passed without skips
on macOS ARM64 with a disposable PostgreSQL 16.16 superuser URL.

```sh
go test -tags integration -race -count=1 -v -run '^TestTeardown' ./internal/machines
```

The fixture takes a second SQL projection for simulated local observations.
It derives the export hash and checkpoint from the test handoff. This
checks interoperability only. The test does not provide independent
checkpoint custody, a live signer or a physical workspace for those SQL rows.

Separate isolated Linux ARM64 fixtures ran three times. Each run passed
26 comparator, 18 checkpoint and 11 request cases. The locked comparator
retains copies of the signed bytes, checkpoint digest when applicable,
request digest and graph digest only after three matching walks. The
comparator fixture used byte copies. No writable clone, production
adoption, destructive teardown or reinstall is credited.

## Warm snapshot SQL review on 16 December 2026

At `85671f6f6`, the [PostgreSQL fixture](../../internal/machines/teardown_inventory_warm_snapshot_integration_test.go)
created one machine, suspended and resumed it, completed a clean stop,
captured and deleted a disk pair, and completed checkpoint cleanup.
The store processed synthetic node receipts. This history had no fork
or ordinary assignment. The [signing test](../../internal/machines/teardown_inventory_signed_integration_test.go)
used a temporary Ed25519 key and a simulated review scope. It verified
the signature, canonical body and paired index against the SQL projection.
The terminal digests covered the stopped status and full checkpoint cleanup
result. Separate digests covered the capture and deletion commands.

Seven changes to the projected capture and seven database mutations failed
review. Omitting the verified capture also failed. All 24 top-level tests
passed without skips on macOS ARM64 with disposable PostgreSQL 16.16,
including the unchanged reboot-registration refusal.

A follow-up run repeated all 24 tests with race detection and no skips.
Before the additional checks, the warm review accepted five inconsistent
database timelines and three changed request hashes. The revised fixture
rejects all eight in both deletion orders. Each order also passed the
signed comparison with unchanged evidence.

```sh
go test -tags integration -race -count=1 -v   -run '^Test(Teardown|RebootRegistrationRefusesStoppedAfterResumeCheckpointDeletedOwner)' ./internal/machines
```

The [locked Linux fixture](#ordinary-and-warm-forks-under-the-same-lock)
used separate journals. The warm SQL export still needs comparison with
the same physical node's independently observed routes, disk identities,
checkpoint stop, cleanup result and deleted snapshot journal under the DATA
lock. No installed caller, independent signer or live authority supplied
that evidence. INS-46 and L14 remain open. The test grants no authority to
adopt inventory, remove records or reinstall a node.

## Ordinary inventory under the installation lock

When no paired history exists, the ordinary review requires an unblocked
plan and an independent workload decision. The [planner](../../internal/nodeteardown/planner_linux.go)
holds the original DATA lock and requires a matching rebuild. The
[comparator](../../internal/nodeteardown/inventory_ordinary_linux.go) enumerates
local owners independently of the signed list. It checks for paired history
and compares terminal records with witnessed assignments across three walks.
Generation and receipt pins must come from independent custody.

At `7116e6368`, the isolated Linux ARM64 tests ran three times. The
[planner fixture](../../internal/nodeteardown/inventory_ordinary_planner_linux_test.go)
checked lock exclusion, cancellation, missing revalidation, changed unit
state and new blockers. Only the stable case succeeded. Neither callback
can return an actionable plan. The ordinary and paired paths retain
different blocker requirements.

The SQL witness is simulated. The filesystem, planner and SQL fixtures
are separate. The private review has no installed caller and grants no
permission to remove archives, adopt an inventory or reinstall a node.

For this offline comparison, retain the exact compact bytes produced by
Go `json.Marshal` on the typed decision, without a trailing newline.
The formatted R8 decision example illustrates the fields only. Changing
whitespace after the plan is pinned changes its decision digest. Never
rewrite a previously reviewed decision to satisfy this comparison.

At `05a855ed0`, a [combined fixture](../reports/ordinary-teardown-2026-12-16.md)
also exercised the planner and local history together. All 18 cases passed
on isolated Linux ARM64. That exercise used a separate SQL handoff.

The subsequent [joint review](../reports/joint-inventory-2026-12-16.md)
at `9f308b018` passed three times with PostgreSQL 16.16 and Linux ARM64.
A single ordinary owner retained the same disk identity with either its
original start or one authorized restart. The signed export and the
filesystem walks covered the same history. A replayed witness signature
and a changed local deletion digest both failed without returning review
evidence.

A [later joint run](../reports/joint-inventory-2026-12-16.md#four-owners-in-one-review)
at `b7061bc71` compared both paired histories in a single review three
times. The fixture supplied trust and simulated qualification. Independent
custody and installed comparison remain open.

### Review clocks on 16 December

The private ordinary, mixed and paired responders now check the original
signed wall-time interval on both sides of each read and signature. A
shorter caller deadline can use monotonic time and remain live after the
wall clock leaves that interval. The ordinary handoff also checks both
bounds after reconstructing the inventory. No change extends the lifetime.

Ten [clock cases](../../internal/machines/teardown_inventory_window_test.go)
cover issuance, expiry and clock changes during either read or signing.
The focused race run passed ten top-level tests with disposable PostgreSQL
16.16, including two-administrator release, mixed owners, paired review
and issuer snapshot changes. The clock cases use an injected clock.
Installed timekeeping and apply-time freshness remain unverified.

### Cold history exclusions on 17 December

At `c357e517b`, the [paired comparison](../../internal/machines/teardown_paired_audit.go)
refuses reboot retirement, collection and repair for a reviewed machine.
The [audit schema](../../internal/audit/actions.go) records collection
admission by the user. It emits no node completion for this action. The
fixture also rejects a fabricated node completion as malformed input.
Attributing an unassigned machine to a node still requires SQL evidence
and an independent witness. Restore admissions identify the machine in the
publication event details. Missing or malformed attribution blocks the
comparison. Restore aborts and failures name the machine directly.

The [enrollment fixture](../../internal/machines/teardown_paired_audit_integration_test.go)
adds 17 cases, including unrelated machine activity, publication creation
and root registration. These last two events alone do not establish a
restore or retirement. Fourteen focused tests passed three times with
race detection and PostgreSQL 16.16. Five Linux ARM64 tests passed three
times, including original installation review and paired revalidation.
These results cover private review only. The installed teardown still
requires independent witnesses and fresh administrator checks for each
installation under its original DATA lock.

### Comparison at the apply boundary

The [private comparison](../../internal/nodeteardown/inventory_apply_review_linux.go)
uses the same plan validation and DATA acquisition as apply. It accepts
exactly one independently selected history and refuses operator inventory
overrides. It checks the lock, host identity and absence of an active
journal before and after fresh review. The comparator cannot start a
service action, commit a journal or produce a reusable authorization.
Version 1 still refuses inventory-backed apply.

On 25 December, the [hosted joint test](https://github.com/Shapehost/shapebox/actions/runs/51780774096/job/160079483877)
at `ddaaa99db` passed the ordinary single and restart cases with three
fresh responses under DATA. The paired inventory, qualified comparison
and stale journal checks also passed. These fixtures do not establish
custody of the retained installations or authorize teardown.

### Mixed owner evidence within one installation

The [mixed comparison](../../internal/nodeteardown/inventory_mixed_assignment_linux.go)
binds the canonical candidate after a paired walk has checked the snapshot
and fork journals and matched all remaining ordinary owners against the
assignment checkpoint. The caller must independently verify the original
DATA identity under lock. The comparison checks the original installer
plan, intent, completion and qualification against the reviewed result.
It keeps the same ten assignment pins as an ordinary review and rejects
journal-only authority. The output is a commitment for custody.

The [read-only pre-apply comparison](../../internal/nodeteardown/inventory_mixed_preapply_linux.go)
requires an explicit mixed review. It checks the selected candidate
against the blocked plan under the original DATA lock and reopens the
installer file and assignment record. Three fresh responses bind that
plan to the current administrators and history. After the final checkpoint
read the reviewer rebuilds the blocked plan and walks the workspace again.
The caller receives only success or refusal.

The [joint fixture](../../internal/nodeteardown/joint_mixed_assignment_linux_test.go)
combines one cold snapshot pair and one standalone assignment. It uses
simulated enrollment. Unassigned owners and histories from different
installations remain blocked. Version 1 apply remains unchanged.
