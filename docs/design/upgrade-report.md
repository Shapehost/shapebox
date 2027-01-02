# Class (ii) upgrade completion evidence

**S08 proposal and offline comparison, 2026-12-14.** The
[private comparison](../../internal/serviceinstall/upgrade_report.go)
checks report syntax, the supplied reporter, exact envelope, receipt and
stage chain. No report signer, endpoint or permission to apply is introduced. The first proposed check covers
a completed helper upgrade for one installation. It cannot establish
qualification, policy approval or Ready.

## What is authenticated

[Node service upgrade §§3.7 and 4.3](node-service-upgrade.md) specify a
heartbeat capability sent by the enrolled node and leave signing and
importing host receipts to [SEC-07 Q9](audit-log.md). The
[upgrade envelope](../../internal/upgradegrant/wire.go) authenticates
control plane authorization. Neither that signature nor a current-head
witness authenticates a node-authored completion message. An offline
copy of a heartbeat loses its authenticated transport context.

Use the authenticated node mTLS principal for the proposed online path.
For an offline comparison, supply the independently established reporting
node identity as a separate input and label the result as conditional on
that provenance. Never infer the reporter from the grant or receipt.
Signed report verification remains blocked until there is an approved
signer, node and installation binding, trust distribution and revocation
policy, signature domain, canonical signed bytes and replay policy.
No existing key is designated for that purpose.

## Proposed inputs and bounds

Keep the optional `service_upgrade` heartbeat object from §3.7. Its
fields are strings. Each SHA-256 value is exactly 64 lowercase hex
characters. Reject duplicate, unknown, null or partially supplied fields
in this proposed format. An absent capability makes no assertion.

| Shape | Exact fields | Effect |
|---|---|---|
| Pending | `authorization_sha256`, `plan_sha256` | May participate in the stage 2 heartbeat acknowledgement. Never record completion. |
| Terminal | Both pending fields plus `receipt_sha256`, `outcome` | Request comparison. Only `completed` is eligible in this first check. |

The authorization digest covers the exact canonical signed envelope,
including its signature. The other digests cover exact journal file bytes.
Keep the existing total heartbeat capability limit of 16 KiB. Obtain
the matching receipt bytes separately from the independently reviewed
installation history. A digest alone cannot fill the
[0099 outcome row](../../migrations/0099_node_service_upgrades.sql).
No transport for that separate evidence is approved yet.

Bound a review to 30 seconds or the caller's earlier deadline. Copy
mutable inputs before callbacks, honor cancellation throughout, and return
no evidence on error or timeout. Limit the receipt and envelope to 1–16,384
bytes each. Retain the separate 1,024-entry and 16 MiB limits for issuer
history and journal scan. Enforce existing per-record and proof limits
before decoding. Refuse an oversized future receipt until storage and
the verifier agree on a new bound.

## Comparison under the installation lock

1. Pin the reporting node, exact fresh `complete.json` digest, runtime
   trust, release catalog and independent issuer and journal checkpoints.
   Use the [challenged review](../../internal/serviceinstall/upgrade_issuer_witness.go)
   over the pinned DATA descriptor and exhaustive journal scan. Require
   continuity and unchanged authenticated heads on refresh. Keep the two
   sequence numbers distinct. Unused grants advance only the issuer.
2. Select exactly one retained issuer entry by envelope digest. Compare
   its raw envelope byte for byte with the authorization in the reviewed
   plan. Require the signed ID, node, source generation, manifest, policy
   and complete target artifact set to match the verified class (ii)
   attempt under this installation. Verify the grant at the independently
   established intent time, including the issuance and expiry bounds.
   Delivery time cannot prove timely use.
3. Capture the matching attempt **during** the verified scan. The existing
   [consumption map](../../internal/serviceinstall/upgrade_plan_replay.go)
   alone loses receipt, plan and outcome. Require one occurrence of the
   grant ID and envelope digest, the correct predecessor receipt and
   directory, matching plan and receipt digests, all completed stages
   in order and the matching outcome. Require the attempt to be the
   authenticated journal head for first acceptance. Hold delayed reports
   behind a newer head for historical reconciliation.
4. Require the full §3.7 receipt, changed file identities and hashes,
   health evidence and independently observed post-upgrade generation.
   Match the authorized helper, complete target artifacts and source
   installation. Check the newest records against the installed files.
   The [private journal fixtures](../../internal/serviceinstall/upgrade_plan_records.go)
   lack these observations. They cannot establish installed completion.
   Keep `rolled_back`, `node_unverified` and `rollback_failed` for their
   own reconciliation rules. Never map them to successful completion.
5. The [planning scan](../../internal/serviceinstall/upgrade_plan_journal_linux.go)
   refuses every pending marker. The separate [first report reader](../../internal/serviceinstall/upgrade_report_review_linux.go)
   accepts only the matching terminal marker for comparison. It requires the
   agent-owned 0400 single-link regular file, verifies its identity and
   contents across the review, and binds the plan and receipt to the last
   directory. The caller must hold the installer lock and pin DATA. The
   reader rechecks the full journal after both refreshed witness replies.
   A torn, missing or pending-only marker refuses. No marker is removed.

The private [locked responder](../../internal/serviceinstall/upgrade_current_responder_linux.go)
checks the same terminal marker and replays the journal on each side of
signing. A first-report response binds a fresh nonce, the SHA-256 of the
exact capability bytes and the witnessed head under a distinct message
purpose. A planning signature cannot stand in for that response. The
reader compares journal identities before the first issuer call and
after the last refresh. A byte-identical file replacement still fails.
This comparison makes no acknowledgement and does not measure a running
binary.

## Recording and retries

After independent verification, follow the [issuer storage rules](upgrade-issuer-storage.md#invalidation-and-reporting).
Lock the node, installation head and matching outcome in the same order
as the issuer. Recheck the authenticated actor, installation, reviewed
head and exact issuance under the lock. Refuse drift and repeat the
independent review outside database locks. Apply any generation change
from the same heartbeat before classifying the outcome.

Store the exact receipt and its digest, preserve any prior expiry or
void observation, and append one [node event](../../internal/audit/actions.go)
in the same transaction. Use `authorization_state=voided` when a void
exists and `open` otherwise, including after an expiry observation.
That field records void status only. It never renews authority. Bind the
event to the mTLS node and certificate, authorization digest, outcome,
receipt digest and verified resulting generation. Acknowledge recording
only after commit. A stage 2 heartbeat acknowledgement cannot clear the
terminal marker.

For a lost acknowledgement, authenticate the same node again and match
the existing issuance and every terminal field against the retained
receipt. Return the original acknowledgement without requiring a current
marker or recording a second event. Reject conflicts. If the eventual
receipt cannot reconstruct all four fields, retain the missing bindings
in a reviewed migration before enabling retry.

## Acceptance coverage

At `cca233244` the [fixture tests](../../internal/serviceinstall/upgrade_report_test.go)
passed three race runs. They distinguish pending from completed reports,
reject duplicate keys, aliases, partial pairs and oversized inputs, and
refuse substitutions of reporter, digest, head, envelope or journal stage.
At `22c056280` the [witness tests](../../internal/serviceinstall/upgrade_issuer_witness_test.go)
compared the exact grant with the attempt inside the challenged scan.
`512b5c72e` and `59986cbd3` reject scanners that discard a callback error.
At `5829c788f` a network-isolated Linux arm64 container ran 14 selected
tests three times. The locked journal test checked marker preservation,
planning refusal and loss of an intent file. A subsequent same-byte
replacement during the last issuer challenge escaped detection on all
three attempts. After `f63a27602` the [regression](../../internal/serviceinstall/upgrade_report_review_linux_test.go)
and five related cases passed three times. These fixtures cannot establish
installed completion. The table gives the full criteria, including
the outstanding transport, installation and recovery work.

| Layer | Required observations |
|---|---|
| Wire | Golden pending and completed objects, missing capability, malformed or extra fields, duplicate names, uppercase digests, partial terminal pair, exact size boundaries and one byte over. |
| Attribution | Reject a different authenticated node, reinstall, substituted envelope, same ID with different bytes, execution grant, changed target, stale witness, issuer fork and missing independent reporter provenance. Include an unused issuance before the matching attempt. |
| History | Reject a valid digest from another attempt, missing stage, incorrect parent, receipt substitution, unsupported outcome, later head, altered helper, mismatched generation and a fixture lacking installed records. Exercise expiry immediately before and at intent, late delivery, cancellation and callback buffer reuse. |
| Linux | Test the locked reader with a stable matching terminal marker, pending-only marker, missing marker, symlink, hard link, mode or owner drift, replacement between walks and changed installed files. Confirm unchanged planning behavior and zero writes. |
| PostgreSQL | Race duplicate deliveries, conflicting receipts, expiry, generation change, placement and uncordon. Check one committed event, preserved earlier observations, rollback on audit failure, cross-node refusal and retry after ambiguous commit with the marker gone. |
| Installed | Interrupt before and after each acknowledgement and marker replacement. Verify the recovered chain, operator-visible outcome and separate qualification gate. Require an approved disposable Linux window. |

No installed or signed-report acceptance is claimed.

### File review of a completed attempt

The [private Linux comparison](../../internal/serviceinstall/upgrade_report_files_linux.go)
pins both agent executables, unit files, preflight configuration and
backups during review of the pending first report. The witness must
confirm the same final historical proof. All live forms must match the
replacement and all backup forms must match the predecessor. The caller
retains DATA and must exclude concurrent service and namespace changes.
This comparison cannot prove inode identity at receipt creation, process
health or post-upgrade generation. It leaves the report pending.

On 25 December, [hosted Linux CI](https://github.com/Shapehost/shapebox/actions/runs/51780778634/job/160079498875)
at `ddaaa99db` passed `TestUpgradeFirstReportFiles` and all 11 subtests.
The [owner lock checks](https://github.com/Shapehost/shapebox/actions/runs/51780778634/job/160079498927)
also passed `TestOwnerLocksApplyRebootRecoveryFence` and
`TestOwnerLockGuardRejectsUnfencedPrimitives`. An installed upgrade and
first-report acknowledgement still require separate evidence.

### Listener identity during generation review

The Linux [generation client](../../internal/localhelper/client_linux.go)
can require both UID 0 and the independently observed helper PID on the
connected Unix socket before sending a request. A failed observation
returns no generation. The caller still needs to check unit ownership,
process start time and executable identity around the request, compare
the generation with the approved plan and establish post-start health.
The client alone cannot acknowledge a first report.

### Comparing a running replacement

The [running comparison](../../internal/serviceinstall/upgrade_report_files_linux.go)
adds a live observation to the locked first-report review. It checks the
witnesses, journal, executables, replacement files and backups before
contacting the helper. The operator must keep exclusive control of service
changes and the installed host namespaces throughout the review.

The [Linux observer](../../internal/serviceinstall/upgrade_running_linux.go)
samples both systemd units, process start times, credentials, executable
identities, boot ID and cgroups on each side of the request. The operator
CLI runs the socket request under the node account with no supplementary
groups. The root reviewer compares the reported helper cgroup to the live
one and checks both executables against the same pinned replacement.

The [generation comparison](../../internal/serviceinstall/upgrade_report_generation.go)
checks the signed plan at intent time. It allows the replacement binary
and a new helper cgroup inode. It preserves the approved stack, workspace,
boot and resource policy. The reviewer rechecks the files and journal
before releasing the service locks. This read-only check cannot establish
the timing of stage 2, prove uninterrupted ownership or acknowledge delivery.

### Comparing a retry after completion

The [private comparison](../../internal/machines/upgrade_report_retry.go)
takes the transport-verified peer certificate, independently pinned
installation and execution key, and the four parsed report fields. It
checks the enrolled identity before and after reading the locked history.
The exact signed issuance can precede a later grant. Its stored receipt
must have the canonical completed stages and match all four fields.
The comparison needs no live marker. It changes no outcome and emits no
event. First acceptance, delivery and marker removal remain separate work.

The [Linux process test](../../internal/serviceinstall/upgrade_node_process_linux_test.go)
runs an observer and child under the node account. It checks the child's
start time and executable, including replacement with identical bytes.
This setup does not exercise systemd or cross-account process inspection.

### Private settlement and locked observations on 25 December

The [issuer comparison](../../internal/serviceinstall/upgrade_report.go)
retains the matching grant position and the independently refreshed issuer
head separately. The [Linux review](../../internal/serviceinstall/upgrade_report_files_linux.go)
checks the exact receipt, authorization and current generation before
calling an inspector under DATA, unit and configuration locks. Changes
to the report or supplied history during observation stop this handoff.
Offline file comparison alone cannot invoke the inspector.

The separate [storage operation](../../internal/machines/upgrade_report_settlement.go)
takes an independently reviewed completion and a transport-verified peer.
It requires an already accepted heartbeat for the same sequence and
resulting generation. It checks the peer, issuer head and exact grant,
locks the outcome and commits the receipt with one node audit event.
Earlier expiry and void observations survive. A failed audit write rolls
back the receipt. An identical retry can use the retained outcome.

### Comparing the live terminal heartbeat

The [private comparison](../../internal/machines/upgrade_report_live.go)
accepts a transport-verified peer leaf and original capabilities. It
commits ordinary liveness first. A failed comparison preserves that
heartbeat and withholds the settlement acknowledgement. The
[parser](../../internal/upgradegrant/terminal_capabilities.go) rejects
duplicate names and aliases for the report and generation. It supplies
the exact report bytes to the independent reviewer. Reading the stored
JSONB document cannot recover these bytes.

Before first settlement the reviewer must bind the node, certificate,
sequence, generation, installation, issuer and all four terminal fields.
The private reviewer must call the settlement operation once, while
holding its installation locks. The operation compares the digest of
the original report bytes and runs inside both the authenticated request
and observation lifetimes. Under the node lock, storage checks the
sequence, heartbeat time, generation and full JSONB inventory against
the accepted request. A newer heartbeat invalidates that comparison.

The Linux inspector keeps the service roots locked during its callback.
After the callback, it reads the helper generation again and rechecks the
service files, executables, marker and journal. Both process identities
must match the original observations before and after these reads.
A failed final check can follow a committed write. In that case the
control plane withholds the acknowledgement.
The installer retains the marker. A fresh authenticated heartbeat without
a reviewer can only confirm a matching retained outcome. This path
rechecks inventory and issuer history without emitting a second event.

### Reading a recorded settlement on a later heartbeat

Before serving, a trusted caller can register `EnableUpgradeSettlementReadback`
on the [final HTTPS handler](../../internal/httpapi/nodes.go) once per node.
The caller supplies the independently verified node ID, installation
receipt digest and execution public key. Authentication, enrollment and
machine storage must share one database pool. Neither an upgrade observer
nor an issuer registration enables readback. The control-plane executable
leaves it disabled.

On `POST /v1/nodes/heartbeat` the existing handler authenticates the
node certificate and commits the heartbeat once. The optional
[reader](../../internal/machines/upgrade_report_readback.go) then checks
the original request and accepted inventory against the retained outcome.
The comparison has one second from the start of heartbeat storage or the
earlier request deadline. An absent, pending, malformed or conflicting
report, unavailable history or timeout omits the optional field. A
successful ordinary heartbeat still returns HTTP 200 with its inventory.
Enrollment refusals retain their original status.

An exact match adds `service_upgrade_settlement` at the top level of the
response alongside `id` and `sequence`. Its four fields are
`authorization_sha256`, `plan_sha256`, `receipt_sha256` and `outcome`.
The inventory echo in `capabilities` cannot stand in for this field.
Readback records no new outcome or event. First acceptance still needs
an authenticated channel between the installed inspector and control
plane.

The optional [node client method](../../internal/nodeclient/upgrade_settlement.go)
`HeartbeatWithUpgradeSettlement` sends a single ordinary heartbeat over
the existing authenticated endpoint. It takes the completed report
from the pinned service marker. The returned boolean requires a separate
settlement field, the exact node and sequence, and an inventory echo
matching the submitted report and observed host generation. The client
rechecks the marker and enrolled identity after qualification. A missing,
ambiguous or mismatched comparison returns no acknowledgement and leaves
the ordinary heartbeat result unchanged. A deferred qualification still
reports its own error alongside any confirmed settlement.

The service loop does not call this method. No confirmation is cached,
the marker stays in place and the installer still requires independent
confirmation before retirement. No result grants Ready.

### Installed first report and retry

The [2 January rehearsal](../reports/upgrade-installed-reporting-2027-01-02.md)
used an isolated control plane and an installed supervisor. The
[test listener](../../internal/httpapi/upgrade_report_ins01vm_linux.go)
registered one observation over an inherited socket, separate from the
startup observer. The supervisor pinned the first qualified heartbeat,
certificate, installation, generation, issuer head and terminal report.
The [storage comparison](../../internal/machines/upgrade_report_inspection.go)
uses the original capabilities of a later accepted node heartbeat and
requires the supervisor's live inspection. This test path allows up to
eight seconds including heartbeat storage. Mismatched certificates cannot
claim the inspection. Retries wait for a later heartbeat after the first
inspection finishes and can only confirm a stored receipt.

The ordinary readback path retains its one-second budget. The standard
control-plane executable does not register either path on its own.

### Supervised retirement after a retry

A [second installation](../reports/upgrade-installed-marker-retirement-2027-01-02.md)
added `ins01retire` to the reporting fixture. The supervisor retained
the signed history and authorization across both heartbeats. On the
exact next authenticated retry after first acceptance, the control plane
confirmed the stored outcome and answered a fresh challenge on a separate
inherited socket. The supervisor waited up to 75 seconds. It had 15
seconds from readback to consume the acknowledgement once, check both
running services and retire the marker under the installation locks.

The retry still advertised the marker. The following heartbeat omitted
it. The receipt, audit event and authorization state were unchanged.
The signed service loop and the ordinary readback path are unchanged.

### Completion receipt checks

The private [version 1 completion body](../../internal/upgradegrant/receipt.go)
records class `ii`, readiness `not_claimed`, distinct source and target
manifest digests and distinct generation digests. Its thirteen UTC times
follow journal stage order and may coincide. Replay checks intent against
the historical evidence and carries the last known completion time across
older compact entries. It also checks manifest and preflight continuity.

The sorted file list covers preflight configuration, helper and node
units, the network unit for forwarding installations and the target agent.
Each entry pins the path, digest, device, inode, permission bits and root
ownership. [Linux review](../../internal/serviceinstall/upgrade_receipt_files_linux.go)
compares those entries with files already opened under lock and checks
the observed generation. Receipt paths never select files to open.

First settlement requires this body. It checks the source generation,
target manifest and agent against the signed grant, intent within the
grant lifetime and completion by the accepted heartbeat and recording
time. A later heartbeat cannot extend a retained report's deadline.
Historical compact receipts remain usable for replay and matching a
previously recorded outcome. These comparisons establish consistency.
Independent observations must still establish when the files changed
and whether the services ran successfully.

### Running node continuity

The [running node reader](../../internal/serviceinstall/upgrade_running_linux.go)
requests the restart count, invocation ID and monotonic main process
start time in the same systemd query as the PID and unit state. It requires
zero automatic restarts, a nonzero invocation ID and a positive start time
no later than the state transition. The invocation and start time must
stay unchanged across local health checks and the generation probe.
Both running services require a successful systemd result. Whether the
node is stopped or running, the helper's invocation ID and start time
must match before and after hashing its executable. A final helper query
must still agree on those fields, PID, unit state and cgroup.
Forwarding and inactive unit queries keep their existing fields.

Manual starts can reset the restart count. Matching samples cover the
review interval only. They cannot establish uninterrupted service since
the recorded start, a clean journal, the first accepted heartbeat or the
stage deadlines in [§3.5](node-service-upgrade.md#35-health-check).

### Journal evidence at node startup

The private [stage two comparison](../../internal/serviceinstall/upgrade_health_stage_linux.go)
needs a baseline captured while the node is stopped, immediately before
the planned start. The installer must keep the original DATA lock and
exclusive service ownership. The baseline binds the boot, exact plan,
monotonic time, last node unit cursor and a digest of its selected fields.
The [reader](../../internal/serviceinstall/upgrade_health_reader_linux.go)
asks for the same cursor inclusively. A nearby entry after rotation cannot
replace it. The comparison ignores JSON member order.

Within 180 seconds of that baseline, the comparison samples both services,
checks the helper generation, reviews the journal and samples both services
again. It requires the same node invocation and executable throughout.
The [journal check](../../internal/serviceinstall/upgrade_health_journal.go)
requires output from the observed node PID after its monotonic start. A
previous stop at the retained cursor is allowed. A later exit, failure,
revocation, restart, duplicate cursor, attribution change or reported loss
of messages stops review. The reader rejects command failures, diagnostics,
streams above 1 MiB, more than 4,096 entries or lines above 64 KiB.
It returns no raw journal text to the operator.

The check cannot detect every omitted record. It provides no evidence
of the first accepted heartbeat. The installed apply path still needs
the independent acknowledgement, continuous ownership and an explicit
decision on failure before writing `node_verified`. A later first report
cannot recreate the pre-start baseline or restart the 180-second clock.

### First heartbeat during node startup

While the node is stopped, the private [installer comparison](../../internal/serviceinstall/upgrade_start_sequence_linux.go)
reads the persisted sequence from `DATA/service-agent/identity.json`.
It retains the [existing agent lock](../../internal/serviceinstall/upgrade_agent_lock_linux.go)
exclusively across the journal baseline. It opens no client and writes
no state. The [identity check](../../internal/nodeclient/enrollment_review.go)
requires canonical state, the expected node, server and trust material,
a matching certificate expiry and an independent control-plane pin for
the SHA-256 digest of the DER certificate. The sequence must be
nonnegative with room for one more heartbeat.

The installer rechecks the locks, identity and pending marker after
reading the journal. Revocation, a prior acknowledgement or its temporary
file stops capture. The installer releases the agent lock before startup.
That advisory lock excludes cooperating clients only. The caller must
still prevent unrelated service starts and keep DATA locked. Heartbeat
persistence can replace the identity file and change the directory
timestamps. Review requires the original state directory device and
inode, the same DATA stamp and the original pending marker.

The private [agent path](../../internal/nodeclient/upgrade_ack_linux.go)
requires an explicit attempt. Ordinary heartbeats do not opt in. Only
the next sequence can count. The agent checks its invocation, pending
marker and helper generation, then sends the two pending digests as
`service_upgrade`. It requires an authenticated HTTP 200 echoing the node,
sequence, generation and pending pair in Validating or Ready state. The
invocation stays local. A lost reply leaves the sequence consumed.

Before qualification the agent writes `service-upgrade-ack.json.tmp`,
syncs it, renames without replacement to `service-upgrade-ack.json` and
syncs the directory. Both the pending marker and acknowledgement must be
single-link mode 0400 files in mode 0700 `DATA/service-agent`, all owned
by 61002:61002. The [version 1 record](../../internal/upgradegrant/heartbeat.go)
uses compact Go JSON in declared field order without a trailing newline.
An existing temporary file requires recovery.

The [installer](../../internal/serviceinstall/upgrade_health_ack_linux.go)
holds both files open across the journal and process review. It checks
the DATA lock, file identity, contents and original 180-second deadline
again before returning the generation. This agent-owned record alone
cannot establish independent control-plane acceptance. The installer still lacks an apply command that
starts the exchange, clears the marker and writes a terminal receipt.

The agent rechecks the original identity before rename and after directory
sync. A change during sync stops qualification and can leave a temporary
or final file. The installer syncs the pinned directory itself before its
last comparison because rename can expose the file before the agent's sync
returns. All clock reads during the comparison must be nondecreasing.
Planning and interruption review refuse an orphan acknowledgement or
temporary file, including a dangling link. No reader deletes evidence.
A visible record cannot prove the agent completed its final identity check.

### Publication confirmation

The private [publication protocol](../../internal/upgradegrant/publication_linux.go)
uses a dedicated Linux Unix-domain sequenced packet connection for one
attempt. The agent checks the root peer before posting. After both syncs
and the final identity check it sends the canonical acknowledgement and
its open file’s device, inode, change time and size. This happens before
qualification. A failed send leaves the file for recovery.

The installer requires a single canonical packet of at most 2,048 bytes
within the original startup deadline. It compares the acknowledgement
with independently corroborated control-plane acceptance, the file stamp
with the original open file and the connecting PID with both live node
samples. The peer must have UID and GID 61002. A missing or mismatched
packet stops verification even if the file is visible.

Linux `SO_PEERCRED` identifies the process at connection time. Neither end
may pass the connection to another process. The private startup adapter owns the listener
and closes both endpoints on return in their respective processes.

### Single-use startup grant

The [installer channel](../../internal/upgradegrant/start_channel_linux.go)
binds an abstract Linux Unix socket before starting the service. The pending
digests select a public name in the shared network namespace. An occupied
name stops the attempt. The first connection consumes the listener even
if the peer is wrong. A local process can therefore prevent progress.
A service restart cannot reuse the listener.

After durable `node_started` the installer compares the connecting PID
with two observations of the service around the helper generation check.
It checks both executables, the boot, invocation, dispatch interval and
stopped identity. It sends the process ID and exact expected heartbeat
once and keeps the connection open for release. Both later health samples must
still match the original processes. The installer separately requires
the control plane to corroborate that heartbeat.

The [agent](../../internal/nodeclient/upgrade_start_linux.go) checks the
root peer and its own PID, invocation, node, saved identity, lock, pending
pair and next sequence before the heartbeat. It uses the same connection
for publication confirmation. Failure requires recovery. Neither a marker
nor an environment variable grants authority. The [installed run command](../../cmd/node-agent/upgrade.go)
uses the systemd credential path and checks the installed helper, trust,
ticket and state paths. [Service opening](../../internal/nodeclient/upgrade_open_linux.go)
requires an existing enrolled identity and lock for a pending attempt.
It refuses to repair missing state or rebind trust. It also refuses
malformed records and existing acknowledgement or temporary files.
A completed four-field marker without those files selects ordinary startup.
Terminal report delivery remains separate.

### Releasing the agent after verification

The initial bucket protection check precedes the controlled heartbeat.
The agent emits a fixed startup journal line and consumes its one grant.
Version 3 of the socket protocol keeps qualification waiting after the agent
confirms publication. Only after durable `node_verified` and the final
identity checks does the installer send the [release](../../internal/upgradegrant/release_linux.go)
with a fresh 32-byte nonce, the exact publication and peer PID. It then
closes its write direction. After validating the packet and end of stream,
the agent checks the original files, lock and identity one last time.
It echoes the nonce, publication and PID in a confirmation on the same
connection and closes its write direction. The installer requires the
exact confirmation and end of stream before replacing the pending file.
A disconnect alone cannot release the node. If confirmation is lost,
the agent may have proceeded. Recovery must account for both possibilities.

Reconciliation workers start after the controlled call succeeds or returns
an accepted heartbeat with deferred qualification. The first loop iteration
uses that result and its original start time. Enrollment, rotation and a
duplicate post are skipped for that iteration. A failed exchange never falls
through to ordinary startup.

### Installed preflight under the installer lock

The private [installed attempt](../../internal/serviceinstall/upgrade_installed_preflight_linux.go)
holds DATA from proposal verification through the forward sequence. The
read-only rehearsal still releases its lock on return. Only a projected
proposal with independent document and journal pins can pass verified
history directly into the writer. Both witness checks and the fresh
host observation must finish within the review deadline. The forward
sequence uses the caller's separate deadline and rechecks the grant.

The live check samples both services around the helper generation, node
identity, runtime trust and host reads. The installer verifies immutable
records against the original installation, checks current unit and
preflight bytes and compares replacement files with the latest successful
completion receipt. A compact completion without file evidence cannot
establish those identities. Missing original artifact paths or a changed
generation also stop this path.

An early workspace drain precedes preparation of the private directories.
Only a new empty terminal staging directory may extend the settled scan.
The binding drain after thaw is still required. The installed command,
independent service exclusion and confirmation transport remain separate
requirements. This function has no public entry point.

### Recording intent

The [private publisher](../../internal/serviceinstall/upgrade_publish_intent_linux.go)
requires an independently authenticated proposal, settled history, pinned
source and original helper, service locks and exclusive freezer control.
It checks the source digest and destination before creating a new attempt.
It writes the canonical plan exclusively and syncs the plan, attempt,
journal and DATA directories. The journal must still extend the original
history after the first directory creation and each subsequent sync.

The caller supplies a protected root-owned 0700 directory at
`DATA/service-upgrade-backups`. Each plan gets a new directory named
by its digest, separate from the record-only journal. The
[backup writer](../../internal/serviceinstall/upgrade_publish_backups_linux.go)
compares the live service units and preflight with the expected originals,
preserves their bytes, mode and ownership, and syncs the files and directory.
The publisher syncs the backup parent and checks both copies again across
the intent append. It passes the verified journal and open backup directory
directly to staging. A partial write remains for recovery. No subsequent
attempt can adopt a leftover directory.

### Staging the target release

The private [staging path](../../internal/serviceinstall/upgrade_stage_target_linux.go)
takes an authenticated intent and a protected source descriptor. It verifies
the plan, live identity, backups and original executable while the node runs.
The [copy](../../internal/serviceinstall/upgrade_stage_release_linux.go)
checks the signed size and digest before creating the release directory,
copies from offset zero without consuming the caller's file position and
checks the copied bytes. It syncs the executable, its directory and the
releases directory in order, then reopens and hashes the executable.

An existing directory or an uncertain write requires recovery. The writer
never replaces or deletes a prior release. Only a verified target and
unchanged running services permit the durable `staged` record. Heartbeats
may update identity metadata in the same agent directory until shutdown.
A changed certificate, revocation or pending marker stops the handoff.

### Closing admission

The private [stop step](../../internal/serviceinstall/upgrade_admission_linux.go)
requires an authenticated staged journal, original service files and backups,
both release executables and the installed node certificate. The running
agent can update its identity file while retaining the same directory.
After two matching running observations, the installer requests one node
stop. It checks the monotonic transition time and requires the original
helper and forwarding state through the durable `admission_closed` append.
The command and checks share a 30-second deadline.

The installer takes the existing agent state lock once after stop and
retains that open file description while checking the saved identity,
writing the record, capturing the freeze inventory and taking the final
stopped sample. It verifies exclusive ownership before and after each
sync. Loss of the lock during the record sync prevents the directory
sync. A lost or downgraded lock cannot be reacquired to finish the
attempt. The directory and entire journal must match the captured
inventory. The installer carries the same lock through the freeze,
helper replacement or rollback, and any helper restart. On the forward
path it keeps the lock through pending marker publication and sequence
capture and releases it immediately before requesting node startup.

Only the successful no-replace pending marker rename may advance the
saved directory stamp. The installer checks the directory identity,
published bytes and staged file descriptor, then verifies the original
lock before, between and after the two directory syncs. Failure leaves
the visible prefix for recovery. This lock excludes cooperating agent
clients. Exclusive control of service operations still needs separate
evidence.

An uncertain stop or append requires recovery. Preserve any record
already written. The installer cannot repeat a stop from journal
contents alone. This lock excludes cooperating node clients during
the append. The caller must still exclude external service operations
throughout the upgrade.

### From thaw to helper shutdown

For installations with a resource policy and no generation envelope,
the [installer](../../internal/serviceinstall/upgrade_forward_workspace_linux.go)
reads the live node and [memory controls](../../internal/hostruntime/upgrade_controls_linux.go)
before closing admission. It checks the original helper executable and
process across the read. These separate observations constrain the
freezer inventory. They never enter the signed generation. After thaw
the installer requires a fresh helper generation matching the original
digest as well as a successful drain and host observation.

The [handoff](../../internal/serviceinstall/upgrade_freeze_handoff_linux.go)
records `helper_quiescent` while the freeze intent, workspace and agent
and staging directories remain pinned. It checks the grant deadline and
the thawed helper across both syncs. After the final workspace check the
installer passes the original service locks and freezer descriptors
directly to the stop step. Recovery cannot reconstruct this ownership.

The combined path rejects installations with an envelope before publication.
The installed command still needs to supply the authenticated proposal,
protected directories and continuous service exclusion for a host drill.

### Stopping the original helper

The private [stop step](../../internal/serviceinstall/upgrade_helper_stop_linux.go)
borrows the original freezer descriptors after the active writer records
`helper_quiescent`. It checks that the helper has thawed, the original
process still runs in its supervisor group, the node stays down and the
forwarding state is unchanged. The installer checks the protected originals
and reserves journal space before dispatch.

The single helper stop and first observation of empty or absent service
groups must fit inside the unit's 40-second stop limit. A surviving helper
group must have the original inode. The installer repeats the observations
across the durable `helper_stopped` and `swap_intent` records and checks
them through the swap and up to replacement dispatch. An interrupted stop
can leave a job pending. It gives no authority to retry.

### Swapping the service files

The private [swap writer](../../internal/serviceinstall/upgrade_swap_linux.go)
requires the active attempt through `swap_intent`. It checks both release
hashes, the original backups and the stopped services before changing any
file. Every live file must still match its original. The writer refuses a
partial swap, even when each file is individually recognizable.

The [file writer](../../internal/serviceinstall/upgrade_swap_files_linux.go)
uses the plan digest in each exclusive sibling name. It syncs and reads
back the replacement before renaming it over the original. It replaces
the helper unit, node unit, optional forwarding unit and preflight file
in that order. The writer checks the directory locks and expected file
identities around each change. It syncs the unit and configuration
directories before [verifying the units](../../internal/serviceinstall/upgrade_swap_reload_linux.go)
and reloading systemd once. Only a matching stopped observation with
the expected fragments and no overrides allows the `swapped` record.

Failure can leave a staged sibling, a partial live set or a manager
that already loaded the replacement. Keep the original backups and
journal for recovery. No forward retry is authorized by those files.

### Helper health before reopening

The active installer enters the [dispatch step](../../internal/serviceinstall/upgrade_helper_dispatch_linux.go)
with the authenticated journal through `swapped`. It observes the stopped
node and helper and the planned forwarding state twice. Between observations
it hashes both releases, checks the original and replacement file identities,
checks the protected backups and live files, and reserves journal capacity
through the receipt. A change in the boot, unit transition times or control
groups prevents dispatch.

The installer starts only the helper. After synchronous success it appends
`helper_started` and syncs the file and attempt directory. A timeout can
leave a queued job or a durable record. The caller must review the retained
state before recovery and must never retry the start on that evidence.
The health probe compares the node and forwarding observations with their
pre-dispatch values.

The [stage one review](../../internal/serviceinstall/upgrade_helper_health_linux.go)
takes the original helper identity and the monotonic time immediately
before dispatch of its replacement. The 60-second budget includes time
already spent starting the helper and recording that start. It covers the
probe, repeated process and cgroup observations and durable verification.

The node must remain stopped. The helper must have a later process start
than its predecessor and run the pinned replacement. The node and forwarding
unit must have no later transition than dispatch. The installer probes the
observed helper PID as the node account. It checks the complete generation
against the class (ii) plan, including the preflight policy and delegated
cgroup identity. Only then can it append `helper_verified` and sync the
attempt directory. The running generation must match again before the
startup grant.

For resource envelopes the owner requires a separate stopped stack
check plus resource continuity. The [original helper](../../internal/serviceinstall/upgrade_forward_observe_linux.go)
must still have the same PID, executable and delegated cgroup after thaw.
The installer compares its stopped stack between resource samples.
The replacement or restored helper must pass its own stopped stack and
continuity checks. Only the running node can supply the full
[resource measurement](../../internal/hostruntime/resource_envelope_linux.go).
Require the complete generation before releasing that node.

Installed envelope apply remains disabled. The probe currently cannot
distinguish an unavailable observation from a failed candidate. An
uncertain result cannot authorize stopping the candidate or appending
a verified record. Keep the original journal and require recovery.

### Controlled node start

The private Linux [start window](../../internal/serviceinstall/upgrade_start_window_linux.go)
borrows the original DATA, unit and configuration locks after durable
`helper_quiescent` and performs shutdown, the swap and stage one. A separate authority must keep unrelated service
operations excluded throughout. Before reopening, the installer checks
the stopped agent's existing lock, saved identity, certificate and trust.
It keeps the identity file open across publication.

The [reopening writer](../../internal/serviceinstall/upgrade_reopen_linux.go)
checks the signed plan and journal prefix, reserves the remaining journal
space and exclusively creates `admission_reopen_intent.json`. It syncs the
record and attempt directory before [publishing the pending pair](../../internal/serviceinstall/upgrade_pending_publish_linux.go).
The installer syncs the new file and protected staging directory, moves
the file without replacing an existing entry and syncs the agent and
staging directories. It checks the helper, files, service ownership and
journal across these changes. Any reopening record, even a torn one,
rules out automatic rollback. Only the successful writer hands its new
journal snapshot and original marker descriptor to the startup checks.

The installer compares both stopped samples around sequence capture with
the final stage-one observation. The helper process and executable, boot,
unit transitions, forwarding state, node memory properties and host memory
total must agree. Other host memory counters may change. It rechecks the agent lock and identity before
issuing a single start. The original pending file stays open.

The same 180-second budget covers the second stopped sample, start,
durable [`node_started` write](../../internal/serviceinstall/upgrade_start_record_linux.go), acknowledgement wait and running review.
The invocation must start between dispatch of the synchronous start
command and its return, measured on the same monotonic clock.
Both running samples must preserve the helper process, executable, boot
and forwarding observation. After both samples and independent heartbeat corroboration the installer
appends `node_verified` under the same deadline. It links the exact
`node_started` bytes and syncs the new file and attempt directory.
Both journal records and the original acknowledgement stay open through
the final checks of ownership, file identity, contents and deadline. An uncertain result requires recovery. The window
never retries the start or rolls back automatically.

Before dispatch the installer compares the authenticated journal snapshot,
settled receipt chain, signed plan and every stage through
`admission_reopen_intent`. It keeps the attempt directory and pending
marker open. After start it exclusively creates the root-owned 0600
record, syncs the file and directory and checks the updated journal
against the expected bytes and file identities. A failed sync leaves
the record in place for recovery. The agent checks its saved identity
against the incremented state before posting and through both acknowledgement
syncs. Even a byte-identical replacement after preflight fails the check.

No installer apply command invokes this adapter yet. Its caller must authenticate
the journal prefix, provide continuous service ownership and corroborate
the accepted heartbeat independently. A visible acknowledgement alone
cannot prove the agent finished publication. Returning a generation
does not publish a completion receipt or establish readiness.

### Matching the first heartbeat at the control plane

The private [acceptance path](../../internal/enrollment/upgrade_acceptance.go)
takes an independently supplied attempt and the original authenticated
request. The control plane and agent use the same pending capability
comparison. Duplicate members and ambiguous spellings of the generation
or upgrade fields fail before JSONB storage. Other capability keys remain
available. The expected sequence comes from the stopped agent. It can
exceed the last database sequence by more than one after failed attempts.

Under the node lock the presenting certificate must be active and match
the expected DER digest and expiry. The transaction checks the node,
sequence, generation, timestamp and stored capabilities against the
inventory response. Only a successful commit can return that observation.
Ordinary heartbeats still allow an overlapping certificate. The existing
generation invalidation and audit rules apply to both paths.

The agent checks that its open descriptor holds the exclusive state lock
and that no revocation record exists through acknowledgement publication.
A pending marker alone cannot select this flow. The installed caller and
authenticated delivery of the independent attempt and confirmation remain
open. The local invocation ID stays with the installer.

### Registering the first heartbeat before the startup grant

The [installer](../../internal/serviceinstall/upgrade_start_window_linux.go)
registers the node, active certificate fingerprint and expiry, next local
sequence, observed generation and pending pair before granting the agent
permission to post. Registration may block. The installer rechecks the
saved identity, directory, ownership and original deadline before sending
the grant. The local invocation remains part of the publication check.

The [control plane](../../internal/enrollment/upgrade_confirmation.go)
stores one [temporary observation](../../migrations/0110_upgrade_heartbeat.sql)
under the node lock. Its digest binds the phase, deadline, prior database
sequence and installer pins. A second registration cannot replace an
unexpired one. The first accepted heartbeat can reach another replica.
It compares the authenticated active peer and original capability bytes
against the registration in the inventory transaction. A mismatch clears
the observation while preserving ordinary heartbeat behavior. A rollback
leaves the prior registration intact. Any later accepted heartbeat clears
an unconsumed confirmation.

The reader locks the node before checking time, certificate, revocation,
sequence and current capabilities. Only a committed removal returns the
acceptance time. The registration expires after at most 180 seconds and
cannot extend the installer's remaining time. An expired value takes no
additional history and can be replaced. The [operator transport](#operator-http-transport) requires a separately
verified installation snapshot. No agent route
can create a registration. This observation neither establishes readiness
nor acknowledges a terminal receipt.

### Checking the grant used at intent

The [registration reviewer](../../internal/machines/upgrade_registration.go)
requires a separate authenticated observation of the installation, issuer
head, journal intent, plan and target generation. A fresh review has at
most 30 seconds to register. The waiter retains the original startup
budget. The control plane checks the schema and locks the node before
checking the pinned issuer head, signed history, exact envelope digest
and unreported outcome in the registration transaction.

The grant binds the source generation, target manifest and helper. Its
validity window applies at the original intent. A void at or before that
intent refuses registration. A later void can accompany a legitimate
change of generation. Confirmation cannot authorize another apply or
mark the upgrade complete.

The [offline apply design](node-service-upgrade.md#42-two-step-where-destructive)
uses a [separate operator coordinator](#operator-coordination-on-26-december)
with existing administrator authentication. A node certificate authenticates the
heartbeat sender only. The grant cannot independently attest to a plan
created after issuance. Registration remains disabled without independent evidence.

### Repeating the completed report

The installed Linux service selects a [completed marker](../../internal/upgradegrant/terminal.go)
at open or follows its pending pair after the installer releases the
first heartbeat. A deferred qualification preserves that release. A
failed startup does not enable reporting. Clients opened outside the
installed service ignore the marker.

On each ordinary heartbeat the [agent](../../internal/nodeclient/upgrade_terminal_linux.go)
checks the state directory, exclusive lock, ownership and marker identity.
The transition from pending requires a replacement file with the same
plan and authorization. A retained startup acknowledgement must match
the released invocation. The first completed file fixes the receipt
and file identity for retries. A missing, malformed or replaced file
or an oversized request omits the optional comparison and leaves the
ordinary heartbeat available.

The agent preserves the file across inventory replies. Reporting the
four fields only requests comparison. The control plane
must explicitly acknowledge committed settlement before marker removal.

### Writing the local completion receipt

Before dispatch the [installer](../../internal/serviceinstall/upgrade_start_window_linux.go)
checks the protected backups and live replacements and reserves journal
space for the remaining stages and the maximum 16 KiB receipt. The apply
owner supplies the authenticated history and three observed UTC stage
times through admission closure. The installer records the next nine times
after helper quiescence, helper stop, swap intent, the swap, helper startup, helper verification, pending publication, node startup and node
verification are durable. It samples
the completion time after installer release. File timestamps cannot
replace missing stage observations.

The [builder](../../internal/serviceinstall/upgrade_completion_linux.go)
constructs the linked completion record and receipt together. It checks
the proposed bytes against the replay verifier, prior installation,
manifest and preflight history, observed generation, protected file
inventory and executable identity. The receipt explicitly leaves
readiness unclaimed.

The [writer](../../internal/serviceinstall/upgrade_completion_write_linux.go)
retains the original attempt, pending marker and startup acknowledgement.
It creates `completed.json` exclusively and syncs the file and directory
before creating and syncing `receipt.json` the same way. It compares
the services, generation, files, acknowledgement and journal before,
between and after these writes. A failure leaves every created record
for recovery. There is no automatic retry or rollback.

### Publishing the completed marker

The apply owner must create and sync the empty root-owned 0700 directory
`DATA/service-upgrade-stage` and sync DATA before pinning its metadata.
The [staging check](../../internal/serviceinstall/upgrade_terminal_stage_linux.go)
requires the same mount and the original locked DATA directory. The
installer must retain exclusive control of staging throughout the operation.

Only the writer that synced the receipt can [publish the marker](../../internal/serviceinstall/upgrade_terminal_publish_linux.go).
It binds the receipt to the confirmed startup publication, writes the
agent-owned 0400 terminal file exclusively and syncs it and staging.
It exchanges the file with the pending marker using `RENAME_EXCHANGE`.
After verifying both objects and syncing both directories, it moves the
startup acknowledgement into staging with `RENAME_NOREPLACE` and syncs
both directories again. Only the matching displaced objects are removed
from staging. The installer syncs staging and rechecks the published file.

An uncertain operation requires recovery. Ordinary journal review rejects
nonempty staging. Neither the receipt alone nor a restart authorizes a
retry. The terminal marker stays in place pending explicit control-plane
acknowledgement of committed settlement.

### Retiring an acknowledged terminal marker

The [private installer operation](../../internal/serviceinstall/upgrade_terminal_retire_linux.go)
borrows the original DATA lock and protected staging directory. Its
caller supplies independently established installation digests, historical
evidence and the expected terminal report. Before requesting confirmation
it checks both original installation records and replays every settled
attempt to the expected receipt. The final attempt must include the
extended completion evidence.

After a full rollback, the caller must supply the signed inventory entry
and its independently retained current digest. The installer binds the
original plan to the locked DATA path, device and inode. It checks every
ordered proof and publisher archive, including the approved legacy
source, the retained failed candidate and the restored generation.
A later completion must use a distinct target. The installer repeats
the signed replay after confirmation and before moving the marker.
The compact reader continues to refuse full rollback receipts.

Only an authenticated [settlement acknowledgement](../../internal/upgradegrant/settlement.go)
for the enrolled node and all four terminal fields permits cleanup. The
shared type compares fields. It cannot authenticate the sender. The
installer retains the original marker descriptor and checks the journal,
locks, staging and marker again after confirmation. A revoked agent or
a leftover startup acknowledgement blocks cleanup.

The installer moves the marker into staging without replacing any entry.
It verifies the displaced file, syncs both directories and verifies again
before unlinking only the staged object. It syncs staging and checks the
journal and marker absence once more. A failure requires recovery. After a
rename the marker may already be in staging, and after the final unlink
only the journal may remain. No automatic replay follows either failure.
The operation has no installed caller pending approved delivery of the
authenticated result. No agent heartbeat directly deletes the marker.

## Rollback intent during a stopped swap

The [swap writer](../../internal/serviceinstall/upgrade_swap_linux.go)
can attempt one rollback intent after failed replacement or unit verification,
before dispatching a manager reload.
It still holds the authenticated `swap_intent` snapshot. It compares both
release digests, the stopped services and groups, and the original backup
identities and contents. Each live file must match its original or target
form. A remaining temporary sibling for this plan blocks the append.

The [journal writer](../../internal/serviceinstall/upgrade_reopen_linux.go)
checks the same state-write declaration and rollback floors as the
interruption reader. It links the intent to the exact forward prefix and
syncs the file and attempt directory. It never publishes a pending marker.
The writer also understands the three later prefixes through
`helper_verified`. Those require separate service evidence before use.

The [stopped restoration](../../internal/serviceinstall/upgrade_restore_linux.go)
uses the exact mixed inventory held across the durable intent. It stages
a fresh copy of each original, including files still in their old form.
It checks each copy before rename and syncs both directories. Every
step requires the original locks, stopped services and unchanged rollback
journal. It verifies the original units before one manager reload and
checks the stopped services again afterward.

The active path stops with recovery required. It never retries an
uncertain journal append, races a dispatched manager reload or assumes
a dispatched helper failed to start.

## Restored helper health

After a verified source reload the [active writer](../../internal/serviceinstall/upgrade_start_window_linux.go)
holds the restored file inventory and the journal containing rollback
intent. It rechecks release bytes and both stopped service groups before
one [source helper start](../../internal/serviceinstall/upgrade_restore_helper_linux.go).
The start and socket probe share a 60-second monotonic budget.
After two identical stopped observations the modern writer brackets
a single supervisor clock reading with its own monotonic readings.
The same supervisor checks the stopped identity and rollback journal
around that reading and again before releasing the result after health
verification. Both consumers must have captured the original helper
strictly before dispatch. A refused release leaves the journal pending.
The node must stay stopped and the forwarding service must retain its prior state.

The new helper process must run the pinned original executable. Its
generation must match the source generation in every field except for
a fresh delegated cgroup inode. The installer checks the same process,
memory total and cgroup around the probe. It appends no forward record.
A missing reply permits no retry. Even success leaves the node drained.
Later failure paths, node restart, source heartbeat verification and a
terminal rollback outcome remain outstanding.

## Legacy source node health

The [legacy comparison](../../internal/serviceinstall/upgrade_restore_node_linux.go)
checks the source executable for both processes, the verified helper
invocation and forwarding state, and the same generation observed during
helper recovery. It uses the original journal cursor and the 180-second
monotonic startup window. The [route 2 gate](../../scripts/lab/m5_lab02/node-unit-restart.sh)
requires two deferred heartbeats at least 20 seconds apart from one PID.
The comparison requires the complete deferred message emitted by the
source, validates the node invocation and scans through the end for
failures. A generic heartbeat line cannot substitute for either message.

The [source check](../../internal/serviceinstall/upgrade_restore_source.go)
requires an independently identified acknowledgement-free manifest
and agent digest. It compares both to the authenticated installation
history and rechecks the proposal, source policy and rollback floors
before examining the live processes. It conservatively applies the
candidate startup floor even if the exact startup point is uncertain.
No installed release has been designated and no start is authorized.
The catalog
allows an initial format 4 source without a compatibility record under
the [source policy checks](node-service-upgrade.md#independent-historical-release-verification).
That absence cannot establish which protocol the binary implements.
The pre-rename REV_S3 installation requires reinstall. Missing startup
acknowledgement never selects the legacy comparison. A modern rollback
also needs heartbeat evidence without a pending upgrade marker.

## Candidate generation failure before admission reopens

After a confirmed start and durable `helper_started`, the active writer
can [stop the candidate](../../internal/serviceinstall/upgrade_candidate_stop_linux.go)
once if its generation probe fails while the same process, invocation,
delegated cgroup and service peers remain observable. An expired probe,
a conflicting cgroup in a valid reply or an uncertain journal append
leaves recovery to the operator. A restored helper cannot take this path.

The writer checks the target files, original backups, release identities,
rollback floors and state-write declaration before it syncs rollback
intent. It checks the same journal before and after the stop. A lost
reply prevents [file restoration](../../internal/serviceinstall/upgrade_candidate_restore_linux.go).
After a confirmed stop, the empty helper group may disappear or retain
the candidate inode. Restoration and reload use this new stopped sample.
The source helper must start in a group distinct from both previous
groups. The node stays stopped and the result remains recovery required.

## Node startup failure after reopening

Once the installer dispatches node startup, a failed start or health
review leaves admission uncertain. The [failure writer](../../internal/serviceinstall/upgrade_unverified_linux.go)
can sync one `receipt.json` with outcome `node_unverified` while it still
holds the exact journal, marker and service locks. It checks both release
trees and the installed files around publication. It leaves the pending
marker and any acknowledgement in place. It performs no service action.

The [receipt](../../internal/upgradegrant/receipt.go) ends at
`admission_reopen_intent` or the durable `node_started` record. Its
`evidence` field carries the actual stage times, replacement identities,
source and target manifests, source generation and the helper generation
verified before dispatch. Ready remains `not_claimed`. The receipt cannot
settle history or publish a completed marker. An uncertain stage append,
a lost lock, a changed marker or an expired apply context stops publication.
A failed sync leaves any created bytes for operator review. The installer
returns recovery required even when both receipt syncs succeed.

## Source helper restart failure

When the original files have been restored and reloaded, the active
writer can record [rollback failure](../../internal/serviceinstall/upgrade_rollback_failure_linux.go)
if the dispatched source helper fails to start or pass health review.
The journal must end in `rollback_intent` immediately after `swap_intent`
or `helper_started`. The writer records the intent time when the append
returns. It checks the original files against backups and independently
rechecks the two release trees before and after writing the receipt.

The `rollback_failed` receipt identifies the restored service files and
the retained target executable. It carries the original generation and
leaves the target generation empty because no replacement passed stage 1.
It cannot settle history, publish a pending marker or establish readiness.
An acknowledgement, revocation, pending marker, ownership loss or journal
change prevents a confirmed write. The writer preserves any bytes already
created and takes no further service action. Earlier failures without
a verified restoration still require operator review.

## Restored unit verification and reload failures

After restoring every original file, the [rollback writer](../../internal/serviceinstall/upgrade_restore_linux.go)
also handles a command error from unit verification or the single manager
reload. A lost reply leaves the manager configuration uncertain. The
writer never repeats the command or starts either service. It can record
`rollback_failed` only while the same stopped units, original files,
backups, releases and rollback intent remain pinned. It checks these
observations around the receipt write. A changed service transition,
pending marker or loss of authority prevents a confirmed receipt.
The receipt describes files on disk and makes no claim about which
configuration the manager loaded.

## Reviewing a retained failure receipt

The private [failure reader](../../internal/serviceinstall/upgrade_failure_review_linux.go)
requires a receipt digest and source manifest digest supplied independently
of DATA. The caller holds the installer lock and protects the release,
backup, unit and configuration directories throughout the review. The
reader checks the prior inventory and issuance history, the linked stages
through the last record and the actual files against the receipt. It
hashes both release executables and compares the recorded target identity.
It checks the journal, marker, directory and file identities again after
the witness calls.

A `node_unverified` result requires the matching pending marker and all
replacement forms. A `rollback_failed` result requires original forms,
the rollback intent and absence of reopening and startup acknowledgement.
The result identifies the retained outcome only. The reported stage times
and helper generation remain historical claims bound by the external
digest. This review cannot establish service health, authorize a retry
or advance the settled history. The ordinary interruption and settled
replay readers continue to refuse both failure receipts.

## Restored node dispatch under the rollback lock

The private [restart window](../../internal/serviceinstall/upgrade_restore_restart_linux.go)
belongs to the active rollback writer. It consumes its one start attempt
even on an early refusal. It compares the authenticated plan and forward
chain through the durable rollback intent, checks the original DATA
identity and lock, and pins the agent directory. Revocation, pending
upgrade state or startup acknowledgements prevent a start. The caller
must retain service ownership and recheck files, releases, identity and
external authority through the last observation.

Before dispatch the writer captures the journal cursor, compares the
stopped node and verified helper with stage 1 and samples the monotonic
clock again. After the independent observer is ready, the writer takes
fresh monotonic readings immediately before the synchronous start and
on successful return. Each process sample must place the node start
inside that inclusive interval. The wait callback can only delay
observation. It cannot extend the interval. The earliest baseline limits
both dispatch and final review. Health still requires both journal
heartbeats and the same restored generation, within the original
180-second window. A clock regression invalidates the result.

The Linux fixtures supply simulated service operations and a test-only
source identity. The installed writer still stops after restoring the
helper. This window neither selects an installed release nor writes a
successful rollback receipt.

## Successful rollback receipt

The [private writer](../../internal/serviceinstall/upgrade_rollback_receipt_linux.go)
keeps the canonical receipt bytes at the end of the restored node health
review. Only the same writer may publish them. It checks the original
lock, agent directory, authenticated journal, restored generation and
both running processes through publication. The caller must retain and
recheck release identity, file inventory and authority. A failed sync or
a late refusal may leave a receipt. The writer cannot retry or replace it
with a failure receipt.

The [receipt](../../internal/upgradegrant/rollback.go) covers the exact
forward stages through swap intent or candidate helper startup, then
rollback intent. The target manifest and staged agent describe the
retained candidate. The file records describe the restored originals.
The second generation digest describes the restored source, whose only
permitted generation change is the helper cgroup inode. The receipt
records that inode and the UTC health verification time separately from
the journal stage times. It makes no Ready claim.

Only the authenticated snapshot path can accept this format in history.
Modern sources require independent control-plane confirmation bound to
the restored generation and service restart with the pending marker absent.
The installed path still needs independent source evidence and a recovery drill.

## Read-only review of successful rollback

The [rollback reader](../../internal/serviceinstall/upgrade_rollback_review_linux.go)
takes independent digests for the approved source manifest and executable,
the receipt and the restored generation. Modern sources also require
[retained restart evidence](#live-review-before-proposing-rollback-inventory). The operator must protect the
installation and exclude service changes while holding the DATA lock.
The reader checks the journal links, the original signed archive, both
witnesses, the retained candidate, the restored files and their backups.
It rejects pending startup state, revocation or a receipt dated in the
future.

The source generation with only the recorded cgroup inode changed must
match both the external digest and a fresh generation probe. The reader
checks the node and helper on both sides of that probe. Both processes
must use the verified source executable, and the node must have started
after the helper. It checks the files, journal and lock again before
returning the restored generation.

This observation cannot reconstruct the original accepted heartbeats,
authorize another start or advance the signed inventory. A later manual
restart can change process identity. Independent custody of the original
receipt and health evidence remains necessary.

## Signed rollback history

The [history reader](../../internal/serviceinstall/upgrade_rollback_history.go)
and challenge responder each need independent approval of the manifest
and executable in effect at the attempt. The legacy exception is limited
to the original approved source. Each verifies the signed snapshot against
the full receipt bytes, then checks the authorization, stage links,
publisher archives, original service files and staged target. A matching
receipt alone cannot establish approval.

The next observation must match the restored generation and occur at or
after health verification. The original plan remains installed. The staged
agent remains reserved and cannot serve as the live helper. Installed
preflight checks the restored file identities and uses the prior executable
identity when available. A compact rollback after a full one cannot prove
continuity. [Terminal retirement](#retiring-an-acknowledged-terminal-marker)
requires a subsequent full completion. Installed issuance and settlement
still require independent custody and authenticated delivery.

## Rollback inventory proposal

The [proposal builder](../../internal/serviceinstall/upgrade_rollback_proposal_linux.go)
requires a separately retained digest of the signed predecessor and its
ordered proofs. Every inventory challenge must match that digest. The
issuer must confirm the consumed grant. During the locked live review,
the builder appends one historical proof, replaces the head with the
full receipt digest and replays the entire journal. The final process
sample follows this replay. A change to the journal, service files,
revocation state or DATA lock during review invalidates the result.

The result is unsigned. An independent custodian still needs to verify
the original health evidence and exact proposal, sign the successor
and condition promotion on the same retained predecessor. A proposed
snapshot cannot make a node eligible for another upgrade.

## Rollback inventory witness

The private [witness](../../internal/serviceinstall/upgrade_rollback_witness.go)
uses its own protected copies of the previous and proposed journals.
It accepts one new historical proof after the exact retained prefix.
Only the receipt head may change in the snapshot. The witness checks
the complete rollback receipt, restored generation and approved legacy
release against its own observations. It verifies the pre-start anchor,
dispatch time, boot, process and invocation window and two accepted
deferred heartbeats at least twenty seconds apart. A later failure in
that window invalidates the pair.

Before and after signing, the witness replays both histories and challenges
the issuer against the retained issuance prefix and all consumed grants.
It verifies the signature and requires unchanged evidence before returning
the signed snapshot and ordered proofs. Signing leaves the current head
unchanged. The custodian must protect the returned digest and condition
promotion on the same predecessor.

## Capturing rollback evidence

The [restart writer](../../internal/serviceinstall/upgrade_restore_restart_linux.go)
keeps the original pre-start anchor, dispatch time, verified journal
bytes and final observation window in memory. It pairs them with the
historical proof, restored generation and exact proposed receipt only
after successful health verification. The reader copies bounded journal
data before sampling the clock so a reused buffer cannot change the
observation. Raw heartbeat logs stay out of the installation journal.

The [receipt writer](../../internal/serviceinstall/upgrade_rollback_receipt_linux.go)
requires a separate observer to supply the retained record without
receiving expected values. It compares all fields between process samples
before and after publication. A late mismatch can leave a receipt on
disk and requires recovery. The writer cannot retry or replace it.

## Separate restart observation

The [observer](../../internal/serviceinstall/upgrade_restore_observer_linux.go)
takes its own pre-start journal anchor before the writer samples the
same cursor. It checks the original attempt, approved legacy source,
stopped helper, file identities and stage times before dispatch. It
then samples the running services and generation around a second read
of the journal. Both clocks must advance monotonically within the
original three-minute budget.

The observer starts its window no later than the writer and ends it no
earlier. Its dispatch sample must fall between the writer's dispatch
sample and node startup. After checking those bounds, it uses the
writer's event times and the common UTC verification time to reproduce
the exact report from independently supplied inputs. The process samples,
journal bytes and reconstructed receipt must match. Additional journal
rows or a change in JSON member order can therefore cause refusal.

The retention callback runs before the last authority and deadline
checks. A retained observation alone cannot authorize publication or
retry. The fixtures use separate readers in one process. Independent
provisioning, durable external custody, protected signing keys and an
installed recovery drill remain open.

## Retaining restart observations across process exit

The [observation store](../../internal/serviceinstall/upgrade_rollback_storage.go)
uses a private directory outside DATA and the signed inventory archive.
It creates one 0600 file per plan in a 0700 directory. The bounded record
preserves the historical proof, receipt and captured journal bytes.
Treat the file as sensitive. The byte encoding provides no encryption.
Keep it out of operator reports and installation journals.

The writer syncs the file and directory, then checks the original file
identity and reads back the bytes before returning a digest. A failed
write can reserve the name. Never overwrite it. A reader needs the
expected node, plan and separately retained digest. It checks canonical
encoding, the receipt chain link, source and restored generations, anchor
and heartbeat window. The signed inventory review still verifies the
complete history and release authority.

For modern rollback the [witness archive](../../internal/serviceinstall/upgrade_witness_archive.go)
publishes the health digest to an independent custodian after local
sync and readback. Reserve a separate namespace for these digests.
Keep the operator confirmation, witness file and signed inventory
in separate stores. Read the digest twice
around each reopen and check file and directory identity again after
the second read. If publication loses its reply, keep the file and
require recovery. A missing pin cannot be inferred from local bytes.
Historical reads may outlive certificate expiry. Live observation
still has to finish within the original attempt deadline.

The [process test](../../internal/serviceinstall/upgrade_rollback_cold_test.go)
sends synthetic evidence to a writer through a pipe. The writer returns
only a digest and exits. The parent compares that digest with the original
bytes and opens a fresh directory handle for each read. Both processes
share an account. Independent provisioning and protection of the digest
remain operator responsibilities.

## Conditional rollback inventory promotion

The [witness](../../internal/serviceinstall/upgrade_rollback_witness.go)
can promote a previously signed successor. Both signed versions must
remain available by digest throughout the review. The custodian reads
the predecessor independently, verifies the staged signature and replays
the journals, health evidence and issuer history. It advances the digest
only from that predecessor. It then reads back the new digest and repeats
the review without invoking the signing key. An error after the write can
mean the new digest is already current. Preserve both records and review
the committed state before taking further action.

The [private digest directory](../../internal/serviceinstall/upgrade_inventory_pins.go)
holds only the previous and next digests in numbered files. A separate
open directory handle serializes each operation. Each append requires
the entire prefix to match, exclusively creates one file and syncs the
file and directory. A cold read checks every link from the independent
anchor, syncs the last file and directory and checks all identities again.
Malformed or partial records require recovery. An empty directory cannot
distinguish a new installation from deletion of every record. The custodian
must protect the directory and retain an independent current digest to
detect removal of a complete suffix.

The tests use disposable storage. The custodian still needs independent
protection against rollback.

## Recovering a lost promotion reply

The [recovery reader](../../internal/serviceinstall/upgrade_rollback_recovery.go)
requires the original predecessor digest and independent confirmation
of the current digest. The intended successor alone cannot establish
that the write committed. If independent confirmation is unavailable,
keep both versions and leave recovery pending.

Under the digest directory lock, the reader checks that the final row
connects those exact digests with no intervening update. It reopens
both signed archive entries, replays both journal views, checks the
independent health record and challenges the issuer twice. The file
identities and complete digest prefix must remain stable through the
last challenge. Success returns the confirmed digest. Failure returns
no digest. Neither outcome signs a snapshot or appends a row.

The [digest writer fixture](../../internal/serviceinstall/upgrade_pin_exit_test.go)
exits after writing the successor row, after syncing that file or after
syncing the directory. It sends no confirmation. The reader reopens
the stores and checks that the exact original row survives recovery.
It must sync the row and directory before the first health or issuer
check. The test supplies the expected current digest separately. This
covers process exit while the kernel remains running. Power loss and
independent custody need separate evidence.

The [Linux replay fixture](../../internal/serviceinstall/upgrade_rollback_reopen_linux_test.go)
releases the original DATA lock after a lost append reply. A new process
locks DATA and reopens the signed archive, digest directory and restart
observation. The parent checks both locks at each challenge and retains
the issuer and snapshot signing keys. The reader must refuse a stale
observation or successor before asking the issuer. Replacing the predecessor
with identical bytes during the second challenge must also withhold the
digest. Both processes run under the same test account with simulated
service inputs. Installed recovery and separate custody still need proof.

## Signed inventory archive

The [archive](../../internal/serviceinstall/upgrade_inventory_archive.go)
keeps each signed snapshot and its ordered proof bytes in an exclusive
private file named by their combined digest. It rejects challenge replies.
A version tag precedes the envelope and proofs. Each length is an unsigned
four-byte big-endian integer. The reader limits each proof to 128 KiB,
the total to 16 MiB and the count to 1024. It checks the signature and
digest, syncs the file and directory and rechecks both identities. An
uncertain write leaves its name reserved. Reopen using the independently
known digest and retain partial files for review.

The signature authenticates the snapshot. The separate current digest
binds the ordered proofs. The responder must still replay the actual
journal. Keep the archive independent from the current digest directory
and installation. A successful reopen in a fixture cannot establish
independent custody or authorize an installed upgrade.

## Serving a reopened inventory

The [Linux responder](../../internal/serviceinstall/upgrade_inventory_current_linux.go)
needs the current digest from an independent custodian even after a
restart. It refuses to derive that value from the archive or local
digest history. An older installation journal, archive and digest prefix
can agree with each other after the newest records disappear.

The responder checks the existing installation lock and takes the digest
directory lock for the entire challenge. It requires distinct directories
for DATA, the archive and the digest history. It reads the archive and
checks the digest history on each side of signing. Changed record
identities, an unexpected head or a concurrent change during sync
invalidate the response. First delivery also requires the exact retained
terminal marker and binds the signature to the report capability.

The operator must protect the directory names and supply the independent
digest. The local reader cannot detect rollback of all copies together.

For the first report, the issuer review holds that same digest lock
across both issuer challenges and both journal challenges. It checks
the stored prefix and signed archive before and after each issuer call.
This catches an in-place rewrite during the final issuer refresh, even
when the directory entries and the bytes still match. The final DATA
and marker comparisons follow the last storage callback. Failure
returns no issuer evidence. The review leaves the marker in place and
cannot acknowledge settlement.

### Running service cgroups on 26 December

The [running service observation](../../internal/serviceinstall/upgrade_running_linux.go)
checks each main process in both directions. Its proc entry must name
the expected group and the group must contain only that PID. The node
and helper supervisor must have no child groups. The helper unit must
have no direct members and exactly the supervisor, smoke and persistent
branches. Workload drain checks remain separate.

These checks apply even without a memory envelope. The system slice,
helper unit and both process groups must be populated, thawed domains
with no pending freeze. Each directory is opened relative to its parent
and reopened by name before returning. Both observations around the
process checks must agree on the device and on the helper unit, node
and supervisor inodes. The helper unit inode remains the generation
binding. A pair of observations cannot exclude a change between samples
or establish continuous service ownership.

### Operator coordination on 26 December

The operator runs a separate coordinator using existing administrator
authentication and step-up. It registers the reviewed attempt and obtains
confirmation directly from the control plane. Apply stays offline. Never
copy administrator credentials to the node or accept an installer report
as independent confirmation. Recheck administrator authority before taking
the node lock and bind registration to the current issuer history.

For a modern rollback keep the pending marker absent throughout. Arm a
distinct one-use confirmation before dispatch. Bind it to the authenticated
rollback intent, source release, node, active certificate and expected next
sequence. Match the first accepted ordinary heartbeat against independent
observations of the new service invocation after dispatch and the full
restored generation, including the fresh cgroup inode. A forward upgrade
acknowledgement cannot serve this purpose. Missing proof, a second restart
or disagreement leaves recovery pending. The legacy exception remains
limited to its independently pinned source. This protocol still needs
end-to-end implementation and installed evidence.

### Restored restart confirmation in PostgreSQL

The [rollback registration](../../internal/upgradegrant/rollback_heartbeat.go)
separates the signed source digest from the expected restored generation.
The [store](../../internal/enrollment/rollback_confirmation.go) requires
an administrator authorization callback before locking the node and an
issuer review callback under that lock. Both must succeed in the same
transaction. The coordinator must supply trusted implementations and
independently verify the rollback journal, grant and latest issuer state.

Forward and restored registrations contend for the same 49-byte slot.
Phases 3 and 4 reserve and commit rollback evidence. The first digest
binds the registration, deadline and baseline. The second binds those
bytes to the actual node, certificate, expiry, sequence, generation and
systemd invocation. Both the original capabilities and inventory must
agree on the generation and `service_invocation_id`. Even a null
`service_upgrade` disqualifies that POST. The verifier compares the
commitment using independent restart observations and consumes it once.
An unmatched commitment stays reserved until superseded by a later
heartbeat or expiry. None of these transitions grants readiness.
The installed service supplies restart evidence on its first ordinary
heartbeat. Production activation and the installed trial remain open.

### First ordinary heartbeat of the installed service

[OpenService](../../internal/nodeclient/upgrade_open_linux.go) captures
the startup invocation only for an already enrolled, expected node with
no marker. The [first ordinary heartbeat](../../internal/nodeclient/restart_linux.go)
can send that invocation alongside a measured generation. It must still
hold the original state lock and identity. The pending marker, final
acknowledgement and temporary acknowledgement must all be absent. A
failed first observation or lost reply cannot move this evidence to the
next sequence. Omit optional evidence if the request would exceed 16 KiB.

The [operator component](../../internal/userclient/upgrade_coordinator.go)
uses the administrator's current session before and after registration
and consumption. Match the installer request to independently reviewed
pins. A waiter is single-use, even on an uncertain reply. Its deadline
cannot outlive the session, certificate or original startup window.
Registration has a 30-second ceiling and the whole window has a
180-second ceiling. The operator and control plane require synchronized
clocks for the acceptance timestamp comparison. For rollback, independently
observe the invocation on both sides of consumption.

The [issuer review](../../internal/machines/upgrade_rollback_registration.go)
requires the canonical rollback intent after swap intent or helper start,
the prior resolved journal and the pinned issuer history. The store
rechecks administrator authority before taking the node lock on every
poll in either direction. Registration and consumption use separate
requests within the original startup deadline.
The observer must continuously protect the restored process, files,
marker absence and full running generation through release.

### Operator HTTP transport

The [operator client](../../internal/userclient/upgrade_transport.go)
uses the existing administrator session, origin and CSRF token. Send the
[canonical JSON](../../internal/upgradegrant/coordination.go) in a POST
to `/v1/nodes/{node}/upgrade-heartbeat/register`. Supply one forward
or rollback proposal. The [server](../../internal/httpapi/upgrade_heartbeat.go)
compares the proposal with a [separate review](../../internal/machines/upgrade_heartbeat_reviewer.go).
A proposal cannot establish the review. The default server has no
reviewer and returns 404 for a valid administrator request.

Registration returns an opaque identifier scoped to the node, user,
session and control-plane process. POST it to
`/v1/nodes/{node}/upgrade-heartbeat/confirm` with the independently
observed invocation for rollback only. A successful response containing
only the identifier means the original registration is pending. Wait a
second before another poll. Each poll runs one database transaction.
The database checks the administrator, session and configured maximum
authentication age before the node lock and again after lock waits.
A response carrying confirmation must match the registration and
direction. A new invocation cannot take over a pending poll.

Keep at most 64 registrations per process and one per node. The
database slot remains authoritative across processes. Direct operator
polls to the registering process. A lost process, uncertain response or
expired handle requires recovery. Never retry registration automatically.
These endpoints confer no permission to dispatch a service, reapply a
grant, declare readiness or settle a terminal outcome. Production still
requires a trusted source for the live installation review and a
continuous hold on the node through release.

The trusted observer must supply a cancellable observation with at most
180 seconds remaining and cancel it on any gap in observation. Copies
share a single registration claim. Ending the registration HTTP request
does not end observation. Each poll retains its own cancellation and
inherits the original deadline. Observation loss interrupts database
waits and prevents the caller from receiving confirmation. If the
commit outcome is uncertain, keep the node on hold for recovery.

### Resource continuity for the restored helper

The [stopped resource check](../../internal/serviceinstall/upgrade_continuity_linux.go)
accepts a rollback intent linked to either `swap_intent` or
`helper_started` for the active writer. Both agent markers must be
absent. In the second case the earlier helper start belongs to the
failed target. The observer checks the restored source executable,
a later process start and a fresh helper cgroup inode on the original
device. Both samples around each node-account probe must match the
Stage 1 invocation, process and resource limits. A change to the
journal invalidates the observation.

Keep the node on hold until the full running
generation matches and the control plane confirms the restored restart.

### Locked Stage 1 checks

The [active writer](../../internal/serviceinstall/upgrade_writer_stack_linux.go)
uses the settled attempts from the same authenticated replay that
approved the proposal. The operator supplies the reviewed plan digest
independently. Before and after each resource observation the writer
checks DATA ownership, the stopped agent, marker absence, the protected
files and the exact journal. During the forward append it supplies the
expected inventory on each side of the write. A scan alone cannot
authorize an advance from `helper_started` to `helper_verified`.
Rollback keeps its original intent and never writes a forward stage.

The installed preflight and freeze handoff continue to refuse envelope
apply before mutation. The stopped observations produce only the
expected running digest. Enabling apply still requires the installed
operator channel, a held modern source restart, the full running check
and independent proof before release in both directions.

### Holding a modern rollback before qualification

A supported source must recognize the [rollback selector](../../internal/upgradegrant/rollback_selector_linux.go).
The proposed location is `/etc/shapebox-rollback.json`, owned by root,
group 61002, mode 0440. It contains only the reviewed registration.
The installer must create it exclusively under service exclusion and
sync the file and directory before dispatch. The service treats an
unreadable, changed, partial or expired selector as recovery required.
A service restart cannot extend the 180-second file lifetime. Keep the
agent pending and acknowledgement paths absent. The selector provides
no administrator credentials or permission to post.

The [local channel](../../internal/upgradegrant/rollback_channel_linux.go)
checks kernel peer credentials. The installer must compare the peer PID
and invocation with systemd before granting one ordinary POST. The agent
checks the source identity, certificate, sequence and generation, then
validates the echoed invocation and generation. It holds the heartbeat
sequence lock until the [release check](../../internal/nodeclient/rollback_hold.go)
finishes. A failed release cannot produce a deferred qualification result
or permit a retry. The ordinary service loop starts only after release.

The installer must obtain independent confirmation from the authenticated
operator, recheck the same running service, then release the agent.
Selector retirement needs a durable terminal decision and an exact
identity check under service exclusion. Do not publish a selector on a
live installation yet. Only the private installer path accepts a separately provided operator
review. Older agents may ignore the selector.

The [stopped registration](../../internal/serviceinstall/upgrade_restore_registration_linux.go)
requires independent manifest and executable pins for a source known to
support this protocol. The active writer must provide the current issuer
head and its original locked identity. The next sequence comes from the
reopened identity. The reviewed attempt and exact rollback intent bind
the request to the source generation and its replacement cgroup inode.

The [running review](../../internal/serviceinstall/upgrade_restore_hold_linux.go)
compares both services, the full generation and the journal before the
POST, after independent confirmation and again after release. All three
reads use the original cursor and deadline. A changed PID, invocation,
executable or generation ends the attempt. Failure after release requires
recovery even though the agent may already be running.

The agent checks the selector immediately before confirming release.
After that reply it still checks identity, invocation, expiry and marker
absence. The installer may retire the exact selector only after verifying
a durable successful receipt under continued exclusion. A directory sync
failure after removal leaves durability uncertain. Never repeat the start
or infer successful retirement from absence alone.

### Retaining independent evidence for a modern rollback

The receipt remains an operational record. It contains neither private
journal messages nor administrator credentials. The separate
[observation store](../../internal/serviceinstall/upgrade_rollback_storage.go)
preserves version 1 bytes for legacy observations. Version 2 includes
the control-plane confirmation in addition to the pre-start anchor,
dispatch time, journal window, historical proof and exact receipt.
Retain its digest independently. A failed write or uncertain sync cannot
supply that digest for recovery.

Each reader needs its own trusted mapping from source manifest digest to
the agent digest that implements controlled restart. Replay checks the
source in effect at that attempt, including after an earlier upgrade.
A manifest cannot select both protocols. A missing confirmation cannot
turn a modern restart into a legacy restart.

Before and after signing or advancing the inventory head, the
[signer](../../internal/serviceinstall/upgrade_rollback_witness.go)
compares the observation to a separately retained operator confirmation.
It rechecks the issuer head, receipt predecessor, restored generation,
rollback intent and invocation. A mismatch after promotion requires
recovery. The signer cannot infer the outcome from a lost reply or
compensate by writing an older head.

The receipt writer checks the independent observation between live
process samples on both sides of publication. It retires the selector
only after file and directory sync and final checks. These internal
interfaces still require a configured operator evidence provider and
installed dispatch. Keep envelope apply disabled.

### Dispatching the restored source

The [active installer](../../internal/serviceinstall/upgrade_restore_installed_linux.go)
uses the verified helper observation from the original swap or candidate
failure. A retained journal cannot initiate another start. The private
operator integration must supply an independent observer, an authenticated
confirmation waiter and a reader for the retained observation. Administrator
credentials stay on the operator side.

The [operator constructor](../../internal/serviceinstall/upgrade_witness_operator_linux.go)
binds the private witness directory to the reviewed node and plan.
The locked preflight checks that binding before shutdown. When rollback
is selected, the supervisor must provide an independent stopped observation
and a reader for the operator's committed confirmation. The constructor
installs the local journal, process and generation readers and checks
the stopped helper and delegated cgroup before arming. The observer
captures a fresh baseline after registration. No operator credentials
or raw confirmation archive belong on the node.

The [dispatch sequence](../../internal/serviceinstall/upgrade_restore_dispatch_linux.go)
uses one deadline for registration, observation, node startup and receipt
publication. The observer captures its own journal anchor before the
writer. After registration the installer opens the listener, publishes
the selector, checks the stopped helper and releases the agent lock.
It keeps DATA locked and retains the original identity descriptor.
The node must replace the identity atomically and advance the sequence
exactly once. Check the original before authorizing the POST and the new
identity after independent confirmation. Keep checking for markers and
revocation during the transition.

The [observer](../../internal/serviceinstall/upgrade_restore_modern_observer_linux.go)
must independently reconstruct the receipt and compare the same services,
journal bytes, invocation and operator confirmation. Each modern reader
validates the original stream before encoding each row with the sorted
JSON field order used for the anchor digest. The capture preserves all
field values and the original row order and count. The input and encoded
output must both fit the journal limits. The resulting bytes must match
exactly. Legacy capture and replay of previously stored observations
keep their original bytes.

A successful rollback still reports failure of the requested upgrade.
The caller must reconcile the durable outcome with the independent
inventory before another apply.
No production operator provider is configured. The resource-envelope
preflight and freeze restrictions remain in force.

### Installer and operator exchange

The operator connects to the installer on a [dedicated mutual TLS stream](../../internal/upgradegrant/operator_stream.go).
Provision the operator and installer identities separately from the
enrolled node. Verify the peer chain and the independently supplied SHA-256
digest of its DER leaf certificate. Use TLS 1.3, ALPN
`shapebox-upgrade-operator/1`, distinct public keys and a full handshake.
Never use the enrolled node certificate for either endpoint. The original
startup deadline, certificate lifetimes and a 180-second ceiling bound the
exchange. Close on cancellation or any uncertain result.

Each frame has a four-byte big-endian length and one canonical JSON
document of at most 16 KiB. One connection handles one direction and
one attempt.

1. The [installer](../../internal/serviceinstall/upgrade_operator_linux.go)
   sends the stopped rollback registration or forward startup registration.
2. The [operator](../../internal/userclient/upgrade_operator.go) compares
   that proposal with independently obtained review pins. It uses its
   existing administrator session to register with the control plane.
   The installer receives a fresh exchange identifier. The issuer handle,
   administrator cookie and CSRF token stay on the operator host.
3. The installer sends the identifier once. For rollback it also sends
   the invocation it observed. The operator checks that invocation against
   its own observation before and after consuming the heartbeat.
4. For rollback the operator durably saves the confirmation through
   [OperatorConfirmationArchive](../../internal/serviceinstall/upgrade_operator_store.go),
   publishes its digest independently, reopens it and rechecks session
   and invocation. The installer accepts only a matching confirmation
   for the armed exchange. An uncertain reply consumes the attempt.

The archive directory belongs on the operator host outside DATA and the
private journal store. Bind both digest callbacks to the same reviewed
node and plan. Publish exclusively once and read the digest independently
on each side of a cold reopen. Never derive the expected digest from the
record under review. Failure after publication may leave durable evidence.

The exchange has been exercised with disposable identities and a test
control plane. Live use still needs provisioned endpoints, independent
review and observation services, a durable external digest store and
installed trials. No public listener or default reviewer is enabled.

### Control-plane heartbeat review

An independent observer supplies a [review snapshot](../../internal/machines/upgrade_heartbeat_source.go)
in process. Authenticate the operator session and separately verify the
installer, generation, signed issuer head and journal under continuous
observation. Preserve the original registration deadline (at most 30
seconds) and observation deadline (at most 180 seconds). Cancel observation
on any gap. Never use the HTTP proposal or a database read as the
independent issuer pin. Never reconstruct a fresh review after a lost reply.

For rollback include the resolved prior receipt chain, target manifest,
helper digest and exact rollback intent. The reviewer replays the intent
links and checks the attempt against the prior journal. A signed grant
alone cannot establish the restored generation or the restart.

The [opt-in handler](../../internal/httpapi/upgrade_heartbeat_server.go)
requires TLS and one database pool for authentication, machines and review.
A matching authenticated registration claims the review across all copies.
The operator polls with the original session. Losing the observer invalidates
outstanding polls even after the heartbeat arrives. The default handler
still has no reviewer. The enrolled node uses its existing heartbeat route.
This constructor does not provision the observer or open a listener.

### Live review before proposing rollback inventory

The [proposal reader](../../internal/serviceinstall/upgrade_rollback_proposal_linux.go)
uses the authenticated predecessor of the interrupted attempt to select
the source protocol. A modern source requires an approved manifest and
agent pair. A missing approval or observation stops the review.

The [catalog reader](../../internal/serviceinstall/upgrade_release_catalog.go)
checks each separately supplied pair against the exact signed manifest,
its compatibility declaration and the executable `bin/node-agent` entry.
Approval requires an independent review of the source protocol. A verified
target needs its own approval before serving as a rollback source.
The [installer](../../internal/serviceinstall/upgrade_installed_preflight_linux.go)
checks the authenticated predecessor before starting the stage exchange
and rechecks eligibility after readiness and at intent.

With DATA locked, the [live review](../../internal/serviceinstall/upgrade_rollback_review_linux.go)
compares the boot, invocation, PID and start time to the retained restart
window. It checks the exact receipt and historical proof against that
window and the issuer head against the independent operator confirmation.
Both readers must agree again after journal replay. The pending marker,
acknowledgement and rollback selector must remain absent. A proposal
cannot sign or advance the inventory, authorize a retry or release a node.

### Independent custody of rollback confirmation digests

When consuming the first marker-free rollback heartbeat, the control plane
records `confirmation_sha256` in the same [audit transaction](../../internal/machines/upgrade_heartbeat_reviewer.go)
that clears the one-time slot. It hashes the exact [version 1 archive bytes](../../internal/upgradegrant/rollback_heartbeat.go)
for the reviewed registration, independently matched invocation and
accepted heartbeat time read under the node lock. All times use UTC.
An audit failure rolls back consumption. A lost reply can leave a committed
digest without a retained archive.

Compare this digest to the independently retained operator file during
reconciliation. An older event without the digest cannot establish a match.
The event alone cannot establish publication, settle the upgrade, release
the restored node or authorize another attempt.

Use a separate custodian for the digest of each operator confirmation.
The [operator client](../../internal/serviceinstall/upgrade_operator_custody.go)
binds both archive callbacks to one reviewed node and plan. Each call
opens a new mutually authenticated TLS 1.3 connection using
`shapebox-upgrade-custody/1`. Pin the peer certificates separately from
the installer connection. A fresh request nonce and the hash of the
canonical request bind each response to one operation. Each call has a
ten-second limit within the caller's remaining budget.

Provision the custodian with its own protected directory, node and plan.
The custodian supervisor grants publication to the authenticated writer
only. A later reader needs no write authority. The [store](../../internal/serviceinstall/upgrade_operator_pin.go)
reserves the plan filename once, syncs the record and directory and reads
the result back under an exclusive lock. A lost reply leaves the attempt
uncertain. Preserve any files and never retry publication. Reviewers read
the remote pin before and after reopening the local confirmation.

The custodian receives only the request metadata and digest. Keep the
confirmation, authentication session and administrator credentials on the
operator host. The custodian must protect the directory against deletion
and rollback independently of the installation and operator. The file
checks cannot detect restoration of an entire older directory. The
loopback tests establish protocol behavior. Live deployment still needs
separate hosts, provisioned identities and supervised endpoints.

### Offline review before signing modern rollback history

After a signed checkpoint covers confirmation, the off-node reviewer
independently selects the installation, initial audit key, complete
checkpoint set, administrator, non-bearer session ID and registration
and confirmation event IDs. Use an audit reader without write privileges.
The [comparison](../../internal/audit/upgrade_rollback.go) checks the
unpruned chain in one read-only database snapshot. It requires both
events in order under signed coverage, the expected attempt and restored
generation, and the accepted heartbeat time between those events. A later
unsigned tail must also verify through the database head. The reviewer
must establish checkpoint freshness separately.

Prepare the [inventory witness](../../internal/serviceinstall/upgrade_rollback_witness.go)
with this comparison before the signing window. The witness checks the
retained operator file again and compares the same confirmation on both
sides of signing and promotion. Missing evidence leaves the review pending.
Keep database access and administrator credentials off the installed node.
The live restart never waits for a checkpoint. Forward and legacy handling
are unchanged.

### Prepare operator retention before registration

Before opening the installer stream, call [PrepareRetention](../../internal/serviceinstall/upgrade_operator_prepare.go)
with the reviewed rollback registration, the startup context and the
private archive directory. Keep both the context and directory open.
Pass the returned callback to `ServeUpgradeOperator`. Preparation checks
the node, plan, time window and local directory. It does not reserve a
remote pin or prove that the custodian is available.

The callback checks the same registration and directory again. Even a
refused invocation consumes it. If publication loses its acknowledgement,
withhold installer success. Keep the original confirmation for independent
review. A fresh reader can use `Archive(dir).Load` with a read-only
custodian connection. A later successful read cannot authorize resuming
that installer exchange.

### Operator connections for one startup

Call [RunUpgradeOperator](../../internal/userclient/upgrade_endpoint.go)
on the operator host with exclusive use of the current administrator
client. Supply the reviewed registration independently of the installer.
For each endpoint provision a TCP address, TLS server name, trusted
roots, immutable client identity and SHA-256 of the remote leaf DER.
Use distinct certificates for the enrolled node and each endpoint role.
The operator checks administrator status before opening the installer
connection. It limits the initial connection and handshake to the
review deadline. The original startup window continues through the
exchange and cannot outlive the session or enrolled certificate.

Forward review uses only the installer endpoint. For rollback supply
the independent invocation observer, open private confirmation directory
and separate custodian endpoint. Keep the directory open until return.
The operator checks local retention eligibility before dialing the
installer. Each custody operation opens a fresh authenticated connection.
Neither peer receives the administrator session. A failed exchange
requires review even if the custodian retained the digest.

### Supervised installer and custodian listeners

The [listener](../../internal/serviceinstall/upgrade_listener.go) borrows
a TCP socket bound by the supervisor to one specific address. Keep the
listener and server identity private to one role. Supply a separate
trusted client CA pool and operator certificate pin. Use one bounded
context per operation and serialize calls on each socket. The supervisor
owns shutdown. The installer checks the listener before starting work
and rejects reuse of the enrolled certificate on either side.

Each call accepts one connection. It verifies the client certificate,
peer pin and negotiated protocol before reading a request. Cancellation
interrupts a blocked accept or handshake. A failed installer handshake
consumes the one attempt. On the custodian host, provide the reviewed
node, plan and publication permission independently on every call.
A read-only listener may start before publication. If the scoped
pin is absent when the listener starts, the directory may change while
it waits for the connection. It must still be the original private
directory. Writers and readers of existing pins reject directory
changes during the wait. The store checks durability and identity
during the read in either case.

A fresh read needs a fresh authenticated connection. No default listener
or permission to apply an upgrade follows from these checks.

Use a dedicated listener, peer pin and private directory for the restart
observer. The supervisor selects `ServeWitnessPin` before accepting the
connection. The [witness client](../../internal/serviceinstall/upgrade_operator_custody.go)
opens a new mutual TLS stream for each `witness.publish` or
`witness.current` operation. The reply binds the complete request,
including the operation and a fresh nonce. A read-only recovery peer
cannot publish. On a lost reply, recover by reading the original digest
and checking the retained observation. Never retry publication.

For the same reviewed plan the custodian keeps a version 2
`<plan>.health.pin` record for the observation digest. Operator
confirmation keeps its version 1 `<plan>.pin` record and existing
operations. Each endpoint rejects requests and records for the other
role. Only the digest and its scope go to the custodian. Keep the
administrator session and confirmation archive on the operator host.

### Reading a committed rollback confirmation

The [version 2 operator command](../operator/upgrade.md) binds the reviewed
address before contacting the installer. It serves one confirmation after
closing a successful installer exchange. A missing read or failed custody
check fails the command within the original startup window. Version 1
retains its previous behavior.

On the operator host, give `ServeConfirmation` a read-only archive
with no publication callback. Use a dedicated listener and a custodian
identity with read access. The listener can wait while the operator
publishes. The file and directory must remain stable throughout the
subsequent read, including the two checks of the remote digest.

Before shutdown the [installed witness](../../internal/serviceinstall/upgrade_witness_channels.go)
takes copies of the confirmation and witness custody identities and
trust roots. It checks all six connection pairs against each other
and the enrollment pin. The supervisor provides only public pins for
operator publication, read-only custody and invocation observation. Locked preflight compares enrollment with the actual
node identity, alongside the node and plan. After rollback selection,
bind the reader to the independent registration for the restored cgroup.

Prepare the [reader](../../internal/serviceinstall/upgrade_endpoint.go)
with the witness's own reviewed registration. Reserve both leaf pins
for the installer connection, both for operator custody and the pins
of any other roles. Keep the enrolled certificate separate. Each
[exchange](../../internal/upgradegrant/confirmation_stream.go)
uses a fresh pinned mutual TLS session with
`shapebox-upgrade-confirmation/1`. The request contains a digest of
the registration and a random challenge. It proposes no invocation
or acceptance time. The operator checks the digest before reading
the archive and returns the request echo, invocation and UTC acceptance
instant. Neither the login session nor the archive travels to the node.

The witness must compare that invocation with the running service
and independently verify generation continuity and marker absence.
A successful read after a lost publication acknowledgement can support
recovery review. It cannot change the failed dispatch outcome or
authorize a second attempt. Historical review uses the archive directly
after the live registration expires.

### Pairing an upgrade with an administrator login

Before serving, a trusted supervisor can enable
[review routing](../../internal/httpapi/upgrade_heartbeat_server.go)
on the same HTTPS handler that serves login and machine requests.
The registry starts empty. Only the in-process supervisor receives the
function that offers a review. Normal startup leaves this disabled.

The supervisor must independently select the administrator and the
exact successful login event. The control plane checks the event row
and its hash, resolves the session and checks current administrator
status and session freshness. A single event check cannot establish
the integrity of the whole audit chain. The operator still authenticates
each request. Neither the login reference nor an HTTP proposal supplies
the installer observations or grants permission to apply.

Each node can have one live review or active registration. They share
a limit of 64 nodes per process. A busy registration keeps its place
during database work. The original observation deadline still applies.
An expired idle handle can be reclaimed. Losing observation prevents
confirmation, and a pending handle may occupy its place until the next
poll or timeout. There is no automatic replacement after a restart.

### Inherited control-plane observation stream

The [startup option](../operator/upgrade.md#attach-the-control-plane-observer-for-a-rehearsal)
connects the supervisor to the HTTPS handler before serving. Trust
comes from the launcher and exclusive descriptor ownership. No network
listener accepts evidence. Each private stream can offer one observation.

A four-byte big-endian length bounds the
[version 1 packet](../../internal/machines/upgrade_heartbeat_packet.go)
to 512 KiB. Both peers validate canonical JSON, UTC times, the original
deadlines and one direction. The control plane requires a fresh 32-byte
challenge echo before login pairing. It returns the SHA-256 digest of
the exact packet once the review is available. The receipt acknowledges
only that offer. HTTP registration and confirmation still require the
original authenticated administrator session.

The control plane starts watching for disconnects before waiting on
database locks. Extra data, EOF, shutdown or expiration cancels the
review. The sender also keeps cancellation active after receipt. A
live but stalled supervisor cannot prove continuing measurements.
Independent supervision must enforce that condition and close the
stream if it cannot verify continuity.

### Authenticated operator integration

[The PostgreSQL flow](../../internal/machines/upgrade_operator_flow_integration_test.go)
logs in through HTTPS as the fixture administrator. It binds the reviewed
attempt to that session, arms the installer over mutual TLS and records
the first enrollment heartbeat. The installer receives no administrator
credentials. The rollback path publishes a digest and reads it twice
over separate connections to the custodian.

A changed invocation before confirmation prevents a confirmation audit
event. A change after retention still prevents a successful reply even
though the control plane recorded confirmation. A refusal to store the
digest leaves the custodian directory empty. Each case checks audit
attribution and rejects reuse of the attempt.

In the three compiled control-plane cases the fixture issues a fresh
node certificate and seeds its inventory before signing the upgrade.
The child receives a private observer socket at descriptor 3. The test
posts the same heartbeat sequence first without a certificate, then
with the enrolled identity, then again with that identity. Only the
middle request may advance the stored sequence and acceptance time.
Losing the supervisor after acceptance still prevents consumption.

The journal, service invocation, installed process observations and
enrollment client identity are fixtures. The test uses loopback sockets
and separate directories on one host. Installed service supervision,
independent observation and separate custody still need a rehearsal.

### Restored process checks around confirmation

Before requesting operator confirmation, the installer asks the restart
observer to sample both processes around a fresh generation read. The
observer receives no proposed invocation. The installer compares the
result with the units pinned before authorizing the kernel peer. This
includes process start times, executable identities, forwarding and
cgroup observations. The observer repeats the check after confirmation
and before release. Its subsequent journal review must still see those
units. The samples share the original startup and certificate deadlines.

The observer reads the archived confirmation only during journal review.
An earlier sample cannot depend on an archive entry the operator has yet
to create. The separate operator still requires its own trusted source
for the invocation. No installer reply supplies that observation.

### Independent observation channel

Configure one invocation source for rollback. Use a separately pinned
observer endpoint or an independent reader already trusted by the
operator. Providing both fails before the installer connection. A remote
failure ends the attempt without switching to a local reader.

The [observation protocol](../../internal/upgradegrant/observation_stream.go)
uses a new mutually authenticated TLS 1.3 connection for each read. Both
peers select the registration independently and normalize its times to
UTC. The request contains the SHA-256 digest of the JSON registration
and a fresh 32-byte challenge. The observer checks the digest before
sampling. Its reply must echo the request followed by the 32-character
service invocation. The operator reads before and after confirmation
and again after retention. No administrator credential or proposed
invocation travels to the observer.

The supervisor must independently provision the approved registration,
the observer identity and a live reader that verifies the restored
generation and process. The socket alone cannot establish those facts.
The PostgreSQL fixture uses an independent loopback endpoint with a
simulated reader and includes a mismatched registration case.

### Linux restart observation service

The [independent supervisor entry point](../../internal/serviceinstall/upgrade_restore_observation_listener_linux.go)
uses the system journal, monotonic clock, stopped service comparison,
running process observations and helper generation reader. It checks the
stopped helper against the reviewed baseline before reporting readiness.
The supervisor supplies its own reviewed registration, evidence,
directory descriptors and dedicated listener. It must coordinate node
dispatch with readiness and cancel the observation on an aborted start.

For a modern rollback the [writer](../../internal/serviceinstall/upgrade_restore_dispatch_linux.go)
takes separate monotonic timestamps immediately before the synchronous
node start job and on successful return. The first must follow or equal
the witness dispatch. Both must fit the original witness budget. Every
writer observation must place the node's systemd
`ExecMainStartTimestampMonotonic` within those bounds, including equal
microsecond timestamps. A later invocation cannot receive the earlier
job's heartbeat authorization. Clock errors and regressions stop the
attempt with the selector retained. The independent observer still
uses its own dispatch time and checks the restored generation.

Before allowing shutdown, the observer opens its own fleet lock descriptor
without claiming the lock. It [samples the running source](../../internal/serviceinstall/upgrade_restore_fleet_linux.go)
on both sides of a live generation read and verifies the helper holds
the lock. Only then can it wait for the separately reviewed rollback
registration. It keeps the descriptor open throughout the wait.

The restored helper must use the original release executable on the same
boot with the reviewed plan, source generation and capacity. The systemd
invocation must change, process start ticks must advance and the new
monotonic start must follow the source observation. PID reuse alone
cannot establish a restart. The observer checks ownership around readiness
and around each authenticated read. These checks cover sample boundaries.
The installer remains responsible for exclusion between samples.

The [directory checks](../../internal/serviceinstall/upgrade_restore_observer_state_linux.go)
compare the held DATA directory and its current path with the installed
device and inode. Each lookup of service-agent must match the pinned
mount, device, inode, ownership and mode. Both sides of a process sample
require absence of the pending marker, revocation and any completed or
partial upgrade acknowledgement. The agent may replace identity.json
during its first heartbeat. The writer still checks the exact identity
and sequence before authorization and after confirmation.

One observation window accepts three authenticated reads and stops at
the first error. This reader cannot consume an operator confirmation or
retain a receipt. The separate receipt witness uses the same directory
checks. Independent provisioning and startup orchestration are still
needed before running this on an installed node.

### Observer readiness before installer contact

For a remote rollback observer, the operator first opens a separate
mutually authenticated connection using the readiness protocol. Both
peers select the same registration independently. The operator requires
the observer to echo the registration digest and a fresh challenge.
The Linux supervisor checks the stopped helper again, checks the pinned
directories around its readiness callback and checks the remaining
startup budget. The callback must keep the node stopped. Dispatch still
requires installer authorization.

The operator rechecks its administrator session within the original
review deadline before dialing the installer. Readiness cannot supply
an invocation, consume a heartbeat or replace any of the three later
measurements. A refusal ends the attempt. The supervisor must cancel
the listener if the operator aborts after readiness.

## Rechecking the running node before each grant on 26 December

The [forward start window](../../internal/serviceinstall/upgrade_start_window_linux.go)
retains the first running sample through registration, heartbeat
confirmation and the durable verification write. After registration
returns, it remeasures the complete generation before granting the
first heartbeat. After syncing verification, it repeats that measurement
before releasing the node for qualification.

Each measurement compares the processes, invocations and cgroups on
both sides of the helper request with the first sample. The expected
generation stays fixed. The installer checks the original identity
before granting the heartbeat and the pinned acknowledgement before
release, including changes during the extra reads. These checks use
the original deadline. Failure after verification leaves the durable
prefix for recovery and withholds release.
