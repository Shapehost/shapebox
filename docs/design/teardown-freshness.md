# Checking a witnessed audit tip on the stopped node

**Offline experiment for S04 and INS-46.** A stale authority can return the
same assignment head on every read in the [paired comparison](teardown-inventory-issuer.md#offline-paired-comparison).
The [node witness adapter](../../internal/nodeteardown/inventory_freshness.go)
requires a separate challenge before each walk when ordinary owners
need independent assignments. No production path calls the adapter.

## Inputs and sequence

1. Independently provision a dedicated Ed25519 witness public key and the
   complete [assignment head](../../internal/teardownproof/assignments.go)
   from the [chain review](../../internal/machines/teardown_assignment_authority.go).
   Authenticate that delivery outside the database and inventory export.
   The witness signs only the audit tip. The reviewed assignment digest
   must travel with the tip over the authenticated channel.
2. Set one review context with a deadline no later than inventory expiry.
   Both callbacks must honor cancellation and enforce transport timeouts.
   The adapter checks the deadline directly before reading authority and
   after each callback, including when cancellation delivery is delayed.
   It rejects a missing deadline or one beyond the pinned export expiry.
   It checks again after signature verification and the final local recheck.
   It cannot interrupt a callback that ignores cancellation.
3. Supply the authority reader and witness to the private
   [locked comparison](../../internal/nodeteardown/inventory_paired_linux.go).
   It constructs the challenged source internally. Without a witness it
   rejects any assignment head and requires the journal and warm manifests
   to identify every owner on all three walks.
   Both paths require distinct inventory signing and selected execution
   keys, matching the [one-use review binding](teardown-inventory-issuer.md#one-use-review-rehearsal).
   A shared key stops the comparison before the first local walk. The
   witnessed path also refuses it before sending a challenge.
   Each Linux walk checks the inventory signer and any witness against
   **all** execution keys in the pinned runtime trust file. A key rotation
   can leave the selected historical verifier distinct while the new
   active key or another retained verifier overlaps a review role. The
   [trust check](../../internal/nodeteardown/inventory_qualification.go)
   refuses that overlap during the walk, after any initial challenge.
   Each witnessed read requires the pinned assignment head
   and checks that the witness key differs from the inventory and selected
   execution keys. It then sends only the pinned node ID and a new 32-byte
   nonce to the witness. The verifier checks the [v1 signature](teardown-inventory-issuer.md#challenged-assignment-head)
   and exact node, plan, generation, sequence and row hash.
4. The [paired verifier](../../internal/nodeteardown/inventory_issuer.go)
   reads authority before each of three local walks. A change to the audit tip
   requires a new chain review even when the ordinary owners are unchanged.
   After the third authority observation the planner rebuilds the blocked
   installation plan under the original DATA lock. A matching plan digest
   alone cannot detect a changed qualification receipt. The third walk
   therefore compares the entire local graph again, including qualification,
   ownership and paired snapshot evidence. It checks the workspace identity
   and terminal records again at the end of the walk. The verifier then
   rereads the checkpoint file through the pinned descriptors. A witnessed success
   requires three fresh challenges and four checkpoint reads under the
   original deadline. The [locked rehearsal](../reports/teardown-final-refresh-2026-12-14.md)
   covers changes during the second walk and final callbacks. The additional
   comparison cannot detect changes entirely between samples or changes to
   a record after its last read. A new authority observation after the last
   local walk would leave another interval for local changes.

The [read-only control-plane comparison](../../internal/machines/teardown_assignment_read.go)
uses two repeatable-read snapshots around independent challenges. The
[chain reader](../../internal/audit/assignment_read.go) refuses an audit
writer and requires a complete history of at most 16,384 events. Both
reads require the expected durable schema, full row visibility, an active
administrator and a fully cordoned node. At most 1,024 delete operations
are reviewed. Command and deletion inputs are bounded to 64 KiB each
and 16 MiB combined. Missing data or a changed projection refuses.
The dedicated reader in the [PostgreSQL test](../../internal/machines/teardown_assignment_read_integration_test.go)
uses separate SELECT privileges. No grants were added to installed roles.

At `c88eb0ba0` the [combined review](../../internal/machines/teardown_inventory_assignment_review.go)
runs the restricted assignment reader before each inventory snapshot.
The audit reader and inventory store use separate connection pools. Each
assignment review issues two challenges outside SQL. The external reviewer
must return identical scope and revision before and after each review.
The inventory key must differ from the witness key. A change to the tip,
assignment digest, original command, cordon or revision withholds both
results. The signed inventory does not include the assignment head.
Independent authenticated transport and retention of that head are still
required. Neither database read prevents changes after its transaction.

The [Linux checkpoint reader](../../internal/nodeteardown/inventory_checkpoint_linux.go)
checks root ownership, protected ancestors, the containing mount and file
identity around bounded reads. The [locked fixture](../../internal/nodeteardown/inventory_checkpoint_review_linux_test.go)
uses a real DATA lock and terminal records. Its authority and host graph
remain synthetic.

The [private responder](../../internal/machines/teardown_assignment_witness.go)
requires a retained checkpoint and an independently selected current tip.
It verifies the complete supplied chain and the retained prefix before
signing. A second observation must verify against the same tip. The
[responder tests](../../internal/machines/teardown_assignment_witness_test.go)
use disposable keys. Audit verification rejects trailing content,
duplicate names, malformed Unicode and oversized details before hashing.

The [tests](../../internal/nodeteardown/inventory_freshness_test.go) use
disposable keys and the shared mixed-history fixture. The
[portable comparison tests](../../internal/nodeteardown/inventory_issuer_test.go)
cover three fresh replies, replay on either refresh, missing witness, journal-only
history, an excessive deadline and a late local recheck. They substitute
a fixture for the Linux filesystem walk. A signed response
establishes that the key holder answered this challenge. The key holder
can still serve stale storage or disagree with another reader. The tip
can also advance after the final response. Independent append-only storage,
continuity checks, authenticated transfer, persistent replay protection,
key custody and live locked comparison remain open. No inventory request,
apply authorization or installed evidence follows from this experiment.

## Scope refresh and complete history limits

Revision `0f99a0689` puts the external scope refresh between the witness
responses and the final read-only assignment snapshot. The previous order
could return the old head if the scope callback committed an unrelated
audit event while leaving all ordinary machine assignments unchanged.
The [database test](../../internal/machines/teardown_assignment_read_integration_test.go)
reproduced that stale result. With the new order it refuses the result.
Changing the original outbox payload at that same boundary also refuses.
No transaction spans a witness or scope call.

Revision `e6d3a53cc` shares the 16,384-event limit across the restricted
SQL reader, assignment digest, authority and witness. Previously a valid
16,385-event chain reached the signer despite being too large for the
reader. The [boundary test](../../internal/machines/teardown_assignment_witness_test.go)
confirms one signature at the limit and none one row later. Three race
runs of the five portable assignment tests passed in 5.803 seconds.
An installation over this limit needs a separate complete streaming
review. Never discard an earlier part of the chain to fit.

A change after the final snapshot can still invalidate the result.
The experiment grants no live authority or permission to clear markers.

The stopped-node checkpoint decoder, witness challenge and inventory
comparison also check the bound at `a4fb3be20`. Both sides test the same
boundary without adding a database dependency to the checkpoint decoder.
The combined PostgreSQL assignment and audit tests at `e6d3a53cc` passed
three times each with no skips. On Linux ARM64 the six locked and portable
inventory tests passed three times each using the tracked
`reboot-v3-contract.json` fixture. The first container invocation omitted
that file and failed three fixture setups. The corrected invocation
preserved the expected package-relative layout. These tests use disposable
data, a real local lock and synthetic host facts.

## Loopback transport rehearsal

The [mutual TLS rehearsal](../reports/teardown-witness-loopback-2026-12-14.md)
connected the private responder to both control-plane and node checks.
The final node observation rejected a cached response and a freshly
signed older tip. The reviewed head still passed in memory. Independent
delivery and live authority remain open.

## Rechecking both administrators during node review

The private [node verifier](../../internal/nodeteardown/inventory_revalidation.go)
can require a new signed control-plane observation before each of the
three witnessed walks for ordinary or mixed histories. The caller pins
the approved response fields and key independently. Each walk reads the
assignment checkpoint, checks the local scope, sends a new 32-byte nonce
to the control plane and verifies the signed response before challenging
the assignment witness. All three exchanges share the original deadline.
The last walk follows the plan recheck. The final checkpoint read still
applies.

The response must preserve both administrator identities, approval
digest, signed export digest, qualification, scope, validity period and
audited successor. The node checks the response key against the inventory
and witness keys and the selected execution key. The installed trust
check also excludes active and retained execution verifiers. A missing
reply, changed approval or replay stops the review without returning
inventory evidence. See the [ordinary walk tests](../../internal/nodeteardown/inventory_ordinary_test.go)
and [execution key tests](../../internal/nodeteardown/inventory_qualification_test.go).

Earlier fixtures without this exchange test only their original scope.
Authenticated key delivery, production transport and freshness during
apply remain open. No response permits deletion.

## Paired histories without ordinary assignments

For inventories attributed solely from paired journals, the
[separate response](../../internal/teardownproof/paired_revalidation.go)
binds the audit successor directly. It carries no ordinary assignment
digest. Its signing domain differs from the ordinary protocol. Both
administrator identities, the approval and export digests, the node,
installation, generation, qualification and original validity interval
are fixed for all three walks.

The [issuer](../../internal/machines/teardown_inventory_paired_revalidation.go)
checks the approved successor with the restricted reader and witness,
rebuilds the inventory in a separate issuer snapshot, asks the signer
for a response, and repeats both checks before returning it. No SQL
connection stays open across signing. A changed scope, expired approval,
missing witness, demoted administrator or restored reservation stops
the response. These reads append no new export event.

A replacement issuer can reconstruct this private responder only from
the original signed paired inventory, both signed approvals, the retained
observation and independently trusted pins for that installation and
witness. It verifies those bytes and checks the exact successor and
current history through both stores before returning any state. Recovery
does not extend the validity interval, sign a new export or grant apply
permission. A later plan challenge still requires the separate custody
and freshness checks. The integration fixture uses fresh store instances
over existing database pools and caller-retained inputs. Durable custody
across a process restart remains open.

The [node](../../internal/nodeteardown/inventory_paired_revalidation.go)
chooses a fresh nonce under the installation lock before each walk.
The signer must be distinct from the inventory key and installed active
and retained execution keys. The response cannot replace an assignment
witness on a mixed history. The caller must supply the original approval
and verification key independently. The [joint fixture](../reports/joint-inventory-2026-12-16.md#paired-authority-during-locked-inspection)
uses one test parent for these roles. It proves neither independent
custody nor authority after the final check. No live route or apply
permission follows from this experiment.

## Paired reviewer process restart

The [PostgreSQL process test](../../internal/machines/teardown_inventory_paired_process_integration_test.go)
starts a new responder for each challenge. Each responder opens its own
issuer and restricted reader pools and verifies the database, schema and
non-superuser roles. It recovers the original paired review, then requests
the retained plan commitment and fresh witness observations on both sides
of signing. The parent signs only the expected message for the new nonce.
Each responder closes its pools and exits before the next one starts.

A [one-shot writer and supervisor](../../internal/machines/teardown_inventory_custody_integration_test.go)
sync the signed custody envelope and reference before exiting. Each
successful responder holds both files open across four checks around
the witnessed history reads. The parent supplies the paths and the
digest of the [issuer anchor](#issuer-anchor-on-17-december-2026).
No commitment crosses the responder pipe.

A changed workspace graph or wrong reference digest stops before signing.
After signing, the test separately substitutes a different successful
read result and withholds the envelope at the last read. Neither case
returns an observation or signature. Restoring the original file permits
a new challenge. Demoting either administrator separately prevents
recovery. There is still just one export event.

## Paired issuer record

The [private record](../../internal/machines/teardown_inventory_paired_record.go)
holds one installation’s exact inventory body (1 byte through 4 MiB),
its signature and the two ordered administrator signatures. A versioned
header binds the expected observation and body length. The reader needs
an independent digest of the complete record and the original observation.
It checks the inventory signature and refuses a different installation,
administrator identity or successor. Decoding cannot establish approval.
The issuer still verifies both signatures against the original statement,
checks the validity window and reconstructs current witnessed history.

In the process fixture the parent syncs the private file and directory.
Each responder checks the file against the original digest recovered
from the anchor. The parent retains the anchor digest and witness and
response signing keys. No export body or approval signatures cross the responder pipe.
The plan, request, locked review and workspace graph digests are synthetic.
This test needs a disposable PostgreSQL URL and skips keyword connection
strings. It does not cover loss of the parent, durable independent custody,
a live DATA lock or permission to apply a plan.

## Issuer record continuity on 17 December 2026

At `7a1ef7a98` each responder keeps the original private directory and
[record](../../internal/machines/teardown_inventory_paired_file.go) open
for the challenge. The issuer supplies the protected path, file digest
and expected observation independently. The directory must belong to
the issuer with mode 0700. The regular record must have the same owner,
mode 0600 and one link. The reader compares the names and descriptors,
including inode and change time, and verifies the exact signed inventory
and record digest on each read. A new process must verify the record
again against the retained digest.

The responder repeats the read before and after each of four checks
of the signed plan commitment. In the [restart fixture](../../internal/machines/teardown_inventory_paired_process_integration_test.go)
the parent changed a signature byte, withheld the record or substituted
an identical copy after signing. Each responder refused at the last
custody check after eight witness observations and returned no signature.
After each restoration a new responder passed with ten observations.
Eight successful challenges shared one export event per run. A separate
[file test](../../internal/machines/teardown_inventory_paired_file_test.go)
replaced the record during the commitment read itself and verified that
no commitment escaped.

All six selected tests passed three shuffled runs with the race detector
and disposable PostgreSQL 16.16. All six joint Linux inventory and handoff
tests passed. The test supervisor still supplies trust and signing keys.
File continuity alone cannot establish independent custody, administrator
authority, unchanged history at apply or permission to remove any archive.

## Custody reference continuity on 17 December 2026

At `e913219dc` the [Unix reader](../../internal/machines/teardown_inventory_custody_files.go)
holds the reference and signed envelope open together. It verifies both
twice per custody read, including the envelope device and inode in the
reference. Both files require single links, mode 0600 and private mode
0700 parent directories belonging to the issuer. The reader compares the
names, open descriptors and change times on both passes. A replacement
reference with identical bytes during a read now invalidates both outputs.

The [reference fixture](../../internal/machines/teardown_inventory_custody_reference_integration_test.go)
checked ten cases, including a stable read, replacement, content changes,
permissions and cancellation. All seven selected tests passed three
shuffled runs with the race detector and disposable PostgreSQL 16.16.
All six joint Linux tests also passed.

The reference file identity is pinned for one read. Across restarts the
issuer must independently retain the reference digest and trusted original
observation. These checks do not prove independent custody or establish
the current authority of either administrator.

## Custody through the final witness reply on 17 December 2026

At `d27f9b645` the [restart fixture](../../internal/machines/teardown_inventory_paired_process_integration_test.go)
keeps the original reference and signed envelope open across all four
custody checks. It compares both identities and the issuer record again
after the last witness reply, immediately before sending the signature.

The fixture replaced the reference with identical bytes after signing,
first before the fourth custody check and then while the tenth witness
request awaited its reply. Both responses were withheld. After each
restoration a new responder needed a new challenge and ten fresh witness
observations. Each run checked ten successful challenges, one export
and refusal after either administrator lost platform privileges.

Seven tests passed three shuffled runs with the race detector against
disposable PostgreSQL 16.16. The test database stopped. The supervisor
still supplied the trusted reference digest and original observation.
Independent retention between processes and installed revalidation
under the DATA lock remain unverified. No apply authority was granted.

## Locked review digest on 17 December 2026

At `0ec14874a` each [custody check](../../internal/machines/teardown_inventory_custody_files.go)
compares the signed record digest with the digest saved from the original
locked node review. The private issuer record has a separate pin.
The [restart test](../../internal/machines/teardown_inventory_paired_process_integration_test.go)
supplied a correctly signed envelope for the same observation and plan
commitment but a different node review. The responder refused that
envelope and a missing digest before signing.

Seven PostgreSQL 16.16 tests passed three shuffled runs with race
detection. All six joint tests passed, including both enrolled handoffs.
The test parent still controls the anchors. This does not demonstrate
independent retention after supervisor loss or authorize installed apply.

## Issuer checks at signature boundaries on 17 December 2026

At `b664d4784` the [Unix responder](../../internal/machines/teardown_inventory_paired_responder.go)
keeps the original private record, custody reference and signed envelope
open. It checks all three identities, the caller deadline and the signed
time window immediately before calling the signer and before returning
the result. The restart harness supplies the process pipes and fault
timing. The issuer performs the file checks.

The [restart regression](../../internal/machines/teardown_inventory_paired_process_integration_test.go)
replaced the reference with identical bytes during the sixth witness
reply. Before the fix the expected refusal was missing. With the fix the
responder refused before requesting a signature. During the tenth reply,
separate runs replaced the record, replaced the reference and withheld
the envelope. Each returned an empty refusal. A new process with a fresh
challenge succeeded after restoration.

Seven tests passed three shuffled runs with race detection on PostgreSQL
16.16. All six joint inventory and handoff tests passed. The supervisor
still supplies the original trust pins. Independent custody and installed
revalidation remain open.

## Issuer anchor on 17 December 2026

At `751ff7ab2` the [issuer anchor](../../internal/machines/teardown_inventory_paired_anchor.go)
records one installation’s scope, two administrator identities and
verification keys, audit predecessor, witnessed observation, record
and reference digests, locked-review digest, witness key and response
key. The canonical file is at most 16 KiB. It contains no database
credentials, paths, private keys or plan. The responder requires the
SHA-256 digest from a separate trusted source before opening either
database pool. It holds the anchor through signing and the final reply.

The [process fixture](../../internal/machines/teardown_inventory_paired_process_integration_test.go)
reused the same file across fresh processes. Each successful challenge
required five fresh comparisons with the supervisor’s separate installation
scope and ten witness replies. A wrong digest, missing locked review,
identical file replacement during the last witness reply, a foreign
installation at startup and a change at the fifth comparison all blocked
the response. The final count assertion passed a further restart run.

Eight tests passed three shuffled runs with race detection on PostgreSQL
16.16. All six joint inventory and handoff tests passed. The private test
pipe models the current scope source. The supervisor still provides the
trusted digest and test keys. Independent retention after supervisor loss,
authenticated transport and installed revalidation remain unverified.

## Custody window and selector continuity on 23 December 2026

The [custodian tests](../../internal/machines/teardown_inventory_paired_challenge_test.go)
used a simulated clock and a request deadline longer than the signed
export window. The private responder previously signed before issuance
and at expiry, returned a signature after expiry during signing and
allowed a delayed reply to refresh scope at expiry. It now checks the
export window around signing and the reviewer checks again after transport.

The [issuer test](../../internal/machines/teardown_inventory_issuer_input_test.go)
also reproduced loss of the original selector after the last refresh.
Both omission and reopening the same pinned file now break the binding.
These fixture checks confer no installed apply authority.

## Signed custody checks on 17 December 2026

At `05fca40f0` a [separate fixture process](../../internal/machines/teardown_inventory_custodian_integration_test.go)
retained the original anchor and generated its own signing key. The
private key stayed in that process across reviewer restarts. A separate
descriptor supplied the reviewer with the public key, installation pins
and review challenge. The review request no longer carries an anchor
digest.

The [signed challenge](../../internal/machines/teardown_inventory_paired_challenge.go)
binds a fresh nonce, key, all five installation pins, review challenge,
scope digest and retained anchor digest. The custodian reads the current
scope on both sides of signing. The reviewer checks the returned digest
against the canonical anchor and excludes key reuse before opening either
database pool. A successful response required six custody challenges,
including five subsequent scope refreshes, plus ten assignment witness
replies. The fixture rechecks both administrators against the database.

Nine tests passed three shuffled runs with race detection on PostgreSQL
16.16. All six joint inventory and handoff tests passed with the Linux
comparator. A changed installation or schema failed before SQL access.
A change during the second scope read on the sixth challenge prevented
the response. The supervisor still provides initial trust and simulates
the current scope observations. Retention after supervisor loss,
production provisioning and installed revalidation remain open.

## Enrolled cold plan on 17 December 2026

At `5700ee54c` the [cold pair test](../../internal/machines/teardown_inventory_joint_integration_test.go)
used a disposable PostgreSQL ticket and its reserved node ID. Before
redemption the [Linux bootstrap](../../internal/nodeteardown/joint_install_bootstrap_linux_test.go)
recorded the exact installation file, journal and DATA identity under
lock. Both reviewers reopened that installation. PostgreSQL accepted
the qualification receipt from the fixture and supplied its epoch and
acceptance times.

The [enrollment check](../../internal/machines/teardown_joint_source_integration_test.go)
read the consumed ticket and selected qualification again. A separate
simulated witness checked the cold history against the original audit
tip and then the approved successor. These checks ran on both sides
of custody signing. Each successful plan response still required ten
issuer witness replies. Demoting the second administrator stopped the
first custody challenge before the restarted issuer opened its pools.

Changing the consumed ticket's certificate before signing prevented a
signature. Changing it after signing withheld the response. Restoring
the original bytes allowed a fresh challenge after each refusal. All six
joint tests passed with race detection on the PostgreSQL side.

The Linux identity and smoke evidence remain synthetic. The supervisor
uses the installation observation from reviewer startup between local
walks. The DATA lock does not span the entire exchange. Warm and mixed
histories still use simulated enrollment. Independent custody and a
fresh locked check at installed apply remain open. No retained archive
participated.

## Linux client identity on 17 December 2026

At `3f31ebf4b` the [cold pair bootstrap](../../internal/nodeteardown/joint_client_linux_test.go)
used the Linux node client to generate its own key and certificate
request. The original installation plan fixed the expected node,
loopback HTTPS origin, server certificate and node issuer before
redemption. A disposable TLS handler accepted a placeholder ticket and
forwarded the public request to the PostgreSQL supervisor. Only that
supervisor held the real test ticket. The private key stayed in Linux.

The client reopened without the placeholder ticket. Its identity file
remained byte identical. The fixture copied those bytes into the service
account's state directory. After enrollment and at each reviewer startup,
the [locked comparison](../../internal/nodeteardown/joint_client_observe_linux_test.go)
checked the original DATA directory, ownership and permissions, derived
configuration, both trust files, client key, certificate and request.
PostgreSQL compared the node ID and both public fingerprints with the
consumed enrollment.

Seven Linux tests passed three shuffled runs. The identity test refused
changes to the key, request, node, issuer, URL and server trust hash,
plus a duplicate node field. All six joint tests passed with race
detection on the PostgreSQL side. Both vet checks, four administrator
guards and two paired message tests passed.

The client used a private state directory before the copy. This covers
the initial identity only. The test did not run systemd, switch to the
service account, rotate credentials or exercise an installed control
plane. Each observation held its own DATA lock. A fresh comparison
through installed apply and independent custody remain open.

## Locked client review on 17 December 2026

At `8f536adac` the [plan reviewer](../../internal/nodeteardown/inventory_client_linux.go)
held the source configuration, derived node configuration, both CA files
and the service identity under the original installation's DATA lock.
It checked the named files against the open descriptors and verified
the certificate again after each signed response. The [identity reader](../../internal/nodeclient/enrollment_review.go)
verified the key against the request and certificate. Only their public
fingerprints crossed the comparison boundary.

The cold pair used a consumed ticket and a Linux client. A changed
expected certificate stopped review before the first plan challenge.
Replacing the identity with an identical copy during a genuine signed
response blocked that response. Restoring the original file required
a new challenge. The cold run made 19 refreshes including 11 plan
challenges. Warm and mixed fixtures still used synthetic identities
and 17 refreshes each.

All six joint tests passed with race detection on the PostgreSQL side.
Twenty refusal cases passed three shuffled race runs. Eight Linux ARM64
tests passed three runs including 22 file cases and seven client cases.
Both vet configurations, four administrator guards and two paired
message checks passed.

This comparison covers initial enrollment only. It refuses later
heartbeat sequences, pending rotation and qualification state. Independent
custody and a fresh installed check of each installation's two active
administrators and exact signed export and workspace history under the
DATA lock before apply remain required. Unassigned history blocks
teardown. No archive changes were authorized or made.

## Command receipt on 17 December 2026

At `48699d1f5` the cold pair used a [ticketless client](../../internal/nodeteardown/joint_command_linux_test.go)
in a fresh Linux process. It copied the verified identity and trust files
into private scratch. The original installation remained under the DATA
lock. The [loopback relay](../../internal/nodeteardown/joint_command_server_linux_test.go)
reused the bootstrap URL and server certificate. It required mutual TLS
and checked the enrolled leaf and node on each request.

1. Before passing the acknowledgement to PostgreSQL, the relay verified
   that the sole inbox entry matched the assigned command digest.
2. The client received an `assignment_received` receipt with execution
   false. The fixture compared the saved command and receipt with the
   SQL response, closed and reopened the client, then checked both files
   again. No second command was delivered.
3. Before the [SQL supervisor](../../internal/machines/teardown_inventory_joint_integration_test.go)
   authorized start, the child confirmed the accepted qualification
   generation and original identity again.

All six joint tests passed in 42.365 seconds with race detection on the
PostgreSQL side. Linux ARM64 integration vet passed for the three affected
packages. Four administrator guards and two paired message tests passed.
The inbox tests require Linux openat2. After macOS refused the journal
operations, eight tests passed three shuffled runs on Linux ARM64.

This covers the first cold assignment only. The client reopened in the
same process. The relay used store methods and the runtime remained
simulated. The test did not exercise installed HTTP handlers, service
restart, client heartbeat acceptance or execution. Independent custody
and installed review through apply remain open.

## Qualified client comparison on 17 December 2026

At `ddaebec88` a separate [client reader](../../internal/nodeclient/enrollment_review.go)
checks a settled Linux qualification against the supplied capture digest.
It verifies the original key, request, certificate and trust inputs. It
rejects pending rotation, missing provenance, incomplete progress, a
retirement or fence, inconsistent receipts and imprecise timestamps.
Initial enrollment still requires sequence zero and no qualification.

The client saves its sequence before sending a heartbeat. To distinguish
that write from an accepted heartbeat, the [issuer](../../internal/machines/teardown_qualified_client.go)
compares the sequence with PostgreSQL in the same repeatable-read
snapshot as both administrator checks and the released history.
It requires the original consumed ticket and active certificate,
the selected challenge, request key digest, generation, epoch, receipt
and all four challenge and acceptance timestamps. A newer acceptance
or a conflicting compacted anchor blocks the response. The restricted
reader needs no additional enrollment privileges.

The [qualified commitment](../../internal/teardownproof/qualified_client.go)
binds this public observation and the existing paired plan commitment.
A signature over the original plan alone cannot answer a qualified
challenge. The cold issuer test advanced the sequence during signing.
The issuer withheld the response, refused a new request with the old
sequence before signing and accepted a fresh comparison at sequence two.

The local reader and message tests passed three shuffled race runs.
The PostgreSQL 16.16 test passed three race runs with 18 mismatch cases,
a heartbeat advance, a replacement qualification and revocation.
All six joint tests passed in 43.065 seconds with race detection on the
PostgreSQL side. Linux ARM64 integration vet, the historical reader guards,
four administrator guards and the paired message checks passed.

The cold issuer test derived its qualified observation from fixture
records. The Linux reviewer still used the initial identity. Matching
the actual persisted client to the signed helper capture and verifying
the qualified response under the original DATA lock remain open.
Historical agreement confers no current readiness or apply authority.

## Locked qualification comparison on 17 December 2026

At `78d723998` the Linux reviewer retained the signed acceptance across
three workspace walks. With DATA locked, it reread the helper capture,
acceptance, operation intent and receipt through the held workspace
descriptor before and after the issuer response. It compared the client
with the capture digest, node, challenge, epoch, generation, receipt and
exact acceptance and validity times. A missing acceptance or a different
epoch stopped the comparison before a challenge reached the issuer.

The cold fixture completed 20 refreshes, including 11 original plan
challenges and one qualified plan challenge. A separate writer signed
the qualified commitment. The in-process issuer reopened both custody
records and checked the SQL client and both administrators. Linux verified
the signature over the qualified commitment and fresh nonce. A response
for the original plan alone cannot answer this challenge.

The fixture first replaced the enrolled file and the planner refused the
changed inode. The passing test staged synthetic qualification progress
on the existing disposable inode using the SQL challenge and helper
receipt, then restored the enrolled bytes before unlocking. This leaves
the real client's atomic save, restart and independent observation of
its qualified state open. The comparison grants no apply authority.

All six joint tests passed in 43.778 seconds with race detection on the
PostgreSQL side. Ten Linux review tests passed three shuffled runs.
The signed acceptance reader passed three Linux runs with a private
writable home after the initial container lacked a writable fixture path.
Linux ARM64 integration vet, four administrator guards and the two
paired message tests passed. No installed archive was involved.

## Qualification restart on 17 December 2026

At `42f8e1873` the cold Linux client used its own request key and
heartbeat capabilities. PostgreSQL issued the challenge to the enrolled
certificate. The first client saved sequence one and the started challenge,
then exited after a retryable helper interruption. A new process verified
that the saved state contained neither a receipt nor an acceptance. It
opened the same private directory without a ticket and sent sequence two.

The fixture supervisor had submitted the simulated helper's receipt
while the client was down. The resumed client sent identical bytes and
recovered the same SQL acceptance. It checked the recorded helper grant,
saved the binding and reopened the command inbox. The locked reviewer
used these saved identity bytes and compared the client-generated request
key digest and sequence with the SQL observation. A third heartbeat during
signing invalidated the response.

The standalone Linux persistence test passed three shuffled runs, including
refusal after acceptance but before helper binding. All six joint tests
passed in 44.155 seconds with race detection on the PostgreSQL side.
Linux ARM64 integration vet covered the client, reviewer, helper and issuer.
Four administrator guards and both paired message tests passed.

The client wrote to private fixture storage. The test copied those bytes
into the disposable service identity inode under DATA and restored the
enrolled bytes before unlocking. The helper replayed a recorded grant.
A fresh authorization from the installed helper and control plane,
direct review of the service's own saved state and installed apply remain
open. No retained installation took part.

## Qualified issuer restart on 17 December 2026

At `46a01c60e` the issuer recomputed the approved enrollment digest in
the same repeatable-read snapshot as the qualified client comparison and
the two administrator checks. It used the original installation pin, the
ticket pool and request key hashes, expiry and consumption times and the
unrevoked node state. The client's qualification request key is separate
from the ticket request key. Replacing an accepted qualification within
the same epoch still required a new enrollment digest.

In the cold joint test, a new process received the enrollment pin through
a separate supervisor descriptor. The challenge carried the client's
public observation. The supervisor checked the original plan commitment
on each scope read. The issuer reopened the qualified custody envelope,
reference, anchor and signed export. A successful answer required ten
witness challenges and six custody scope requests. The Linux reviewer
verified the qualified response while holding the original DATA lock.

The test refused a missing enrollment, client or original custody file,
a changed client sequence and administrator demotion. Replacing the
reference before signing, losing the envelope after signing or changing
the installation at the last scope check prevented disclosure. Restoring
the original evidence allowed a new challenge.

PostgreSQL 16.16 passed three shuffled race runs of the qualified client
test with 21 negative cases per run. Separate race tests passed for
enrollment, paired history, issuer restart and ordinary handoff.
All six joint tests passed in 48.597 seconds with race detection on the
PostgreSQL side. Linux ARM64 integration vet, historical qualification
reader checks, four administrator guards and two message tests passed.

The fixture supervisor still provisioned the trust selector. The real
deployment needs independent custody and a fresh check through installed
apply. No inventory-backed apply or archive change was authorized.

## Retained issuer selector on 17 December 2026

At `9899435b8`, the qualified issuer reads its custodian key,
installation, challenge, enrollment and anchor digest from a canonical
private file of at most 4096 bytes. The supervisor supplies the expected
digest separately from the request. The issuer holds the file and its
directory through signing and the final witness reply.

Previously the supervisor supplied the enrollment in memory. Selecting
legacy mode solely by the absence of a file and client would allow a
qualified restart to enter legacy handling. The fixture now retains the
mode at bootstrap. Omitting both inputs, either input, the path or the
digest caused refusal before any custody query. A missing file or wrong
digest also stopped the exchange. Replacing the file with identical
bytes at the sixth or tenth witness request prevented a response.
Restoring the original file allowed a fresh challenge.

Three shuffled race runs passed for the selector codec, anchor comparison
and file lifecycle. All six joint tests passed in 62.983 seconds with
race detection on the PostgreSQL side. Four PostgreSQL 16.16 race tests
passed for enrollment digest, paired enrollment history, ordinary handoff
and issuer restart. Linux ARM64 integration vet, four administrator
guards and both paired message tests passed.

The fixture supervisor still holds the independent digest. Recovery
after losing that supervisor and custody on an installed host remain
unverified. Each original installation still requires its own two
administrators and a fresh check of the signed export and unchanged
history under the DATA lock before apply. No apply was exercised.

## Custodian digest after publisher exit on 17 December 2026

At `2c218f9e1` the disposable custodian derived the selector once from
the enrollment and the original installation anchor. A separate process
wrote the canonical file, synced the file and directory and exited. The
test harness discarded the publication bytes and cleared the enrollment
pointer. Each new qualified issuer read the expected 32-byte digest
through a separate pipe whose only writer was the surviving custodian.
The supervisor supplied the path and scheduled one read per process.

A second publisher changed the certificate digest and produced another
canonical file that passed its own local digest check. The issuer refused
that file before the first scope request. Empty, truncated and incorrect
digests also stopped the exchange. A fresh challenge with the original
file succeeded. The existing pre-sign and final witness substitution
checks still ran.

The six joint tests passed in 50.611 seconds with race detection on the
PostgreSQL side. Four separate PostgreSQL 16.16 race tests passed for
issuer restart, enrollment digest, paired history and ordinary handoff.
Linux ARM64 integration vet, four administrator guards and the two
paired message tests passed.

This covers publisher exit and serial issuer restarts. The harness
still selected the descriptors and provided the initial enrollment.
The custodian, witness and harness survived. Recovery after losing
them, installed key custody and fresh authorization at apply remain
open. No retained archive was needed.

## Service account restart on 17 December 2026

The cold paired fixture ran the client with the service UID and GID
and no supplementary groups. The parent held DATA, checked the original
enrollment around the exchanges and verified the helper records. A
directory descriptor gave the worker access to its own state and public
trust roots while DATA and the workspace remained private.

The first worker persisted the pending challenge. A second worker
reopened that state without a new ticket, resumed the heartbeat and
processed the command inbox. The parent checked the saved file against
the SQL qualification and signed helper acceptance.

The fixture exchanged the saved identity file with the reviewed one
under the lock. The first plan rebuild detected the changed inode and
stopped before the issuer challenge. After restoring both files, the
fixture wrote the same qualified bytes into the original disposable
inode for the successful comparison and restored its enrollment bytes.

This leaves a separate test for a new plan built against the installed
service's saved file from the start. The private enrollment copy,
recorded helper grant and test relay cannot establish fresh installed
authority. No apply or archive change was exercised.

## Fresh review of the saved identity on 17 December 2026

At `daa13b41b` the [Linux reviewer](../../internal/nodeteardown/joint_fresh_linux_test.go)
held DATA while it exchanged the two disposable identity files. The
service-written file stayed in the original installation directory from
the first blocked build through the final rebuild. The reviewer compared
both the blocked plan and the independently built candidate with their
predecessors. Only the identity inode and resulting digest changed.
The old record remained intact. Neither that record nor its digest
paired with the new file reached the plan challenge.

Three new inventory walks checked the same signed export. The
[supervisor](../../internal/machines/teardown_inventory_joint_integration_test.go)
verified the unchanged installation, request, graph, signature and
response key. It retained a separate record digest and commitment
before reading the challenge. A restarted issuer refused the previous
selector, then answered with the new one. The reviewer compared the
plan on both sides of that response and restored the original files
before unlocking. Demoting one administrator blocked both reviews.

The supervisor received the new plan digest from the reviewer. It did
not reconstruct the Linux plan independently. The same two approvals
covered the export, with no separate administrator signatures on the
new plan. Installed service state, independent custody and a fresh
apply check remain open. No retained archive was changed.

## Reopening qualified custody on 17 December 2026

At `0b3d6f95e` the [read-only restart path](../../internal/machines/teardown_inventory_reopen.go)
receives the original installation identity, challenge, public key,
file locations and access to a current digest service from a trusted
operator. The reviewer supplies only a nonce. The custodian opens the
selector against the independent digest, uses it to check the retained
anchor and verifies the installation, enrollment fields and role keys
before requesting the current scope. It keeps both files open through
signature verification. Both scope observations require the same current
digest before and after the read and an unexpired export.

The [process test](../../internal/machines/teardown_inventory_reopen_process_test.go)
started a fresh child per challenge. The parent retained the signing
key and checked the exact message before signing. With unchanged files,
the first child succeeded, the second refused a mismatched digest before
reading scope and the third succeeded with the original digest. Separate
[record checks](../../internal/machines/teardown_inventory_reopen_test.go)
refused a consistent selector and anchor for another review. The
[change tests](../../internal/machines/teardown_inventory_reopen_change_test.go)
withheld responses on replacement of either file, changes to scope or
digest, cancellation and signing failure.

The test supervisor supplied the current scope and digest and remained
alive. This does not verify installed custody, recovery of the supervisor
or simultaneous restart of the issuer and custodian under the DATA lock.
Each installation still needs its own two active administrators. Before
apply the control plane must recheck both administrators and unchanged
workspace history against the exact signed export under the original
installation's DATA lock. Unassigned history blocks teardown.

## Joint issuer and custodian restart on 17 December 2026

At `87e8923dc` the [Linux reviewer](../../internal/nodeteardown/joint_fresh_linux_test.go)
held DATA while comparing the service-written identity against its own
newly retained plan. The prior review's selector failed before a custody
request. One issuer then completed a control exchange and exited. A new
issuer answered the Linux client's nonce. Each exchange required ten
assignment witness observations and six fresh custodian processes.

The [operator fixture](../../internal/machines/teardown_inventory_joint_reopen_integration_test.go)
retained the original digest and signing key outside these processes.
It rejected repeated nonces across restarts. Every successful child
opened the retained selector and anchor, obtained five current digest
readings and compared scope twice around signing. The supervisor checked
the exact message before signing. Each child exited before the supervisor
forwarded its response. The Linux client verified the response and
finished the comparison with the plan still blocked.

A separate control demoted one of the two administrators. Both qualified
plans were refused. For the service plan the original custody record
remained readable and the first scope check stopped the exchange before
signing. Restoring the administrator in the disposable database allowed
the same plan to pass again. The controls after the Linux comparison
do not establish authorization at apply.

The supervisor, signing key and witness survived. The run did not test
recovery of those authorities, a deployed operator service, or teardown
of an installed node. No retained archive was read or changed.

## Reopening a retained paired review on 17 December 2026

At `6bc89c5a0` the [Linux reviewer](../../internal/nodeteardown/inventory_retained_linux.go)
starts a new planner for a retained record. The caller supplies the
original installation, installation plan path, record path and record
digest independently. The planner rebuilds the blocked plan under DATA
and repeats three history walks against the signed export. It reopens
the record and installation plan and checks both files, the installed
client, blocked plan and workspace history before and after the
plan-specific challenge. The result is success or refusal. No applicable
plan leaves the reviewer.

In the [joint fixture](../../internal/nodeteardown/joint_fresh_linux_test.go)
one exclusive lock covered record creation, a separate comparison and
a further attempt during an authority outage. The issuer answered three
new history challenges before the qualified plan challenge. On the last
attempt the authority returned its previous observation with a timeout.
The reviewer refused before requesting another signature. The fixture
counted eight builds and sixteen drain checks across the three steps.

In this earlier fixture the caller retained the local observation,
installation inputs and lock. The [later reviewer](#rebuilding-local-history-on-17-december-2026)
reconstructs the observation under the original lock.
The fixture supplies the authority callbacks. Installed input collection
and a fresh check immediately before apply remain open. The comparison
cannot authorize archive changes.

## Rebuilding local history on 17 December 2026

The retained reviewer now takes the exact decision bytes, independent
qualification challenge and execution key, and the expected receipt
digest. It checks the decision against the input and file hash. Under
the DATA lock it compares the original installation identity and journal
before consulting the authority. The installed smoke profile selects
the workspace. The [journal reader](../../internal/nodeteardown/inventory_journal_linux.go)
derives owners from deleted snapshots and forks and verifies the accepted
generation and terminal receipts through the pinned directory.

The reviewer compares the qualification on each authority read. The
three history walks must agree with the first workspace descriptor,
mount and receipt. The final plan check repeats the installation
comparison. The reviewer returns no applicable plan.

The [fixture](../../internal/nodeteardown/joint_fresh_linux_test.go) discarded
the original owner observation. It refused a different DATA identity,
a wrong receipt and a change to the decision bytes before any further
authority read. The comparison with the original inputs succeeded.
An authority outage still blocked the next attempt. One lock covered
ten builds and eighteen drain checks. The fixture supplied independent
inputs and callbacks. An installed issuer and fresh checks of both
administrators immediately before apply remain unverified.

On 22 December `a4abd6700` separately substituted a well-formed challenge
and a newly generated execution public key. Both attempts stopped before
any additional authority read, remote history refresh or signing request.
One DATA lock covered twelve builds and twenty drain checks. All six
joint Linux and PostgreSQL tests passed with race detection on the
PostgreSQL parent. The authority callbacks remain local fixtures.

## Qualified issuer inputs on 17 December 2026

The [issuer](../../internal/machines/teardown_inventory_paired_responder.go)
takes its authority key, installation and challenge from a separately
pinned selector. A fresh signed reply identifies the anchor to open.
The issuer compares the anchor with both the reply and the selector.
It holds the two files and their immediate directories while refreshing
the review scope. Before and after each refresh it checks those files,
the original review context, the individual request and the export
lifetime. Cancelling the review invalidates a request even when the
request has a separate deadline.

The [process test](../../internal/machines/teardown_inventory_paired_process_integration_test.go)
observed three scope requests when the selector changed before signing
and five when the selector or anchor changed after signing. The
successful exchange made six. The supervisor still provides the
independent pins and custody transport. This reader cannot authorize
apply or assign history to a different installation.

## Conflicting qualification history on 22 December 2026

At `220ab583c` the [PostgreSQL test](../../internal/machines/teardown_qualified_client_integration_test.go)
used two rollback-only transactions. The first copied the selected
acceptance into the anchor ledger while its live row remained. The
second restored the earlier selection and deadline after another
acceptance in the same epoch. Both comparisons returned a conflict.
After rollback the original and renewed selections respectively passed
with their own enrollment digests.

The race test passed on PostgreSQL 16.16. A temporary Go overlay
disabled the newer-acceptance and anchor exclusions. Exactly those two
cases then accepted conflicting history and failed the test. This covers
synthetic history only. Installed review under the original DATA lock
and authorization through apply remain open.

## Installation approval isolation on 22 December 2026

At `b28c2afa3` the [two-administrator test](../../internal/machines/teardown_inventory_approval_integration_test.go)
held the signed inventory, plan, assignment history and two administrator
keys constant. A second synthetic installation used different DATA,
intent, completion and enrollment digests. The same administrators signed
each statement separately. Each pair verified only for its own installation.
Both directions rejected a transferred pair and either mixed pair.
The prior-plan, unassigned-owner and empty-inventory refusals also passed
in a seven-test race run with PostgreSQL 16.16.

This isolates approval verification. It does not assign the same history
to two installations or demonstrate two installed releases. Each history
still needs independent attribution under its original DATA lock and a
fresh control-plane check of both administrators and unchanged history
before apply. Unassigned history blocks teardown. No archive was changed.

## Ordinary and mixed history plan responses

The private issuer checks the exact signed export, original installation
plan file, intent, completion, DATA identity and independent response key.
The request and workspace graph must match the independently retained
commitment. The tenth field binds the canonical successor checkpoint,
including the assignment projection. A nonce belongs to the plan response
only. A custody commitment cannot stand in for a fresh response, and the
existing plain response uses a different signing domain.

Four custody reads bracket the witnessed database checks and signing.
A missing commitment, changed history or loss of administrator status
blocks the response. Each installation still needs its own two-admin
review. The issuer alone cannot establish that the node holds the original
DATA lock. Unassigned history blocks teardown.

The private Linux comparison runs only when the ordinary planner already
accounts for the workspace. It hashes the complete encoded plan, keeps the
plan inside the locked callback and returns only evidence for independent
custody. The paired exception remains separate.

On confirmation, the reviewer acquires the original DATA lock again.
Before contacting either authority it compares the plan file hash, install
file, intent, completion and DATA identity with the retained values.
Each of three workspace walks needs a new signed plan response and an
independent assignment witness. A plain response cannot satisfy this
request. The reviewer repeats the installation checks around the single
rebuild and after the final checkpoint read, then compares all ten fields
and the commitment. A changed request or workspace graph fails review.

These private comparisons cannot authorize apply. Production custody and
installed verification remain open. Any future apply still requires fresh
confirmation under the original lock without an intervening unlock.

## Reopening ordinary assignment evidence

The [assignment record](../../internal/teardownproof/assignment_record.go)
contains a version header, the commitment and ten fixed-width fields.
The 391 bytes contain no applicable plan, signed history or administrator
names. Keep the whole-file digest independently. Decoding also requires
the original observation and an exact match to the canonical encoding.

The private Linux reviewer opens the record outside DATA under the
original installation lock. It retains the descriptor and checks the
named file and digest on both sides of each request for a signed response,
around the rebuild and after the last checkpoint. Replacing the file
with an identical copy must stop review. The joint test uses an independent
calculation by its database parent from the earlier fixture baseline.
This tests the record protocol only. A durable independent custodian
and installed demonstration are still required.

## Issuer custody for ordinary and mixed plan challenges

The [issuer](../../internal/machines/teardown_inventory_assignment_file.go)
opens its own 391-byte record with an independently supplied digest.
It checks the private directory and file throughout each challenge.
Each custody lookup derives the commitment from the decoded record
and requires the full requested plan to match. A witness can block
after the last lookup before or after signing. The issuer rereads
the held record before calling the signer and before returning the
signature. A byte-identical replacement must fail both checks.

The joint fixture keeps the issuer copy separate from the node copy.
For [restart](../../internal/machines/teardown_inventory_assignment_restart.go),
retain a second private file with the exact export body, its detached
signature and both administrator signatures in approval order. At
handoff, independently retain the SHA-256 digest of each complete
file, installation and review scope, administrator and inventory keys,
prior audit tip, witnessed successor, witness key and response key.
Neither file nor an incoming challenge can supply that trust.

Reopening checks the original signatures and the installation binding.
The export event must immediately follow the approved tip and leave
the assignment projection unchanged. Each challenge still requires
fresh witness, scope and database checks. The issuer rechecks both
files before signing and before returning the result. Descriptor
checks cannot exclude concurrent writers. Durable independent custody,
installed verification and fresh confirmation under the original
DATA lock remain required for each installation.

### Assignment anchor recovery

An issuer can recover those inputs from a third private file. The
[anchor format](../../internal/machines/teardown_inventory_assignment_anchor.go)
uses a versioned prefix and canonical JSON, together at most 16 KiB.
Retain its whole-file digest independently at handoff. The issuer
rejects a stale digest before contacting the witness. It checks the
original descriptor, canonical path and decoded anchor alongside
the plan and export through signing and disclosure. The digest
authenticates content. It cannot distinguish an identical copy
installed before the first open.

The [custodian fixture](../../internal/machines/teardown_inventory_assignment_custodian_integration_test.go)
receives the original anchor digest, installation, review challenge and
plan record digest once at publication. It generates a separate signing
key and retains that record in memory across nine serial issuer processes.
The supervisor supplies its public key and the expected selectors to
each issuer. Each lookup opens a [fresh Unix stream](../../internal/machines/teardown_inventory_assignment_socket.go)
in a private directory. The issuer sends exactly 32 nonce bytes and
half-closes its write side. It requires one canonical JSON reply of at
most 8192 bytes followed by EOF. Cancellation closes the stream. The
earlier of the review deadline and two seconds bounds the exchange.
The issuer verifies a [signed response](../../internal/machines/teardown_inventory_assignment_custody.go)
before opening the anchor and again at each of four live scope lookups.
The first check also compares the canonical anchor and excludes reuse of
the inventory, administrator, witness and response keys.

A valid signature alone is insufficient. On the eighth issuer's fifth
challenge, the fixture signs a different anchor digest with the original
key. The issuer must withhold its answer before the last scope request.
The ninth issuer must verify the original record without republishing.

This fixture exercises process separation under trusted provisioning.
It loses its state when the custodian exits. Independent durable storage,
trusted key distribution, live scope and witness services and installed
DATA verification remain necessary. A failed lookup grants no authority
to reconstruct the digest from the local files.

### Reopening assignment custody on 25 December

The [restart reader](../../internal/machines/teardown_inventory_assignment_reopen.go)
uses the independently retained digest from successful publication.
Each challenge reopens the private anchor and compares the installation,
challenge and exact plan digest to the operator's configuration. The
reader checks the current digest before and after each scope read,
on both sides of signing. It verifies the returned signature and
withholds the proof on expiry, file replacement or changed custody.

The [process test](../../internal/machines/teardown_inventory_assignment_reopen_process_test.go)
starts a fresh child for each challenge. The supervisor retains the
key, digest and scope. A change to the fifth digest lookup withholds
the reply even after signing. The next child can verify the original
anchor. This test assumes the supervisor survives. It does not prove
durable operator storage or replace fresh administrator and history
checks under the installation lock.

### Publishing the assignment evidence

At handoff the [issuer](../../internal/machines/teardown_inventory_assignment_publish.go)
checks three distinct, existing private directories before creating
any files. It writes the approved export first, the bound plan second
and the anchor last. Each exclusive create uses the open directory.
The issuer synchronizes each file and its directory, reads back the
contents and rechecks all three identities before releasing the digest.
The operator must provision the directories durably and exclude
concurrent writers. These checks cannot make three writes atomic.

Only a successful handoff can supply the digest for independent
retention. A collision, expired review, cancellation, failed readback
or close error withholds it. Preserve any partial files for review.
Never use a digest reconstructed from those files or overwrite them
on retry. Publication grants no permission to apply a plan.

### Changes after signing across issuer restarts

The [restart fixture](../../internal/machines/teardown_inventory_assignment_process_integration_test.go)
opens new database connections and the three private files in each
child. The supervisor signs once per challenge. On the fourth scope
lookup, after signing, it can revoke either administrator or restore a
reservation before the final assignment read. Two more issuers face
a change to the assignment ID of the original or restart command.
Each replacement is a valid command with a different digest. The
fixture restores the exact database payload before moving to the
next challenge. In each case the child
must return a conflict with no observation or signature while the
export is still live. The supervisor checks a new response after
restoring the disposable database. This exercises the response boundary
with a simulated witness and signer. It grants no installed authority.

### Custody of the complete disclosure list

The [retained disclosure reviewer](../../internal/machines/teardown_retained_disclosure.go)
requires a separate disclosure for every original installation, including
a single installation whose service paths have since been reused. The
[original installation check](../../internal/nodeteardown/retained_readback_linux.go)
compares that disclosure between two witnessed heads under the original
DATA lock. It rechecks archive and journal identities after the disclosure
and after the final response.

An independent custodian must retain the complete ordered list before
review. Each entry binds the teardown plan and receipt, installation and
enrollment pins, the two administrators and their keys, inventory scope,
audit predecessor and exact disclosure successor. The
[private challenge](../../internal/machines/teardown_retained_custody.go)
sends only a fresh nonce. The custodian signs the domain, nonce, custodian
public key and SHA-256 of the entire ordered list. The reviewer checks a
new signature before and after each successful disclosure read. Both
checks and the read share a ten-second limit or the remaining caller
deadline, whichever is shorter. A reordered list or a change at a later
position invalidates even the first comparison.

The fixture supervisor provides the baseline and disposable key.
Installed custody, key distribution and independent verification of the
original records remain open. No historical comparison substitutes for
live administrator and history checks or authorizes moving an archive.

### Cold installation observations on 25 December

The [cold pair observer](../../internal/machines/teardown_installation_cold.go)
requires a separate, independently pinned audit head for each phase.
It checks the locked installation before and after the review, obtains
two fresh witness responses and compares the full restricted audit chain
with the issuer's snapshot. It also checks the consumed enrollment and
current requester. After disclosure the caller must supply the exact
approved successor and both administrators must still hold their roles.
A source for the previous head cannot advance itself.

The [PostgreSQL fixture](../../internal/machines/teardown_cold_source_integration_test.go)
uses a redeemed ticket and disposable witness. All ten cases passed with
race detection, including rollback, missing approval, a changed final DATA
identity and second administrator demotion. The local observation is
simulated. The caller must still provide a trusted observer holding the
original DATA lock throughout and an independent handoff between phases.
This adapter does not authorize apply or cover warm or mixed histories.

### Final issuer snapshot on 26 December

The final witness and locked installation callbacks run without a SQL
connection. Either administrator can lose authorization while those
callbacks run. The observer now takes another read-only issuer snapshot
after both return. It checks the requester, the co-approver after
disclosure, the exact audit tip and the installation evidence before
returning a scope. A failed comparison or expired review returns no
scope. This check covers changes visible in that snapshot. The caller
must still revalidate under the original DATA lock before apply.

### Independent handoff after cold disclosure

The [cold release path](../../internal/machines/teardown_installation_handoff.go)
requires an exact predecessor before seeking two signatures. Only after
the disclosure commits does it ask a separate reader for the retained
successor. The reader receives no proposed audit hash. Only the next
sequence with a different hash and unchanged installation scope can
proceed. The reviewer keeps the original witness key and enrollment
evidence. It rechecks the approved event and successor against the
restricted audit history, fresh witness responses and locked installation.
The issuer still verifies the original audit prefix.

A failed comparison after commit withholds both the export and the
issuer's revalidation state. The disclosure remains consumed. A new
append cannot recover it. The caller must independently retain the
evidence, maintain the original DATA lock and authenticate the reader.
This path grants no permission to apply a plan.

### Local installation during cold disclosure

The [local observer](../../internal/nodeteardown/inventory_cold_linux.go)
runs within one blocked planner review. It pins the canonical installer
plan and requires the original open DATA descriptor and exclusive lock.
It checks the installation journal and rebuilds the blocked plan before
the review, on each request and after the callback returns. Losing the
lock, replacing the plan with identical bytes or changing the workspace
invalidates the review. The callback cannot reuse the observer later.

The caller must maintain exclusive ownership between samples and withhold
any disclosure result until the final check succeeds. These local checks
cannot authenticate a remote custodian. The standalone PostgreSQL cases
use a simulated observation. In the [joint handoff](../../internal/machines/teardown_cold_source_integration_test.go),
an [isolated Linux child](../../internal/nodeteardown/teardown_enrolled_joint_linux_test.go)
captures the installer plan and completion journal before ticket redemption.
After enrollment it holds the blocked planner's DATA lock through the
predecessor checks, disclosure commit, successor checks and recovery read.
The child receives no database credentials.

One case replaces the plan with identical bytes after the parent verifies
the single committed export. Both the issuer response and recovery must be
withheld. The original audit event must remain the only export. The stable
case requires recovery from the retained approvals and the same successor.
Both cases use disposable evidence and a simulated witness. Installed
review and independent custody remain open.

### Authenticating the cold disclosure successor

The [cold handoff](../../internal/machines/teardown_installation_handoff.go)
requires a separate custody key before seeking approval. It must differ
from both administrator keys, the inventory key and the assignment witness.
The [custodian](../../internal/machines/teardown_installation_custody.go)
receives only a fresh nonce and must supply its own retained observation.
It compares the observation before and after signing.

The signed message starts with the NUL-terminated domain
`shapebox/teardown-cold-successor-custody/v1`. It includes the custodian
and witness public keys, the SHA-256 digest of the Go JSON encoding of
the export pins and the paired revalidation message for that nonce.
The pins bind the installation, enrollment, ordered approvers and prior
audit head. The message binds the next audit head, export, approval,
qualification and original validity window.

After commit, two fresh custody responses must agree across the locked
installation and database checks. Recovery repeats both challenges with
the original approvals and cannot append another export. A failure
withholds the result while preserving the committed event. The operator
must still supply an independently retained record, signer and key.
The PostgreSQL test simulates retention from its own committed audit row.
It cannot establish independent storage or authorize teardown.

The private Unix [retained successor reader](../../internal/machines/teardown_installation_retained.go)
can answer a new challenge without querying the issuer database. The
custodian must provision the file path, digest, signing key and witness
identity independently. The file begins with the NUL-terminated domain
`shapebox/teardown-cold-successor-record/v1` followed by compact Go JSON
of the pins, paired observation and both public keys in declaration order.
The digest covers the complete file, at most 16 KiB.

The reader holds the private directory and single-link file open through
signing. It checks the original names, canonical bytes and digest before
and after signing. The [database fixture](../../internal/machines/teardown_cold_retained_integration_test.go)
seeds a file from the committed observation and constructs a fresh reader
for each challenge. This tests reader reconstruction within one process.
The process test below exercises the same record after exit.

### Cold successor custody across process exit

The private [Unix transport](../../internal/machines/teardown_installation_stream.go)
uses a connected stream for one challenge. The issuer sends 32 random
bytes and closes its write side. The custodian requires a nonzero nonce
and EOF before signing. It returns compact Go JSON containing the successor
and signature and closes the stream. The issuer limits the reply to 1,024
bytes, checks its canonical encoding and verifies the signature against the
approved export and fresh nonce. Each side caps the exchange at two seconds
and honors earlier caller deadlines.

The [PostgreSQL process test](../../internal/machines/teardown_cold_process_integration_test.go)
creates an ephemeral key in a child before disclosure. Each new reader
inherits one socket and opens the retained files without database settings.
The issuer waits for the reader to exit before accepting the response.
If the second reader exits after signing but before replying, disclosure
fails. Fresh readers can recover the single committed successor using
the original approvals. Changing the digest before recovery stops review
before any installation check.

The processes share a test account. The supervisor still supplies the initial successor
from the committed database observation. Independent storage, key custody,
transport provisioning and administrator approval remain operator inputs.

### Publishing the retained cold successor

The private Unix [publisher](../../internal/machines/teardown_installation_publish.go)
requires the original signed export, both approvals, an independently
retained successor and separate custodian and witness keys. It challenges
the witness and checks the restricted audit history, current administrator
roles and maintenance state before and after the exclusive file write.
It syncs the file and directory and compares the published bytes before
returning the digest for separate retention.

A late refusal can leave a file. Its presence does not authorize digest
reconstruction or replacement. The process fixture obtains its digest
from this publisher. The fixture derives both the initial successor and
the simulated witness observation from the same database. Installed
custody still requires independent provisioning and operator review.

### Retained inputs across signing on 25 December

The private Unix [custodian input reader](../../internal/machines/teardown_cold_inputs.go)
holds separate descriptors for the successor digest and witness public
key. Each file has exactly 32 bytes and one link, mode 0600 and a private
0700 parent. The reader compares the names, identities and contents across
signing and again before sending the response. A same-byte replacement
or parent exchange invalidates the challenge. The caller supplies the
signer separately.

The [process fixture](../../internal/machines/teardown_cold_process_integration_test.go)
also holds and rechecks its ephemeral signing seed. Changing that file
after signing prevented the recovery process from releasing a response.
The committed successor and approval count stayed unchanged. The fixture
uses one account and a simulated independent observation. Installed key
custody, independent provisioning and L14 review remain open.

### Detached assignment history on 25 December

The private Unix [witness reader](../../internal/machines/teardown_assignment_snapshot.go)
requires a retained checkpoint, a separate current head and the digest
of a complete snapshot. The snapshot contains cross-project data and
must stay with the custodian. A version line precedes the canonical JSON
head and one JSON line per audit row. The reader rejects histories above
16,384 rows or 4 MiB. Never trim older rows to fit.

For each publisher challenge the witness holds the file and its parent
open. Before and after signing it verifies the digest, replays the chain
from genesis, checks the retained row and compares the final position
with the supplied head. File replacement invalidates the response even
when the bytes match. No checkpoint advances automatically.

### Witness process restart on 25 December

The [process fixture](../../internal/machines/teardown_cold_process_integration_test.go)
takes two complete snapshots through the restricted PostgreSQL reader.
The first pins the history before disclosure. The second keeps that
checkpoint and adds the single committed export as its current head.
The supervisor supplies the second snapshot only after checking both
original approvals and the committed event.

A [fresh witness process](../../internal/machines/teardown_assignment_child_integration_test.go)
answers each issuer and publisher challenge. Its setup process creates
the ephemeral key and returns only the public key. The request contains
the nonce and node ID. The child receives no database settings and reads
its seed, pins and snapshot from private files. Both callers share a
nonce check in the test supervisor. The witness also checks its own
[reservation directory](#reserving-witness-challenges-across-restarts).

The supervisor and children share one account. The same database still
supplies the history and both positions. Independent provisioning, key
custody and a current operator observation remain necessary.

### Restoring a witness directory on 25 December

A consistent snapshot and its matching pins can both be old. The private
[assignment reader](../../internal/machines/teardown_assignment_inputs.go)
requires a separate current digest over the canonical pins. These bind
the retained checkpoint, latest head, snapshot digest and distinct
inventory, execution and witness public keys. The reader keeps the pins
file and parent open and verifies the bytes before reading history,
immediately before signing and again before returning the response.

The fixture supervisor reopens the retained digest and sends
exactly 32 bytes over a dedicated pipe to each new witness. Restoring
the entire earlier directory cannot select that digest. The request
still contains only a nonce and node ID. This protects the fixture
against directory rollback while the supervisor remains current.
A restarted supervisor needs independently authenticated current state.
The fixture does not establish that custody or review all installed
execution keys.

### Retaining witness digests after writer exit

A separate fixture writer [retains the reviewed digest](../../internal/machines/teardown_assignment_retention.go)
in a private directory for one disclosure. It creates the predecessor
exclusively and syncs the file and directory. Once the approved export
commits, a second writer checks the predecessor against the original pin
and creates a distinct successor the same way. Either failure requires
review of any occupied destination. Never retry by overwriting it.

The supervisor chooses the phase independently of the snapshot directory.
It waits for the writer to exit, opens the required files for each new
challenge and holds their descriptors through witness exit. It compares
the identities and bytes again before releasing a buffered response. Any
occupied successor blocks the earlier phase. The later phase requires
both files. Missing evidence cannot select a different phase.

The separately checked audit chain and approvals establish the connection
between the two observations. The stored digests alone cannot prove it.
The fixture still trusts the supervisor for the current phase and uses
one account. It cannot detect a coordinated rollback of all storage and
the supervisor. Independent custody and installed review remain open.

### Reserving witness challenges across restarts

The private [one-use responder](../../internal/machines/teardown_assignment_replay.go)
requires one protected directory per witness key across both disclosure
phases. Setup binds the empty directory to that key. The responder
verifies the supplied key against the reviewed pins, checks the snapshot
and exclusively creates a record named by the SHA-256 digest of the nonce.
It syncs the record and directory before signing and checks the record,
key and directory again after signing. Cancellation, signer failure and
lost responses consume the nonce. Recovery needs a fresh challenge.

The offline fixture limits reservations to 256 per key to bound storage.
A full directory stops signing. Never remove individual entries or reuse
a key with a fresh directory. The fixture assumes exclusive custody and
intact storage. An operator who can delete or roll back the directory
can defeat this check. Independent retention and installed recovery
remain open.

### Separate Linux witness accounts

The [isolated comparison](../../internal/machines/teardown_assignment_isolation_linux_test.go)
runs before the fixture database starts. The container has no network
and uses a private temporary filesystem. Three unprivileged user IDs
represent the issuer, witness and digest custodian. The [access checks](../../internal/machines/teardown_assignment_roles_linux_test.go)
require each role to open its own evidence and receive permission errors
when opening the other roles' files for reading or writing. The checks
also verify group membership, capabilities and the child environment.

The issuer chooses a fresh challenge. The custodian holds its predecessor
record open and sends the digest directly to the witness through a pipe.
The witness generates its own key during setup and reopens its private
seed and reservation directory for each challenge. The coordinator waits
for the custodian's final check before forwarding the signed reply. A
second exchange starts all three processes again with the same files.

The [successor fixture](../../internal/machines/teardown_assignment_successor_integration_test.go)
extends the accepted machine deletion with its completion receipt.
The custodian retains the second digest against the first. The Linux
comparison repeats the three account checks with both snapshots and
both custody records present. The witness must refuse the old snapshot
without reserving the fresh challenge and refuse a previously signed
challenge under the new digest. Both refusals require an empty response
before signing. The current snapshot must answer the fresh challenge
and another one after all three processes restart.

The privileged test coordinator provisions a synthetic history and can
access every directory. The PostgreSQL handoff still runs under one account.
Independent operators, installed keys and live approval checks remain open.

### Private assignment witness stream

The [one-shot Unix adapter](../../internal/machines/teardown_assignment_stream.go)
consumes a preconnected stream. The operator supplies the snapshot path,
pins, replay directory, witness public key, signer and current digest.
The request carries only a 32-byte nonce followed by a validated node ID
of up to 128 bytes. The sender closes its write side. Both directions
require EOF and honor the earlier of the caller deadline and two seconds.

The witness verifies the history and reserves the nonce before signing.
The reply contains a 64-byte signature followed by the canonical JSON
head, with a combined limit of 1,024 bytes. The client verifies the
signature against the requested nonce and pinned key. The issuer still
checks the installation scope and current position. The process fixtures
keep the digest on a separate pipe and wait for custody to succeed before
releasing the response. No listener or apply authority is enabled.

### Ordinary issuer restart for both purposes

The [PostgreSQL fixture](../../internal/machines/teardown_inventory_assignment_process_integration_test.go)
runs nine fresh issuer processes for review and another nine for pre-apply.
The supervisor supplies the purpose through descriptor 3, separately from
the challenge. The issuer rejects unknown purposes. The supervisor checks
the signing request and verifies that the reply fails verification for
the other purpose with the same nonce and plan.

Both runs passed locally under the race detector on 25 December. Each
withheld replies on administrator demotion, reservation drift, original
or restart command changes and custody substitution. The initial run used a supervisor
for witness replies. This exercise neither authorizes an
installed issuer nor applies a teardown.

### Private streams across SQL issuer restart

The [stream authority](../../internal/machines/teardown_assignment_stream.go)
takes the retained installation anchor and witness public key from the
issuer. The operator must synchronously supply exactly one fresh Unix
connection per challenge and return only after peer completion and
any custody checks. It has two seconds or the remaining review time,
whichever is shorter. A failed exchange discards even a verified reply.

The [restart fixture](../../internal/machines/teardown_restart_stream_integration_test.go)
passes eight single-use connections to an ordinary issuer and ten to a
paired issuer. The qualified selector digest keeps its own descriptor.
Only node ID and nonce travel to the witness. Neither SQL pool can have
a checked-out connection at that point. The paired fixture still replaces
files during challenges six and ten, before and after signing.

### Detached witness signing across SQL issuer restart

In the two standalone restart tests the [fixture coordinator](../../internal/machines/teardown_restart_witness_integration_test.go)
reads the initial audit history through the restricted reader. It checks
both approval signatures against the inventory and allows one transition
to the exact approved export row. It publishes a detached snapshot for
each phase. A separate writer retains the corresponding digest and exits.

Each challenge starts a witness process with no SQL login. The coordinator
waits for exit and checks the retained digest before relaying the signed
reply to the issuer. The witness seed stays out of the coordinator's
memory. The two ordinary purposes use separate exports. Paired custody
and signing cases each start with a fresh database and key to stay within
the 256-challenge replay limit. Each database must contain exactly one
disclosure.

These processes share an account. The coordinator still selects SQL
snapshots and controls both approval keys. The joint comparator fixtures
and the account isolation tests exercise separate boundaries. Independent
installed retention and approval remain open.

### Detached signing for ordinary and mixed inventory comparisons

The [ordinary and mixed assignment comparisons](../../internal/machines/teardown_inventory_joint_integration_test.go)
use a fresh process for every assignment witness challenge. The restricted
reader supplies a detached snapshot. Both SQL pools must be idle at the
challenge boundary. The coordinator accepts a reply only after checking
the process exit and retained digest. Unix tests with synthetic planner
inputs exercise the same signer through the
[review bridge](../../internal/machines/teardown_inventory_bridge_integration_test.go).

The Linux comparison requires these cumulative counts at each commitment.

| Stage | Additional challenges | Total |
| --- | --- | --- |
| Approved release | Seven for one disclosure | 7 |
| Initial comparison | Three walks with four issuer and one direct challenge each | 22 |
| Reopened plan | Three walks with eight issuer and one direct challenge each | 49 |
| Pre-apply under caller-held DATA | Three more walks with the same counts | 76 |

The [cold lost-reply fixture](../../internal/machines/teardown_cold_process_integration_test.go)
counts verified replies separately on each side of disclosure. It requires
nine before and eleven after, including publication and recovery. The
existing checks still require one approval round and one committed event.

The paired-only Linux comparator still uses a simulated assignment
authority. Separate witness processes share the fixture account and the
coordinator controls the snapshot selection and approval keys. Independent
retention, administrator approval and installed review remain open.

### Paired comparison witnesses on 26 December

The [joint fixture](../../internal/machines/teardown_inventory_joint_integration_test.go)
now requests detached signatures for the paired Linux comparisons. Each
export has a fresh database and approval pair. The existing ceiling of
256 reserved challenges per witness stays in force. No run replaces its
witness on exhaustion.

| Comparison | Required issuer witness processes | Scope |
| --- | --- | --- |
| Warm and four-owner, each | 125 at the Linux comparison, 225 after the additional probes | Reopened plans, demotion, custody and installation changes |
| Cold with detached signing | 221 at the Linux comparison | Includes the fresh service plan and pre-apply under the DATA lock |

The extended cold fault tests run on another disclosure with the original
simulated issuer witness. They still exercise
administrator, ticket, custody, signature and heartbeat changes.

The detached cold test provisions four enrollment witnesses before approval.
Each has its own signing key and reservation directory, separate from the
issuer witness. The custodian selects the observer by read position within
each challenge. A refusal on the first read cannot change which observer
starts the next challenge. The Linux runner requires these counts before
the additional administrator demotion probes.

| Enrollment observation | Scope reads | Signed challenges |
| --- | ---: | ---: |
| Signing, release, recovery, ordinary replies and service walks | 39 | 78 |
| First read for each of six custody challenges across twelve plans | 72 | 144 |
| Second read for the same challenges | 72 | 144 |
| Reopened service custody through pre-apply | 36 | 72 |

Both cold runs also require separate enrollment witnesses for the
first and second plan reads. The extended case retains the same two
keys and replay directories throughout its fault probes. Its final
successful response must consume twelve more challenges per key.
Each key remains subject to the 256-challenge limit. The extended
run also provisions an independent witness for the qualified issuer
probes. Direct enrollment must reach 78 challenges before the extra
custody probes. A successful direct plan, qualified plan or qualified
pre-apply comparison requires four scope reads and eight challenges.
Qualified probes cannot consume the direct witness ledger. Both keys
are provisioned before approval. Neither ledger may be reset.

Both cold runs give the reopened service custodian
its own [enrollment observer](../../internal/machines/teardown_joint_source_integration_test.go)
before approval. Its separate key and replay ledger must account for two
witness processes on each of 36 scope reads through pre-apply. The observer
checks the approved successor against the SQL rows and verifies the cold
pair and original enrollment again.

The [local PostgreSQL case](../../internal/machines/teardown_cold_source_integration_test.go)
verified observations on each side of the append, withheld the scope when
the approval was removed and recovered after restoration. The process
counts in the table are Linux acceptance criteria. The coordinator still
selects snapshots and holds both fixture approvals. The test account,
installed retention and independent operators remain distinct concerns.

### Separate approval processes on 26 December

The [detached approval fixture](../../internal/machines/teardown_detached_approval_integration_test.go)
starts two processes before disclosure. Each creates a new key and
returns its public key for one ordered slot. The coordinator retains
the review and rebuilds the expected approval statement separately
from the bytes submitted for approval. The digest covers both
administrators, both keys, installation scope, audit tip, assignment
digest where present, inventory and inventory signature.

Each process receives the expected digest and one bounded statement.
It checks the domain, pins, its own slot and the digest before signing.
It receives no database configuration or machine list. The coordinator
checks both SQL pools have no checked-out connections during approval,
waits for both processes to exit and verifies each signature. A single
signature cannot release the inventory. A second request cannot reuse
the pair. The existing database checks still determine whether the
administrators remain eligible for disclosure.

The Unix assignment and paired issuer restart tests use this path.
The joint Linux comparisons use it even when the extended cold case
simulates the assignment witness. The coordinator still controls the
expected digest. In the local process fixture both signers run under
the same account. Independent administrator authentication,
retention and an installed review remain open.

### Linux approval accounts on 26 December

The [joint runner](../../scripts/lab/teardown-joint-test.sh) starts one
additional disposable Linux container before creating the SQL fixture.
Only the machines test executable is copied into its private tmpfs.
The container has a read-only root, no host mounts, no network, no
capabilities and no privilege gain on exec. The parent stays outside
the container and keeps the database connections and review inputs.

For every detached approval pair the runner starts two new processes.
The first slot uses UID and GID 61004, the second 61005. Each checks
its real and effective IDs, supplementary groups, environment, kernel
capability sets and no-new-privileges flag before generating a key.
The runner exercises each swapped account and an extra environment
variable before database creation. Each must produce its specific
refusal and no key bytes.

The parent checks the four-byte big-endian UID before reading the
public key and requires the signature in that slot. Each child
re-encodes the statement and checks the exact fields before comparing
the digest. Only the local process fixture runs without separate
accounts. The UID check depends on the trusted fixture launcher.
It provides no independent evidence of human authorization or custody.

### Retaining the approval statement before release on 26 December

The detached fixture verifies the inventory signature with the pinned
scope key and retains a private copy of the complete approval statement.
For assignment reviews it does this when the inventory is signed. For
paired reviews it uses the signed inventory before requesting release.
Later changes to the assignment history cannot change the retained bytes.

After the eligibility checks, each child reads the 32-byte digest and
returns a 32-byte receipt covering the slot, its fresh public key and
that digest. The coordinator checks both receipts before sending either
child the statement offered for approval. A receipt only confirms what
the child read. Both administrator signatures and the database checks
are still required. Neither child receives the inventory body or its
signature.

The refusal test changes both the assignment history used to build the
review and the statement offered to the children after signing. The
original digest must still prevail. The fixture also tests each slot
refusing separately and rejects reuse after every attempt. The coordinator
still selects the initial inputs. Independent provisioning and installed
review remain open.

### Cold handoff approvals on 26 December

The [cold process handoff](../../internal/machines/teardown_cold_source_integration_test.go)
retains the approval statement after signing the inventory. Missing
custody must stop release before either signer is called. The single
release verifies both signatures again at the first custody observation
and checks that exactly one export advanced the audit chain. Recovery
uses the retained signatures after both signer processes have exited.

The [Linux paired comparison](../../internal/machines/teardown_inventory_joint_integration_test.go)
uses detached approvals for both cold scenarios. The extended fault
probes still use the simulated assignment witness. Separating approval signing does not extend the replay budget
of the witness. The runner requires distinct release records for both
scenarios and one approval record for each process handoff. These are
disposable fixtures. Retained installations still require independent
custody and administrator review.

### Enrollment revision across cold restart on 26 December

The cold process fixture now checks enrollment at each revision used
for signing, release and recovery. A separate witness process answers
fresh challenges before and after the enrollment evidence read. Its key
must differ from the assignment issuer witness, inventory signer,
custodian and both approval keys. The first custody observation verifies
the approvals before the enrollment witness can adopt the successor.

| Step | Enrollment challenges |
| --- | ---: |
| Signing and three predecessor comparisons | 16 |
| Successor comparison and refused predecessor retry | 6 |
| Recovery after restart or a lost reply | 4 |
| Withhold approval, then restore and check it | 3 |

Pin and seed drift stop recovery before its four challenges. Withholding
approval must return no enrollment scope even after the witness has
adopted the successor. This check shares the fixture coordinator and
database. It does not establish independent deployment or custody for
an installed node.

### Detached issuer fault tests on 26 December

The long cold comparison keeps its original simulated assignment issuer.
Two additional exports exercise the fault paths with a detached assignment
witness. Each starts from its own database, approval pair, enrollment
observers and replay directories. No disclosure can switch issuer keys.
The Linux child performs the initial three challenges, restarts, repeats
the three checks and confirms the first reopened plan under the DATA lock.
The parent requires seven distinct challenges, 41 assignment witness
processes and twelve enrollment comparisons on each plan key before
continuing. The child releases DATA and checks the original export and
workspace. These shorter tests do not exercise service replacement.

One export then exercises selector substitution, lost records, purpose,
signature and administrator failures. The other exercises the qualified
issuer and pre-apply checks, including a heartbeat during signing. The
full cold runs still perform the service identity and restoration checks.
A fixture supervisor creates the disclosures. Independent operator
custody and installed teardown remain open.

### Original DATA lock during inventory comparison on 27 December

The [read-only comparison](../../internal/nodeteardown/inventory_apply_review_linux.go)
copies the chosen record, signed bytes, witness keys, generation and
decision before the lock callback. Host observations receive independent
copies of the install plan. The signed deadline remains bounded by the
original selection. The issuer and witnesses must still answer live.

Immediately after preflight the comparison duplicates the installer
descriptor with close-on-exec. Both descriptors must show the exclusive
flock at the installation checks. A new exclusive opener on the same
inode can reuse a descriptor number, but cannot restore the lock on the
private duplicate. This catches replacement at the sampled checks. It
cannot rule out unlock and reacquisition through the same open file
description between observations.

The ordinary fixture attempts to supply a missing record pin during
lock acquisition and to substitute a newly locked descriptor in the
first host callback. Neither case may reach authority. The paired
fixture checks the original descriptor through the pre-apply request,
reply and final host observations, then requires release. These cases
do not enable version 1 teardown or permit reuse after the lock closes.

### Paired request and issuer selection on 27 December

The [request](../../internal/teardownproof/paired_challenge.go) uses the
existing signed message for history, qualified review or pre-apply. The
recipient reconstructs the entire message from its own pins. Only a
matching request supplies a nonce. The qualified issuer also checks its
retained anchor and response key before recovery. The original supervisor
deadline covers both opening and signing. The restart fixture carries the
qualified selection over the supervisor pipe separately from the request.

The [node adapter](../../internal/nodeteardown/inventory_exchange.go)
requires a single 64-byte signature against the pinned response key and
its own message copy. The outer walk still verifies freshness. A matching
request alone establishes neither custody nor authorization. The exchange
callback needs independent transport authentication and bounded reads.
No installed endpoint or removal command is enabled.

### Private qualified HTTPS exchange

The [node transport](../../internal/nodeclient/paired_challenge.go)
uses the installed TLS identity on one bounded HTTP/1.1 POST. The server
must request the client certificate during TLS 1.3 negotiation. The
client checks its state root, held lock, canonical identity bytes and
revocation marker before and after the request. An in-flight identity
change invalidates the response. The caller must still check the
settled client, deadline and signature against independent pins.

The [qualified handler](../../internal/machines/teardown_inventory_paired_http.go)
requires a verified chain, the selected node URI and exact leaf digest.
It accepts a single matching qualified request, reconstructs the issuer
from held custody and verifies the detached signature before replying.
The handler has no registered route. The node must never receive the
administrator sessions or issuer files. The separate history
handler binds the verified peer to the supervisor's enrollment, settled
client and response key. It checks qualification in the issuer snapshots
before and after signing. No plan, client or key travels in the history
request. The supervisor must choose the handler before reading the body.
Keep the installation blocked until transport,
supervisor provisioning and recovery evidence are verified together.

The Linux interoperability fixture uses a real test certificate and a
precomputed answer for one nonce. The separate restart fixture exercises
the database and custody checks. Neither proves an installed exchange,
continuous exclusion or authority to change the retained records.

The [joint Linux worker](../../internal/nodeteardown/joint_paired_worker_linux_test.go)
opens the service-written identity at its installed inode in an isolated
fixture. The parent holds DATA. A separate service process opens the
existing lock without creation or trust rebinding. It uses the original
loopback endpoint and certificate for one request. The relay checks the
independently selected domain, peer, bytes and signature. In the
restart cases the supervisor pipe carries the canonical request and
detached reply. In the HTTPS approval case the
[Linux forwarder](../../internal/nodeteardown/joint_paired_forward_linux_test.go)
passes bounded TLS frames to the [SQL test server](../../internal/machines/teardown_joint_direct_integration_test.go).
The SQL process retains the enrollment and custody checks in both cases. Reap the worker before restoring the original state, including
after a failed exchange. This test arrangement grants no installed route.

## Supervisor admission during paired review

One [session](../../internal/machines/teardown_inventory_paired_session.go)
tracks all eleven nonces. After the first three history checks the
supervisor admits the plan and the next three checks precede qualified
review. After review the same plan, selector and original approval must
be admitted for three final history checks and pre-apply. The joint
fixture waits for the child's locked review before this second admission.
The approval arrives separately from the selector and node request.

The private HTTP handlers use the supervisor identity and the earlier
deadline. A matched request spends its nonce before signing. Admission
stays locked through signature verification, write and flush. An uncertain
publication retires the session. A successful flush cannot establish peer
receipt. In the HTTPS approval case the client must return the same
verified signature after exit. The supervisor checks one advancement
and one signing request for each nonce. The service key stays with the
worker. The test server accepts one connection through a pipe using
TLS 1.3 and the original node CA. The reviewer keeps the DATA lock
throughout each exchange.

The direct handlers reopen the selected files in the SQL process. The
other cases still exercise separate issuer processes. Neither path
provisions an installed listener or authorizes teardown.

### Supervisor record and reservation lifetime

The reservation requires a live supervisor record outside the reservation
directory. A missing or co-located record must leave the slot unused.
After reservation the supervisor must keep both files pinned. If the
record disappears during a successful flush, the recipient may already
have a valid reply. The slot stays spent, the session retires and no
subsequent challenge or pre-apply admission can use it.
