# Read the installed helper generation in a disposable VM

This test checks the supervisor channel and the current helper using the
node account. It is separate from the [offline activation fixture](upgrade-systemd-guest.md).
It needs a real [split-service installation](../runbooks/service-install.md)
with automatic Linux qualification and restricted networking. Use a fresh
Linux amd64 systemd VM with nested KVM, cgroup v2, explicit resource
policy, installed runtime trust and no resource envelope. Keep the
configuration of existing installations unchanged.

## Rehearse a journal write in a disposable container

Run this separate [journal exercise](../design/upgrade-interruption-review.md#writing-one-intent-in-an-isolated-fixture)
only in an empty Linux test container. Use a read-only root filesystem,
an init process, no external network, no systemd and no host service
mounts. Run as UID and GID zero. Match the root-owned tmpfs mounts
in the [stage transport harness](../../scripts/ci/stage-transport.sh).

| Mount | Mode |
| --- | --- |
| `/tmp` | `0700`, executable |
| `/opt` | `0755` |
| `/etc/systemd/system` | `0755` |
| `/etc/shapebox-services` | `0700` |

The [original file check](../../internal/serviceinstall/upgrade_check_originals_linux.go)
requires the unit and configuration directories to have these exact
modes. Also provide a fresh empty disk-backed volume at `/root`, owned
by UID and GID zero with mode `0700`. Never mount an existing
installation or home directory there.

Compile `go test -buildvcs=false -race -c -o serviceinstall.test ./internal/serviceinstall`
on Linux. Mount the verified executable read-only at `/probe` and run
the following inside the container.

```sh
SHAPEBOX_TEST_STAGE_TRANSPORT=1 SHAPEBOX_TEST_NODE_PROBE=1 \
SHAPEBOX_TEST_STAGE_OWNER=1 SHAPEBOX_TEST_WRITER_JOURNAL=1 \
/probe -test.v -test.count=1 -test.timeout=3m \
  -test.run='^TestInstalledStageTransport$/^signed_writer_journal(_cancel|_claim_.*)?$'
```

Require the write, cancellation and five `signed_writer_journal_claim_*`
cases to pass without skips or a race report. The five refusal cases
cover cancellation, owner loss, a changed recovery peer, an invalid
signature and a prior probe. None may launch a writer or change the journal.
Keep loopback available inside the isolated container. Separate publisher
and recovery processes check that the recovery client cannot publish
while the store is empty. The publisher must exit before recovery readback.
Cancellation must leave the store unchanged and both processes reaped.
Check that the isolated volume is released with the container. Continue
with the VM procedure below only for the separate read-only and
reservation exercises.

## Pin the inputs

* Independently verify the signed source release (R1), including its
  publisher, format-4 manifest, archive and extracted programs. Use the
  [bootstrap verifier](../../scripts/release/verify-bootstrap-v4.py) before
  executing the companion. Set `R1_AGENT` to the SHA-256 for `bin/node-agent`
  from that verified manifest.
* Set `R1_PLAN` to the original protected service plan. Use its separately
  reviewed `plan_sha256` for `R1_INSTALL`. Preserve the original plan file.
* From an authenticated administrator session, run `shapebox user nodes`
  and select the enrolled node by the independent enrollment ID. Require
  fresh, advancing heartbeats, Ready, `artifact_policy_approved` and
  `linux_smoke_current`. Set `CP_GENERATION` to the node's
  `capabilities.host_generation_sha256`. Keep credentials and full
  inventory responses out of the test process.

## Verify the test executable

Build in a trusted, disposable Linux amd64 environment. Record the source
revision and executable digest. The extra build tags keep the test entry
points out of release builds.

```sh
CGO_ENABLED=0 go test -buildvcs=false -c -tags 'integration ins01vm' \
  -o ins01vm.test ./cmd/shapebox
chmod 0555 ins01vm.test
sha256sum ins01vm.test
```

As root in the VM, install the verified test executable at the path
below as a single-link root-owned file, mode 0555. Use a private parent
directory and run outside the service cgroups. Check the digest again.

```sh
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin SHAPEBOX_INS01_VM=1 \
  SHAPEBOX_INS01_R1_PLAN="$R1_PLAN" SHAPEBOX_INS01_R1_PLAN_SHA256="$R1_INSTALL" \
  SHAPEBOX_INS01_R1_AGENT_SHA256="$R1_AGENT" SHAPEBOX_INS01_CP_GENERATION_SHA256="$CP_GENERATION" \
  /root/ins01vm/ins01vm.test -test.v -test.count=1 -test.timeout=5m \
  -test.run='^TestINS01VM(DispatchRefusals|SupervisorTransport|InstalledHelper)$'
```

Require all three tests to pass without skips. Check the same node again
from the control plane. The [test binary](../../cmd/shapebox/upgrade_ins01vm_linux_test.go)
dispatches only the supervisor rehearsal and generation probe on the
inherited executable descriptor. It refuses the installed upgrade child.
The [reader](../../internal/serviceinstall/upgrade_ins01vm_linux.go)
checks the executable, invocation and cgroup of both services on the
same boot. It holds both process descriptors across a node-account
generation query and repeats the production observation. The altered
agent pin must fail the plan comparison. The altered generation pin
must fail the generation comparison with both services still stable.
Successful observations bracket both refusals. The channel tests can
run separately in a root-owned disposable
Linux test container.

These are point-in-time checks. The probe holds no owner or DATA lease.
It cannot issue a grant, launch an installer, prove rollback, acknowledge
a report or establish uninterrupted control of an installation.

## Check a signed test pair

Use a fresh guest and the same three checks above. This optional fourth
test uses two **test releases** and their own isolated publisher. Keep
signing and recovery material outside the guest. The R1 node continues
running. The test extracts the candidate to a new guest-local directory,
`/root/ins01vm/verified-r2`, and never executes it. Reserve space for the
expanded release. Do not reuse the destination or run this against a
production installation.

Prepare exactly eight regular, single-link, root-owned mode 0600 files
in `/root/ins01vm/pair` (root-owned mode 0700).

* Place the reviewed public key in `publisher.pem` and the review in
  `review.json`.
* For each version, name the three signed inputs
  `shapebox-VERSION-linux-amd64.manifest.json`,
  `shapebox-VERSION-linux-amd64.manifest.sig` and
  `shapebox-VERSION-linux-amd64.tar.gz`.
* Supply the review digest independently. Use the
  [review fields and order](../../internal/serviceinstall/upgrade_pair_ins01vm_linux.go)
  as compact JSON followed by one newline. The outer fields in order are
  `cp_release` (`v0.0.0-ci.2`), `cp_schema_version` (118),
  `min_security_epoch` (0), `previous_release` (`v0.0.0-ci`), `publisher`
  (key ID), `r1` and `r2`. Each release object contains `agent_sha256`,
  `archive_sha256`, `compat_sha256`, `manifest_sha256`, `signature_sha256`
  and `source_commit` in that order. Use the digests of the exact signed
  bytes and a full Git object ID for each distinct commit.

The [R1](../../scripts/ci/testdata/compat.json) and
[R2](../../scripts/ci/testdata/compat-r2.json) compatibility records both
declare helper startup writes. The fixture checks the production
rollback decision with both signed floors set to R1. Automatic rollback
must stay blocked. Never edit a signed declaration to pass this check.

Read the public leaf certificate and SHA-256 fingerprint from the
disposable control plane's active enrollment. Match the node, consumed
ticket, current certificate and validity window. Confirm the node is
Ready using the authenticated API. The enrollment table stores
`Validating` for a live, unrevoked node. Readiness is evaluated separately.
Compare the same enrollment again after the probe. Do not copy any
identity files, keys or tickets.

Run the command above with `|SignedPair` added to the test selection
immediately after `InstalledHelper`. Supply four additional environment
variables to that test process.

| Variable | Value |
| --- | --- |
| `SHAPEBOX_INS01_PAIR_SHA256` | Independent review digest |
| `SHAPEBOX_INS01_ENROLLED_NODE` | Enrolled node ID |
| `SHAPEBOX_INS01_CERTIFICATE_SHA256` | Current public leaf fingerprint in hex |
| `SHAPEBOX_INS01_CERTIFICATE_DER` | Hex encoding of the public leaf DER |

Require four passes without skips and verify both services still have
their original invocations. The sample checks the current host, the
held fleet lock, the running agent and the absence of the candidate
under the installed release root. It does not establish a genesis
lease or authorize staging. Discard the isolated VM after retaining
only the reviewed digests and outcomes.

See the [30 December evidence](../reports/upgrade-installed-pair-2026-12-30.md)
for the signed inputs, refusal checks and remaining work.

## Verify the first-grant observation

Use a fresh isolated guest with the signed pair inputs above. Reserve the
whole guest for this test. Exclude all other installation and enrollment
operations. Pin the completion file at first installation and check it
again against the reviewed plan and live control plane. Retain the SHA-256
of the original bytes, including any final newline. Never obtain a
replacement pin from the file at verification time.

Use the same tagged test executable and public enrollment inputs. Set
`SHAPEBOX_INS01_VM_GENESIS=disposable-empty-history-v1` and
`SHAPEBOX_INS01_COMPLETION_SHA256` to the reviewed digest. After a fresh
accepted heartbeat, run `-test.count=1 -test.run '^TestINS01VMGenesisLease$'`
separately. Check the sequence and the identity file's device, inode,
size and change time before and after without opening the identity. Treat
any change as an inconclusive run and retain the refusal. Never suspend
heartbeats or change a verifier deadline. Complete the other four checks,
compare enrollment and replay, then dispose of the guest.

The fixture uses independent keys held in memory for two simulated
witnesses. It cancels the observation without handing it to an issuer.
See the [first-grant observation report](../reports/upgrade-installed-genesis-2026-12-30.md).

## Verify first authorization in a disposable guest

This variant issues a real grant in a disposable test database. Do not
run it on a shared installation or carry the database, private keys,
credentials or signed grant out of the guest. Use the same signed pair,
enrollment pins and independent approval steps as above.

1. Prepare a fresh Ubuntu 24.04 Linux amd64 VM with PostgreSQL 16, local
   Unix peer authentication and a new throwaway issuer. Use
   `/var/lib/shapebox` for DATA. Plan restricted Linux networking with
   automatic qualification, runtime and lifecycle reconciliation and no
   resource envelope. The [original fixture](../reports/upgrade-installed-authorization-2026-12-30.md)
   disabled optional exec reconciliation **before** installation. Its
   periodic watermark updates can invalidate the directory observation.
   Never change a live configuration, ignore a directory change or suspend
   an agent to obtain a pass.
2. Extract the verified R2 archive outside all installed roots. Migrate
   database `sbins` with the R2 CLI as a separate temporary owner. Disable
   owner login and remove its URL file. Use a nonsuperuser runtime role
   named `root` for peer authentication inside this isolated VM. Start
   only a loopback TLS control plane at `https://127.0.0.1:17443` with
   `/etc/shapebox-input/server.json`. Use the fixture paths and checks in
   [the tagged test](../../cmd/shapebox/upgrade_issue_ins01vm_linux_test.go).
   Do not configure retired keys, a restored database or an external
   identity provider. The test installs a ten-minute session freshness
   check only in its private handler.
3. Enroll the installed R1 node and verify the five preceding checks.
   Authenticate the disposable administrator `ins01-operator@example.test`.
   Confirm there are no machines, reservations or upgrade history. Review
   a policy changing only the helper to R2. Cordon the node with drain-only
   mode off. Wait for a new Ready heartbeat and recheck the certificate.
4. Retain the five-check inputs. Separately approve compact JSON in the
   exact Go field order `Actor`, `Class`, `KeySHA256`, `TargetPolicySHA256`,
   `Proposal`. Use class `ii`, a fresh 32-character lowercase hexadecimal
   request key hashed as ASCII and the target policy's manifest digest.
   Encode `Proposal` as `machines.UpgradeAuthorizationInput` with the
   reviewed node, installation receipt, generation, R2 manifest, policy
   ID and 600-second lifetime. Supply the reviewed public JSON and the
   SHA-256 of those exact bytes without a trailing newline as
   `SHAPEBOX_INS01_GRANT_REVIEW` and `SHAPEBOX_INS01_GRANT_REVIEW_SHA256`.
5. With `SHAPEBOX_INS01_VM_ISSUE=isolated-issuer-v1`, run the pinned
   executable once with `-test.count=1 -test.run '^TestINS01VMFirstAuthorization$'`.
   The guest controller passes one bounded JSON object on an anonymous
   stdin pipe. Its fields are `Session`, `CSRF`, `Actor`, `Policy`,
   `Manifest` and `RequestKey`. Never log the input, use shell interpolation
   for secrets or place them in arguments or environment variables.
6. Verify the committed entry with the same test. The snapshot reader
   must see exactly one canonical SQL row matching the independently
   reconstructed grant history. With a fresh DATA lock and fresh test
   witnesses, require refusal of both an altered request key and an
   altered history entry before accepting the original. Neither negative
   case writes to the database. A changed observation invalidates the run.
   Never resubmit the grant to repair a failed comparison.
7. Require one passing test, no skips, stable identities and sequence,
   the expected database and audit counts, no installed candidate or
   upgrade journal, and unchanged services after installation replay.
   Stop the services, shut down the guest and remove its disposable
   storage. Preserve only redacted results and digests.

## Repeat first authorization with exec reconciliation enabled

Use a fresh disposable VM, a matching review for `v0.0.0-ci.3` and
`v0.0.0-ci.4`, and the same four separate admissions. Do not edit an
existing installation or reuse its ticket. Build the observer with
`-tags 'integration ins01vm ins01cycle'`. Set `exec_reconciliation`
in the original node input before reviewing the plan.

Independently verify the source commit and both installed executables
against the reviewed [source build](../../internal/serviceinstall/upgrade_cycle_writer_pair_ins01vm_linux.go).
Supply `-ins01-cycle=inspect-v1,<source commit>,<node-agent SHA-256>`
on each test invocation. Neither a version string nor an uncontended
directory lock establishes that a running worker participates. The
ordinary test binary has no such flag.

Independently observe atomic replacements of `exec-retention.json`
before standalone genesis, after that review and again after the
authorization test. Watch only the directory events and file metadata.
Allow for retry backoff. Check the original service invocations and
restart counts each time. The standalone observer must refuse altered
approval and preserve the original watermark stamp during five seconds
under its exclusive lock. It must see no pending write, service loss or
directory change during custody. The outer command includes time
outside custody, when worker events are expected.

Do not retry issuance on contention, a lost observation, or an ambiguous
SQL outcome. Preserve the evidence and use a new VM and request for
a new rehearsal. This observer is confined to the test fixture.

## Check the sealed proposal before admission

Use the same worker-enabled observer and signed fixture. In the first
authorization test, require the independent journal and document
comparison after receipt verification. The fixture derives the proposed
helper change from the authenticated grant, both releases and the
original installed files. Both releases declare that helper startup may
write state. The review explicitly acknowledges that automatic rollback
is unavailable.

Check the two altered digests separately. Both must fail before
sampling the live services or asking either witness. With the original
digests require a fresh observation, both signed witness pairs and the
same protected files. Require the exact test message
`locked proposal checked, changed journal and document refused, no admission`.
Any missing message, changed service, new journal or staged target
invalidates the rehearsal. The observer supplies no continuation.
This fixture cannot grant the separate owner's approval.

## Compare owner approval without reserving the slot

Use a fresh guest and the worker-enabled pair from the preceding check.
Before the isolated issuer test, provision a separate root-owned 0700
directory `/root/ins01vm/owner-review` on persistent storage in the
guest. Create two new, empty, single-link root-owned 0600 files there,
`service-owner.lock` and `service-attempt.pending`. Record all three
device numbers, inodes and change times. Set
`SHAPEBOX_INS01_VM_OWNER_REVIEW=inspect-v1` for the one invocation of
`TestINS01VMFirstAuthorization`. Keep the explicit cycle approval and
all earlier review inputs. Generate the owner witness key only in guest memory.

The original 25-second observation deadline still applies. The test
releases DATA after the receipt comparison, then takes the owner lock
before DATA. The worker exclusion, process watches and state directory
monitoring continue through the handoff. A separate test responder
signs fresh opening and closing challenges over the independently
reconstructed commitment. Both challenges and the intervening live
probe must observe contention on both locks. The issuer and inventory
each answer twice more, with fresh nonces. The same SQL row must
remain visible throughout.

Require the preceding proposal message and exactly one
`owner challenges checked, slot vacant, no admission`. Compare the
three original identities and confirm both files are still empty,
the services have no restarts, the journal remains absent and the
target has not been installed. The fixture models all three responder
roles within the guest. It tests a read-only comparison. An independently
operated owner and a separately authorized write remain necessary.

## Measure helper startup

Use separate disposable VMs for this part. Never use a machine with
installed services. The [test observer](../../internal/serviceinstall/helper_start_ins01vm_linux_test.go)
renders fixture files and checks individual observations. The VM owner
controls service starts, sampling order, stop, cleanup and evidence
retention. Exclude all other writers during the test.

For the initialized-workspace candidates, use the
[ci.5 and ci.6 procedure](../reports/upgrade-rollback-candidates-2026-12-31.md#repeat-the-measurements).
It specifies the required initial state and expected generation response
for each signed pair.

1. Prepare the same verified release pair and a protected R1 service
   plan **without applying it**. Use an empty, root-owned mode 0700 XFS
   workspace and the same verified artifacts and restricted networking.
   Stop the private control plane. Leave the node uninstalled.
2. Build the observer with
   `CGO_ENABLED=0 go test -buildvcs=false -c -tags 'integration ins01vm' -o helper-start.test ./internal/serviceinstall`.
   Verify its digest before execution in the VM. Set
   `SHAPEBOX_INS01_DRAINED_VM=disposable-helper-v1`,
   `SHAPEBOX_INS01_R1_PLAN`, `SHAPEBOX_INS01_R1_PLAN_SHA256` and
   `SHAPEBOX_INS01_PAIR_SHA256` for both tests.
3. Run `helper-start.test -test.v -test.count=1 -test.run '^TestINS01VMDrainedForms$'`
   once. Check the five private files in `/root/ins01vm/forms` against
   both releases. Only the executable digest may change between the two
   unit files and their two preflights. The helper configuration must
   stay the same. Use the reviewed helper unit, preflight, helper
   configuration, pinned profile and runtime trust, and the release's
   signed node agent under its digest with installed mode 0555.
4. In one VM start R2 twice. In a separate VM start R1 once followed by
   R2 twice. Stop cleanly between starts. Keep the workspace unchanged
   between them. Check the service invocation, the executable, the
   listener peer credentials and a successful node-UID process-metrics
   request on both sides of each serving observation. Retain the unit's
   exit result until its main PID, normal exit, status zero and zero
   restarts have been confirmed. Check that the sockets and cgroup are
   gone after each stop.
5. For each boundary, independently hash the logical tree in the
   [workspace reader's order](../../internal/serviceinstall/helper_workspace_linux_test.go).
   Run `helper-start.test -test.v -test.count=1 -test.run '^TestINS01VMDrainedSample$'`
   with `SHAPEBOX_INS01_HELPER_RELEASE` set to the exact version and
   `SHAPEBOX_INS01_SAMPLE` set to `BEFORE`, `SERVING` or `AFTER`. Set
   `SHAPEBOX_INS01_BEFORE`, `SHAPEBOX_INS01_SERVING` and
   `SHAPEBOX_INS01_AFTER` as the measurements become available. Pass
   `SHAPEBOX_INS01_HELPER_PID` from systemd for the serving sample.
   The final check uses all three hashes and the signed declaration.
   Reject any skipped or missing boundary and any change between one
   stopped hash and the next before hash.
6. Retain the checks and digests, then discard the disposable VM. The
   [December measurements](../reports/upgrade-helper-start-2026-12-30.md)
   cover these fixtures only.

## Reserve one intent slot without launching a child

Use another disposable guest and another grant. Follow the worker-enabled
procedure and provision a fresh owner directory as above. Verify the replay
of the original installation before reviewing the grant. Use
`SHAPEBOX_INS01_VM_OWNER_REVIEW=reserve-intent-v1` and supply
`SHAPEBOX_INS01_VM_RESERVE_SHA256` for this invocation only. Compute the
lowercase SHA-256 of the following concatenation.

1. The ASCII string `shapebox/ins01-reserve-intent-test/v1` and one NUL byte.
2. The 64-character lowercase hex review digest of the signed pair.
3. The completion digest and the current host generation in the same format.
4. The SHA-256 hex digest of the exact `SHAPEBOX_INS01_GRANT_REVIEW` value.

Do not insert separators or newlines between the four digests. Cross-check
the boot, both releases, completion, generation and grant inputs outside
the guest before allowing this step. This consent is specific to the
disposable test. The guest creates a separate in-memory owner key for the
challenges and the reservation signature.

Require `owner reservation verified, replay refused, no journal` exactly
once. Verify that only the original attempt slot changed. Compare its
directory, lock and original empty slot stamps with the retained inputs.
Check the node, plan of the installed release, generation and DATA path.
Retain only a digest of the occupied bytes. Check that the original
services are still running, the target remains absent and no upgrade
journal exists. An occupied slot forbids another reservation, including
after closing the lease. Leave it intact until the disposable guest is
powered off and retired. This procedure grants no service transition or
rollback permission.

## Compare the reserved source with the running services

Start again from the [single-reservation procedure](#reserve-one-intent-slot-without-launching-a-child)
with a fresh VM, installation, test owner and grant. Use
`SHAPEBOX_INS01_VM_OWNER_REVIEW=reserve-source-v1` and replace only the
first string in the digest formula with
`shapebox/ins01-reserve-source-test/v1`. Keep the NUL byte and all four
reviewed digests. A reservation-only decision cannot request the live
comparison.

Require the exact message
`owner reservation and live fleet binding verified, drift and replay refused, no journal`.
The original owner keeps the occupied slot. The observer locks DATA
again, checks the installed files and target signature and verifies
that the live helper still holds the fleet lock. Both a changed start
time and a changed admission ticket must fail. Confirm the same node
and helper invocations afterwards. Require an absent target, no journal
and an occupied slot through shutdown. Never use this comparison as
permission to start a writer.

## Compare journal permission on an occupied installation

Repeat the [live source procedure](#compare-the-reserved-source-with-the-running-services)
on a fresh disposable installation. Prepare an additional empty,
root-owned directory at `/root/ins01vm/intent-review` on persistent
storage with mode 0700. Record its device, inode, change time and
empty contents separately from the owner directory before approval.
Use `SHAPEBOX_INS01_VM_OWNER_REVIEW=compare-journal-v2` and the domain
`shapebox/ins01-compare-journal-test/v2` in the reservation formula.
Keep the NUL and all four reviewed digests.

Require the exact message
`occupied source and separate publish and recovery permissions compared, drift and replay refused, no custody request or journal write`.
Compare the archive directory with the original after the check.
Require an unchanged empty directory, the original occupied slot and
no upgrade journal. The test generates separate client and server
certificates for publication and recovery. The second test signature
covers all four roles. The check rejects swapped roles, a repeated pair,
a changed peer and the earlier single-pair approval. The comparison
makes no connection and gives the operator no way to launch a child.

## Spend the journal claim without running a writer

Use a fresh worker-enabled disposable guest and all the checks from
[the occupied comparison](#compare-journal-permission-on-an-occupied-installation).
For the single authorization invocation set
`SHAPEBOX_INS01_VM_OWNER_REVIEW=spend-journal-v1`. Recompute
`SHAPEBOX_INS01_VM_RESERVE_SHA256` using the domain
`shapebox/ins01-spend-journal-test/v1`, one NUL byte and the four
[reviewed digests](#reserve-one-intent-slot-without-launching-a-child).
An approval for comparison alone cannot spend the attempt.

Require the exact message
`journal claim spent once, replay and probe refused, no custody request or journal write`.
The original 25-second observation must cover the claim and its release.
While the claim is held, the test verifies both signed archives, the
installed agent, the original units and the preflight file. It checks
both running services across a fresh generation read and verifies that
the same helper holds the fleet lease. The journal, staging and backup
directories must all be absent before and after the check.
Check the unchanged empty archive, occupied owner slot, original service
invocations, absent target and absent journal. Verify that the worker
resumes. A refusal requires a fresh guest and approval. The test makes no
custody connection and gives no permission to change services or roll back.

## Retain and recheck the first intent on an installed guest

Use a fresh disposable guest and the
[occupied installation procedure](#compare-journal-permission-on-an-occupied-installation).
Build the test executable with `-tags 'integration ins01vm ins01cycle ins01writer'`.
In addition to the owner and archive directories, prepare the separate
empty directory `/root/ins01vm/intent-custodian` with root ownership and
mode 0700. Record all three identities before use. The custodian and
archive must be on persistent storage in the guest.

Use `SHAPEBOX_INS01_VM_OWNER_REVIEW=retain-intent-v1` and the domain
`shapebox/ins01-retain-intent-test/v1` with the NUL and the original
[four reviewed digests](#reserve-one-intent-slot-without-launching-a-child).
This choice permits writing a plan, backing up the two service units
and preflight file, retaining a reservation and appending the first
intent. It grants no permission to stage the target or change a service.
An earlier comparison or claim approval cannot select this mode.

Start the review after a fresh acknowledged heartbeat. Leave the worker
enabled. Keep the 25-second receipt deadline and both process watches.
Require the exact message
`retained first intent verified under new owner and DATA locks, no target or service change`.
The test uses separate loopback mTLS roles for publication and recovery
in one disposable process. The recovery role must refuse publication.
The observer must release its first locks, acquire owner then DATA
again, and confirm the same reservation through the recovery role.

Verify one attempt containing only `plan.json` and its linked
`intent.json`, three byte-identical backups, an empty staging directory,
one retained intent and one custody pin. Compare their identities and
contents before and after the worker resumes. Require the original
service invocations with zero restarts and an absent target release.
Keep the occupied owner slot. On any failure preserve the redacted
record, retire the guest and start with a fresh review. Never continue
from a partially written attempt.

### Verify one signed target before closing admission

Use a fresh disposable installation, the verified R1/R2 pair and the
separate stage mode. Build with the additional `ins01stage` tag alongside
`integration ins01vm ins01cycle ins01writer`. Select `stage-target-v1`
in the reviewed grant. The reservation must bind the pair, completion,
generation and approved review under `shapebox/ins01-stage-target-test/v1`.
The intent-only decision cannot authorize staging.

Confirm one owner slot, a signed plan and intent, three unchanged
backups and separate publication and recovery credentials. Require the
second, one-use decision under the writer's locks. Verify the approved
target with the release copier, observe all three syncs, then check the
linked `staged.json` and an empty journal staging directory. Reopen
the occupied owner slot and DATA for a fresh read of both releases
and the retained custody record. Stop with the original services running.
Check these pins again after worker resumption. Never switch services,
clear the slot or continue a failed attempt from this fixture.

### Compare the retained staged state with the owner

While the first writer still holds its service locks, have the test
owner seal the exact three records, backup directory and contents,
release files, service configuration and custody evidence. The owner
answers a fresh challenge for this digest under
`shapebox/upgrade-owner-prefix-readback/v1`. The caller cannot supply a
replacement digest or reuse a response as permission to write.

After retiring the claim, reopen the occupied slot under the owner
lock, then acquire DATA and the service locks. Require a fresh owner
challenge before and after the independent inventory and issuer checks.
Check contention on the real lock files, the audit row and the original
invocations throughout. Require four fresh mTLS connections during
recovery and eight in total. The comparison is single-use. Any changed
record, failed challenge or expired observation ends the attempt without
releasing the slot or moving on to a service stop.

### Witness a stopped node and retained helper

Reserve a fresh disposable guest for this destructive extension. Use
the same enrolled pair and empty installation requirements with the
additional `ins01stop` tag alongside `integration`, `ins01vm`,
`ins01cycle`, `ins01writer` and `ins01stage`. Obtain separate permission
for `SHAPEBOX_INS01_VM_OWNER_REVIEW=stop-admission-v1`. The
`SHAPEBOX_INS01_VM_RESERVE_SHA256` value covers the domain
`shapebox/ins01-stop-admission-test/v1`, one NUL byte, then the four
lowercase hex digests for the reviewed pair, completion receipt,
enrolled generation and independent review, in that order. Treat this
as a disposable test fixture only. Earlier permissions cannot stop a
service. Optional `SHAPEBOX_INS01_VM_STOP_METRICS=elapsed-v1` reports
fixed phase names and elapsed milliseconds. Never use these timings to
extend the deadline or grant a retry.

Pin both original processes and keep the original service locks and
worker exclusion. The installer holds both service units on one private
system bus connection through the final observation. Leave the reviewer
outside that connection and give it no extra unit references. Require
the same manager throughout and release the references on every exit.
A missing timestamp ends the attempt. Independently confirm the original node
exited, the original helper stayed running, both restart counts are
zero and the unchanged enrollment matches the final heartbeat. Verify
the same occupied reservation, release files, three backups and four
records ending at `admission_closed` throughout at least 36 seconds
with no new heartbeat. End the trial here, retain the redacted
receipts and retire the guest. Never resume this stopped guest to test
a later transition.

### Check the original helper before freezing

Reserve another empty, disposable guest. Add `ins01quiesce` to the six
[stop fixture tags](#witness-a-stopped-node-and-retained-helper).
Before the first grant, independently approve
`SHAPEBOX_INS01_VM_OWNER_REVIEW=thawed-snapshot-v1`. Compute
`SHAPEBOX_INS01_VM_RESERVE_SHA256` over the domain
`shapebox/ins01-thawed-snapshot-test/v1`, one NUL byte and the same four
reviewed digests in order. A stop-only permit cannot authorize this check.

Keep the installed service locks, the adopted agent lock and the original
worker and process watches. Require the exact signed four-record history
and both releases before and after the probe. The node account requests
one live helper snapshot between two workspace drain checks. Require
`PreflightPassed`, a fresh timestamp, the same boot ID and DATA path.
Reject extra host details. The probe must finish within the original
receipt window. Never print the reply or retry the request.

Require both the admission confirmation and
`verified stopped-node helper snapshot and workspace checks before freeze`.
Repeat the independent 36-second check and retire the guest. The
permission ends here. It cannot authorize a freezer write, a fifth record,
a service change or rollback.

## Verify a rollback-eligible proposal

Use a fresh disposable VM with exec reconciliation, the same separate
admissions and the two exact [eligible source pins](../../internal/serviceinstall/upgrade_cycle_eligible_pair_ins01vm_linux.go).
Build the observer with
`-tags 'integration ins01vm ins01cycle ins01eligible'`.
Use a newly signed pair review for `v0.0.0-ci.4` and `v0.0.0-ci.5`.
The original archive remains a state writer with signed rollback floor
`v0.0.0-ci.3`. The candidate must be a non-writer at startup, with
floor `v0.0.0-ci.4`. Verify that behavior separately on the exact
signed executable. Reject a missing declaration, a different floor
or a changed source. Keep the two distinct service binaries pinned.

For first authorization select
`SHAPEBOX_INS01_VM_OWNER_REVIEW=eligible-proposal-v1`. Set
`SHAPEBOX_INS01_VM_RESERVE_SHA256` to the lowercase SHA-256 digest of
`shapebox/ins01-eligible-proposal-test/v1`, one NUL byte and the four
lowercase hex digests of the pair review, installation receipt,
generation and approved grant request, concatenated in that order.
This choice excludes the writer modes. It never acquires the owner
slot. An unnecessary `no_automatic_rollback` acknowledgement must fail.

Require the exact message
`verified ordinary launch scope and rollback eligibility, no reservation or service change`.
Verify empty custody and owner state, unchanged service invocations and
installation receipt, worker resumption, no staged target or journal,
and a fresh heartbeat from the original generation. Retire this guest.
An accepted scope alone does not establish a successful launch, upgrade
or rollback.
