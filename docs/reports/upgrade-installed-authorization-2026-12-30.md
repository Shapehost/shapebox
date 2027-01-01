# INS-01 disposable first authorization on 30 December 2026

**Cancellation, first authorization and exact replay passed with
execution reconciliation both disabled and enabled.** The
[worker-enabled test](#repeat-with-the-execution-worker-enabled)
used two new test releases and observed the retention file before,
during and after the guarded interval. All rehearsals stopped before
publishing an upgrade intent. INS-01 remains open.

## What ran

Each attempt used a fresh Ubuntu 24.04 KVM guest. For the initial runs the
[test-signed R1 and R2 archives](upgrade-installed-pair-2026-12-30.md)
and public publisher were unchanged. The installed helper and node ran
R1 under systemd. The R1 verifier also checked the extracted R2 control
plane and CLI. The R2 CLI migrated a new PostgreSQL 16 database to
schema 118. The migration role lost login access before enrollment.
A separate runtime role served the local control plane. The test
database started at security epoch zero.

The [opt-in test](../../cmd/shapebox/upgrade_issue_ins01vm_linux_test.go)
used the same database,
fresh platform-admin session and disposable execution signer. The HTTP
handler ran in process. There was no listening authorization endpoint.
The fixture supplied two in-memory witnesses, a separately pinned
proposal and an empty issuing history. These witnesses simulate separate
authorities inside one guest. They provide no independent production trust.

## Refusals and the execution worker

The first guest timed out at plan review before installation. On the next
guest all five installed checks passed, then the issuer observation was
lost before it opened a first-grant lease. All eight independent SQL
counts remained zero. Two more fresh installations refused at the last
first-grant check. An unchanged enrollment identity alone did not establish
a stable agent directory.

A metadata-only trace in the fourth guest saw three replacements of
`exec-retention.json` in a five-second interval and another during the
1,232 ms first-grant check. The enrollment identity and accepted heartbeat
stayed stable during the check. The [execution worker](../../internal/nodeclient/guest_exec.go)
runs even on an empty node and [persists its rejection floor](../../internal/nodeclient/exec_retention.go)
before collecting acknowledged identities. The replacement changes the
directory stamp checked by the [locked reader](../../internal/serviceinstall/upgrade_genesis_data_linux.go).
This trace establishes a conflict on the measured run. It cannot identify
the cause of every earlier refusal.

Keep the rejection floor, stamp checks and observation cancellation in
force. The first two passing guests set `exec_reconciliation: false` in their
original plans. Automatic qualification, lifecycle and runtime reconciliation
remained enabled. No live service was stopped or reconfigured to create the
window.

## Verification

The first pass at `7b77ff492055adf6a7b74b5c036c3ba3aa158e9e`
used the pre-rename data root. A repeat at
`3279daffc2e07a8aea9762b62b8e6d6c2d1e56d8` used the documented
`/var/lib/shapebox` root. One attempt at the new path timed out at
the plan review before installation. A fresh guest passed all checks.
The trace was quiet during both the first-grant check and the authorization
test in each passing guest.

| Fixture | First-grant check | Authorization test |
| --- | ---: | ---: |
| Original | 1,936 ms | 6,869 ms |
| Documented data root | 1,512 ms | 6,624 ms |

- Checked both signed releases, restricted networking, the running helper
  and node, Linux readiness, current enrollment certificate, original
  installation receipt and absence of retained machines. An altered
  certificate pin failed the live check.
- Approved a helper-only artifact change on a cordoned node. An otherwise
  valid request with a different key received HTTP 409 before acquiring
  a verifier. No authorization rows or audit event appeared.
- Held the audit chain head, observed PostgreSQL waiting on that lock and
  confirmed a separate DATA lock could not be acquired. Canceled the
  observer. The lease closed once, DATA became available and the transaction
  left no grant, issuing head, outcome or authorization audit event.
- A fresh observation issued one 600-second class (ii) grant. The
  [installed verifier](../../internal/serviceinstall/upgrade_issue_ins01vm_linux.go)
  checked the signature, release, generation and floors. An altered
  authorization, wrong manifest and omitted state-writing acknowledgement
  were refused. The acknowledged projection retained the rollback refusal.
- Reconstructed the successor head from the pinned prior and signed
  response. Replayed without a new verifier. The bytes matched. SQL
  contained exactly one head, one grant, one open unreported outcome
  and one successful authorization audit event bound to the operator,
  session, node and envelope digest.
- The six installed checks passed. Heartbeats advanced from 1 to 2, 4
  and 5. Installation replay retained both original service invocations
  and zero restarts. There was no upgrade journal or installed R2 agent.
  Each VM powered off and its disposable disks were removed.

| Evidence | SHA-256 |
| --- | --- |
| Original test executable | `042ea71b2a89009b8d812009b6b2ffac0648e367d4ec8023b71c8fabcf28b2ac` |
| Reviewed R2 control plane | `7c830bfe124566307936b9e2567ff8d22dd97013ef3185ae22dac223b2d4fc95` |
| R2 manifest | `b584882e3bc208b1e9ffb8085793665986b23414130ea91e009f48ce07931b5f` |
| Worker-enabled trace review | `ced3c8ea51f6e4208687dd9ffd97619839f1c8058c83d214d010a33ffeb9928d` |
| Worker-enabled cleanup | `8da12941b8e4bf7a78a7887e9cf7c37deff542b0ac97f630d1e298bb28e9f84f` |
| Original result | `0a90c893a780afb2ff77baf07a38f6fd34a441bdb198a036b8dae8886a6b1c43` |
| Original review | `f27f0de88466dfd0d02d2d7cea5fe9e6330238453ce0b7d0fd97a9322e1ae758` |
| Original cleanup | `b15e18f9053382dbcb1451d8c5d6d000652c26f74b63e84335b0c075e196c04d` |
| Documented root test executable | `d49dac8a473d03131fecf1ab25db9ce7b2fcc05b743dab3e151dd5cb22e8db00` |
| Documented root result | `9c80d18be449acfc7f312c38b76843834817a578cbd5f37d4ef8ae194cb9c4c6` |
| Documented root review | `089db0a6bb16d627d4f1840860bb006d6043ce7095f158a423de2e3462ac0e2f` |
| Documented root cleanup | `1b21d09ecc85a9ecf0ef088ecfb76f941cea28b65b8c1e1db7143f2a87d5c8b1` |

## Compare the committed receipt to an independently reconstructed entry

A fresh guest used the same two releases, the documented DATA path and
the worker-disabled plan. The tagged test at `4e746117ed368c95376bffd7c0d11ce5f9bb12b3`
read the single authorization with `machines.ReadUpgradeIssuerSnapshot`
under the runtime role. The expected row came from the approved actor,
request key digest, original installation and verified reply. The
database did not choose the expected head.

The verifier locked DATA again, watched the agent directory, held both
process identities and checked the installation before and after the
comparison. Fresh guest-local inventory and issuer witnesses answered
11 distinct challenges. A changed request key failed after four
challenges. A changed history entry paired with that key failed after
three. The original entry and slot matched after four further challenges.
Both negative cases used in-memory inputs and left SQL untouched.

The grant test, including cancellation, issuance, replay and receipt
checks, took 8.700 seconds. All eight final SQL counts were one. The
heartbeat sequence advanced from 1 to 2, then 4 and 5 across the
observations. The helper and node kept their original service invocations.
Installation replay succeeded, both services stopped and the disposable
storage was removed. The guest ran for 205.31 seconds.

This confirms correspondence in one isolated guest. It cannot establish
independent operator custody, continuity between observations, absence
of later revocation, or permission to consume the grant. No installed
upgrade journal or candidate was created.

| Receipt comparison | SHA-256 |
| --- | --- |
| Test executable | `006874fd78d6b3a339e0e40f5091107daa8a9cf8d39588628e0b6cc04c9477a6` |
| Result | `de0baf5d7313dfe3fdfb3466b49460222b417d214f9ff09d42fb7c80f6efea37` |
| Review | `c0889c0aa3e7c0071996b0059b99995ec1538689b214b5ce828af76094ee62aa` |
| Cleanup | `ecf850fea130ec407ccbee47139f74052abcdef95ea13bb42c1f9da63cccc707` |

See the [disposable procedure](../testing/upgrade-installed-helper.md#verify-first-authorization-in-a-disposable-guest).

## Repeat with the execution worker enabled

The earlier installed run refused a directory change while an idle
worker advanced its retention floor. The next run used two independently
reproduced test packages. Both declared that helper startup writes state.
The source participates in the [exec lock](../exec-request-retention.md).
The target adds the opt-in authorization code. Neither is a public release.

| Verified input | Installed source | Target and control plane |
| --- | --- | --- |
| Version | `v0.0.0-ci.3` | `v0.0.0-ci.4` |
| Commit | `ccb432f35e7c42c5e101374680b88f927dd4a5a8` | `40f7d005940b4f5af11bda1d2874cc4837237303` |
| Archive SHA-256 | `a387f96ffc923d0874a8a26acbcc9ea6ac42392418d47900012d413515a3f412` | `fdc6bda9ea7dde068213c1e3c661a2f4cd5681ffd38e4aee474b2a4c3523210e` |
| Manifest SHA-256 | `27f20157f9cd6ebb8ff659f8b473c66df8a1c13c931127fc6c7a94446fd6eae8` | `2f2b4a293b977e2567cf0e88a5a9ff42bbb584f4f84fae2b99958e16859ebf26` |
| Node agent SHA-256 | `47950c65dea7380492229640e07ff6e204caf0240c22bf70134e3290da4a1cc0` | `d7fc9616897ab15d486a918cf97613af65d29661fc5a65cfc688b80640ebfdad` |
| Packaged compatibility SHA-256 | `cb940772215da54eb99ad31665d33be5456498f1793fba3be59cd10e7ea3a265` | `6584be730ec4ca73e0f27d897e079b16c611841e9e02ae367b4d383937890352` |

The verifier used the compatibility record embedded by the packager,
including the source commit. The input declaration alone has different
bytes. Two clean builds per release agreed under a temporary signing
identity. A restored test publisher signed both final manifests. The
test VM received only public verification material. Both CLI checks
matched all 16 fields and refused a higher epoch.

A fresh Ubuntu 24.04 guest installed the source with exec reconciliation
enabled from the outset. The tagged observer at
`9b01361d3ecb4b1ff933f5a2348aaf4ad6534789` required
separate approval of the source and agent. It compared both running
executables, the process-visible bind, the original installed configuration
and unit identities, the lifetime lock and the enrollment. It held a
separate exclusive lock on the agent directory during each guarded
observation. An independent watch still canceled the observation on
process loss or directory changes.

Two atomic retention-file replacements were observed during the
five seconds before standalone genesis. In that command the test
refused missing and altered approval, then checked an unchanged
watermark stamp for **five seconds under lock**. The full command took
7.859 seconds. The worker replaced the file again after release.

All six guest tests passed with heartbeat samples 1, 2, 4 and 5,
unchanged service invocations and zero restarts. The authorization
command took 11.746 seconds. Its audit cancellation, single issuance,
exact replay, receipt comparison and all eight database checks passed.
The original worker replaced the retention file again after that command.
The outer monitor observed one replacement during the standalone command
and three during the authorization command. Those commands include
work outside each protected interval. Neither observation relied on
silencing the entire worker or ignoring directory events.

The original installation replay passed. Both services stopped and
the guest powered off after 202.31 seconds. The disposable storage
was retired after receipt review. The test did not consume the grant,
publish an installed intent, stage the target or settle an upgrade.

| Worker-enabled test | SHA-256 |
| --- | --- |
| Signed pair review | `21171bf3e70cfc37c5172d4c2569653ae1c0719168e3dba157d644a05f1d8908` |
| Test executable | `1cc00c25ead545a1a8cd711a26b5ec55f246c7c35572259a517839f7b5127869` |
| Result | `a9792909f890f50901e5d0092ff030aa76c8da52c666ae828852e3cf73c52a7a` |
| Review | `77770e9db99eecaf3534385ea51738326f7cc7b206e9a10b53ed6fe48c2cc9cb` |
| Cleanup | `a7593cac17f696fba9e2d466007e39f4d4eab9bf1eb9456ec5b472231b50763a` |

See the [worker-enabled procedure](../testing/upgrade-installed-helper.md#repeat-first-authorization-with-exec-reconciliation-enabled).
Independent production custody, installed upgrade, service health,
recovery and settlement still require separate evidence.

## Compare the sealed proposal on the installed node

A fresh Ubuntu 24.04 guest repeated the worker-enabled test with
observer `abbdbd7eedd4a5a6474cf3069996a860f25458af` and the same
two signed releases. The observer rebuilt the proposed journal and
operator document independently from the issued grant, signed
manifests, current installation and recorded creation time. It
compared the exact sealed bytes and the acknowledgement that
automatic rollback is unavailable.

Under the original data lock, a changed journal digest and a changed
operator document digest each failed before a live probe or witness
challenge. The original proposal passed with one fresh observation
between four new signed challenges. The issuer, inventory, inventory
and issuer responses brought the receipt and proposal total to 15.
The test supplied no continuation. The installed launch check still
refused this state-writing upgrade.

The combined authorization, replay, receipt and proposal test took
14.573 seconds. All eight database counts were one. Heartbeat sequence
numbers advanced from 1 to 2, 4 and 5 with zero service restarts.
The worker resumed, the install replay passed, the target remained
absent and no upgrade journal appeared. The guest powered off after
209.76 seconds. Its disposable storage was removed after verification.

| Locked proposal test | SHA-256 |
| --- | --- |
| Test executable | `292ee1f6b349ce80e68c141d0be92e8befba70e6ce070cae95e5a1dc62cea9c5` |
| Result | `8067cae4d1da57d944eb3e1088cf31ca02950058fcbd121d49bd35c19413ca05` |
| Review | `45e39eac21bd2a4786d165bef198005992a7a219a258aecac1da585eff1d7156` |
| Cleanup | `0a5df3bf443ffba1c367ffe4e74237e391201671dbf2b55e744daad1dcef3a81` |

The [test procedure](../testing/upgrade-installed-helper.md#check-the-sealed-proposal-before-admission)
uses guest-local test witnesses. Independent owner approval, upgrade
execution, recovery and settlement remain open.

## Compare owner approval before any reservation

A fresh Ubuntu 24.04 guest used observer `1a2c1ab5be196209878ce643f1c6b8dccf51b5b4`
and the same signed worker-enabled pair. Its two installed services
kept their original invocations with zero restarts. The observer checked
the original completion, five preliminary probes, the sole grant,
its exact replay and the sealed proposal. The issuance and review
together took 16.974 seconds. All eight database checks passed.

After checking the receipt under DATA, the fixture released that lock,
then acquired the owner lock followed by DATA. Worker exclusion and
service watches continued during this change. A third ephemeral
responder signed an opening and a closing challenge for an independently
computed approval. Fresh issuer and inventory challenges surrounded
one running-service probe between these signatures. All three checks
attempted to obtain both locks from other file descriptions and
verified contention.

The original owner directory and its two empty files kept their
identities and change times. The worker resumed, installation replay
passed, and the guest shut down after 214.17 seconds. Removing its
disposable storage returned 2,487,091,200 bytes. No upgrade journal,
staged binary or occupied attempt remained.

| Evidence | SHA-256 |
| --- | --- |
| Test executable | `dd35cefecb6959366dbb5d27476bae92391b026b8ee89cc7a8dda1e9357b2ed6` |
| Result | `d30a4532c17d564aafdda3f01157ef8997a7951e7e2a237e8dfd01b933804be7` |
| Review | `62150d9e94f25d7c77bc341dcebe2c695c29c252f2325848b9542ae32e145843` |
| Cleanup | `27894b9fc466aaa7f679f35b56d3a85d6a5645dc9916a730f5b3bd7fe8871dca` |

The [guest procedure](../testing/upgrade-installed-helper.md#compare-owner-approval-without-reserving-the-slot)
models the three signing roles in one test process. It leaves independent
owner provisioning, authorization to persist intent, service transition,
recovery and settlement open.

## Reserve once and refuse a second attempt

A new Ubuntu 24.04 guest used observer `4b76eb76f5b22f30e07c3a1602eebc0c40f6e004`
and the worker-enabled pair. The guest ran all five preliminary checks
and replayed the installation before the reservation. Its heartbeat
sequence advanced from 1 to 2, 4 and 5. Both services retained their
invocations and had zero restarts. The isolated issuance and review
took 17.176 seconds. All eight database checks passed.

The [reservation test](../testing/upgrade-installed-helper.md#reserve-one-intent-slot-without-launching-a-child)
required separate consent bound to the reviewed pair, completion, current
generation and grant review. A changed owner signature failed before the
challenges. For the valid signature the guest confirmed both owner
challenges, two issuer and two inventory checks, and one live probe.
The original slot acquired the signed approval's admission digest.
An independent reader compared the directory, lock and original slot
stamps, installed plan, node, generation and DATA path. A new supervisor
refused the occupied file. The original owner could not reuse the permit.

The worker resumed. No child launched, no upgrade journal appeared and
the target remained absent. The occupied slot survived lease release
unchanged. The guest powered off after 210.92 seconds. Retiring its
disposable storage returned 2,487,242,752 bytes. The test modeled all
three responders in one process. Production owner provisioning, durable
upgrade intent, service transition, recovery and settlement remain open.

| Evidence | SHA-256 |
| --- | --- |
| Test executable | `ff63d82d94e94b0d153a0f63a7a33db780a95a4cc3161495badd73cb7d36b1dd` |
| Occupied slot | `5925488c5e0aeb9d0e3ebab45e78156fffee14267bde6f02527351a6e0e46189` |
| Result | `0d5f56612cdaf8a4c2b2cec828292daa7c5aa6deab049f030a7c01065d1df1e4` |
| Review | `0327d359f530518d8b1a1e3319ebfe15649b42c8548b49d54ae293f7dad28345` |
| Cleanup | `f2cf3523ec7f38c7a43c98f499417a1a0dc6135229082b6f927f4a80d7470f66` |

## Bind the reservation to the live source

A fresh Ubuntu 24.04 guest used observer `4fcc75b912bb2e20a0232afc37d8dca47a194dc2`,
the worker-enabled test pair and a [separate decision for the live comparison](../testing/upgrade-installed-helper.md#compare-the-reserved-source-with-the-running-services).
The five preliminary checks and installation replay passed. The worker
resumed after each observation. The sequence advanced from 1 to 2, 4
and 5, with no service restart. Issuance and review took 19.281 seconds.
All eight database checks passed.

With the original reservation occupied, the observer reacquired DATA,
verified the signed release inputs and compared the live helper, service
units and fleet lock with the original source. It checked the admission
ticket and sampled the running source again. A modified copy of the
helper start time failed, as did a modified ticket. No service was
restarted to simulate drift.

The observer compared protected file stamps before and after the check.
The owner refused replay and the occupied slot survived lease release.
No child launched, no journal appeared and the target stayed absent.
The guest powered off after 220.67 seconds. Retiring its disposable
storage returned 2,487,193,600 bytes. Production key custody, permission
to write the journal, a service transition and settlement remain open.

| Evidence | SHA-256 |
| --- | --- |
| Test executable | `62d82bc3f8c50d2124d44154740158c33e8eb92c5f152c6a9dd3109d9a0189b1` |
| Occupied slot | `507fbb0b4954234d7fd4917d7a19de9a6ec45b6987f2b149a7565f98b358a6dd` |
| Result | `a8acaac182c362802de313c90677461b97f89a02cd23d01f776419439d91c356` |
| Review | `ed98dca2ff144d7b2db3e6805cecadf6ebf23d5baec1ffbdcdce30acdd056e8e` |
| Cleanup | `6767e7bffea0dd98644f941469a6b204ccad614858936eb040e70031de937b36` |

## Compare a second decision on an occupied installation

A fresh Ubuntu 24.04 guest used observer `46c573b6740065df61ace4bbb5b8dbff7cc6bf2c`
and the worker-enabled pair. All five preliminary checks passed. The
installation replay and [comparison procedure](../testing/upgrade-installed-helper.md#compare-journal-permission-on-an-occupied-installation)
used a fresh owner, an independent empty directory and separate
certificate pins. The heartbeat sequence advanced from 1 to 2, 4 and 5.
The worker resumed and both services retained their invocations.
Issuance and review took 19.659 seconds. All eight database checks passed.

The observer accepted a test owner's second signature only against the
occupied reservation and running source. It rejected a changed signature,
a changed copy of the slot stamp, another peer pin, the owner directory
in place of the archive and each ticket in the other role. The directory
remained empty. Closing the lease preserved the occupied slot and blocked
another reservation. No upgrade child ran or wrote a journal.

The guest powered off after 217.97 seconds. The operator recovered
2,433,040,384 bytes of disposable storage. This check modeled the owner
inside the observer. It did not establish an external custody connection,
durable intent on the installation, a service transition or settlement.

| Evidence | SHA-256 |
| --- | --- |
| Test executable | `f85c6b768dbde9da1c0904ee8582045a85c7c78a2942a7adb2b5a19e99f16668` |
| Occupied slot | `bc48b46effc288c134b68189d22ccebc71be38a512c8bf2865935f90103732a4` |
| Result | `7db414266bdc04628146f8ab740497d8959155c3022b9ff6af10e072dd72e162` |
| Review | `3a643ec11d62d03a057875e4529f063bceefcf1c2bf0e71e9be3454770dd3178` |
| Cleanup | `c81ccf724d111897c7e776cbf7ebf877b88a531a943da12c0f106725985a4106` |

## Separate publication and recovery identities

A second run used observer `206c0da9116d4d237dbf30a12fcb55fbe21a1e0b`.
The [installed comparison](../testing/upgrade-installed-helper.md#compare-journal-permission-on-an-occupied-installation)
requires a separate approval for four certificate pins. The earlier
single-pair approval cannot authorize this test. The installed observer
rejected a swapped pair, a repeated pair and a change to either peer.
The archive remained empty. The original owner slot stayed occupied.
The heartbeat sequence advanced from 1 to 2, 4 and 5. All eight database
checks passed. The protected issuance and review took 19.615 seconds.
The guest powered off after 214.87 seconds. Removing its disposable disks
and inputs recovered 2,493,341,696 bytes.

In the [container exercise](../testing/upgrade-installed-helper.md#rehearse-a-journal-write-in-a-disposable-container),
the recovery client authenticated with its own certificate and could
not publish into an empty store. The publisher accepted one publish and
two reads, then exited. A separate process served eleven reads on fresh
mutually authenticated connections. Those reads included the negative
check for the wrong owner. The single linked intent survived reopening
and verification under the original occupied slot. Cancellation before
retention left the plan and backups without an intent. Both exercises
reaped the two custody processes.

The container used modeled services and a common test volume. The
installed comparison made no connection and wrote no intent. These tests
leave independent custody on another host, installed journal publication
and service transitions open.

| Evidence | SHA-256 |
| --- | --- |
| Test executable | `9a1a2b733ba912c23e4ec820b93d9f004ed07cc5d935767f8ed23fcb6f7bdb8c` |
| Occupied slot | `19ef8019949eb2f7c1234113f4d16c1b60792128d32ebd998b108e4b21fb41fe` |
| Result | `a8e6dff6454b3b8df613dd807c39f92f66c8290b7780dbadc6b9408db3181616` |
| Review | `30d2477f1576a379372f8e63994b6e54ffca27c94189d5942f71aaf04ff71c2e` |
| Cleanup | `f32023b14f93fa949cc562560f8405fd6cc11b267d2e6cf96a9e373454c3e5a3` |

## Spending the attempt on 31 December

A fresh installation used observer `7100e84a4aee8923f37feec9bb18372570d224af`
and the [one-use journal check](../testing/upgrade-installed-helper.md#spend-the-journal-claim-without-running-a-writer).
The reservation required a separate digest over this mode and the four
reviewed inputs. The original owner, DATA lock and fleet handoff remained
in place during the live source comparison. The check consumed one
attempt and canceled its context. Another claim, a new comparison and
a probe against the same reservation all failed. The owner slot stayed
occupied. The journal and target were absent, the local archive stayed
empty and the worker resumed.

The grant and review took 19.989 seconds under a 25-second observation.
All eight database counts were one. The final heartbeat reached sequence
5. The disposable guest stopped both services during teardown and powered
off after 211.17 seconds. Releasing its private inputs and disks recovered
2,487,099,392 bytes.

In a separate Linux container, seven signed journal cases passed under
the race detector. These covered one successful fixture write, a canceled
write, and claim refusal after cancellation, owner loss, a changed recovery
peer, a bad signature or a previous probe. The installed test did not
start a writer, send a custody request or publish an intent. Installed
journal publication and a controlled service transition still need proof.

| Evidence | SHA-256 |
| --- | --- |
| Test executable | `7226db1aae3b1a204281150149babdd3157958e2f5bb6d5e358d6f911d86e191` |
| Occupied slot | `3c301002a6dce7a2a0cd7aa54d427f3356b554912e51b29c515e7344be8314f8` |
| Result | `74bcac2ed913a6f91becc6e0e15966711a3d103a0937a6332362b40d516574f1` |
| Review | `636e61928353834a67abde6c64e31fb674dc2bfc752a7068f2b7f643bf77e529` |
| Cleanup | `b14ddf562150392bbe5a0f7bf1fd225ef876a833aed2e278a1e8b43f97449e26` |

## Checking the installed writer inputs on 31 December

A new Ubuntu guest ran observer `4b160a918dfb7086229ef209e269125ad5cc3dd7`
against the same signed release pair. While the claim was active the
observer read both release archives, checked the original service files
and compared the running processes and helper generation with the pinned
fleet owner. The first attempt required an empty journal and no staging
or backup root. A second scan matched the original files and directories.

The grant and review took 21.321 seconds. All eight database counts were
one. The worker resumed and the heartbeat reached sequence five. The
guest powered off after 214.37 seconds. Cleanup recovered 2,497,695,744
bytes. No intent was published and no service changed during the check.

Separate Linux race tests refused altered release pins, a changed
generation or inode, a byte-identical replacement unit, a new backup
root and a canceled observation. Writing and recovering an installed
intent and testing the service transition remain open.

| Evidence | SHA-256 |
| --- | --- |
| Test executable | `da17aea2662ccc04440eb061ef01a1172a65e503a3bcbc37cfa8e7b0bcab0eaf` |
| Occupied slot | `6d75d8a55eda86d58ecb32679d96f013378667a4340f16f33d3a661a122ef154` |
| Result | `9308a74319d0383106c356b1ca196c28eb39a482bb536c4d1ece97aa2268c485` |
| Review | `f3f0c38f211933231054bcf82e25af1f671e99b3193ce4df119bf72462dbf95b` |
| Cleanup | `79f8d1e9011298efbb46d9cc5f011d5b42e1f778704f98e4b7673fdfc3834f1a` |

## Retaining the first installed intent on 31 December

On a fresh Ubuntu guest, observer `71c81561e80fa504f2ab1df4c8a8fd691a407971`
checked the signed release pair and ran the
[retained-intent rehearsal](../testing/upgrade-installed-helper.md#retain-and-recheck-the-first-intent-on-an-installed-guest).
The test published a plan, backed up both service units and the
preflight file, retained the reservation, and published the linked
intent. A recovery client could read the reservation and could not
publish one. After releasing the first locks the observer acquired
owner then DATA again and matched the original reservation.

The worker resumed and the heartbeat reached sequence 5. Both original
service invocations had zero restarts. The three backups matched their
originals byte for byte. The staging directory stayed empty and the
target release remained absent. All eight database counts were one.
The guest powered off after 223.79 seconds. Cleanup recovered
2,498,183,168 bytes.

The command took 28.387 seconds including authorization and replay.
The separate 25-second receipt deadline remained in force. Over the
wider measurement interval the helper recorded 59 generation observations,
5.376 seconds of aggregate validation time, 10,940,417,200 logical bytes
read and no errors. These counters include concurrent helper activity.

Two earlier attempts lost continuity during the write. The first
created only the staging and backup roots. The second reached one plan
record, three backups and a custody pin. Neither attempt was resumed.
The successful run checked the original processes and named executable
identities between full signed-source reads and held the worker lock
through the final comparison.

The publisher and recovery roles used separate loopback mTLS credentials
inside one test process. This run establishes a two-record prefix on a
disposable installation. Independent operator custody, target staging,
the service transition and recovery still require separate evidence.

| Evidence | SHA-256 |
| --- | --- |
| Test executable | `0a4d8a3f502c5e5821c7e013631fa2da07760fc6f2af0b2cd8bcf64884ae5670` |
| Occupied slot | `6d25d781ffd6c79397911c8d2d8fa8cafe8c141a4f24c91a3a5b6527acba4b6e` |
| Journal, forms and custody inventory | `e4263e8d206b42642c5c5c7fe9ff9f1745ca238997c40086112580894e79f65d` |
| Result | `6c4efe608ab8f90ecd0eb8678057c10c6f6cb46110e5634547577fb466fe0a9c` |
| Review | `82d3f8e14638eed7e9009e85f62551f35c78b83b1079ace7228f9b48272e7e41` |
| Cleanup | `3b86ccea0666e616d34ba74bdd341d19dd2f7fe349594e85134be1c666710429` |

## Staging the signed target on 31 December

On a new Ubuntu guest, observer `0b549482136e800cea6c97675d70b6aac41c6421`
ran the [signed staging rehearsal](../testing/upgrade-installed-helper.md#verify-one-signed-target-before-closing-admission).
It checked the signed release pair again under the live installation
guards. Independent reads ran together. Each observation rebuilt the
target plan and both preflights from its own inputs.

The writer retained a single reservation, the plan, intent and three
backups. It copied the signed R2 agent into the new release directory
and appended `staged.json` with the intent digest as predecessor.
A new observation acquired the owner and DATA locks and verified the
three-record chain and both executables. The release agent was a
single-link file with mode 0555. Its digest matched the 0755 scratch
agent. The journal staging directory was empty. There was no pending
upgrade or acknowledgement file.

The command took 26.388 seconds including authorization and replay.
The receipt still had a separate 25-second deadline. Across the wider
measurement interval the helper reported 62 generation observations,
5.621 seconds of aggregate validation time, 11,496,709,600 logical bytes
read and zero errors. All eight database counts were one. The worker
resumed and reached heartbeat sequence 5. The same two service
invocations were running with zero restarts. The observer checked the
reservation and inventory again before shutdown.

Earlier trials lost continuity during the grant. One reached three
records, three backups and an occupied slot before the agent event.
Those writes alone did not establish success. Each failed guest was
retired without resuming its attempt. The passing guest powered off
after 501.50 seconds. Cleanup recovered 2,580,000,768 bytes.

This was a test-only grant with loopback credentials. The original
services stayed on R1. Admission closure, service replacement, startup
on R2, recovery and independent operator custody remain open.

| Evidence | SHA-256 |
| --- | --- |
| Test executable | `bd9f530aaf5914d7bb81ed4a8d46307b00ef1e51d27612aed17db96acfd4f2a7` |
| Signed pair review | `21171bf3e70cfc37c5172d4c2569653ae1c0719168e3dba157d644a05f1d8908` |
| Staged R2 agent | `d7fc9616897ab15d486a918cf97613af65d29661fc5a65cfc688b80640ebfdad` |
| Occupied slot | `e0fcc42cb445bb338023da19044a2b6f451304bbda252ac869b78f37ca4a74df` |
| Journal, forms and custody inventory | `6a4fa52591c6e68f406b74ece0741d7f1e51287fdfb02b3463b6123713f47f5d` |
| Result | `31593187224853143730115bb197afe9fd6693059154991bd26c54be3aa75fcd` |
| Review | `9af945a6b2f0e27926d7bb23b9115bcc9005f2502ebd2bb6558f72b90d6767e0` |
| Cleanup | `07eaef716563c7c5ccd295b69bd55ed9558fcca6dbbc24a570c0d010b68d280c` |

## Comparing the staged release with the owner on 31 December

A new Ubuntu installation ran observer
`7da8883303adc28f9a968bb44ecda106fe036611` and the
[separate owner comparison](../testing/upgrade-installed-helper.md#compare-the-retained-staged-state-with-the-owner).
A signed comparison now binds the observations on either side of the
independent recovery check to the state the writer saw before returning.
The test owner retained the digest and answered fresh challenges.
The verifier required the same reservation, three journal records,
three backups, service identities and two executable digests.

The grant and replay took 26.987 seconds within the 30-second limit.
The receipt kept its 25-second deadline. Across the wider interval the
helper reported 62 observations, 5.670 seconds of aggregate generation
validation, 11,496,709,600 logical bytes read and zero errors. All eight
database counts were one. The worker resumed and reached sequence 5.
The final reservation check passed. The VM powered off after 212.26
seconds and cleanup recovered 2,584,383,488 bytes.

Three earlier guests refused the offline dependency set before applying
the installation. Ubuntu also needed `libcurl3t64-gnutls` to upgrade the
packages on the base image. The rebuilt mirror contained 131 packages.
The guest checked the signed Ubuntu indexes and exact transaction
before installing. None of the refused attempts had an approved grant.

The owner was a local test fixture. This observation leaves R1 serving
with R2 staged. It does not authorize an admission stop, replacement
or restart. Independent custody and installed recovery remain open.

| Evidence | SHA-256 |
| --- | --- |
| Test executable | `cf5e7c6d490959e23268a30e3b82d9f21ae106e070e406fc7023919068007179` |
| Occupied slot | `56b84745deda3fdcc2f77755ec463aab08ec88274b31b6e1b6d5f700052b26c4` |
| Retained inventory | `da440dc4cbf0502540bde4056cda7178ff9c2afbce76ecb4f4ef172c649c21d9` |
| Result | `6603637374ef2bd392b9239ff0dfc27c2bc315639d37f69dc13cc614f76b879d` |
| Review | `c1d048f75dc3be730f8eec4fb2820277a99ca88d52c906badfca7dad3a8213ee` |
| Cleanup | `72c1adf189d19e768895ae64a38cca7af03b31255bb90516560cab176e0e0666` |

## Closing node admission on 31 December

A fresh installation ran
`620c483bb9c8567c312670e6a9d0db05abff96d8` with the
[separate permission to stop the node](../testing/upgrade-installed-helper.md#witness-a-stopped-node-and-retained-helper).
All eight database counts were one. The owner and independent inventory
agreed on four records including `admission_closed`, the retained
reservation and the staged release. The original node exited, the
original helper stayed running and neither service restarted.
The verifier repeated its checks six times over 36.553 seconds.
Heartbeat sequence 5 and its timestamp stayed unchanged in the API
and database. The grant and replay took 29.727 seconds of 30, including
23.133 seconds for the receipt with a 25-second deadline. The helper
reported 65 observations, 5.926 seconds of aggregate generation checks,
12,053,002,000 logical bytes and zero read errors. The VM powered off
after 247.83 seconds. Disposal recovered 1,588,420,608 bytes.

Two earlier stops failed before the fourth record. A second observation
found all three systemd exit and state timestamps at zero for the
inactive, disabled node. Holding a reference from the test reviewer
preserved the observation. That first comparison then failed the
verifier, which still required a live heartbeat after the deliberate
stop. The final verifier kept freshness checks through issuance and
checked the exact prior heartbeat after stopping. An intervening trial
refused continuity before writing any upgrade records. The successful
run waited for the worker's next retention update before issuing the
grant. Each attempt used a new installation.

The reviewer held the reference outside the command. The experiment
ends before freezing the helper, changing service files, starting
the replacement or recovering an interrupted upgrade. INS-01 remains
open.

| Evidence | SHA-256 |
| --- | --- |
| Test executable | `28c571d73f4dc2b466b8c2baef2c9e56dc521a9981684adaab7d232f2c56c619` |
| Occupied slot | `56358d3df69c29c894f52fb3dfff47a655387af3a61571dacb700dcf2cc71136` |
| Retained inventory | `467f7d2dec829b363ada41f12f0ed79b6dd2cb9c0e4f60b37f7c5ff750afcc1f` |
| Result | `f8e12dd53ba34f2900907fb21b0045c553133792f2aa608174799c54bf7e5d20` |
| Review | `0eedd0d02f65cb36344b440eec3042f5c3c201625036c26deb0132ec40eecf56` |
| Cleanup | `21c8ef8b4999abe56341ddfc29a3ce90e1b4baed1c09061666a65b3cb0bc481b` |

### Checking unit history under the installer's own references

The disposable verifier at
`47c49895c1fc218bcd299b83fee5398589e44ac2` used the installer's own
system bus connection. The first guest refused the live service check
before writing any grant or journal. A fresh guest stopped the node,
kept the original helper running and retained all four records. The
receipt passed in 23.068 seconds. Total grant and replay time reached
30.117 seconds, 117 milliseconds over the fixture limit. That run
failed the independent timing check. The guest powered off after
249.27 seconds and returned 1,582,792,704 bytes. The redacted timing
receipt has SHA-256
`098781c1c1938b51f3476200bddcaa03a216a2df0a791c762ce415ea7575dc1d`.

### Observing the thawed helper on 31 December

A new guest ran
`5bc4c3d7273d28970ef1c68c20af72312eecdf62` with
[separate authority for a single helper snapshot](../testing/upgrade-installed-helper.md#check-the-original-helper-before-freezing).
The node exited. Both service restart counts stayed at zero. The
original helper returned a fresh, redacted `PreflightPassed` snapshot
to the node account between two workspace checks. The installer kept
the systemd references itself. Both the writer and the independent
reviewer found four records ending at `admission_closed`.

Grant and replay took 29.677 seconds of 30. The original 25-second
receipt window covered 23.057 seconds of work. All eight database
counts were one. The helper reported 65 observations, 12,053,002,000
logical bytes and zero read errors. The last heartbeat stayed at
sequence 5 for 36.575 seconds. The guest powered off after
251.93 seconds. Disposal recovered 1,582,850,048 bytes.

This run ended before any freeze, service file change, startup of
the new helper or rollback. The tested pair declares startup state
writes and cannot authorize automatic rollback.

| Evidence | SHA-256 |
| --- | --- |
| Test executable | `1fe825bed1b4ec81dc00fe70a33e2d2b09cd7787bc744007e05c612550e5eca6` |
| Result | `810446300444324cb758531e791f7325c4f9b66d4d949b673717b1b04b29be08` |
| Review | `3c31921a8e1b1ba8c38516729d7f60ed45624c9007a4df982b98e6cec69e368c` |
| Cleanup | `271cc6682d5dfe6ede316e92ff68ea460ab7256471a3f8ad68ee589377fabb86` |
| Redacted timing receipt | `3df14e8d735f490b6e8f4267aaa2c2da5a7000af5c1160e34996f36644799af8` |

## Rollback-eligible proposal on 31 December

A new disposable VM installed the exact signed `v0.0.0-ci.4` archive
from the previous test. It preserved the signed floor
`v0.0.0-ci.3` and state-writing declaration. The signed
`v0.0.0-ci.5` target declared no persistent writes during helper
startup and a floor of `v0.0.0-ci.4`. Its source was
`77584f4906fc1dbfe9c9e1eeee1e6cd01f98adf7`. Both signatures and
all 16 candidate fields matched. Raising the minimum security epoch
caused the expected refusal for each archive.

The [eligible proposal test](../testing/upgrade-installed-helper.md#verify-a-rollback-eligible-proposal)
ran from `a66d637f640e594bf99fd928130fafc66200cda8`. The isolated control plane
had schema 118 and epoch zero. A canceled first request left no
authorization. The accepted grant and exact replay yielded one
matching row in each of eight database and audit checks. The
11.886-second grant window included both projection checks. A
state-writer acknowledgement, an altered journal digest and a changed
review digest all failed. The unchanged proposal matched the ordinary
installed launch scope, with no intent-only permission. The rollback
classifier allowed backup inspection.

The observer retained two live process references and compared both
service invocations with the originals. The exec worker resumed after
the check and heartbeat sequence moved from 5 to 6 without a helper
generation change. The owner files and two custody directories
remained empty. No target, backup tree or upgrade journal appeared.
Both services stopped cleanly during final VM teardown. This verifies
eligibility and the launch inputs. It does not show a helper swap,
installed upgrade or rollback.

An earlier run passed the comparisons but the old teardown assumed
the node was already stopped. It correctly failed final cleanup.
The guest powered off and its disposable storage was removed. The
failed cleanup receipt has SHA-256
`ce4b7b859670d7542d541809abe0a519b5c3c6122513103580abeb1ca034aa00`.
The fresh run explicitly stopped and checked both units.

| Evidence | SHA-256 |
| --- | --- |
| Source archive | `fdc6bda9ea7dde068213c1e3c661a2f4cd5681ffd38e4aee474b2a4c3523210e` |
| Candidate archive | `e1612ab4deca0d3b206bced178d3cd92d9ffa55341189f665969ca38d7d3c567` |
| Candidate manifest | `edc4468d91b6d100e1db96a90ddca95bede6a7f9e2d00f89b38cc9077e3c0092` |
| Pair review | `099ca84127880aac59255fe06de4771c565e32c721a48314aef197e99f6e55d7` |
| Test executable | `12132e7ed702f6da147d5782b16cdc310cd45af9947cd70024b5ac76dc31c67f` |
| Result | `a5ecd77dbe32ad0fa4239eb41b4e71cd0859447eee74d14d7105f20be00c6656` |
| Review | `d904246f7e6dcb6abeec9dd52c08bf102614df16d9810b2fe687f4514b340140` |
| Cleanup | `313d2b5d9324e8d074f03f92f9c576282bfefad528a87c0d6a76738d5dd9a821` |
| Redacted launch input receipt | `1fe680e4b4995e791ab897ac3cd46c51701846faa6b9987a292660132988ce4d` |

## Verify eligibility with a separate operator on 31 December

A fresh installation of `v0.0.0-ci.4` accepted the signed
`v0.0.0-ci.5` proposal with automatic rollback available. The installation
and operator ran in separate disposable guests. The
[operator session tests](../../cmd/shapebox/upgrade_peer_session_ins01vm_linux_test.go)
and [eligibility procedure](../testing/upgrade-installed-helper.md#verify-a-rollback-eligible-proposal)
cover different parts of this run. The procedure stopped before claiming
the owner slot. Both original service invocations remained unchanged.
The target was never staged.

An earlier attempt sent its DNS requests before the restricted test
gateway was ready. The successful run checked the peer login and
authenticated apply approval before enabling the same bounded network
tests. The Linux smoke test passed DNS, HTTP and TCP port 443. The
artifact policy was current. No DNS request preceded authorization.
The gateway recorded no rejected traffic.

The operator and installer used two distinct sessions. The grant and
review took 11.877 seconds. Each of the eight database checks returned
exactly one row. All 11 helper observations completed without errors.
The heartbeat advanced from 5 to 6. The operator session was revoked,
both guests shut down and the controller verified 20 evidence records.
Retiring disposable storage returned 1,419,689,984 bytes.

The observer used source `7064840d075f3dd3009ac52b191b036b9856f25a`
on Linux amd64 with Go 1.27.3. Build the disposable executable with
`CGO_ENABLED=0 go test -buildvcs=false -c -tags 'integration ins01vm ins01cycle ins01eligible ins01launch' ./cmd/shapebox`.
This evidence establishes eligibility only. The installed service change,
rollback and final settlement require separate runs.

| Evidence | SHA-256 |
| --- | --- |
| Source archive | `fdc6bda9ea7dde068213c1e3c661a2f4cd5681ffd38e4aee474b2a4c3523210e` |
| Candidate archive | `e1612ab4deca0d3b206bced178d3cd92d9ffa55341189f665969ca38d7d3c567` |
| Candidate CLI | `7d88f9b4ec4e4e45640c7e56bba91fac81d205f49e3ad8ba2048b0fe6905e314` |
| Pair review | `099ca84127880aac59255fe06de4771c565e32c721a48314aef197e99f6e55d7` |
| Test executable | `129d1a3610cd812d47a8bcda27c5f3b522b10753991b30fc3818d0c83af8b055` |
| Review | `cfd3cc9b1f8e6ab1aed8944238cd39b83a9aba309c1cabc88d03e0ce62bcdbf8` |
| Cleanup | `68ec98b19e59da0affbf10d0c56b62613d190921715f2e0b01bbeefccda00d4d` |
| Redacted verification | `16f54f6af2fd184453be2cce04d015173edd04d299c28a413fc19d28a02be27f` |
