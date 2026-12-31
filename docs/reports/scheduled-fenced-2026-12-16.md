# Fenced recovery from two scheduled backup entries, 16 December 2026

**Nine fresh control-plane processes reached readiness over verified TLS.**
A clean export of `3ebe3a2da93ccc2dbe2b74949e70f4af7015154f` ran on
macOS ARM64 with Go 1.27.3 and two disposable PostgreSQL 16.16 clusters
on authenticated loopback. The clusters had distinct system identifiers
on the same computer. OPS-03, OPS-19, D-06 and L12 remain open.

The [29 December Linux follow-up](recovery-linux-2026-12-29.md) covers
the recovery CLI, target selection, three disk restores and hosted results.

## Method

The [recovery test](../../internal/cprecovery/scheduled_fenced_integration_test.go)
invoked the production scheduler twice per repetition, with a different
temporary sealing key for each entry. Each run restored a scratch
database as a non-superuser and checked its removal. The test moved
each verified entry out of the scheduler's root before the next run.
That preserved two recovery points for the exercise without asserting
that normal retention would keep both.

The fixture changed a project name and added a second session between
backups. It wrote a third name after both. Before recovery it confirmed
the source database, local backup root and source configuration directory
were absent. The source PostgreSQL server itself remained available for
this check. Only the two retained entries and separately held backup keys
were needed for restore. The fixture retained public identities and
verification results for comparison.

Each repetition recovered the newer, older and newer point in order.
Each restore used a fresh database and non-superuser owner on the second
cluster. The other entry's sealing key and manifest digest were refused
separately. All targets contained 127 tables. The older point had 118
rows and one revoked session. The newer had 119 rows and two revoked
sessions. The exact session IDs and project name matched the chosen
point. No target contained the last name. Each target revoked the
original node, retired its certificate and expired the outstanding
enrollment ticket. All three targets used distinct new authority keys.

The [startup check](../../internal/cprecovery/scheduled_startup_integration_test.go)
derived a receipt pin from the successful restore result. It launched
the built control plane using that pin and a unique TLS certificate,
kept the restored origin and dialled only loopback. It required HTTP
200 and the ready response from `/readyz` over TLS 1.3. Each child
stopped before the next restore. Both database clusters stopped and
their temporary storage was removed.

## Measurements

Times in seconds, rounded independently. Snapshot ages use the instant
when source removal was confirmed. Each elapsed interval starts before
unsealing and includes target creation, restore, verification, startup,
the readiness probe and process shutdown. It excludes building the
binary, the two refusal probes, detection, copying from external storage,
replacement infrastructure and guest recovery.

| Run | Newer age | Older age | Newer elapsed | Older elapsed | Newer repeat elapsed |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 1.659 | 3.166 | 1.477 | 1.131 | 1.165 |
| 2 | 1.355 | 2.914 | 1.292 | 1.061 | 1.132 |
| 3 | 1.483 | 3.068 | 1.314 | 1.089 | 1.187 |

These measurements do not establish recovery objectives. No live timer,
remote publication, operator custody, independent host, re-enrollment
or restored guest participated.

## Retention and space

The [plan checks](../../internal/cprecovery/schedule_plan_test.go)
loaded the [offline example](../../scripts/lab/testdata/release_n_backup_schedule.json)
with the production schedule reader. Only disposable paths were used
for execution. In each repetition the scheduler clock advanced 24 hours
while PostgreSQL recorded both snapshots on one UTC date. **Only one
entry survived** even with two daily slots. The pruning tests separately
kept two distinct database dates at the byte cap and removed the older
one when their combined size exceeded it by one byte.

The [offline planner](../../scripts/lab/release_n_backup_plan.py) originally
allowed only one entry of staging space. Two boundary cases demonstrated
the shortfall. At `aebb6b8f6` the planner requires space for both
plaintext and sealed bytes before pruning. Five planner tests passed on
Python 3.9 and 3.12. Follow the [format 4 review](../runbooks/control-plane-backup-schedule.md#offline-format-4-lab-review)
before any installed drill. The example is a test budget only.

## Reproduction

Use two disposable PostgreSQL 16 test servers with separate system IDs
and temporary administrator credentials for fixture setup. Set
`SHAPEBOX_TEST_DATABASE_URL`, `SHAPEBOX_TEST_RESTORE_DATABASE_URL` and
`SHAPEBOX_TEST_POSTGRES_BIN` to the two test endpoints and physical
client tool directory. The opt-in test builds the control plane from
the checkout. Confirm each named test actually ran.

```sh
SHAPEBOX_TEST_RECOVERY_STARTUP=1 go test -tags integration -race -v \
  -count=3 -timeout=5m -run '^Test(ScheduledFencedStartup|LabSchedule.*)$' \
  ./internal/cprecovery
```

## Replacement enrollment after recovery

A separate clean export of `363c5e4da` repeated the three recovery points
three times with the race detector. Each of the nine restored control
planes passed the [enrollment checks](../../internal/cprecovery/scheduled_enrollment_integration_test.go)
after reaching readiness. The test kept the old client key and pending
ticket in memory for negative checks.

- The source ticket returned HTTP 409 with `unavailable`. Presenting the
  source certificate failed during TLS negotiation with an unknown CA.
  This refusal occurred before application authorization.
- The fixture administrator issued a new ticket through the target store.
  HTTPS redemption returned a fresh node ID and the target CA. Repeating
  the same certificate request preserved the ID, pool, certificate and
  CA. A different request returned HTTP 409 with `conflict`.
- A heartbeat over mutual TLS advanced the replacement sequence to 1.
  The source node remained revoked at sequence 0.

The selected schedule and startup tests took 42.421 seconds together.
Both local PostgreSQL clusters stopped. A test client sent the heartbeat.
Installed agent enrollment, host qualification, independent custody,
a second physical host and guest recovery remain open.

## Reconstructing published disks after source removal

The [artifact rehearsal](../../internal/machines/recovery_scheduled_artifacts_integration_test.go)
at `2e30c8d84` passed three race-enabled runs on macOS ARM64. Each used
two different PostgreSQL 16.16 systems on the same computer, a disposable
MinIO process listening on loopback and a locally held wrapping key.
The schedule's temporary restore checked 127 tables and 181 rows before
source removal. These counts describe the scratch verification.

Only the sealed backup, independent digest, key and object store were
needed from the original setup for recovery. The source server, socket
directory, schedule root and source configuration had been removed.
A wrapper first returned missing chunks. Recovery refused before writing
a target schema, keys or receipt. Retrying with the real object reader
verified the publication, fenced prior identities, checked the receipt
against the target database and reconstructed both 128 MiB scratch disks.
The test closed, reopened and hashed each file against the recovered
reference.

From unsealing through target setup, refusal, retry and disk readback,
elapsed times were 2.138, 2.073 and 1.963 seconds. These timings exclude
the schedule and any guest launch. The test uses simulated machine
lifecycles and fixture roles. Independent storage, key custody and
recovery time objectives remain open.

To reproduce, provision a temporary empty bucket on an isolated local
MinIO instance. Use the existing test-only `SHAPEBOX_TEST_S3_ENDPOINT`
(HTTP on 127.0.0.1 with an explicit port), `SHAPEBOX_TEST_S3_BUCKET`,
`SHAPEBOX_TEST_S3_ACCESS_KEY` and `SHAPEBOX_TEST_S3_SECRET_KEY` variables.
Set `SHAPEBOX_TEST_POSTGRES_BIN` to an absolute PostgreSQL 16 bin directory.
Run as a non-root user and remove the disposable store afterward.

```sh
SHAPEBOX_TEST_RECOVERY_DISKS=1 go test -tags integration -race -v -count=3 \
  -run '^TestScheduledFencedDiskRecovery$' ./internal/machines
```

Require three parent passes. Missing server tools skip the parent test.

## Hosted disk recovery on 25 December

The [first Linux job](https://github.com/Shapehost/shapebox/actions/runs/51746688331/job/159969907949)
at `c9f025d9d` completed scheduling but refused recovery during target
preflight. Both disposable clusters used the C locale. The target helper
requested `en_US.utf8` when available. The [scheduled test](../../internal/machines/recovery_scheduled_artifacts_integration_test.go)
now inherits the target cluster's locale. Production still requires exact
encoding, collation and character classification matches.

The [rerun](https://github.com/Shapehost/shapebox/actions/runs/51747911598/job/159973827194)
at `e5c18ec72` logged 145 passes without skips across the restore job.
The scheduled backup scratch check covered 132 tables and 187 rows.
After source removal a reader that simulated missing chunks stopped
recovery before target schema, key or receipt writes. With the actual
loopback SeaweedFS reader the retry fenced prior identities, checked
the receipt and publication, and reconstructed and rehashed both
128 MiB scratch disks. The 2.499 seconds from source removal included
the refusal and target setup. It excluded scheduling and guest startup.

The object store stopped, database and role cleanup checks passed and
both outer PostgreSQL servers stopped. This single hosted run used one
machine and a fixture key. Independent storage, installed custody, guest
boot and recovery objectives remain open.

## Scheduled takeover with disk artifacts on 25 December

At `80b133e93` the [PostgreSQL 16 recovery job](https://github.com/Shapehost/shapebox/actions/runs/51750636693/job/159982496544)
logged 146 passes without skips. The fixture removed the source cluster,
then restored the same encrypted backup into two databases on one target
cluster. The fenced restore rotated authority. Takeover refused missing
fencing evidence before writing the schema, keys or receipt. With the
fixture attestation and separate wrapped keys, takeover preserved the
source authority and node while revoking sessions and expiring bootstrap
access.

For each restore the test derived a receipt digest from the returned
result. It rejected a copy missing only the final newline, checked the
installed keys and database, then read the publication from that database
and rehashed both 128 MiB scratch disks. The object store and both
PostgreSQL servers stopped. Cleanup found no temporary databases or roles.
Both restores ran on one disposable host. This does not establish
independent custody, off-site durability, guest startup or recovery time.

At `e5801a0a5` the [follow-up recovery job](https://github.com/Shapehost/shapebox/actions/runs/51755258893/job/159997404780)
logged 150 passes without skips. The scheduler refused a different
manifest, changed dump, changed sealed payload and canceled publication.
Both disk restores passed again and cleanup found no leftover databases
or roles. The [separate path inventory check](https://github.com/Shapehost/shapebox/actions/runs/51755263863/job/159997424126)
flagged the optional sealing entry point and filenames drawn from a map.
The follow-up requires the restored manifest digest on every seal and
rechecks only the fixed backup filenames. The local path inventory test
passed with the same guard rules.

At `18e3b17b2`, the [Linux unit job](https://github.com/Shapehost/shapebox/actions/runs/51756757109/job/160002247535)
passed the path inventory package and all six newest-backup retention
cases. The broader job logged 26 skips. The [recovery job](https://github.com/Shapehost/shapebox/actions/runs/51756752199/job/160002231249)
logged 150 passes without skips, including the changed dump and sealed
payload refusals. The object store stopped and the database and role
cleanup checks passed.

At `732de7ca4`, the [Linux recovery job](https://github.com/Shapehost/shapebox/actions/runs/51759831172/job/160012196442)
logged 151 passes without skips. The configured copy hook retained the
sealed payload and verification record. After source removal, the test
checked the record against its original digest and streamed the copied
payload against that record. A copy missing the last byte failed before
publication of a usable manifest. Both restores used the complete local
copy. Database and role cleanup passed. This single-host test leaves
independent custody, off-site durability and guest startup open.

## Recovery database privileges and access checks

The [scheduled disk fixture](../../internal/machines/recovery_scheduled_artifacts_integration_test.go)
uses SCRAM logins in the two disposable clusters. The scratch verifier
can create databases. Each restore uses its own database owner without
that privilege. The test checks the login attributes and ownership of
the database and recovered schema. The cluster administrator still
creates the fixture roles and target databases. Each target database
must be removed before its owner can be dropped.

Before backup, the test identifies the node by its certificate fingerprint
and checks that the operator session and the administrator bootstrap token are live.
Both restores must revoke the operator session and expire the unconsumed
bootstrap token. Fenced recovery must revoke the node and retire that
certificate. Takeover must retain both as active. The fixture checks the
database rows independently of the receipt counters. Its test certificate
cannot establish that a node reconnected over TLS.

At `2fb3b3128`, the [hosted PostgreSQL 16 recovery job](https://github.com/Shapehost/shapebox/actions/runs/51765610762/job/160030716161)
recorded 151 passes without skips. The scratch check covered 132 tables
and 187 rows. The restricted owners passed both restore modes, including
the database access checks and readback of both 128 MiB disks after
source removal. The truncated copy failed as expected. The object store
and both outer servers stopped. The runner found no remaining restore
target, temporary source database or test roles. All services ran on
one disposable host. Independent storage custody, installed guest
startup and a measured recovery objective remain open.

## Shipped schedule review on 25 December

All five `TestShipped` cases in the [packaging tests](../../internal/releasebuild/packaging_test.go)
passed under the race detector. The new schedule check reads the shipped
units. It requires a daily 02:30 UTC trigger, 30 minutes of random delay,
one minute of accuracy, persistent catch-up and installation under
`timers.target`. Extra timer directives, including a different target
service, fail the check. The matching service must run the scheduled
backup command as `shapebox-cp` with the reviewed configuration path
and a two-hour start timeout.

This verifies the files supplied to operators. Installed overrides, actual
timer firings and independent recovery still need [operational evidence](../runbooks/control-plane-backup-schedule.md#run-once-and-check).

## Recovery point selection on 25 December

The [PostgreSQL 16 restore job](https://github.com/Shapehost/shapebox/actions/runs/51770011387/job/160044849446)
at `686b51223` recorded 152 passes with no skips. The
[disk fixture](../../internal/machines/recovery_scheduled_artifacts_integration_test.go)
rejected a truncated copy. A wrong manifest digest stopped fenced restore
before artifact verification. Takeover without fencing evidence also
failed. In both restore refusals the fixture checked that the target
schema, key files and recovery receipt were untouched.

The scratch check covered 132 tables and 187 rows. Fenced restore
rehashed both 128 MiB disks in 2.384 seconds from source removal,
including target setup and refusal. That interval excludes the later
takeover, which also passed with the matching attestation. The disposable
object store and both PostgreSQL servers stopped. This single-host
fixture does not establish an installed recovery time objective.

At `a25eb3f90` the local race tests also passed for all four manifest
pin CLI paths, exact backup bytes, malformed and mismatched pins and a
different valid seal of the same backup.

## Corrupt read before target writes on 25 December

The [hosted restore job](https://github.com/Shapehost/shapebox/actions/runs/51776409861/job/160065491705)
at `d0f273a65` logged 168 passes without skips across the job.
After source removal, the reader flipped one bit in a chunk without
changing the byte count or the stored object. Restore reported the
expected publication failure with zero verified references and zero
logical MiB credited. The target schema, keys and receipt were untouched.

Retrying with the intact reader rehashed both 128 MiB disks. The scratch
check covered 132 tables and 187 rows. The 3.742 seconds through fenced
verification included refusal and target setup. Takeover passed separately.
The store and both PostgreSQL servers stopped. Cleanup found no target
database, temporary source database or test roles. The [worker cases](m4-recovery-2026-12-16.md#worker-recovery-from-disposable-s3-on-25-december)
ran on the same host. Independent recovery remains open.

## Two CA replacements after fenced recovery on 26 December

The [startup fixture](../../internal/cprecovery/scheduled_ca_switch_integration_test.go)
exercised [restored installation trust](../runbooks/node-ca-replacement.md#7-restored-installations)
on each of three restores from two copied points. Each restore kept its
receipt and execution key through four successful loopback TLS startups.
The fixture deliberately kept a receipt-issued test node active to check
the verify-only slot. It had no capacity or workloads.

| Listener | Active CA | Verify-only CA | Verified heartbeat sequences |
| --- | --- | --- | --- |
| Initial restore | Receipt | None | Receipt node 1 |
| First switch | A | Receipt | Receipt node 2, A node 1 |
| Second switch | B | Receipt | Receipt node 3, B node 1 |
| Restart after retiring A | B | Receipt | Receipt node 4, B node 2 |

The control plane rejected the fenced source ticket at all three
enrollments. It issued each fresh certificate under the active CA.
The test checked the certificate signature, fingerprint, issuer digest
and heartbeat sequence against PostgreSQL. The shared address limit
survived listener restart. On an explicit HTTP 429 with `try_later` and
`Retry-After: 2`, the test waited two seconds and retried the same
enrollment request once.

The fixture administrator revoked A's node before switching to B.
The next listener rejected its certificate during the TLS handshake
with unknown authority. Its database sequence stayed at one.
The enrollment store refused retirement of the loaded receipt CA. It
accepted retirement of A twice and recorded only A as retired among
the three target authorities. Startup refused each of these configurations.

- The source CA loaded alongside the receipt CA.
- A in the verify-only slot instead of the receipt CA at the second switch.
- Retired A as active or verify-only after retirement.

The original recovery interval ends before these replacement probes.
The local PostgreSQL 16 race run confirmed cleanup of temporary databases
and roles and stopped both servers. The fixture used disposable keys on
one machine and called the store directly for administrative actions.
Installed node evacuation, replacement, qualification, workload recovery
and independent operator custody remain open.

## Source signer disposition on 26 December

The fourth scheduled restore used the same later recovery point as
the third, with the source execution key marked compromised. Four
unrelated retired keys remained usable as configuration. Substituting
the source key in that list caused two independent refusals. Restore
preflight left the target untouched, and the control plane refused
startup after a successful restore with the valid list. Across all
four restores the fixture checked 16 successful listener startups and
33 startup refusals, including the CA replacement checks above.

Two further PostgreSQL 16 tests checked what the signer decision means
for records created before backup.

- `TestControlPlaneDisasterRecovery` checked one synthetic command grant
  at issuance, one nanosecond before expiry and at expiry. Before expiry
  only takeover verified it with the active key. Fenced recovery needed
  the retained source key. Compromise excluded it. Every mode rejected
  the expired grant. The test executed no command.
- `TestUpgradeReconcileFencedBackups` restored points before and after a
  synthetic upgrade report under both decisions. With the retained key,
  reconciliation counted one consumed but unreported issuance or one
  reported issuance respectively. With compromise it returned a conflict
  and zero counts even with matching issuer and journal evidence.
  Binary row comparisons confirmed the issuer head, issuance and outcome
  matched the selected snapshot before and after reconciliation.

All three targeted race runs passed and cleaned up the temporary roles,
databases and servers. These disposable fixtures do not establish
authenticated report delivery, independent key custody or installed
recovery. Operators still decide source key disposition.

## Replacement admission on 26 December

The [admission fixture](../../internal/machines/recovery_admission_integration_test.go)
starts with a verified publication and a revoked source node. The
PostgreSQL 16 race test refused placement without replacement capacity.
After adding a qualified fixture node it admitted one new machine and
returned that same machine on replay. The delivered command matched
the publication, manifest version and digest, snapshot, disk pair and
backend. Begin failed before acknowledgement. Begin, Write and Seal
grants verified after acknowledgement.

At `386bc40b2` the [hosted disk test](https://github.com/Shapehost/shapebox/actions/runs/51876338060/job/160385053456)
passed all six subtests, including fenced admission and takeover.
The fixture pinned the initrd, checked the execution key against the
recovery receipt and rehashed both 128 MiB disks. The replacement
certificate and qualification were fixtures in that run.

### Replacement worker on 26 December

The [Linux test](../../internal/machines/recovery_worker_integration_test.go)
uses the restored node CA to redeem a fresh ticket. The replacement
sends a heartbeat, receives and acknowledges the command over mutual TLS
and must refuse start before import. A helper fixture checks signed grants,
writes both scratch disks and verifies their contents before returning
prepared status. Reopening the worker must preserve the prepared journal
without another transfer. A test callback checks the new start grant
and stops before launch.

The portable admission test passed under the PostgreSQL 16 race detector
with ticket redemption, heartbeat and signed start authorization. The
[hosted job](https://github.com/Shapehost/shapebox/actions/runs/51878273701/job/160391334061)
at `1e86c6ef4` recorded 238 passes. The named
`restore_admission/worker` case passed in 2.51 seconds, followed by
takeover. The job confirmed removal of the restore database, temporary
source database and test roles. Qualification and the disk helper
remain fixtures. OPS-19 and L12 still require independent custody and
installed recovery evidence.

## First readiness on 26 December

Two race-enabled runs of [scheduled fenced startup](../../internal/cprecovery/scheduled_fenced_integration_test.go)
used two disposable PostgreSQL 16.16 clusters on one host, loopback TLS
and pg_dump 16.16. The base was `93b57e8e4` with test file blobs
`e8c9155bd` (fenced) and `dda739f98` (startup). Initial setup refused a
symlinked tool directory and then a socket URL parameter. Both runs
below used the physical tool directory and authenticated loopback TCP.

Only attempt 0 starts at observed source removal. Attempts 1–3 start
at the beginning of each replay. Readiness is the first valid TLS
response from `/readyz` on a 100 ms poll. The elapsed time includes
verification and deliberate refusal checks, including their setup.
Provisioning creates a role, database and target configuration on an
existing cluster. The separate enrollment probe includes refusals,
new enrollment, replay and heartbeat. Metrics checks, enrollment,
shutdown and subsequent CA replacements follow first readiness.

All times are in milliseconds, rounded to the nearest millisecond.

| Run | Attempt | Point and source signer | To ready | Provision | Restore | Startup | Refusal checks | Enrollment probe |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0 | late retained | 1390 | 31 | 809 | 108 | 366 | 24 |
| 1 | 1 | early retained | 969 | 30 | 672 | 107 | 89 | 25 |
| 1 | 2 | late retained | 993 | 29 | 698 | 106 | 92 | 24 |
| 1 | 3 | late compromised | 1174 | 35 | 825 | 107 | 134 | 23 |
| 2 | 0 | late retained | 1154 | 29 | 694 | 108 | 252 | 25 |
| 2 | 1 | early retained | 971 | 28 | 681 | 106 | 87 | 24 |
| 2 | 2 | late retained | 1063 | 32 | 766 | 107 | 90 | 23 |
| 2 | 3 | late compromised | 1025 | 31 | 692 | 107 | 123 | 23 |

The second run retained all receipt timings in milliseconds. Each
inventory covered 132 tables and zero referenced disk artifacts (0 MiB).
The early and late dumps held 126 and 127 rows, measured 742,292 and
742,355 bytes and were 2.291 and 1.121 seconds old at observed loss.

| Attempt | Verify backup | Target config | Keys | Artifacts | Preflight | pg_restore | Verify and fence | Install keys |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 24 | 11 | 2 | 0 | 28 | 274 | 325 | 15 |
| 1 | 24 | 10 | 2 | 0 | 25 | 267 | 320 | 16 |
| 2 | 25 | 12 | 2 | 0 | 38 | 319 | 326 | 22 |
| 3 | 25 | 11 | 2 | 0 | 27 | 276 | 321 | 15 |

Both clusters had zero extra databases before removal. Detection,
operator decisions, independent hardware provisioning, routing and
disk recovery remain unmeasured. These are fixture observations only.

## Disk recovery measurements required on 26 December

The [disk fixture](../../internal/machines/recovery_scheduled_artifacts_integration_test.go)
measures snapshot age at observed source removal. It checks the dump size
and tool version, one verified reference and 256 logical MiB. The total
through verification includes custody checks, deliberate refusal probes,
opening the sealed copy, target provisioning, the successful restore,
receipt checks, replacement admission and both disk hashes. The restore
stages come from the successful receipt. Takeover follows separately.

The [Linux worker](../../internal/machines/recovery_worker_integration_test.go)
reports enrollment setup through heartbeat, qualification and admission
checks, delivery, start refusal and import, journal verification and close,
then the time from reopen to verified start authorization. These intervals
are already included in the post-restore checks. The boot parser must
recover the replacement machine, operation and original snapshot from the
fork arguments. The kernel and initramfs pins must match the snapshot.
The qualification and helper remain fixtures. The disks are synthetic
and the worker stops before guest launch.

### Hosted disk fixture at `0c1eeb32d`

The [separate-cluster run](https://github.com/Shapehost/shapebox/actions/runs/51888292750/job/160423489606)
used PostgreSQL 16.16. The 885,824-byte dump covered 132 tables and
190 rows. The single 256 MiB logical reference verified. The snapshot
was 2.092 s old at observed loss. The checks finished 5.343 s after loss.

| Phase | Elapsed ms, rounded |
| --- | ---: |
| Custody | 2 |
| Open and verify | 59 |
| Provision target | 689 |
| Expected refusals before restore | 448 |
| Successful restore | 1,173 |
| Post-restore checks including worker | 2,973 |

Within the restore, artifact processing took 192 ms, `pg_restore` took
471 ms and verification and fencing took 448 ms. Within the worker,
setup through heartbeat took 45.6 ms, qualification and admission 74.6 ms,
delivery 44.6 ms, start refusal and import 2,463.3 ms, journal checks and
close 0.6 ms and reopen through authorization 59.3 ms. These intervals
overlap the table totals. Authorization ends the measurement before
launch. A live recovery time objective still needs an installed trial.

### Startup refusals with matching receipt pins on 26 December

The [startup fixture](../../internal/cprecovery/scheduled_startup_integration_test.go)
passed under the race detector in 21.59 seconds with separate PostgreSQL
16.16 clusters on one machine. For each of four restore attempts, the
current receipt first matched the restored database. A copy with a changed
migration plan digest and a fresh pin passed receipt loading. The binary
then refused the database comparison before migration or the owner-role
warning.

For attempts 1 through 3, the previous receipt with its original pin
passed loading and the migration comparison. The current keys matched
the current receipt and failed the earlier one. The binary emitted the
expected preparation warning and refused the installed keys. The last
two attempts used the same recovery point under different signer policies.

All seven negative launches required exit status 1, empty stdout and the
exact diagnostic for that stage. Each valid startup still reached readiness
and exercised enrollment. No extra databases remained and both clusters
were removed. This test exercises receipt binding on loopback. Independent
target and custody evidence remain open.

### Checking the copied backup on 26 December

The [startup fixture](../../internal/cprecovery/scheduled_fenced_integration_test.go)
now verifies the unsealed copy on the target cluster after source removal
and before checking the custody bundle. A dedicated verification role
can create scratch databases. Each attempt refused the other snapshot's
manifest pin and returned an empty result. With the retained pin the
new scratch database matched the scheduled counts and was dropped.
The target scratch count returned to baseline after each call.

| Attempt | Recovery point | Tables | Rows | Subtest seconds including refusal and cleanup |
| --- | --- | ---: | ---: | ---: |
| 0 | Late | 132 | 127 | 0.69 |
| 1 | Early | 132 | 126 | 0.72 |
| 2 | Late | 132 | 127 | 0.76 |
| 3 | Late, compromised signer simulation | 132 | 127 | 0.73 |

The startup test passed in 24.43 seconds under the race detector on
two disposable PostgreSQL 16.16 clusters on one machine. Readiness
times now include this extra verification. Neither cluster had extra
databases at shutdown. Both were removed. The [drill](../runbooks/control-plane-dr-drill.md)
still requires an independent target, custody and real transfer timings.
