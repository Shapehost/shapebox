# S3 recovery objectives and retention worksheet

**D-06 is open.** On 5 December 2026 the owner agreed to the
[decision process for S3](../../decisions-brief.md#storage-and-retention).
The coordinator proposes values from lab02 measurements. The owner
confirms or changes each value. The local results below establish what
has been exercised so far. All numeric proposals and owner answers are
pending. No setting changes follow from this worksheet.

## What the recovery drills measured

The [15 December S32 report](../../reports/s32-pinned-recovery-2026-12-15.md)
and [four recorded runs](../../reports/evidence/s32-pinned-recovery-2026-12-15.json)
cover local fenced recovery after source removal with PostgreSQL 16,
a non-superuser target role able to create databases and a loopback
object store. Each run covered 127 tables, 180 rows and one restorable
publication. The later marker, active node identities and unrevoked
sessions were absent after restore. All six startup refusal checks passed.

| Revision | Dump bytes | Snapshot age at declaration (s) | Create DB (s) | Restore and compare receipt (s) | Startup (s) | Declaration to serving (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `353b52355` | 907,623 | 2.697 | 0.158 | 0.568 | 0.436 | 1.162 |
| `353b52355` | 907,645 | 2.578 | 0.150 | 0.575 | 0.076 | 0.801 |
| `353b52355` | 907,645 | 2.812 | 0.209 | 0.631 | 0.072 | 0.911 |
| `1fb935705` | 907,648 | 2.695 | 0.186 | 0.618 | 0.440 | 1.244 |

Only the last run includes the merged receipt output fix. Use the
recorded endpoint interval for the total. Independently rounded stages
in run three sum to 0.912 s. The test deliberately declared failure
soon after backup. It excludes detection, replacement host provisioning,
independent custody, node re-enrollment and guest recovery.

### December 16 local recovery with the updated S3 reader

At `03b6a164d` the [fifth successful run](../../reports/evidence/s32-pinned-recovery-2026-12-16.json)
restored 127 tables and 181 rows from a 908,066-byte dump. Snapshot age
at declaration was 2.533 s. The target database took 0.092 s to create,
the restore command and receipt comparison took 0.487 s, and startup took
0.382 s. Total time from declaration to serving was **0.961 s**.
These are local observations, with the same exclusions as above.

The source cluster was removed before the [inner drill](../../../scripts/lab/control_plane_dr_drill_inner.sh).
The target used a non-superuser role with database creation rights.
The pre-backup project and one restorable publication survived.
No later marker, active node identity or unrevoked session survived.
All six startup refusals passed, including a byte change to the receipt
that preserved its parsed JSON value.

Three attempts with the standard local fixture and one instrumented
reproduction stopped during source preparation. The loopback SeaweedFS
store reported zero free volumes and failed to assign space for a write.
Two port prechecks also refused attempts before startup. The successful
run used a fresh 2 GiB sparse APFS volume for the temporary store on the
same Mac. Both clusters stopped, the temporary volume was ejected and
removed, and the fixture ports had no listeners afterward. This does
not establish independent storage or an installed recovery objective.

Keep these different measurements separate from time to serving.

- The [sealed history drill](../../reports/s32-sealed-history-2026-12-14.md)
  restored 340,609 rows on a second cluster in the same container.
  Opening the sealed copy through content verification took 7.694,
  7.200 and 6.070 s. This excluded artifact retrieval and startup.
- The [artifact verification study](../../reports/ops18-artifact-verification-cost-2026-12-05.md)
  measured 22.65 s in process and 21.76 s via the CLI for 16 mixed
  publications totaling 8 GiB logical. Record the actual format mix, reference count, bytes and
  storage latency for an installed restore.
- The [interrupted copy test](../../reports/scheduled-copy-2026-12-14.md)
  recovered the prior sealed copy after local pruning and a partial
  transfer. Both copies used the same host. Independent storage and
  key availability still need evidence.

## Recovery decisions

Use the [state classes and timing definitions](../../runbooks/disaster-recovery.md#measuring-rpo-and-rto).
Record one row per run, including failures, with release and installation
identity, scheduled entry digest, snapshot and disaster timestamps,
serving timestamp, stage times, inventory size, artifact verification,
fencing and cleanup results. Link redacted evidence only.

| Decision | Measure before proposing | Owner answer needed |
| --- | --- | --- |
| Control-plane metadata | Achieved recovery point age = declaration minus the recovered entry’s database snapshot time. Recovery time = serving minus declaration. Break out copy, unseal, key check, restore verification, provisioning, restore and startup. Record detection and decision time separately. | Maximum data loss (RPO) and time to serving (RTO), with failure scope and units |
| Verified remote publications | Check restored references against available versions and hashes. Measure age of the newest independently recoverable copy and time through node re-enrollment and usable guest restore. A publication completed after the metadata snapshot may be unavailable. | Separate durability, loss and usable-workload time objectives, including storage and key custody assumptions |
| Node-local state | Demonstrate original-site fencing, revoked identities, re-enrollment and restored workload. Local disk snapshots and suspended checkpoints have no off-host byte recovery here. Running RAM is lost. | Confirm the re-enrollment and loss boundary for OPS-03 |

The [shipped timer](../../../packaging/systemd/shapebox-control-plane-backup.timer)
uses 02:30 UTC daily with up to 30 minutes of random delay. The
[drill estimate](../../runbooks/control-plane-dr-drill.md#measurements-this-produces)
is 86,400 + 1,800 = **88,200 s plus the measured backup duration**,
using the last backup’s stage list from the initial observation.
Withhold the estimate if that list is incomplete or invalid. It excludes
one minute of timer accuracy tolerance, missed runs and downtime. Track
failed copies and actual gaps between verified independent recovery points
separately. No installed schedule bound has been demonstrated.

## Retention and alert decisions

| Decision | Evidence and constraints for the proposal |
| --- | --- |
| Backup history, OPS-03 and OPS-06 | Propose `daily` (1–366 UTC days with entries), `weekly` (0–520 ISO weeks) and `max_total_bytes` (at least 1 GiB). Replay the [retention rules](../../runbooks/control-plane-backup-schedule.md#retention) over actual entry sizes and times. Count overlapping selections once. The byte cap can shorten history. The newest verified and current verified entries are protected even over budget. Measure staging space, failed attempts, growth and headroom. Record off-site expiry, version survival, key availability and [deleted payload exposure](../../operator/backup-restore.md) separately. |
| Runtime events, OPS-12 Q2 | Decide whether to keep writing runtime events. If pruning, propose `outbox_runtime_observation_retention_seconds` (3,600–31,536,000 whole seconds, zero or absent disables). Measure arrival and committed deletion rates, leases and retained latest revisions. Decide the separate `machine_runtime_observations` window with replay and recovery requirements. |
| Terminal operations, OPS-12 Q3 and OPS-14 | Measure terminal volume and growth, transition history, retry ages and outstanding command dependencies. Specify the retention window and response to expired idempotency keys. Preserve replay continuity and historical commands used by recovery. Runtime pruning does not implement operation expiry. |
| Size alert, OPS-12 Q5 | Record both tables’ byte growth and free PostgreSQL volume space under load. Reserve space for other growth and operator response including the one-hour alert delay. Propose `outbox_alert_table_bytes` for `outbox_events` alone (1 MiB–64 TiB). The [alert](../../runbooks/alerts.md#shapeboxoutboxtablelarge) stays off when unset. |
| Consumer, OPS-12 Q1 | Confirm the [proposal for no beta consumer](../../design/outbox-retention.md#7-human-questions) or identify a consumer and its delivery requirements. |

The [cleanup loop](../../../cmd/control-plane/outbox_prune.go) attempts
up to 1,000 rows per instance every 30 s after an initial pass. That
is 120,000 rows per hour at full batches in steady state. The
[fleet fixture](../../reports/s36-outbox-fleet-2026-12-14.md) showed that
a zero-row pass can leave locked work behind. Use installed growth and
committed deletions to assess whether a window is sustainable.

## Evidence still needed

1. Collect backup health, size and growth during the uninterrupted
   [L11 soak](delegation.md#l11). Include failures and operator response.
2. The [historical LW12a procedure](../../runbooks/control-plane-dr-drill.md)
   is on hold for legacy paths and units. Its design calls for at least
   three fenced restores from at least two verified scheduled entries.
   The same-host rehearsal alone cannot meet [L12](delegation.md#l12),
   which requires a separate installation, custody evidence, CA replacement
   and a usable restored workload.
3. For each decision above, record the evidence link, proposed value and
   unit, scope, margin and rationale, then the owner’s answer, date and
   applicable release. Keep missing measurements and unanswered decisions
   open. [Capacity and latency](../../operator/supported-capacity.md) have
   a separate proposal process.

Copy this row for each proposed decision. Keep the original proposal
alongside any owner adjustment.

| Decision and release | Scope and evidence | Proposed value and unit | Margin and rationale | Owner answer and date |
| --- | --- | --- | --- | --- |
| Pending | Pending | Pending | Pending | Pending |

## Docker comparison on 16 December

The [managed local fixture](../../reports/operations-2026-12-16.md#managed-local-recovery)
at `39a63e9ed` took 0.865 seconds from declaration to serving after
source removal. This used a fresh on-demand backup in isolated containers.
The different environment and backup size preclude a direct comparison
with workstation runs. D-06 and installed L12 remain open.

## Scheduled points on 16 December

The [scheduled recovery rehearsal](../../reports/scheduled-fenced-2026-12-16.md)
restored two sealed entries in newer, older, newer order, three times.
All nine fresh control planes answered the readiness probe over TLS.
The fixture moved each entry to another directory before retention.
In a separate check, two different scheduler dates produced only one
retained entry when the snapshot timestamps shared a UTC date. Require
distinct database dates and verify both entries still exist before
selecting them for a drill. The local intervals include shutdown and
exclude remote retrieval. D-06 and installed L12 remain open.

## Recovery from scheduled copies on 26 December

The [fenced startup fixture](../../../internal/cprecovery/scheduled_fenced_integration_test.go)
used the scheduler's copy hook for two sealed backups with different
wrapping keys. Local retention removed the earlier entry. After source
database, configuration and local backup removal, each restore checked
the original verification record digest, sealed bytes, custody bundle
and installation key identity. The replacement control planes rejected
the source ticket and certificate and accepted a fresh enrollment and
heartbeat over loopback TLS.

| Point in restore order | Rows across 132 tables | Age at source removal | Open through checks |
| --- | ---: | ---: | ---: |
| Later | 126 | 1.033 s | 1.203 s |
| Earlier | 125 | 2.091 s | 0.936 s |
| Later again | 126 | 1.033 s | 0.931 s |

The final local PostgreSQL 16 race run timed each successful unseal
through target setup, wrong-pin refusal, restore and startup checks.
The intervals exclude retrieval, preliminary copy inspection and the
wrong-key and wrong-manifest unseal probes. Both clusters, copies and
test keys shared one machine. Independent custody, separate installed
recovery, a usable workload and owner-approved objectives remain open.

## Linux evidence on 29 December

The [Linux drills](../../reports/recovery-linux-2026-12-29.md) verified
the CLI custody checks for two scheduled recovery points. Separate
worker runs restored and checked 256 logical MiB three times. Those runs
ended before guest startup. Measure a usable workload and the time
spent on detection, operator decisions, retrieval and independent
provisioning before comparing a result with an approved objective.

## Installed metadata recovery on 30 December

The [A, B, A drill](../../reports/recovery-installed-metadata-2026-12-30.md)
used two encrypted snapshots and three fresh Ubuntu installations on
one host. Each recovered the expected tickets, expired them, revoked
one session and started a healthy packaged service. Target work after
transfer took 11.662, 12.331 and 14.342 seconds through first readiness.
The exercise did not measure a failure declaration or independent
retrieval. It included no guest publication. Keep the owner objectives
and the independent workload drill open.

## Installed timer on 31 December

Two [calendar activations](../../reports/recovery-installed-timer-2026-12-31.md)
produced separate encrypted points on the same UTC date. Recovery of
the second point took 10.965 seconds from unsealing to first readiness.
Both clusters shared a guest. The measurement excludes independent
retrieval, infrastructure replacement and workload recovery. Keep the
daily retention and end-to-end recovery objectives open.
