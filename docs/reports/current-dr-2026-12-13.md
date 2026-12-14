# Local control-plane recovery and node CA drill, 2026-12-13

## Scope

The [recovery runbook](../runbooks/disaster-recovery.md) ran on macOS with
Colima Linux arm64, six virtual CPUs and 4 GiB shared memory. Go 1.27.3 built
the Linux binaries from `33816106943d793c8a633e9948ff77318dec9f99` with
CGO disabled in an isolated builder. A local wrapper supplied those binaries
to the drill. The script corrections below were applied in the working tree.

Each restore used two disposable PostgreSQL 16.16 servers, matching
`pg_dump` and `pg_restore` 16.16 (Debian 16.16-1.pgdg13+1), and SeaweedFS
4.53 S3 on runner loopback. Each source had 124 tables, 176 rows and one
publication referencing 256 logical MiB. The drill removed the source server
before recovery and verified the encrypted key bundle separately in custody.
The fenced restore generated fresh authority keys.

## Failures found and corrected

- In `f71f5dff` the restore failed at target preflight. The shell created a
  database under its legacy name while the Go seed selected `shapebox_restored`.
  The shell now checks the seed's target before creating the database. All
  eight Python tests passed, including a deliberate mismatch.
- In `3e2c35d6` the version probe could not execute from the default temporary
  mount. The integration test now uses an executable private temporary mount.
  Run `b70976b6` passed all five subtests with real S3, including unchanged
  targets on refusal, fenced recovery, post-restore tampering, compromised
  execution key recovery and attested takeover.
- The initial successful restore logged an audit warning ahead of the key
  rejection. The old harness accepted any early exit. It now requires exit 1,
  the expected receipt or key error and no serving announcement. It also
  checks restored row counts. Every attempt's cleanup receipt reported zero
  owned containers and removal of its network.

## Measurements

All times below are seconds. Recovery point age uses the declared disaster
time minus the database snapshot time. The marker column gives the interval
from snapshot to the final write. Run `00f01a07` preceded the timestamp and
strict refusal changes, so it only has a marker interval. The remaining three
runs each passed all five strict startup probes.

| Drill | Snapshot UTC | Dump bytes | Marker | Age at declaration | Create DB and verify bundle | Restore CLI | Start | RTO |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 00f01a07 | 06:59:00.630783 | 832765 | 2.267 | — | 0.051 | 0.552 | 0.058 | 0.662 |
| 37aace1b | 06:59:54.149268 | 832725 | 2.244 | 2.614 | 0.062 | 0.623 | 0.053 | 0.737 |
| beda3168 | 07:01:40.656148 | 832761 | 2.263 | 2.579 | 0.052 | 0.536 | 0.056 | 0.644 |
| 7f60ec87 | 07:01:56.714925 | 832743 | 2.281 | 2.631 | 0.050 | 0.655 | 0.054 | 0.758 |

Restore receipt stages in milliseconds, rounded independently by the tool.

| Drill | Verify backup | Target config | Keys | Artifacts | Preflight | pg_restore | Verify and fence | Install keys | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 00f01a07 | 3 | 1 | 0 | 103 | 4 | 371 | 58 | 0 | 544 |
| 37aace1b | 4 | 2 | 0 | 110 | 6 | 429 | 57 | 0 | 612 |
| beda3168 | 3 | 2 | 0 | 104 | 5 | 356 | 52 | 0 | 527 |
| 7f60ec87 | 5 | 1 | 0 | 111 | 5 | 436 | 80 | 0 | 642 |

Each restored database had zero post-backup markers, active node identities
and unrevoked sessions. One publication remained restorable. The restored
control plane announced serving and accepted a TCP connection. Negative
starts covered the source origin, wrong execution key, source keys, tampered
receipt and absent receipt.

## Key rotation and backup checks

The integration-enabled `internal/cprecovery` suite passed all 90 top-level
tests on a separate disposable database. This included scheduled backups,
key bundle identity, artifact readback, managed PostgreSQL roles, split-role
restore and scratch database cleanup. A real PostgreSQL 17.12 client backed
up the 16.16 server. Both an older restore tool reading that backup and a
newer restore tool targeting the older server were refused.

The recovery and rotation selection passed 62 top-level tests across
enrollment, machines and HTTP APIs. Coverage included a recovery finishing
across execution signing key rotation and a suspended checkpoint resuming
after node certificate rotation.
These tests exercised control-plane state transitions with fixture evidence.
The eight-package unit selection passed 128 top-level tests for recovery,
rotation, trust staging, configuration and CLI handling.

The [node CA procedure](../runbooks/node-ca-replacement.md) ran in the
isolated builder against a separate disposable PostgreSQL database. The
container copy of the drill used preinstalled PostgreSQL 16 tools in place
of package installation. Real control-plane and node-agent processes used
loopback TLS with disposable credentials. The CA issuance cutoff, enrollment
refusal, revocation exit status, heartbeat during overlap and loss of access
after the 330-second wait all behaved as expected. The restored control plane
accepted a successor CA with the receipt CA retained for verification and
refused the source CA. Rolling cutover with an explicit exclusion, rotation,
retirement and trust demotion completed. The surviving agent heartbeated
after demotion. All 183 checks passed with zero differences. No hypervisor,
guest workload or installed service manager participated.

## Operational limits

These measurements start after the disposable target server is available.
They exclude incident detection, decisions, server provisioning and node
re-enrollment. The deliberate two-second delay before inserting the marker
sets most of the measured recovery point age. This small fixture cannot
establish a production recovery objective. The [installed drill](../runbooks/control-plane-dr-drill.md)
still requires a reviewed installation, realistic metadata, independent
storage and authorized key custody. No customer data or deployed authority
keys were used.
