# Recovery and soak evidence, 16 December 2026

**OPS-01, OPS-02 and OPS-19 remain unresolved.** The checks below
do not qualify a supported capacity, an installed recovery objective
or a 72-hour soak.

## Managed local recovery

The [Docker runner](../../scripts/lab/control_plane_dr_drill.sh) at
`39a63e9ed320698602e6cde6b6ca6d2eed2f1e6a` completed
[drill-managed](../runbooks/control-plane-dr-drill.md#disposable-local-comparison)
using Go 1.27.3, Linux ARM64, PostgreSQL 16.16 and SeaweedFS 4.53.
The runner used an internal network and a separate target database
server. The source server was removed after the seed. A disposable
non-superuser with database creation rights owned the restored database.
The backup held 127 tables, 181 rows and no sequences in 858,367 bytes.

| Measurement | Seconds |
| --- | ---: |
| Snapshot age at declaration | 2.614 |
| Target database creation | 0.046 |
| Restore CLI | 0.760 |
| Control plane startup | 0.059 |
| Declaration to serving | 0.865 |

One pre-backup project and one restorable publication survived.
There were zero post-backup markers, active node identities or
unrevoked sessions. Fencing retired one certificate, revoked one node
and one session and expired one bootstrap token. Startup rejected
the source keys, an incorrect execution key, an impersonating origin,
and missing, tampered or byte-changed receipts.

The runner's random label identifies resources even after a lost
Docker creation response. The final receipt recorded zero remaining
containers, successful network removal and removal of the four observed
anonymous volumes. An independent comparison found identical volume
lists before and after the drill. The seven [cleanup simulations](../../scripts/lab/test_control_plane_dr_cleanup.py)
and 18 [inner checks](../../scripts/lab/test_control_plane_dr_drill_inner.py)
passed. No installed guest or external key custody participated.

## Interrupted key installation

At `77ed92ccb21913d182477465d32a8c641dc3a7e2` a [separate drill](../../internal/cprecovery/key_collision_integration_test.go)
used two disposable PostgreSQL 16.16 clusters on Unix sockets with a
non-superuser target owner without database creation rights. A wrapper
occupied the execution signing key destination after a real restore.
The existing file survived. Partial CA files were private, the old
session was revoked, and the startup receipt reader rejected the
incomplete installation. Reusing the database failed even with a
new output directory. A fresh target restored the same sealed copy
and verified 20,000 memberships among 40,611 rows.

The three race-enabled integration tests for managed role restore,
sealed metadata across clusters and the key collision passed with
Go 1.27.3 on macOS ARM64. No test databases or roles remained.

## Soak evidence

At `a8280879de7f2db33cda5ca03b910e9b46154c64`, [incident checks](../runbooks/soak.md)
reject duplicate and nonfinite OOM and series-refusal counters after
the selected baseline, including invalid final attempts. Earlier
failed scrapes count toward the scrape failure ratio. Old recordings
cannot recover discarded values.

The [latency appendix](../../scripts/lab/capacity-latency/main.go) now
requires a valid recorded run for every target and the workload and drain
events. A late scrape from a steady batch stays in the histogram sequence
without earning steady coverage. A lifecycle duration cannot imply a
start before the steady interval. The following packages passed shuffled
race tests and vet with Go 1.27.3 on macOS ARM64.

```sh
go test -count=1 -race -shuffle=on ./internal/soak ./scripts/lab/capacity-latency
go vet -tags integration ./internal/cprecovery ./internal/soak ./scripts/lab/capacity-latency
```

## Process evidence across a soak

At `2080a13ed` the [report](../../internal/soak/process_evidence.go)
requires every successful scrape to carry unlabelled process readings
for open descriptors, goroutines, resident memory and the GC pause p99.
Earlier reports could pass when these readings disappeared. A missing
intermediate observation also fails, even if both endpoints are valid.
Combined runs reject conflicting simultaneous endpoint readings.
An older recording cannot reveal a duplicate already overwritten by its
collector. Recheck the [runbook](../runbooks/soak.md) before comparing runs.

The [boundary tests](../../internal/soak/process_evidence_test.go) initially
accepted 65,536 and 65,537 as exact descriptor evidence. At `82e609e7a`,
the exporter reads one extra entry beyond the limit and the directory
handle. A partial read or overflow yields an unavailable measurement.
Reports reject 65,536 as well because older exporters silently capped
larger counts there.

A temporary Linux ARM64 process duplicated a descriptor for `/dev/null`
in an offline container. With a file limit of 65,544 it measured 65,535
and 65,536 exactly, then returned NaN at 65,537. Closing all duplicates
restored the original seven descriptors. The metrics, soak, CLI and
capacity-latency packages passed with the race detector. No installed
baseline, sustained load or 72-hour result follows from these checks.
