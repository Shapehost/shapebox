# Soak accounting through PostgreSQL and HTTP, 14 December 2026

The [accounting test](../../cmd/control-plane/soak_metrics_integration_test.go)
used a disposable PostgreSQL 16.16 cluster, the full migration set, one
synthetic machine and the real control-plane metrics endpoint on loopback.
The soak scraper and evaluator read each snapshot. A synthetic create
event supplied the action fixture. No guest or installed service ran.

| Reservation state | Count check | Disk check | Held disk MiB |
| --- | --- | --- | ---: |
| Active after an empty baseline | Fail | Fail | 1,024 |
| Compute released | Fail | Fail | 1,024 |
| Disk also released, reservation still open | Fail | Pass | 0 |
| Reservation closed | Pass | Pass | 0 |

All four comparisons require complete capacity and hold series. The
first three are deliberate negative checks. The first fixture setup
omitted the matching machine incarnation and PostgreSQL rejected it.
Adding the required row allowed the test to exercise all four states.

The disk-only change exposed a reporting ambiguity. The machine count
was still one, so the last observation tied for peak count and correctly
showed zero disk MiB at that point. The earlier 1,024 MiB was absent from
that summary. The JSON report now preserves the maximum of each resource
separately. Those values do not establish simultaneous demand.

On a private test database set `SHAPEBOX_TEST_DATABASE_URL` and run

```sh
go test -count=3 -race -v -tags integration ./cmd/control-plane \
  -run 'Test(ControlPlaneCollectorsAgainstPostgreSQL|SoakAccountingFromPostgreSQL)$'
```

All six executions passed without skips. The cluster was shut down and
removed. Installed load, recovery and an uninterrupted 72-hour soak
remain open.
