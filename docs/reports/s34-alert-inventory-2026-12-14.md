# Dashboard and alert inventory, 14 December 2026

A damaged checkpoint can wait for a fence while its machine stays in
`resuming`. The existing machine recovery warning misses that interval.
At `a2912269c`, [ShapeboxCheckpointDamageFencePending](../runbooks/alerts.md#shapeboxcheckpointdamagefencepending)
uses the existing `shapebox_checkpoints` series for `damage_fencing`.
The warning fires when a control-plane instance reports a nonzero count
continuously for ten minutes. Different operations can contribute over
time. The existing **Checkpoints by state** panel shows the same state.

## Local inventory

Counts at `e6f47082f` exclude Grafana row headers and count targets with a
PromQL expression. Each alert name appears in its corresponding
[promtool test file](../../packaging/prometheus/tests).

| Dashboard | Panels | Queries | Alerts with named cases |
| --- | ---: | ---: | ---: |
| [Control plane](../../packaging/grafana/control-plane.json) | 52 | 72 | 32 of 32 |
| [Node agent](../../packaging/grafana/node-agent.json) | 41 | 50 | 20 of 20 |
| [Backup](../../packaging/grafana/backup.json) | 11 | 14 | 8 of 8 |
| Total | 104 | 136 | 60 of 60 |

At `ba3c9d10f` ten control-plane and eight node alerts gained explicit
quiet and firing cases. Prometheus 3.7.3 printed an estimated worker
error count as `30.000000000000004` where 2.55.1 printed `30`. The
annotation now displays two decimal places. The expression and threshold
are unchanged.

## Verification

- From a clean archive at `e6f47082f`, the two offline Prometheus images
  pinned in [CI](../../.github/workflows/ci.yml) each passed
  `promtool check rules *.yml` and `promtool test rules tests/*.test.yml`
  in [packaging/prometheus](../../packaging/prometheus). The new fence
  case stays quiet at 9m30s, fires at 10m and clears at 10m30s. It includes
  a transient backlog, an already fenced state and an unrelated job.
- The [PostgreSQL tests](../../internal/machines/checkpoint_damage_fence_integration_test.go)
  check the pending and completed state counts around successful and
  failed incident commits. The state constraint test and both fence
  tests passed three times each with the race detector.
- The six `AlertRules` and `Dashboard` registry checks across the control
  plane, node agent and recovery command passed three times each with the
  race detector. These compare query references to exercised metric
  families and labels. The [rule checker](../../internal/metrics/rulecheck)
  tests also passed.

Installed scrapes, Grafana rendering, notification delivery and tuning
the ten-minute warning remain unverified. A named case does not cover
every threshold or combination of labels.
