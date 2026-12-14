# Operation step sampling at a caught-up cursor, 14 December 2026

**The sampler can now stop at the ten-second cutoff.** The
[production query](../../internal/machines/observability.go) uses
`statement_timestamp()` so PostgreSQL can apply a fixed upper bound on
`operation_transitions_created` alongside the lower cursor bound.
Previously `clock_timestamp()` changed during execution, so the scan
could visit every newer row even when none qualified. A row reaching
ten seconds during the read waits for a later refresh.

## Local measurement

The [integration test](../../internal/machines/operation_history_growth_integration_test.go)
uses the complete query with its operation and predecessor joins and a
2,048-transition limit. It seeds 32,768 operations with 32-character IDs
and 65,536 transitions. Of these, 57,344 share the cursor timestamp.
The last 8,192 use a synthetic future timestamp to stay beyond the cutoff
even on a slow host. The cursor already covers every settled transition.

PostgreSQL 16.16 used its normal planner settings on macOS ARM64. The
figures come from the transition scan in `EXPLAIN (ANALYZE, BUFFERS)`.
Shared blocks count hits plus reads, so they include cache accesses.

| Cutoff | Rows discarded by the filter | Shared blocks |
| --- | ---: | ---: |
| Previous query, restored with a temporary Go overlay | 8,192 | 228 |
| Fixed at statement start, each of three runs | 0 | 3 |

The previous query failed the regression test. The test requires both
index bounds and zero rows removed by the transition filter. It imposes
no block or timing threshold. Starting one operation earlier returned
queue, execute and total samples. Reading again at the settled boundary
returned no samples and kept the cursor unchanged.

The snapshot counted all 32,768 operations. The 20 most recent operations
were ordered by descending ID at a shared timestamp. All 65,536 transition
rows remained. [OPS-14](../security/findings-register.md#ops-14) still
requires a full aggregate read, and [OPS-17](../security/findings-register.md#ops-17)
still has unbounded stored history. No retention period or deletion was
introduced. D-06 still needs installed measurements and owner confirmation.

## Reproduction

With Go 1.27.3 and `SHAPEBOX_TEST_DATABASE_URL` pointing to disposable
PostgreSQL, all four tests passed three times without skips.

```sh
go test -tags=integration -race -count=3 -v -shuffle=on \
  -run '^Test(StepSamplesSkipUnsettledBurst|OperationStepSamplesFromTransitions|ObservabilitySnapshotMatchesAdmissionAccounting|SeededOperationHistoryPlans)$' \
  ./internal/machines ./internal/operations
```
