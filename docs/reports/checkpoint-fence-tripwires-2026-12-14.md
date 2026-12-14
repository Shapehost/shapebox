# Checkpoint fence observations racing with admission

On 2026-12-14, [TestFenceTripwire](../../internal/checkpointpublication/fence_tripwire_integration_test.go)
exercised the old-boot cases in [§4.3](../design/m5-06-durable-suspend-fenced-recovery.md#43-contradiction-tripwires-ambiguity-is-refused).
Each case used one synthetic intent, a disposable PostgreSQL database and two
READ COMMITTED transactions. A third connection confirmed the second writer
was blocked by the first with `pg_blocking_pids` before releasing the source
row lock. Admission read the observation history in a fresh statement after
taking the lock and passed it to `CheckSourceFence` with synthetic E2 evidence.

| First writer | Second writer | Committed result |
| --- | --- | --- |
| Refused old-boot report after revocation | Admission | Report retained, admission refused |
| Accepted old-boot report between intent and revocation | Admission | Report retained, admission refused |
| Admission | Refused old-boot report | Target and successor preserved, attempt flagged, one incident |
| Rolled-back admission | Refused old-boot report | Source still assigned, report retained, no attempt or incident |
| Rolled-back observation | Admission | Target assigned, no flag or incident |

After each committed old-boot observation, a repeated report remained visible
without duplicating incidents. A later new-boot report did not clear the
contradiction. Retrying admission returned `ErrFenceContradicted`.

All five cases passed three times on each of macOS ARM64 PostgreSQL 16.16
with Go's race detector and network-isolated Linux ARM64 PostgreSQL 16.16
and 17.12 without it. The temporary clusters were removed. To repeat with
a disposable superuser database in `SHAPEBOX_TEST_DATABASE_URL`, run
`go test -tags integration -race -count=3 -v -run '^TestFenceTripwire$' ./internal/checkpointpublication`
and check for five executed subtests per pass. The fixture skips without a
suitable database.

The tables, writers, assignment and incident exist only in the test. Live
report ingestion, durable fence transitions, operator alerts and restore
admission remain unverified. No host was fenced and no restore ran.
