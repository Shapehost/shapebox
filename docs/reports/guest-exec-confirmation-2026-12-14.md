# Guest execution retries, 14 December 2026

At `0300ebfba`, the [one-shot](../../internal/machines/guest_exec.go)
and [job](../../internal/machines/guest_exec_job.go) stores returned
provisional values alongside commit errors. In both tests the caller
received a signed grant even when PostgreSQL had rolled back.
At `a7eeda313`, failed commits return the error with empty results,
including on replay. The admission limits and runtime defaults are unchanged.

The [tests](../../internal/machines/guest_exec_commit_integration_test.go)
use a driver that either rolls back or commits before reporting the same
error. A separate connection checks persistence.

- A one-shot admission leaves zero requests and audit entries on rollback,
  or one of each on commit. Replaying a completed result recovers the stored
  receipt. A changed result conflicts and the completed request stays out of
  delivery. The tests interrupt discovery and private delivery separately.
- A job retry preserves one job and the first start authorization time.
  An older observation cannot replace progress. A committed cancellation
  changes the next action to cancel. A final report survives a lost reply,
  and the canceled job leaves the work list.

Both regression cases failed on the original code. A clean export of
`f54a064ea` with the store changes passed 54 top-level race runs in
81.532 seconds. After adding checks for private delivery and the exact
receipt, six focused race runs passed in 8.381 seconds. Integration vet and
the audit tests passed. These were isolated PostgreSQL 16.16 tests on macOS
ARM64 with Go 1.27.3. No guest commands ran. These tests establish database
accounting only. They cannot establish how many processes ran in a guest.

Use an isolated database for `SHAPEBOX_TEST_DATABASE_URL`.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^TestExec(Admi|Grant|Concurrent|Private|Identity|Delivery|Commit|Job)' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
go test -p 1 -count=1 ./internal/audit
```
