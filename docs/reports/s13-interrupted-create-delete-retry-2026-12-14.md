# S13 interrupted create and deletion retries · 14 December 2026

The [new PostgreSQL fixture](../../internal/machines/create_delete_interruption_integration_test.go)
extends [N3 recovery](../../internal/machines/create_n3_integration_test.go)
through deletion rollback, concurrent receipt delivery and reuse of the only
slot. It exercises the existing [deletion transaction](../../internal/machines/deletion.go)
without changing production behavior.

| Boundary | Result |
| --- | --- |
| Acknowledged create, verified never-started recovery | Compute released. The original disk remained held. |
| Final deletion outbox insert failed after the release update | PostgreSQL returned check violation 23514 for the injected constraint. The machine was stopped with deletion requested. The operation remained pending at revision zero. No completion or receipt was stored. Row and audit counts stayed unchanged. |
| Another create attempted before settlement | Admission returned no capacity. |
| Eight concurrent copies of the original deletion receipt | One fresh result and seven identical replays. Two operation transitions, three new outbox events and one node completion audit event. |
| New machine admitted after settlement | Distinct machine and operation IDs with compute and disk held. |
| Original create, delete and completion responses requested again | The same results replayed without changing row or audit counts. Reusing the delete key for the new target returned a conflict. Only the new command was delivered. Acknowledging it left no next command. |

The failure injection uses a check constraint confined to the disposable
fixture and the original delete operation. The test removes the constraint
before receipt retries and bounds the scenario with a 30-second context.
Lost replies are modeled by repeating store calls against committed data.
The test did not interrupt a real network or run the Linux helper.

## Local verification

Seven top-level integration tests passed three consecutive times under
Go 1.27.3 race detection on macOS ARM64. Vet passed. The PostgreSQL 16.16
cluster used a private Unix socket and was stopped and removed. To repeat,
point SHAPEBOX_TEST_DATABASE_URL at a disposable PostgreSQL server and
check the verbose output for skipped tests.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m -run '^Test(N3|CreateRetryAfter|DeletionCompletionOutboxFailureRollsBackRelease)' ./internal/machines
go vet -p 1 -tags integration ./internal/machines
```

[Installed interruption work](../plans/completion/delegation.md#s13)
still needs actual host journals, runtime and kernel object ownership,
physical disk cleanup and reboot evidence.
