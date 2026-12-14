# Cold disposal and recovery retries, 14 December 2026

The [interruption tests](../../internal/machines/checkpoint_cold_terminal_commit_integration_test.go)
reproduced populated commands, replay flags and signed grants alongside
commit errors in three paths.

- [Cold disposal](../../internal/machines/checkpoint_cold_disposal.go)
- [Contained recovery](../../internal/machines/checkpoint_cold_contained_recovery.go)
- [Recovery after an uncertain launch](../../internal/machines/checkpoint_cold_launch_recovery.go)

The store now withholds those values on commit failure. Retry with the
original request key to recover the committed command. The fixtures cover
rollback, a committed request whose acknowledgement was lost, and an exact
replay whose acknowledgement was also lost.

| Stage | Checks |
| --- | --- |
| Admission | Rollback leaves no operation or request event. A committed request and retries leave one operation ID, one request event and one additional audit event. |
| Authorization | The confirmed grant verifies for the action, command hash, issuing operation, node and generation. Project usage stays unchanged throughout admission and authorization. |
| Completion | When recovery wins, the receipt releases the target CPU, memory and disk reservations. The logical machine and source disk remain charged until final cleanup. |

[Cold boot admission and completion](s26-cold-recovery-confirmation-2026-12-14.md)
have separate coverage. These cases use synthetic helper receipts and cannot
establish installed process exit or physical disk removal.

## Verification

All 15 selected checkpoint tests passed without skips under the Go 1.27.3
race detector on macOS ARM64. Each of the three interrupted paths passed
three more times on a second disposable PostgreSQL 16.16 cluster. Both
clusters used private Unix sockets and fresh migrated schemas.

Run the focused cases with `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database.

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^TestCheckpointCold(Disposal|ContainedRecovery|LaunchRecovery)CommitFailure$' \
  ./internal/machines
```
