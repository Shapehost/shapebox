# Cold recovery operations in the dashboard and CLI, 14 December 2026

**A cold recovery reply needs the requested machine and operation before
the dashboard clears its retry key or the CLI saves the response.**
Previously the dashboard accepted an empty response and lost the selected
machine. The CLI accepted a response containing only an operation ID on
all four routes. A replay could refer to a finished operation, so the
dashboard now says its status is unconfirmed until a fresh read succeeds.

## Which operation to follow

The [HTTP response](../../internal/httpapi/checkpoint_cold.go) keeps
the original boot operation in `cold_recovery.operation_id` for all
four actions. The [dashboard](../../internal/httpapi/assets.go) follows
the operation that corresponds to the requested action.

| Action | Operation field inside `cold_recovery` |
| --- | --- |
| Start cold recovery | `operation_id` |
| Dispose preparation | `disposal_command.operation_id` |
| Recover a dead uncertain launch | `launch_recovery_command.operation_id` |
| Terminate a contained launch | `contained_recovery_command.operation_id` |

Both clients check the project, machine, checkpoint ID format, machine
command, original operation and nested cold identity. Each follow-up must
name a distinct operation and refer to the original boot. The
[CLI](../../internal/userclient/machine_admission.go) checks the same
identities before returning saved output or a cold status read.

For an incomplete reply, retry using the same request name in the CLI
or the preserved request in the open dashboard. If a previously saved CLI
response fails validation, inspect the current status. The CLI withholds
the saved output without making another mutation. Operation admission
alone proves neither process termination nor disk release. Check runtime
and storage observations before acting on recovery.

## Local evidence

At `d2cc44490`, the [dashboard regression](../../internal/httpapi/recovery_ui_test.mjs)
kept the same request body through incomplete and mismatched responses
on all four routes. A valid replay was followed by an unavailable status
read while the selected machine was off the page. The next refresh
showed the correct operation running. The
[CLI disposal test](../../internal/userclient/checkpoint_cold_disposal_test.go)
retained the same key across a lost reply, an incomplete reply and a
client restart. It also withheld a foreign status response and a saved
response missing the disposal operation.

Two PostgreSQL 16.16 store fixtures exercised the contained and dead
launch recovery cases under race detection. A temporary copy of the
test code serialized the store results in the HTTP response envelope
and passed all four through both clients' identity checks. This included
recovery after a prior disposal request. The source database, copies
and records were private and disposable. The two store tests can be
run with `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database.

```sh
go test -p 1 -race -count=1 -tags integration \
  -run '^TestCheckpointCold(Contained|Launch)RecoveryHoldsAndRaces$/^recovery_wins$' \
  ./internal/machines
node --test internal/httpapi/recovery_ui_test.mjs
go test -p 1 -race -count=3 \
  -run '^Test(ColdAdmissionRequires|CheckpointCold|RunUserCold)' \
  ./internal/userclient ./cmd/shapebox
```

These checks use a simulated dashboard DOM and local HTTP fixtures.
[Installed comparisons](s42-machine-replay-2026-12-14.md#comparison-matrix-for-l04)
remain open.
