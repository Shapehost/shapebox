# Transition retirement and disposal under interrupted commits, 14 December 2026

Before the fix, rolling back admission still returned populated commands in
all three disposal fixtures. A collector now receives a command, preparation
request, execution grant or terminal receipt only after the store confirms
the associated commit. A failed acknowledgement leaves the write uncertain.
Use the same admission key or exact receipt for retry.

The [fixture checks](../../internal/machines/checkpoint_transition_terminal_commit_integration_test.go)
exercise rollback, loss of a successful commit acknowledgement and loss of
the replay acknowledgement. Retrying confirms a single admission audit
event, a persisted preparation and one execution ledger row per operation.
The completion cases check for one transition event per completed operation.

| Path | Accounting verified with synthetic receipts |
| --- | --- |
| [Never launched](../../internal/machines/checkpoint_transition_disposal_integration_test.go) | Terminal receipt and disposal are separate. Disposal requires removal evidence and the expected copy budget and quarantine identity. |
| [Ambiguous launch](../../internal/machines/checkpoint_transition_ambiguous_integration_test.go) | Observing absence keeps compute and storage held. Disposal requires drain evidence and releases compute and one copy while retaining machine disk. |
| [Predecessor disposal](../../internal/machines/checkpoint_transition_predecessor_disposal_integration_test.go) | Only the predecessor copy is released. The successor allocation and source checkpoint stay held. |

## Verification

At `3b4de3906`, 24 selected checkpoint and transition tests passed without
skips under the Go 1.27.3 race detector on macOS ARM64. The three interrupted
paths passed three more times on a second disposable PostgreSQL 16.16 cluster.
All three passed again at `64f00bb52` with the updated transition grant guard.
Each cluster used a private Unix socket and fresh migrated schemas.

Run the three interrupted paths with `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database.

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^TestTransition(AmbiguousDisposal|Disposal|PredecessorDisposal)CommitFailure$' \
  ./internal/machines
```

These store tests do not establish installed guest recovery, actual process
exit or physical removal of files.
