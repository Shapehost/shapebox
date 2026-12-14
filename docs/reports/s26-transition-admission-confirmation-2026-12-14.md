# Transition preparation and admission retries, 14 December 2026

The [PostgreSQL regression](../../internal/machines/checkpoint_transition_preparation_commit_integration_test.go)
found that the store returned a preparation on a failed replay commit, an
acceptance timestamp on rollback and a transition command on an unconfirmed
admission. The original preparation write already withheld its result.

The store now returns empty results and a false replay flag on commit error.
A missing acknowledgement can follow a successful write. Retry preparation
or admission with the original key, and retry node acceptance with the same
preparation ID and evidence hash.

| Step | Database checks after interruption |
| --- | --- |
| [Administrator preparation](../../internal/machines/checkpoint_transition_preparation.go) | Rollback leaves no preparation. A committed request and its retries retain one preparation ID and one additional audit event. |
| Node acceptance | A rollback leaves no timestamp. A committed acceptance keeps its original timestamp across retries. The machine and reservations remain unchanged. |
| [Operator admission](../../internal/machines/checkpoint_transition_transport.go) | Rollback preserves the previous reservations. A committed admission retains a single transition operation, one request event, one additional audit event and a single copy charge for memory, disk and 64 MiB overhead. |

The confirmed admission returns the same valid transition command identity.
[Delivery and disposal](s26-transition-disposal-confirmation-2026-12-14.md)
have separate transaction checks.

## Verification

The regression passed three times with no skips under the Go 1.27.3 race
detector on macOS ARM64. Each run used a fresh migrated schema on disposable
PostgreSQL 16.16 over a private Unix socket.

Run the regression with `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database.

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^TestCheckpointTransitionPreparationCommitConfirmation$' ./internal/machines
```

This is control-plane evidence with synthetic transition inputs. It does not
demonstrate installed recovery across host generations.
