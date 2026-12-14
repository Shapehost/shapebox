# PostgreSQL adapter for offline upgrade review, 2026-12-14

Revision `c56c00caa` runs the [role-separated drill](upgrade-issuer-roles-2026-12-14.md)
through reusable [checkpoint operations](../../internal/serviceinstall/upgrade_issuer_postgres.go)
and a [locked history reader](../../internal/machines/upgrade_issuer_snapshot.go).
It keeps the simplified grant writer in test code. No migration, live
signer, operator command, production grant writer or installer was added.

## Observations

The [extension test](../../internal/serviceinstall/upgrade_issuer_adapter_integration_test.go)
starts after the original interruption and recovery sequence. It retains
the first confirmed head and publishes a second signed fixture row. Both
canonical rows return in order. Exact replay adds no write. A read-only
audit login verifies a two-event chain and one event matching the second
envelope. A stale conditional update cannot replace the checkpoint.

The reader checks the execution key, migration ledger, table guards,
indexed projections, canonical envelopes, signatures and reconstructed
request digests. It returns no prefix on failure. A restored database copy
accepted an otherwise valid second row with a different indexed request
digest. The adapter refused the entire history and the witness withheld
the checkpoint. Returning to the original database restored agreement.

The test also exercised mismatched login and schema pins, changed trust,
a conflicting or newer retained prefix, a migration owner in place of
the runtime, a temporary-table privilege on the checkpoint login and a
locked issuer head. Restoring the expected privileges and releasing the
lock allowed the original head to be verified again.

## Verification

Go 1.27.3 and PostgreSQL 16.16 ran on Darwin ARM64. The server binaries
came from `SHAPEBOX_TEST_POSTGRES_BIN`. The two disposable server processes
used private Unix sockets. All 51 upgrade tests and one teardown test
passed three times with the race detector and zero skips. The drill
included nine immediate PostgreSQL shutdowns. Cleanup removed the test
clusters.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m -run '^(TestUpgrade|TestRetainedPublisherAcrossClusters$)' ./internal/serviceinstall ./internal/nodeteardown
```

Integration-tagged `go vet` passed for machines and serviceinstall natively
and for Linux AMD64. The first native machines suite traversed unrelated
nested worktrees and generated source copies in the shared checkout.
Running `go test -p 1 -count=1 ./internal/machines ./internal/serviceinstall`
against a clean Git archive of the revision passed both packages.

## Remaining acceptance

A verified database snapshot cannot establish that the database is the
latest copy. The two test clusters share a host. Independent storage,
authenticated provisioning, durable protection of the candidate and a
coordinated connection to the [actual issuer transaction](../design/upgrade-issuer-storage.md#transaction)
remain open. The fixture does not exercise installed delivery, apply or rollback.
