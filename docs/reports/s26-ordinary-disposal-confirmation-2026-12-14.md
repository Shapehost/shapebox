# Ordinary resume disposal retries, 14 December 2026

Before this change, the [delivery store](../../internal/machines/checkpoint_ordinary_resume_disposal_delivery.go)
could return a selected operation, preparation request or signed grant with a
commit error. A retry of the same execution after a lost acknowledgement
also wrote a second grant to the 16-entry history.

The store now withholds those values on commit failure. After the usual
checks of the node, issuer, disposal state and preparation, an exact retry
can reuse the latest matching grant if it still verifies under the current
signing key and fits the preparation deadline. Reuse preserves the original
expiry and consumes no additional slot. A new authorization still requires
room in the grant history.

The [interruption test](../../internal/machines/checkpoint_ordinary_resume_disposal_integration_test.go)
checks each step against a disposable database.

| Step | Evidence |
| --- | --- |
| Select | Failed commits return an empty operation before execution and after completion. A confirmed retry can recover the retained result. |
| Prepare | Rollback leaves no preparation. A lost acknowledgement leaves a recorded request. |
| Authorize | Rollback leaves no grant. A lost acknowledgement and repeated retry leave one grant. Its signature matches the confirmed retry and verifies for the requested execution. |
| Complete | Only the failed copy is released, once. Machine reservations, earlier checkpoints and original operation history remain unchanged. |

## Verification

On macOS ARM64, Go 1.27.3 ran the ordinary disposal and interrupted commit
cases under race detection. Both passed without skips. The two
[repair scenarios](../../internal/machines/checkpoint_ordinary_disposal_repair_integration_test.go)
also passed on a second disposable PostgreSQL 16.16 cluster. Both clusters
used private Unix sockets and fresh migrated schemas.

Run the focused cases with `SHAPEBOX_TEST_DATABASE_URL` set to a disposable database.
The fixture waits for the 35-second recovery grant drain.

```sh
go test -p 1 -race -count=1 -tags integration \
  -run '^TestOrdinary(ResumeDisposal|DisposalExplicitRepair|DisposalPriorTerminal)' \
  ./internal/machines
```

These fixtures use synthetic runtime receipts. They do not establish physical
file removal or recovery on an installed guest.
