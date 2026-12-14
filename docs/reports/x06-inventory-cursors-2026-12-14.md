# X06 inventory cursors during deletion · 14 December 2026

**A cursor remains usable after the machine that supplied it leaves the
view.** A repeat request can return different records as cleanup completes.
Use an exact lookup to reconcile one machine and a fresh scan for changes
behind a cursor.

The [store test](../../internal/machines/inventory_cursor_integration_test.go)
admits six machines through the normal creation path. The fixture numbers
their IDs from 0 to 5 in PostgreSQL order. Synthetic node reports and
accepted delete receipts move machines 1 and 4 to history. Machines 0
and 2 are stopped with pending deletion. The viewer receives machine 0
as the first active page and machine 1 as the first history page. The next
active machine is 2.

Cleanup then completes for machines 0 and 2. Both completions confirm
resource release. After rebuilding the store, the viewer reuses the saved
cursors with the same project and view.

| Read | Machine positions returned |
| --- | --- |
| Active after 0, one per page | 3, then 5 |
| History after 1 | 2 and 4 |
| Fresh active scan | 3 and 5 |
| Fresh history scan | 0, 1, 2 and 4 |
| Fresh all scan | 0 through 5 |

Both moved machines appear as deleted in exact lookups. Machine 0 falls
behind the history cursor. The [HTTP fixture](../../internal/httpapi/api_compatibility_integration_test.go)
separately checks insertions on either side of the cursor and project
membership removal. No snapshot or new public interface is implied.

## Verification

A temporary Go overlay replaced the exclusive ID comparison with an
inclusive one. The active continuation repeated the cursor machine and
the test failed. The repository query was unchanged.

Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated test database to reproduce.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(InventoryCursorsAcrossDeleteSettlement|InventoryPagesKeepActiveMachinesReachable|InventoryPolicyDeleteRefusalAndRetry|InventoryPolicyLeaseExpiryRequestsSuspend|APICompatibilityInventory)$' \
  ./internal/machines ./internal/httpapi
go vet -p 1 -tags integration ./internal/machines
```

All 15 race-enabled test executions and integration vet passed on macOS
ARM64 with Go 1.27.3 and a disposable PostgreSQL 16.16 cluster over a
private Unix socket. No fixture schemas remained before shutdown.
