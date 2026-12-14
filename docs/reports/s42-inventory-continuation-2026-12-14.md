# S42 inventory after a concurrent deletion, 14 December 2026

At `d8df0882207600ab87348e851a18c7e86a93fd19`, the dashboard distinguishes an empty active or history view, an empty continuation, a pending read and an unavailable inventory. Previously it reported an empty project while changing pages and after the last row on a later page moved to history. An unsuccessful inventory refresh could also leave old rows marked current.

The [dashboard tests](../../internal/httpapi/assets_test.mjs) reproduced both misleading empty messages before the fix. They check that a failed catalog or list read clears the previous inventory and forward cursor. A failure reading a lifecycle operation after a valid inventory response keeps the newly verified rows and reservation labels visible.

## Comparison for L04

The [PostgreSQL test](../../internal/httpapi/inventory_client_integration_test.go) uses the HTTP handler and a loopback connection from the CLI's user client. Two machines are admitted through the store. A transaction changes the second machine's synthetic observation to deleted. The client closes before commit and reopens afterward with the same private session directory. Direct API and CLI client reads agree on every decoded machine field and cursor.

| Boundary | API and CLI client | Dashboard simulation |
| --- | --- | --- |
| Before commit | Active page one has an old running observation with `runtime_current=false`. Page two contains a stopped machine with deletion requested. History is empty. | A stopped machine with pending deletion can show current stopped evidence and retained checkpoint and cold source disk labels. |
| After commit | Continuing after the first ID yields an empty array and no forward cursor. A fresh active scan returns the first ID. | Previous page stays enabled and next page is disabled. Returning to the earlier page restores the corresponding hold labels. |
| History | Only the second ID appears. Its lifecycle ID is unchanged in this synthetic fixture. | Switching to history drops the old cursor and hold labels. The deleted row appears. |

The [runtime view](../../migrations/0014_machine_incarnations.sql) treats stopped and deleted observations as current. A current observation alone does not establish a running guest. An empty page cannot establish resource release. The [store settlement test](x06-inventory-cursors-2026-12-14.md) covers separate synthetic node receipts.

## Verification

A clean source archive on macOS ARM64 used Go 1.27.3, Node 22.22.3 and a disposable PostgreSQL 16.16 cluster. All nine race-enabled inventory executions passed with no leftover test schemas. All 71 dashboard tests passed. The [idle browser fixture](idle-browser-driver-2026-12-14.md) also passed all nine checks with credential and schema cleanup confirmed.

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^Test(InventoryClientEmptyContinuationDuringDeletion|APICompatibilityInventory|MachineInventoryQuery)$' ./internal/httpapi
node --test internal/httpapi/assets_test.mjs
go vet -p 1 -tags integration ./internal/httpapi ./internal/userclient
go test -p 1 -race -count=1 ./internal/httpapi ./internal/userclient
```

Set `SHAPEBOX_TEST_DATABASE_URL` to an isolated test database for integration. The dashboard paging tests use a simulated DOM and HTTP responses. The Chromium check exercises the ordinary machine list and idle controls. Installed concurrent deletion, process restart, full CLI execution and actual disk release remain separate [L04 checks](s42-machine-replay-2026-12-14.md).
