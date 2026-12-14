# Idle wake through the final audit update, 14 December 2026

Revision `747d3be4b` extends the [earlier idle lock tests](idle-wake-authority-2026-12-14.md)
through the final audit update and a maintenance refusal. The
[store](../../internal/machines/idle_wake.go) uses the PostgreSQL clock
and stored session expiry under the existing session lock. The
[audit recorder](../../internal/audit/record.go) checks the window after
waiting for the chain head and inserting the provisional event. A closed
window rolls back the transaction and returns an empty result with
`ErrUnauthorized`. The time check covers the final audit update. Delivery
of the response can occur later.

## Suspended checkpoint matrix

The [integration fixture](../../internal/machines/idle_authority_integration_test.go)
starts with a completed idle suspension. It verifies the blocked database
request with `pg_blocking_pids` and uses database time to release each
gate after expiry. Neither a real node nor an installed workload participated.

| Wait through session expiry | Before | Verified outcome |
|---|---|---|
| Capacity row, capacity available | Refused | Refused |
| Capacity row, maintenance begins | Returned `capacity_unavailable` and machine state | Refused with no machine state |
| Audit chain head, admission already staged | Returned `resuming` | Rolled back resume and audit together |

In every case the checkpoint remained suspended with its storage reservation
held. The test found no resume operation, wake binding or resume audit event.
After clearing fixture maintenance where applicable, a fresh operator
session could request wake and recorded exactly one matching resume event.

## Verification

Go 1.27.3 on Darwin ARM64 used two disposable PostgreSQL 16.16 clusters
with private Unix sockets and TCP disabled. Each suite used a clean source
export with the changed files overlaid. All 19 idle and keepalive tests,
three audit tests and four HTTP API integration tests passed three times
with race detection and zero skips. Both test servers stopped and their
temporary directories were removed. The following commands require
`SHAPEBOX_TEST_DATABASE_URL` pointing to a disposable database.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m -run '^Test(Idle|Keepalive)' ./internal/machines
go test -p 1 -race -v -count=3 -tags integration -timeout=5m -run '^Test(AuditIdle.*|IdleTerminalEntry.*|IdlePreview.*|TerminalGatewayIdleAccounting)$' ./internal/machines ./internal/httpapi
```

The audit, machines and HTTP API unit packages passed. Integration-tagged
machines vet passed natively and for Linux AMD64. Earlier tests for warm
resume, old-generation activity, explicit suspension, coalescing, held
audit locks and lost acknowledgements remained green. Installed private
preview wake, host interruption and cross-host memory continuity remain
outside this result.
