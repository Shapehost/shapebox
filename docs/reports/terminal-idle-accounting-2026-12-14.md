# Terminal activity and idle deadlines, 14 December 2026

CKP-27 tracked missing machine-idle accounting for passive terminal use.
The [installed idle and wake run](m5-idle-wake-2026-11-15.md#runtime-receipts)
already observed one accepted input and passive replay and polling.
The [new regression](../../internal/httpapi/terminal_idle_accounting_integration_test.go)
in `da2de9358` exercises the current gateway, WebSocket relay and database
against a simulated guest terminal. The test compares timestamps from
PostgreSQL and requires nonempty output on each read.

| Event | Machine idle clock |
| --- | --- |
| Attach, poll output three times, resize | Unchanged |
| Acquire, renew and release an explicit keepalive | Unchanged while the lease can defer idle suspension |
| Acknowledged input | Last activity advances and the idle deadline moves to 60 seconds later |
| Repeat of that sequence or an input with unknown outcome | Unchanged |

The maximum runtime deadline never moved. The existing
[policy tests](../../internal/machines/idle_integration_test.go) also
exercise the maximum runtime limit while a keepalive is live.
Two temporary changes in separate test copies at `214c864d0` failed at
the intended assertions. One counted an unknown response, the other
accepted the same input sequence twice. Neither change was retained.

## Reproduction

On a disposable PostgreSQL 16.16 database with Go 1.27.3 on macOS ARM64,
the following selection at `214c864d0` passed 87 top-level runs across
three repetitions. The HTTP API package took 127.621 seconds and the
machine package took 44.298 seconds. The private browser fixture was
excluded explicitly. An earlier single pass ran 22 tests and skipped that
fixture for lack of a private browser directory.

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -skip '^TestIdleBrowserFixture$' \
  -run '^Test(TerminalGateway.*|Idle.*|Keepalive.*)$' \
  ./internal/httpapi ./internal/machines
```

This closes the missing accounting finding only. It adds no installed
peer-survival, browser, helper interruption or new guest qualification.
