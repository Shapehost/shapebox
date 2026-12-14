# S18 closed terminal with expired output · 14 December 2026

The [guest](../../internal/guestprotocol/pty_linux.go) can return a gap
with its closed flag still set when requested output has expired. It
clears the exit code and returns the oldest available offset. Previously
the [controller](../../internal/httpapi/terminal_controller.js) treated
the first such gap as a live shell and could send queued input, resize or
close before reading the remaining bytes. It also enabled input again
when a reconnect claimed that a shell whose final output was draining
had returned to running.

## L02 and L03 cases

| Boundary | Expected result |
| --- | --- |
| First read at 0 returns a closed gap at 20 | Report missing output, drop queued requests, enter read-only drain. |
| Read at 20 returns three final bytes and exit code 4 | Keep cursor at 20 until rendering completes. Read again at 23. |
| Empty ended read at 23 | Show exit status 4. No mutation, duplicate close or timer remains. |
| Gap claims an exit code or uses a string for the closed flag | Refuse the reply without advancing the cursor or sending queued work. |
| Disconnect during final rendering | A late renderer callback cannot advance the cursor. A running reply on reconnect cannot reenable input. An ended reply warns when display of the final three bytes was never confirmed. |

The [loopback gateway test](../../internal/httpapi/terminal_relay_integration_test.go)
uses a simulated guest and real WebSocket connections. It checks both the
complete output and expired-prefix cases. The expired prefix produces an
output gap with no exit code. The next read contains three bytes. The
database still records an open attachment until the empty ended read.
Afterward the session is closed and the attachment is released.

The [controller cases](../../internal/httpapi/terminal_controller_test.mjs)
use synthetic sockets, render callbacks and timers. Three cases and the
[PTY contract test](../../internal/guestpty/contract_test.go) reproduced the
earlier behavior before the fix. See also the [interrupted close cases](s18-terminal-close-reconnect-2026-12-14.md).

## Verification

A source export of `3cac5bcba` with changes from `3b092aa07` passed 263
Node 22.22.3 tests. Go 1.27.3 on macOS ARM64 passed the PTY, relay and
HTTP unit suites, four gateway integration tests three times under race
detection, and integration vet. The disposable PostgreSQL 16.16 cluster
used a private Unix socket and was removed. Use an isolated
`SHAPEBOX_TEST_DATABASE_URL` for the integration command.

```sh
node --test internal/httpapi/*test.mjs scripts/lab/persistent_workflow_browser_signals_test.mjs
go test -p 1 -race -count=1 ./internal/guestpty ./internal/terminalrelay ./internal/httpapi
go test -p 1 -race -tags integration -count=3 \
  -run '^TestTerminal(OldSessionDeniedAfterAgentLossWithTypedReason|GatewayNaturalEndDrainsOutputBeforeClosingMetadata|GatewayInitialEndedProofAndUnconfirmedBoundaries|GatewayTicketAttachReconnectAndRevocation)$' ./internal/httpapi
go vet -p 1 -tags integration ./internal/guestpty ./internal/terminalrelay ./internal/httpapi
```

Installed browser and guest checks remain open. The display warning
cannot recover unconfirmed bytes or prove that guest processes were reaped.
