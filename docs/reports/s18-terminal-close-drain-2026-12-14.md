# Terminal close and final output, 14 December 2026

A guest refusal to close a terminal previously caused the gateway to mark
the session closed. The [agent loss test](../../internal/httpapi/terminal_agent_loss_integration_test.go)
reproduced this after replacing a simulated guest agent. The guest refused
the close with `stale_epoch`, then the next read received WebSocket close
4000 `session_ended`.

The [gateway](../../internal/httpapi/terminal.go) now requires a validated
`closed` or `exited` result before treating an explicit close as confirmed.
The original socket received the typed refusal again on read. Reattachment
with a fresh ticket replayed the original open, received 4422
`session_unavailable` and created no session in the new guest epoch.
A rejected close leaves the original record subject to normal expiry or
explicit administrative cleanup. It cannot prove guest process termination.

## Cases for installed comparison

| Scenario | Expected observation |
| --- | --- |
| Agent replacement during close | Keep the refusal visible. Issue a new ticket only for an explicit reattach to the original session. Never adopt it into the new epoch. |
| Exit with input or resize queued | Discard unsent mutations. Disable input and permit disconnect. Advance the cursor only after the renderer acknowledges each batch. |
| Exit while a close waits behind a read | Drain buffered bytes before an empty ended read. Send no extra close. |
| Exit races an already dispatched close | A natural exit carries its exit code. A plain close cannot supply a conflicting exit code. |
| Retained output expires while draining | Show the missing range, continue reading from the oldest available offset and keep input disabled. |

The [controller tests](../../internal/httpapi/terminal_controller_test.mjs)
delivered two three-byte output batches and an empty final read. The
controller sent only reads at offsets 0, 3 and 6 after attachment, displayed
exit status 7 and left no timer. A separate close race preserved exit status
9. The [UI tests](../../internal/httpapi/terminal_ui_test.mjs) checked the
available controls during the drain.

## Local verification

Go 1.27.3 on macOS ARM64 passed the PTY and relay race suites and integration
vet. Node 22.22.3 passed 229 tests. The four gateway cases ran three times
with race detection on an isolated PostgreSQL 16.16 Unix socket cluster.

```sh
node --test internal/httpapi/*test.mjs
go test -p 1 -race -count=1 ./internal/guestpty ./internal/terminalrelay
go vet -p 1 -tags integration ./internal/guestpty ./internal/terminalrelay ./internal/httpapi
go test -p 1 -race -tags integration -count=3 \
  -run '^TestTerminal(OldSessionDeniedAfterAgentLossWithTypedReason|GatewayNaturalEndDrainsOutputBeforeClosingMetadata|GatewayInitialEndedProofAndUnconfirmedBoundaries|GatewayTicketAttachReconnectAndRevocation)' \
  ./internal/httpapi
```

The gateway tests used loopback sockets and a simulated guest. The
controller and UI used simulated sockets and rendering. Installed
[L02](../plans/completion/delegation.md#l02) and
[L03](../plans/completion/delegation.md#l03) still require independent
guest lifecycle and resource checks.
