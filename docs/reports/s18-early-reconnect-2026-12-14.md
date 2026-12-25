# Early terminal reconnect during a pending read, 14 December 2026

**A reconnect can hit the ticket limit after the previous attachment
has already gone away.** This is a reproducible timing case. The cause
of the [original third browser attempt](m3-browser-terminal-2026-11-13.md)
remains unknown.

## Distinguishing the two incidents

At revision `2f82` attempt 3 saw an early attachment race, followed by
a reattachment with an uncertain response. Debugging took longer than
60 seconds. The record does not establish whether the guest shell
expired or which ticket responses occurred. Attempt 4 used the same
source, waited nine seconds and recovered the original working directory
and environment. The later package installation timeout was separate.

The previous [gateway reconnect fixture](../../internal/httpapi/terminal_relay_integration_test.go)
waited until the original attachment had disappeared before reconnecting.
The [typed close cases](../../internal/httpapi/stream_close_integration_test.go)
checked a single busy refusal. Neither exercised the two refusals that
can occur before the prior read finishes.

## Local reproduction

The new gateway test passed against the original code at `4b57b7693`,
confirming the following sequence with real WebSockets, PostgreSQL and
a simulated node.

1. Open a shell, send a read and wait for the node to receive it.
   Close the browser socket while the read response is still withheld.
2. Request a ticket and attach immediately. Repeat after three seconds.
   Both attempts receive `4409 attachment_busy`. Neither reaches the guest.
3. Release the delayed read and observe the original attachment disappear
   in PostgreSQL. The next ticket request returns HTTP 409
   `quota_exceeded`. Both refused tickets are still unused.
4. Age only those two tickets in the fixture. The next connection replays
   the same open request digest, session ID, agent epoch and next sequence.
   This advances no guest clock and does not prove shell survival for a minute.

## Dashboard behavior

Two [controller tests](../../internal/httpapi/terminal_controller_test.mjs)
failed before `58c1575fc`. Canceling the first busy retry and reconnecting
manually could schedule a third ticket request. A ticket limit response
was presented as an authorization failure.

The [controller](../../internal/httpapi/terminal_controller.js) now remembers
a refusal deadline for up to 60 seconds. A second busy refusal within that
window suppresses the automatic retry. The controller stores no ticket
for reuse. The operator can still reconnect explicitly. A typed ticket
limit explains that the shell may expire while waiting. Unconfirmed input
keeps its sequence and exact bytes until an explicit reconnect verifies
the same guest epoch and expected sequence. The first automatic retry
still waits three seconds when no mutation or dispatched close is pending.

The [lifetime fixture](../../scripts/lab/m3_fm_t2_browser_test.mjs) now runs
the shipped close handler against all 16 documented close codes. Only
the busy case schedules an automatic retry.

## Verification

At `58c1575fc`, all five gateway tests passed three times each under the
Go 1.27.3 race detector on macOS ARM64. HTTP package race tests and
integration vet passed. The PostgreSQL 16.16 cluster used a private Unix
socket and was removed. At `3930a3e10`, Node 22.22.3 passed all 275 selected
tests without skips. The two Chromium cases used the local dashboard
against a simulated control plane with a shortened lifetime.

Set `SHAPEBOX_TEST_DATABASE_URL` to a disposable database and
`SHAPEBOX_PLAYWRIGHT_MODULE` to a Playwright module with its matching
Chromium installation before running these commands.

```sh
go test -p 1 -race -count=3 -tags integration \
  -run '^TestTerminalGateway(EarlyReconnectDuringRead|TicketAttachReconnectAndRevocation|TypedCloseReasons|InitialEndedProofAndUnconfirmedBoundaries|NaturalEndDrainsOutputBeforeClosingMetadata)$' \
  ./internal/httpapi
node --test internal/httpapi/*test.mjs \
  scripts/lab/persistent_workflow_browser_signals_test.mjs \
  scripts/lab/m3_fm_t2_browser_test.mjs
```

For installed L02 and L03, compare an immediate reconnect, the
three-second retry and a nine-second pause using separate sessions.
Record elapsed times, ticket HTTP status, socket close code, attachment
release, guest idle expiry, verified environment continuity and eventual
process cleanup. Exclude ticket values and terminal contents from shared
evidence. The local results leave BRW-03 and BRW-07 open.

## Uncertain open after a busy reconnect on 25 December

Both cases passed three times with PostgreSQL 16.16 and the race
detector, with no skips.

```sh
go test -race -count=3 -tags integration -v \
  -run '^TestTerminalGatewayEarlyReconnect(DuringRead|UnknownOpen)$' ./internal/httpapi
```

The new case leaves ticket times unchanged. A reconnect during the held
read closed with 4409 without another guest exchange. After detachment,
an uncertain open closed with 4422 before any terminal frame. PostgreSQL
showed a detached, uncertain session. An explicit retry reopened and
attached the same session with the original request digest, agent epoch
and next sequence. The response exposed no writer lease. This simulated
guest response does not establish what caused the installed failure.
