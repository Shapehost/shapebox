# Terminal reconnect after an interrupted close, 14 December 2026

Three [controller tests](../../internal/httpapi/terminal_controller_test.mjs)
failed before the change. Reconnect sent a stale close after a pending read
and after replaying unconfirmed input. Losing the response to a dispatched
close also left the dashboard reporting an ordinary disconnect.

The [controller](../../internal/httpapi/terminal_controller.js) now clears
the close request whenever an attachment ends. Close has no sequence number.
Reconnecting to a running shell requires a fresh user action to close it.

| Interruption | Recovery on the original terminal |
| --- | --- |
| Close waiting for a read | Report that close was never sent. Resume reading and accept input after reconnect. |
| Close waiting for input acknowledgement | Replay only the original sequenced input after verifying the guest epoch and sequence. |
| Close dispatched, then disconnect, timeout, relay loss, busy response or guest rejection | Show uncertainty. Suppress automatic retry and let the user check the session explicitly. |
| Reconnect confirms exit | Show the exit code. Send no further command and leave no timer. |

A separate [UI test](../../internal/httpapi/terminal_ui_test.mjs) reproduced
an enabled retry button while creation was still in progress. The controller
already prevented duplicate creation. The [dashboard](../../internal/httpapi/terminal_ui.js)
now also prevents the extra terminal reset and allows same-request retry
after disconnect or failure.

## Local verification

Node 22.22.3 passed 257 tests with zero skips. The HTTP API race suite
passed on macOS ARM64 with Go 1.27.3.

```sh
node --test internal/httpapi/*test.mjs scripts/lab/persistent_workflow_browser_signals_test.mjs
go test -p 1 -race -count=1 ./internal/httpapi
```

These regressions use simulated sockets, timers and UI elements.
[Installed L02](../plans/completion/delegation.md#l02) and
[L03](../plans/completion/delegation.md#l03) still need browser and guest
observations of shell survival, exit and resource cleanup. See also the
[final output and close evidence](s18-terminal-close-drain-2026-12-14.md).

## Combined browser suite

At `1af031d00` the Chromium terminal workflow passed but a source check
in the [T2 test](../../scripts/lab/m3_fm_t2_browser_test.mjs) still
expected the older New shell condition. At `c38e9c89f` the test executes
the shipped state handler and checks both New shell and Reconnect in
eight states, including connecting with and without a session and closure
after draining. The full clean Node run passed 323 tests across 21 files
without skips. No installed guest participated.
