# Typed close reasons for the browser stream gateways

18 November 2026. Tested on base `codex/network-retention-integration` at `f53b701f`
(after PR #433, #435 and #436), then rebased onto `61a9d483`, which adds only the rerun-7
report. No lab access was used; every result below is from local tests in Docker
and Node.

## Problem

Rerun 6 ([report](m3-lab02-step3-rerun6-2026-11-18.md), finding 2) failed at
`viewer_gateway_refusal`. The desktop gateway refused the viewer's attach because the
operator's control stream still held the machine's single live desktop attachment
(`ConsumeDesktopTicketFor`, `live != 0`). The gateway then dropped the WebSocket with
no close frame. The dashboard showed only "Disconnected. Reconnect checks this
session again." The cause was visible only in the control-plane journal
(`desktop_gateway stage=ticket_consume outcome=failed`). The terminal and file stream
gateways had the same gap: after the upgrade, every refusal path ran `CloseNow()`.

## What changed

1. **Typed store refusals** (`internal/machines/stream_refusal.go`). Six errors that
   each wrap `ErrConflict`: `ErrAttachmentBusy`, `ErrTicketExpired`, `ErrTicketUsed`,
   `ErrStreamRevoked`, `ErrStreamEnded` and `ErrGenerationChanged`. They wrap
   `ErrConflict`, so every HTTP mapping (`machineError`) and every
   `errors.Is(e, ErrConflict)` caller is unchanged. The store returns them only after
   it has re-checked, in the same transaction, that the caller owns the resource.
2. **One close frame per stream** (`internal/httpapi/stream_close.go`). After the
   upgrade, every exit of the desktop, terminal and file stream gateways sends one
   close frame. The frame has an RFC 6455 private-range code and a short reason
   token. The 15 reasons are listed below.
3. **Dashboard** (`desktop_ui.js`, `terminal_controller.js`,
   `file_stream_controller.js`, `file_stream_ui.js`). Each reason has its own message.
   A reason counts only with its documented code. `attachment_busy` gets one automatic
   retry (desktop after 7 s, terminal after 3 s). No other reason is retried
   automatically. An upgrade refused over HTTP is now reported as "refused before it
   opened".
4. **Operator documentation**: [browser stream close reasons](../operator/stream-close-reasons.md)
   (new; linked from the operator index and from [diagnostics](../operator/diagnostics.md)).

`docs/implementation-tracker.md` is untouched. No pinned lab script changed.

## Close reasons

| Code | Reason | Meaning |
| --- | --- | --- |
| 4000 | `session_ended` | Session or transfer closed, finished, canceled or past its access window; a terminal also sends it after its shell exits |
| 4001 | `idle_timeout` | 60 s without traffic |
| 4002 | `invalid_message` | Ticket message missing for 5 s or malformed, or a later frame refused |
| 4003 | `relay_ended` | The relay to the guest stopped (guest side closed, or an RFB message was refused, for example viewer input) |
| 4401 | `unauthorized` | Session, membership or role no longer authorizes the stream; or the ticket is malformed, unknown, another user's or another session's |
| 4403 | `revoked` | Session revoked, or the stream's attachment is no longer live |
| 4409 | `attachment_busy` | Another attachment is live (desktop: per machine; terminal: per terminal; file: per transfer); the ticket is kept |
| 4410 | `ticket_expired` | The caller's own ticket expired |
| 4411 | `ticket_used` | The caller's own ticket was already consumed |
| 4412 | `generation_mismatch` | The machine runtime changed since the session was created |
| 4422 | `session_unavailable` | The session is not in a state that accepts a stream |
| 4429 | `capacity` | A per-session quota or the node's terminal relay is full |
| 4500 | `server_error` | Control-plane failure |
| 4503 | `node_unavailable` | The node did not answer, is reconnecting, or its data stream did not arrive |
| 1001 | `server_shutdown` | The control plane is stopping |

`rate_limited` and the pool capacity refusals happen before the upgrade, so they keep
their HTTP 429 answers. They have no close reason (see below).

## Refusal sites

Every site was found with a grep of the three gateways and of the store calls they
make. "Before" is what the browser saw: no close frame, so 1006 and a generic message.

| Gateway | Site | Reason now |
| --- | --- | --- |
| all three | ticket message not received within 5 s, not JSON, extra fields | `invalid_message` |
| desktop | `ConsumeDesktopTicketFor`: unknown, foreign or other-session ticket, malformed ticket, membership or role lost | `unauthorized` |
| desktop | another live attachment on the machine (rerun 6) | `attachment_busy` |
| desktop | own ticket consumed / expired | `ticket_used` / `ticket_expired` |
| desktop | session revoked / expired after the pre-upgrade check | `revoked` / `session_ended` |
| desktop | runtime differs from the session's discovery, after the pre-upgrade check | `generation_mismatch` |
| desktop | phase not `ready`; retained-attachment quota (1024) | `session_unavailable` / `capacity` |
| desktop | broker prepare, node open, data stream not ready in 8 s | `node_unavailable` |
| desktop | open and post-open authorization | the store refusal's reason |
| desktop | relay: 60 s idle | `idle_timeout` |
| desktop | relay: periodic attachment check, renewal, renew grant | the store refusal's reason (for example `unauthorized` after sign-out, `revoked` after Close access) |
| desktop | relay: node renew call failed | `node_unavailable` |
| desktop | relay ended by itself (guest closed, RFB policy refusal) | `relay_ended` |
| terminal | `ConsumeTerminalTicketFor`: ticket not the caller's, malformed, or for another terminal | `unauthorized` |
| terminal | another live attachment on the terminal | `attachment_busy` |
| terminal | own ticket consumed / expired | `ticket_used` / `ticket_expired` |
| terminal | terminal closed or expired; runtime changed after the pre-upgrade check | `session_ended` / `generation_mismatch` |
| terminal | maintenance authorization or lease renewal failed | the store refusal's reason (`revoked` when the lease lapsed) |
| terminal | PTY call: authorization / node unavailable / node busy / invalid node answer | refusal's reason / `node_unavailable` / `capacity` / `node_unavailable` |
| terminal | `unknown` outcome, no writer lease, unexpected status | `session_unavailable` |
| terminal | shell exited or closed (after its final status frame); explicit close | `session_ended` |
| terminal | no browser frame for 60 s; invalid frame | `idle_timeout` / `invalid_message` |
| file stream | `ConsumeFileTransferTicket`: another live attachment on the transfer (checked first, as for desktops) | `attachment_busy` |
| file stream | ticket not the transfer's current one (unknown, used, replaced, another user's) | `unauthorized` |
| file stream | own current ticket expired | `ticket_expired` |
| file stream | transfer expired, releasing, released or canceled; runtime changed | `session_ended` / `generation_mismatch` |
| file stream | authorization, prepare, open, data stream wait | refusal's reason / `node_unavailable` |
| file stream | renewal: authorization / node renew | refusal's reason (`revoked` when the attachment lapsed) / `node_unavailable` |
| file stream | payload relay failed; invalid node status; completion refused | `relay_ended` / `node_unavailable` / refusal's reason |
| file stream | transfer completed (after the status message) | `session_ended` |
| all three | control-plane shutdown | `server_shutdown` (1001) |

The pre-upgrade check is stricter than it looks. `GetDesktop` loads the session with
the full live check, so a revoked, expired, generation-changed or role-lost desktop
session gets `403 desktop_denied` before the upgrade, unchanged. `GetTerminal` does the
same for a changed runtime. The matching close reasons cover the same changes when
they happen after the upgrade: during the relay, or in the window before the ticket
arrives. The tests make the change in that window, then check that the next attach
gets the unchanged 403.

Preview is out of scope. Its browser surface (`internal/previewgateway`) is a reverse
proxy for the guest application's own WebSockets, and every preview refusal is an
HTTP answer before the upgrade. The `/v1/nodes/*` sockets are node-only.

## Information boundary

- **Before the upgrade nothing changed.** Origin, cookie, authentication, rate
  limit, resource authorization and stream-pool capacity are still HTTP answers. The
  slot is still taken only after authorization (the #329/#357 pre-auth slot rule).
  The upgrade is never accepted earlier. A new test checks that, for every gateway, a
  project member and a non-member get byte-identical answers for another user's
  session and for an unknown ID (`403 <surface>_denied`).
- **After the upgrade a reason is revealed only after re-authorization.** The gateway
  turns store errors into reasons. The store produces a typed refusal only after its
  ownership check (user, auth session, membership, role) passed in the same
  transaction. A failed check is `ErrUnauthorized`/`ErrInvalid`, which map to the
  single `unauthorized`. Ticket lookups are scoped to the authorized session. So
  another user's valid ticket, a ticket for another of the caller's sessions, a
  well-formed random token and garbage all close with 4401. Tests also assert that
  none of those tickets is consumed.
- **One behaviour change in the store:** a desktop ticket that matches no ticket of the
  session now returns `ErrUnauthorized` instead of `ErrConflict`. The gateway is the
  only caller of `ConsumeDesktopTicketFor`. The existing adversarial store tests accept
  either error.
- `attachment_busy` tells an authorized member of the project that the machine has a
  live desktop attachment. The single-attachment rule already made that observable as
  a refusal. A non-member never gets past the upgrade.

## Implementation notes

- coder/websocket v1.8.15 closes a connection **without** a close frame when a read
  context ends (`setupReadTimeout` → `c.close()`). `Close` itself waits up to 5 s +
  5 s for the peer. So the closer (`streamCloser`) works like this:
  - it writes the frame through `Close` in a goroutine;
  - it closes the hijacked transport after at most `streamCloseGrace` (500 ms). A
    `hijackRecorder` around the ResponseWriter captures that transport; a writer that
    cannot hijack keeps Accept's own 501;
  - the first reason wins.
- Reads that used a deadline (the 5 s ticket read, the terminal's 60 s frame read) now
  read without one. A timer sends the reason instead, so the deadline produces a frame.
- On a maintenance refusal, the desktop and file stream gateways record the reason,
  close the node-side stream at once (guest input stops immediately), then send the
  frame and cancel. The relay teardown that follows sends the recorded reason, not
  `relay_ended` (`prefer`). The terminal re-authorizes every PTY call, so it sends the
  frame and then cancels. With a responsive browser the added teardown time is one
  round trip. With a peer that never answers, it is bounded by the 500 ms grace (tested).
- Shutdown sends `server_shutdown` before it cancels the stream's reads.
- The desktop journal lines carry `close_reason`. The terminal and file stream
  gateways still do not log refusals.

## Dashboard behaviour

| Reason | Desktop | Terminal | File stream |
| --- | --- | --- | --- |
| `attachment_busy` | message, one retry after 7 s with a new ticket | message, one retry after 3 s | message; `needs_attention` |
| `unauthorized`, `revoked`, `server_error` | message, no retry | status `error`, no retry | message; `needs_attention` |
| `session_ended`, `generation_mismatch` | message, no retry | status `closed` (New shell offered) | message; `needs_attention` |
| other reasons | message, no retry | message, no retry | message; `needs_attention` |
| no frame after open | "Disconnected…" as before | as before | as before |
| HTTP refusal of the upgrade (`error` before `open`) | "refused before it opened" | same | same |

- An explicit Connect or Reconnect cancels a pending retry and restores the
  one-retry budget. Disconnect cancels a pending retry.
- A terminal with an unconfirmed mutation stays `uncertain` and is never retried
  automatically.
- The desktop retry waits 7 s, longer than the pinned M3 adapter's own 5 s retry
  (below), so the adapter's explicit Connect comes first and cancels it. When an
  earlier busy-refused ticket of the panel may still be live (31 s), there is no
  automatic retry: it would be the session's third unconsumed ticket, and the
  pinned adapter waits for that ticket to expire in exactly this case (added in
  the independent review, below).
- A busy-refused ticket is not consumed. With one automatic retry, a desktop session
  holds at most 2 unconsumed tickets, which is the product limit.

## M3 browser adapter (note only; nothing changed in `scripts/lab`)

PR #435 merged (`8d9d1d77`; pins in #436: adapter `e6c1c60d`, `stage.py` `10c4c857`).
Its `attachDesktop()` classifies refusals by observation: a socket that opened and
closed before any data means a busy refusal. It retries once, `attachRetryMs` (5 s)
later.

**Compatibility of the pinned adapter with this change.**

- A busy refusal still opens and then closes without a data message. The close frame
  is not a `message` event, so the adapter still classifies it as `refused`.
- The busy status text still does not start with `Connected` or `Desktop unavailable`.
- The dashboard's own retry fires only at 7 s. The adapter's click at about 5 s
  therefore finds Connect enabled, and that click cancels the dashboard retry. The
  adapter's ticket count (at most 2 unconsumed) is unchanged.
- `viewer_input_refused`, `revocation_closed` and `lifecycle_stream_closed` wait for an
  unsolicited close. They still get one; it now carries a code.
- The cross-project and deleted/stale checks are HTTP answers and are unchanged.

This is reasoned from the source, not run. The adapter's Chromium tests use the
synthetic control plane (`memory_probe_fake.mjs`). That fake drops a busy attach
without a frame and closes other streams with standard codes (1000, 1001, 1008),
not with the product's typed reasons.
A rerun against a control plane built from this change should first run the staged
`validate.py` and `memory_probe.py` as usual.

**What a later adapter revision (separate review and pin) could assert:**

- record `e.reason` next to `e.code` (the instrumentation records only `closeCode`
  today);
- treat a refused attach as busy only on `4409 attachment_busy`, and fail at once on
  any other code. It could also let the dashboard's single retry run instead of
  clicking Connect again;
- `viewer_input_refused`: the viewer stream closes with `4003 relay_ended`;
- `revocation_closed`: `4403 revoked` after Close access, or `4401 unauthorized` after
  the auth session is revoked;
- `lifecycle_stream_closed` after a restart: the stream closes with
  `4412 generation_mismatch`, `4403`, `4000` or `4503`, depending on which check
  fires first;
- the memory-probe fake should send the product's close frames (for example 4409 on
  a busy attach instead of dropping the socket), so the local tests cover them.

## Tests

Environment: `golang:1.27.3` with the source streamed in. `postgres:16.15` on a 1.1 GiB
tmpfs with `max_wal_size=96MB`, `wal_level=minimal` and `fsync=off`. One Postgres,
`-p 1`, `-race` everywhere. Node v22 for the dashboard tests.

| Command | Result |
| --- | --- |
| `gofmt -l ./internal ./cmd`; `go build ./...`; `go vet` (with and without `-tags integration`) on `internal/httpapi` and `internal/machines` | clean |
| `go test -race ./internal/httpapi ./internal/machines` (unit) | ok |
| `go test -tags integration -race -p 1 ./internal/httpapi` (whole package, includes the authz matrix and digest) | ok on the final tree (129 s). One earlier full run failed `TestDrainingRelayClosesWhenOverlapEndsWithoutAcknowledgement` after 21.7 s, against its usual 5.4 s. That test uses only node relays (`/v1/nodes/*`), which this change does not touch. It then passed 3 of 3 times alone and in the next full run, so it is a load-sensitive timing wait on the shared Docker VM |
| `go test -tags integration -race -p 1 ./internal/machines` (whole package) | ok on the final tree (615 s) |
| `node --test` on all 11 `internal/httpapi/*.mjs` suites | 0 failures (desktop 28, terminal controller 29, file stream controller 27, file stream UI 7, others unchanged) |

New Go tests:

- `stream_close_test.go`:
  - every store refusal maps to its reason, and the typed errors wrap only `ErrConflict`;
  - one contract: the Go table, the three JS tables and the operator page list the same 15 reasons and codes;
  - the closer sends one frame and the first reason wins;
  - a peer that never answers holds the handler only for the 500 ms grace, and still receives the frame;
  - `closeAfter` interrupts a stalled read with a frame;
  - the relay-teardown fallback, a preferred reason that wins over the fallback, and `shutdownOr`.
- `stream_close_integration_test.go` (real gateway, real store, Postgres):
  - desktop: `invalid_message` (malformed ticket message, and no ticket within 5 s); `unauthorized` for a garbage token, a well-formed random token, another user's valid ticket and another of the caller's own sessions, after which none of those tickets is consumed; `attachment_busy` for the caller's own other session and for another member, after which the ticket is still usable; `ticket_used`; `ticket_expired`; `revoked`, `session_ended`, `generation_mismatch`, and a lost role with an expired ticket giving `unauthorized` (not `ticket_expired`), each made between the upgrade and the ticket, with the unchanged pre-upgrade 403 checked afterwards; `server_shutdown`.
  - terminal: `invalid_message`; `unauthorized` (same four token kinds, none consumed); `attachment_busy` (ticket kept); `ticket_used`; `ticket_expired`; `session_ended`; `generation_mismatch` (plus the pre-upgrade 403).
  - file stream: `invalid_message`; `unauthorized` (garbage, random, another user's ticket; none consumed); `attachment_busy`; `ticket_expired`.
  - cross-tenant: for all three gateways, a project member and a non-member get byte-identical `403 <surface>_denied` for another user's session and for an unknown ID; a forged cookie gets the same.
- `desktop_integration_test.go` (existing relay test, extended): with a live relay, a viewer's refused input closes with `4003 relay_ended`, a revoked auth session with `4401 unauthorized`, and Close access with `4403 revoked`.

Revert checks:

- With the base `desktop.go`, `terminal.go` and `file_stream.go` (new store kept), every new gateway subtest fails.
- With the base store files (new gateways kept), every typed-store subtest fails: busy, used, expired, revoked, ended, generation. The desktop and file `unauthorized` subtests fail too, because the base store answered an unknown ticket with `ErrConflict`, which maps to `session_unavailable`. `invalid_message` and the role-loss case still pass, as expected.
- With the base dashboard files, the desktop, terminal and both file stream JS suites fail.

The first full `internal/machines` run found one regression in the store change:
`TestFileTransferAuthorityStageCommitAndRevocation` expects a replay of a
just-consumed file ticket to be `ErrConflict`. The classifier now checks the live
attachment first, as the desktop store does. That replay is `ErrAttachmentBusy`,
which wraps `ErrConflict`. The test passes again.

## Not covered

- Refusals before the upgrade (rate limit, pool capacity, sign-in) stay invisible to
  the browser's WebSocket API by design. The dashboard names them as a group.
- The terminal and file stream gateways do not log refusals.
- The desktop gateway still releases an attachment after the relay teardown, up to
  about 3 s after the browser saw the close, when the stream had relayed. Refusals
  before the relay release first and then close. Closing that window would change the
  relay teardown order, so it is not part of this change.
- No real-guest or lab run.

## Independent review (19 November 2026)

Adversarial review of `0be0d297`, fixed in the follow-up commit. No lab access.

**Defects found and fixed (dashboard only; no Go change):**

1. **The pinned M3 adapter's own test failed.**
   `scripts/lab/persistent_workflow_browser_signals_test.mjs` (pinned by #436, not
   modified) asserts the desktop panel's exact `socket.onerror` and
   `socket.onclose` lines. The change rewrote both, so the test failed (5 of 6).
   The report's test table ran only the `internal/httpapi` suites. Both lines are
   now restored verbatim. The typed close and the "refused before it opened"
   message come from listeners registered around them: a listener before the
   handlers records the event and whether the panel's own handler is about to
   run; a listener after them replaces the generic message. After noVNC attaches
   (it replaces the handlers), its disconnect event carries the recorded close.
2. **The automatic busy retry could break the adapter's expire-wait and the
   ticket quota.** A busy-refused ticket stays unconsumed for 30 s and a session
   holds at most 2. When an earlier refused ticket of the session is still live,
   the pinned adapter waits for it to expire (+1 s, up to 31 s) instead of 5 s.
   The dashboard's 7 s retry then fired first. It either became the third
   unconsumed ticket (`quota_exceeded`: a console error, so `console_clean`
   fails), or it attached before the adapter's click, and the adapter then clicked
   a disabled Connect. The same quota refusal also hit a person who pressed
   Connect again within 30 s of a busy refusal. Now there is no automatic retry
   while an earlier busy-refused ticket of the panel may still be live (31 s, local
   clock).
3. The desktop test harness modelled neither browser dispatch order nor noVNC's
   handler takeover. It now does both. That is how the restored lines are tested.

Revert check: with the PR's `desktop_ui.js`, the new tests "no automatic retry
while an earlier busy-refused ticket may still be live" and "the socket handlers
the pinned M3 adapter asserts are unchanged" fail. The pinned signals test fails
too.

**Checked, no defect:**

- Existence oracle: desktop, terminal and file tickets are looked up only inside
  the already authorized session (desktop and file: `desktop_id` or transfer
  `id`; terminal: `user_id` and `auth_session_id`). Unknown, foreign,
  other-session and well-formed random tokens take the same queries and close
  with the same `4401`. Malformed tokens skip the database, but the caller wrote
  them, so that reveals nothing. Every typed refusal (`busy`, `used`, `expired`,
  `revoked`, `ended`, `generation`) comes after `desktopLoad`, `transferLoad` or
  `terminalAuthorize` re-checked user, auth session, membership and role in the
  same transaction. Pre-upgrade answers are unchanged.
- `attachment_busy` ordering: desktop busy needs an authorized member of the
  machine's project (the single-attachment rule already made it visible). Terminal
  and file busy concern the caller's own terminal or transfer.
- Ticket consumption: each refusal rolls back before or at the guarded
  `UPDATE … consumed_at IS NULL` (desktop, terminal) or the `ticket_hash` swap
  (file). A consumed ticket stays consumed, and a replay is `ticket_used`,
  `attachment_busy` or `unauthorized`.
- `ErrConflict` → `ErrUnauthorized` for an unknown desktop ticket: the only
  production caller of `ConsumeDesktopTicketFor` is the gateway. No `==
  ErrConflict` comparison reaches the changed functions. The one in
  `idle_reconcile.go` does not call them.
- Close frames: 14 codes in 4000–4999 plus 1001. The longest reason is 19 bytes.
  `sync.Once` sends one frame, and a second close is a no-op. `CloseNow` after
  `Close` is safe.

**Tests (final tree):** gofmt, `go vet` (with and without `integration`) and race
unit tests all clean. `go test -tags integration -race -p 1 ./internal/httpapi`
passed twice (131 s, 135 s). `TestDrainingRelayClosesWhenOverlapEndsWithoutAcknowledgement`
did not reproduce. Three full `./internal/machines` integration runs (race,
`-p 1`) were made on a shared, heavily loaded Docker VM (load up to 30; one run
took 1172 s against about 615 s). Each failed one or two different timing-bound
tests: resume disposal, publication quota, ordinary repair, and two transition
disposal tests. The failures were "context deadline exceeded" and "window closed
before authorization". None of these tests uses a desktop, terminal or file
stream. All five passed when run alone (the repair test twice). All 11
`internal/httpapi` JS suites pass (desktop 30). The pinned adapter's Node suites
(`persistent_workflow_browser_test`, `_signals_test`, `_files_test`) pass. Its
Chromium desktop suite against the real dashboard through
`memory_probe_fake.mjs` passed 17 of 17 with an idle host. An earlier run under
load had one failure, and the base dashboard failed that test the same way when
run alone. A scratch copy of the fake that sends `4409 attachment_busy` instead
of dropping the socket also passes the three attach and release tests. That
holds for the PR's dashboard and for the fixed one. Those tests use an 8 s ticket
lifetime, so they never open the 30 s window behind defect 2. That defect is
covered by the unit test, not by Chromium.
