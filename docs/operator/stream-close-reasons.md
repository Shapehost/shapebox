# Browser stream close reasons

Status: DRAFT. This page describes source on `codex/network-retention-integration`
from the gateway close-reason change
([report](../reports/gateway-close-reasons-2026-11-18.md)). It covers the three
browser WebSocket gateways:

| Gateway | Route | Subprotocol | Source |
| --- | --- | --- | --- |
| Desktop (noVNC) | `/v1/projects/{p}/machines/{m}/desktops/{id}/attach` | `shapebox-desktop-v1` | `internal/httpapi/desktop.go` |
| Terminal | `/v1/projects/{p}/machines/{m}/terminals/{id}/attach` | `shapebox-terminal-v1` | `internal/httpapi/terminal.go` |
| File stream | `/v1/projects/{p}/machines/{m}/file-transfers/{id}/stream` | `shapebox-file-stream-v2` | `internal/httpapi/file_stream.go` |

Preview is not one of them. The preview gateway (`internal/previewgateway`) is a
reverse proxy: a guest application's own WebSocket passes through it, and the
guest application owns that socket's close codes. Every preview refusal is an
HTTP answer before the upgrade.

## Two stages

**Before the upgrade** the gateway answers over HTTP, exactly as before this
change. A browser's WebSocket API cannot read that answer: the page sees only an
`error` event and close code 1006. The dashboard then says the gateway "refused
the connection before it opened (sign-in, access, rate limit or capacity)". An
HTTP client (or `curl` with the upgrade headers) sees the status and body:

| Status | Body `error` | Cause |
| --- | --- | --- |
| 400 | `invalid_request` / `invalid_subprotocol` | wrong method, query string or subprotocol |
| 403 | `invalid_origin` | `Origin` is not the dashboard origin, or `Sec-Fetch-Site: cross-site` |
| 401 | `unauthorized` | no session cookie, or more than one |
| 429 | `rate_limited` (`scope`) | per-user request limit ([request limits](request-limits.md)) |
| 403 | `desktop_denied`, `terminal_denied`, `file_transfer_denied` | the session is invalid, or the resource is foreign, unknown or not the caller's. These cases cannot be told apart |
| 429 | `desktop_capacity`, `terminal_capacity`, `file_stream_capacity` (`scope`) | the gateway's stream pool is full for `global`, `project` or `user` |

The pre-upgrade resource check is strict. A desktop session that is revoked,
expired, bound to an older machine runtime, or opened by a user who has since lost
write access already gets `403 desktop_denied` there. So does a terminal whose
machine runtime changed. The matching close reasons below appear when that change
happens after the upgrade: during the stream, or between the upgrade and the ticket
message (for example, Close access in another tab while this one connects).

**After the upgrade** the gateway has authenticated the user and authorized the
resource. Every path that ends the stream from then on sends one close frame.
The code is in the RFC 6455 private range; the last three digits follow the
closest HTTP status. The reason is a short token. The pair is a stable contract.
The dashboard (`desktop_ui.js`, `terminal_controller.js`,
`file_stream_controller.js`) accepts a reason only with its documented code.

| Code | Reason | Meaning | Dashboard |
| --- | --- | --- | --- |
| 4000 | `session_ended` | The session or transfer is closed, finished, canceled or past its access window. A terminal also sends this after its shell exits | No retry. Desktop: close access and connect again. Terminal: New shell |
| 4001 | `idle_timeout` | No traffic for 60 s (desktop relay, terminal frames) | No retry |
| 4002 | `invalid_message` | The first message (the ticket) did not arrive within 5 s or was malformed, or a later frame was refused | No retry |
| 4003 | `relay_ended` | The relay to the guest stopped: the guest side closed, or the RFB policy refused a message (for example a viewer's input). The session itself may still be attachable | No retry |
| 4401 | `unauthorized` | The session, membership or role no longer authorizes this stream, or the ticket is malformed, unknown, for another session or another user's. One reason for all of these | No retry |
| 4403 | `revoked` | The session was revoked (desktop **Close access**), or the stream's attachment is no longer live (released, or its lease lapsed) | No retry |
| 4409 | `attachment_busy` | Another attachment is live: desktop, one per machine across every session and mode; terminal, one per terminal; file stream, one per transfer. The ticket is **not** consumed | One automatic retry with a new ticket: desktop after 7 s, terminal after 3 s. Disconnect cancels it, and so does an explicit desktop Connect (the terminal's Reconnect stays disabled while the retry is pending). Desktop and terminal skip the automatic retry while an earlier ticket refused as busy may still be live (31 s for desktop, 60 s for terminal). A third unused ticket exceeds the session limit. File stream: no retry |
| 4410 | `ticket_expired` | The caller's own ticket for this session expired before it was presented | No retry |
| 4411 | `ticket_used` | The caller's own ticket for this session was already consumed (desktop, terminal) | No retry |
| 4412 | `generation_mismatch` | The machine's runtime (node, start operation, assignment or generation) changed since the session was created, for example after a restart | No retry. A new session is needed |
| 4422 | `session_unavailable` | The session is not in a state that accepts a stream (not ready yet, or its last outcome is uncertain) | No retry |
| 4429 | `capacity` | A per-session quota is full, the stream's own project already has 16 terminal calls waiting on the node's terminal relay (a count of that project's calls only, BRW-81), or (desktop, file stream) the node refused the stream because the machine's project already holds its node relay share (`relay_project_percent`, [request limits](request-limits.md#stream-and-relay-fair-shares)); that refusal depends only on the project's own streams on the node. The pool-capacity refusal stays HTTP 429 before the upgrade | No retry |
| 4500 | `server_error` | The control plane failed (database or internal error) | No retry |
| 4503 | `node_unavailable` | The node did not answer, is reconnecting, refused the open for any reason other than its project share (including its whole-node bound, so other projects' usage is not revealed), or its data stream did not arrive within 8 s. A node agent or control plane predating typed node refusals reports a project-share refusal here too | No retry |
| 4504 | `node_timeout` | The node's relay connection is live, but the node did not answer this stream's open or renewal within the control plane's per-call bound (desktop 8 s, file stream 30 s, counted from the call's start). Typically the node was busy with earlier requests on its shared relay connection; while that connection already carries 16 unanswered requests, the open or renewal is refused at once, unsent, with this reason. Only this stream ends; the node's other streams continue | No automatic retry; the message says to retry shortly. Connect or Reconnect may succeed once the node catches up |
| 1001 | `server_shutdown` | The control-plane process is stopping | No retry |

Library-level codes still occur: 1009 when a browser message exceeds the
gateway's read limit, and 1006 (no frame) when the network drops.

### Information boundary

A reason other than `unauthorized` is chosen only from a store result that the
store produced after it re-checked, in the same transaction, that the caller owns
the session (user, auth session, project membership and role). A ticket lookup is
scoped to that session, so another user's ticket, a ticket for another of the
caller's sessions and a random string all close with `unauthorized`, and none of
them is consumed. `attachment_busy` on a desktop tells an authorized project
member that the machine has a live desktop attachment. That is the product's
single-attachment rule, which a member could already observe as a refusal; it
is never sent to a user who is not authorized for the machine.

## Journal

Only the desktop gateway logs its stages. Its lines now carry the reason, for
example `desktop_gateway stage=ticket_consume outcome=failed close_reason=attachment_busy`;
an attached stream logs `close_reason` on its final `desktop_gateway` line. The
terminal and file stream gateways do not log refusals; the browser's close
frame is the record.

## Troubleshooting

- **`attachment_busy` on a desktop.** Another desktop stream is attached to the
  machine: another tab, another member, or the operator's own control stream
  (rerun 6, [report](../reports/m3-lab02-step3-rerun6-2026-11-18.md)). Disconnect
  it. The gateway releases an attachment shortly after its stream ends, so the
  dashboard's single retry 7 s later normally succeeds. A refused ticket stays
  unconsumed until it expires (30 s) and a session holds at most 2, so a second
  busy refusal within 31 s gets no automatic retry; Connect again after that.
  A stream that ended without a release leaves its attachment until its 30 s
  lease lapses.
- **`unauthorized` right after sign-in.** The ticket belongs to another session
  (for example a second tab issued it), or the user lost write access. Desktop
  control and file streams need the `owner`, `admin` or `operator` role.
- **`generation_mismatch`.** The machine restarted or moved after the session
  was created. Create a new session.
- **`node_timeout`.** The node answered too slowly for this one stream; its
  relay connection and other streams stayed up (see
  [node relay call bounds](request-limits.md#node-relay-call-bounds)). Retry.
  If it keeps happening, the node's helper is slow or the node is saturated:
  check the node agent's relay stage logs. A node that stops answering
  altogether is reconnected instead (`node_unavailable` for every stream).
- **The dashboard says "refused before it opened".** The answer was HTTP (see the
  first table). Repeat the upgrade with an HTTP client that sends the same cookie
  and `Origin` to read the status and body.

## Terminal ticket errors before attachment

If the host is reconnecting or did not respond in time, keep the
terminal panel open. The dashboard retries the ticket request up to
twice for HTTP 503 with `node_relay_reconnecting` or `node_relay_timeout`.
Other ticket failures, including `terminal_unavailable`, require manual
action. When the host or service is available, choose **Reconnect** on
the same terminal. Check the result of any unconfirmed input before
repeating it. A service outage alone does not require signing in again.

## Terminal recovery after a gateway restart

The beta supports **one active terminal gateway**. Direct browser terminal
traffic and node relay connections to the same control-plane process.
Each process keeps its own node connections in memory. A second process
can answer HTTP requests while it has no route to a given terminal.
Browser session affinity alone cannot put the node on that process.
[BRW-08](../security/findings-register.md#brw-08) remains open.

1. Before planned maintenance, warn users that terminal connections will
   drop. Let pending commands finish and confirm their effects where possible.
2. After restart, check that the node agent has reconnected its terminal
   relay. A successful control-plane health check alone cannot establish
   that. Look for repeated `Terminal relay unavailable; reconnecting without replay`
   messages in the node agent journal. If they persist, confirm both sides
   are reaching the same gateway. Silence alone does not confirm recovery.
3. Keep the original dashboard tab open. Use **Reconnect** on the existing
   terminal after the node returns. If the old attachment is still busy,
   allow its lease to expire. Reconnecting can recover a live shell and
   replay an unconfirmed input with its original sequence. A guest agent
   restart or a cold machine restart loses the shell.
4. Treat an unconfirmed command as possibly executed. A dropped socket
   cannot tell the user whether input reached the node. Check application
   state before repeating an action. Avoid retyping the command in a new
   shell just because its reply is missing.

The [local broker test](../../internal/terminalrelay/shutdown_test.go)
checks shutdown with both a current and a draining node connection.
A loopback node received one input before shutdown and sent no answer.
That call returned `ErrUnknown`. An input still queued behind discovery
returned `ErrUnavailable`, and the interrupted discovery returned
`ErrReconnecting`. The fresh broker accepted discovery only after a new
node registration. These are internal call outcomes. The browser may
receive no close frame at all.

The [installed crash exercise](../reports/m3-terminal-gateway-crash-2026-11-13.md)
observed recovery of one shell with a lab client. Neither exercise qualifies
automatic failover, simultaneous gateways or a recovery time objective.
